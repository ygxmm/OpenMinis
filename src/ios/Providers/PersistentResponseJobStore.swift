import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif

/// One journal per persisted user message. Never stores a prompt, tool arguments,
/// response content, base URL, or credentials. Server-side state owns the history.
struct AstraJob: Codable, Equatable {
    enum Phase: String, Codable { case submitting, polling, completed, tools, delivered, cancelled, failed }
    let route: String
    var phase: Phase = .submitting
    var response: String? = nil
    var deadline: Date? = nil
    var calls: [String] = []
    var priorResponses: [String]? = nil
    var priorCalls: [String]? = nil
    // Stable assistant row ID chosen before delivery. A crash between SQLite
    // commit and the journal acknowledgement must replay the same row, not add
    // a duplicate answer.
    var deliveryMessageID: String? = nil
    var revision = UUID()
}

final class PersistentResponseJobStore: @unchecked Sendable {
    // A read-back from UserDefaults only verifies its process cache. Persist
    // each production transition atomically before allowing a POST or tool.
    static let shared = PersistentResponseJobStore(directory: FileManager.default
        .urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        .appendingPathComponent("AstraJobs", isDirectory: true))
    private let lock = NSLock()
    private let defaults: UserDefaults
    private let directory: URL?
    private var leases: [String: UUID] = [:]
    init(_ defaults: UserDefaults = .standard, directory: URL? = nil) {
        self.defaults = defaults
        self.directory = directory
    }

    private func journalURL(_ key: String) throws -> URL? {
        guard let directory else { return nil }
        guard !key.isEmpty, key != ".", key != "..", !key.contains("/"), !key.contains("\0") else {
            throw AstraFailure.invalid
        }
        return directory.appendingPathComponent(key + ".json")
    }

    func read(_ key: String) throws -> AstraJob? {
        let data: Data
        if let url = try journalURL(key) {
            do { data = try Data(contentsOf: url) }
            catch let error as CocoaError where error.code == .fileReadNoSuchFile {
                // Existing installations used the defaults journal. An unreadable
                // file must never be mistaken for a fresh turn.
                guard let legacy = defaults.data(forKey: key) else { return nil }
                data = legacy
            }
        } else {
            guard let legacy = defaults.data(forKey: key) else { return nil }
            data = legacy
        }
        guard let value = try? JSONDecoder().decode(AstraJob.self, from: data) else { throw AstraFailure.invalid }
        return value
    }
    func claim(_ key: String, owner: UUID) throws {
        lock.lock(); defer { lock.unlock() }
        guard leases[key] == nil else { throw AstraFailure.duplicate }
        leases[key] = owner
    }
    func release(_ key: String, owner: UUID) {
        lock.lock(); defer { lock.unlock() }
        if leases[key] == owner { leases.removeValue(forKey: key) }
    }
    @discardableResult
    func commit(_ proposal: AstraJob, key: String, owner: UUID, expected: UUID?) throws -> AstraJob {
        lock.lock(); defer { lock.unlock() }
        guard leases[key] == owner, try read(key)?.revision == expected else { throw AstraFailure.duplicate }
        var updated = proposal
        updated.revision = UUID()
        let data = try JSONEncoder().encode(updated)
        if let url = try journalURL(key) {
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try data.write(to: url, options: .atomic)
        } else {
            defaults.set(data, forKey: key)
        }
        guard try read(key) == updated else { throw AstraFailure.invalid }
        return updated
    }
}

/// This task lives across tool rounds but never across a change of server or
/// user turn. A cancelled local consumer is not evidence of a server cancel.
final class AstraRun: @unchecked Sendable {
    typealias Object = PersistentReasoningPolicy.Object
    typealias Transport = (Object, String?, Bool) async throws -> Object
    let key: String
    let route: String
    private let lock = NSLock()
    private var userStop = false
    private var delivery: (owner: UUID, revision: UUID, messageID: String)?
    let store: PersistentResponseJobStore
    init(key: String, route: String, store: PersistentResponseJobStore = .shared) {
        self.key = key; self.route = route; self.store = store
    }
    func stop() { lock.lock(); userStop = true; lock.unlock() }
    private var stopped: Bool { lock.lock(); defer { lock.unlock() }; return userStop }

    private func stageDelivery(owner: UUID, revision: UUID, messageID: String) {
        lock.lock(); defer { lock.unlock() }
        delivery = (owner, revision, messageID)
    }
    var pendingDeliveryMessageID: String? {
        lock.lock(); defer { lock.unlock() }
        return delivery?.messageID
    }
    private func takeDelivery() -> (owner: UUID, revision: UUID, messageID: String)? {
        lock.lock(); defer { lock.unlock() }
        let pending = delivery
        delivery = nil
        return pending
    }
    // The stream producer finishing is insufficient evidence that the chat
    // row exists. Hold the lease until the consumer confirms that exact row.
    func acknowledgeDelivery() throws {
        guard let pending = takeDelivery() else { throw AstraFailure.duplicate }
        defer { store.release(key, owner: pending.owner) }
        guard var job = try store.read(key), job.route == route, job.phase == .completed,
              job.revision == pending.revision else { throw AstraFailure.duplicate }
        job.phase = .delivered
        try store.commit(job, key: key, owner: pending.owner, expected: pending.revision)
    }
    func abandonDelivery() {
        if let pending = takeDelivery() { store.release(key, owner: pending.owner) }
    }
    deinit { abandonDelivery() }

    #if canImport(CryptoKit)
    static func hash(_ text: String) -> String {
        SHA256.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
    }
    static func key(session: String, message: String) -> String {
        "minis.astra.v1." + hash(session + ":" + message)
    }
    static func binding(instance: String, base: String?, append: Bool) -> String {
        hash(instance + "\n" + (base ?? "https://api.openai.com") + (append ? "\nv1" : "\nraw"))
    }
    #endif

    /// Only retry GET. If POST acknowledgement is lost, a new POST is unsafe.
    func execute(makeBody: (AstraJob?) throws -> Object, allowed: Set<String>,
                 transport: @escaping Transport, pulse: () -> Void,
                 wait: @escaping (Int) async throws -> Void = { try await Task.sleep(nanoseconds: UInt64($0) * 1_000_000_000) }) async throws -> (Object, PersistentReasoningPolicy.Result) {
        let owner = UUID()
        try store.claim(key, owner: owner)
        var awaitingDelivery = false
        defer { if !awaitingDelivery { store.release(key, owner: owner) } }
        let saved = try store.read(key)
        if let saved, saved.route != route { throw AstraFailure.route }
        var job = saved ?? AstraJob(route: route)
        var current = saved?.revision
        func save(_ phase: AstraJob.Phase) throws {
            job.phase = phase
            job = try store.commit(job, key: key, owner: owner, expected: current)
            current = job.revision
        }
        var obj: Object?
        var observedID: String?
        var hasPending = false
        do {
            switch saved?.phase {
            case .submitting: throw AstraFailure.ambiguous
            case .cancelled: throw AstraFailure.cancelled
            case .delivered, .failed: throw AstraFailure.failed("请新发消息")
            case .polling, .completed:
                guard let response = job.response, PersistentReasoningPolicy.validID(response) else { throw AstraFailure.invalid }
                observedID = response
                hasPending = job.phase == .polling
            case nil, .tools:
                try Task.checkCancellation()
                guard !stopped else { throw CancellationError() }
                if let limit = job.deadline, limit <= Date() { throw AstraFailure.expired }
                let body = try makeBody(saved)
                guard !stopped, !Task.isCancelled else { throw CancellationError() }
                if let previous = job.response {
                    job.priorResponses = (job.priorResponses ?? []) + [previous]
                    job.priorCalls = (job.priorCalls ?? []) + job.calls
                    job.calls = []
                }
                job.response = nil
                try save(.submitting)
                // Do not cancel before receiving the ID: explicit Stop can then
                // cancel the accepted server job even if the consumer has left.
                let post = Task { try await transport(body, nil, false) }
                do { obj = try await post.value }
                catch let e as AstraFailure {
                    if case .http(let code) = e, (400..<500).contains(code) { try save(.failed); throw e }
                    throw AstraFailure.ambiguous
                } catch { throw AstraFailure.ambiguous }
            }
            var failures = 0, polls = 0
            let stopAfter = Date().addingTimeInterval(24 * 3600 + 1800)
            while true {
                if obj == nil {
                    guard !stopped, !Task.isCancelled else { throw CancellationError() }
                    guard let id = observedID else { throw AstraFailure.invalid }
                    guard Date() < stopAfter else { throw AstraFailure.interrupted }
                    do { obj = try await transport([:], id, false); failures = 0 }
                    catch {
                        if stopped || Task.isCancelled { throw CancellationError() }
                        if case AstraFailure.http(let code) = error, code < 500 && code != 429 { throw error }
                        failures += 1
                        guard failures <= 3 else { throw AstraFailure.interrupted }
                        try await wait(2 * failures); continue
                    }
                }
                guard let value = obj else { throw AstraFailure.invalid }
                obj = nil
                let receipt = try PersistentReasoningPolicy.validate(value, matching: observedID)
                if observedID == nil {
                    guard job.priorResponses?.contains(receipt.id) != true else { throw AstraFailure.ambiguous }
                    observedID = receipt.id; job.response = receipt.id
                    hasPending = true; try save(.polling)
                }
                switch receipt.status {
                case "queued", "in_progress":
                    guard !stopped, !Task.isCancelled else { throw CancellationError() }
                    pulse(); polls += 1
                    try await wait(polls < 10 ? 2 : (polls < 60 ? 5 : 12))
                case "completed":
                    hasPending = false
                    // A completed server job can still be awaiting a local
                    // transcript write. An interrupted consumer retrieves it
                    // by ID, without a second create or cancelling a done job.
                    if stopped || Task.isCancelled {
                        try save(.completed)
                        throw CancellationError()
                    }
                    let result: PersistentReasoningPolicy.Result
                    do { result = try PersistentReasoningPolicy.result(value, priorDeadline: job.deadline, allowed: allowed) }
                    catch { try save(.failed); throw error }
                    guard Set((job.priorCalls ?? []) + job.calls).isDisjoint(with: result.callIDs) else {
                        try save(.failed)
                        throw AstraFailure.pairing
                    }
                    job.deadline = result.deadline; job.calls = result.callIDs
                    if job.calls.isEmpty {
                        if job.deliveryMessageID == nil { job.deliveryMessageID = UUID().uuidString }
                        try save(.completed)
                        guard let messageID = job.deliveryMessageID else { throw AstraFailure.invalid }
                        stageDelivery(owner: owner, revision: job.revision, messageID: messageID)
                        awaitingDelivery = true
                    } else {
                        // Never fetch this batch again after handing it off.
                        guard result.deadline > Date() else { try save(.failed); throw AstraFailure.expired }
                        try save(.tools)
                    }
                    return (value, result)
                case "cancelled", "failed", "incomplete":
                    hasPending = false; try save(receipt.status == "cancelled" ? .cancelled : .failed)
                    if receipt.status == "cancelled" { throw AstraFailure.cancelled }
                    let reason = (value["incomplete_details"] as? Object)?["reason"] as? String
                    if reason == "reasoning_deadline_exceeded" { throw AstraFailure.expired }
                    throw AstraFailure.failed(receipt.status)
                default: throw AstraFailure.invalid
                }
            }
        } catch {
            if stopped, hasPending, let id = observedID {
                // Request cancellation using the same response ID. The local
                // stream/task stopping is not proof that the remote job stopped.
                let reconciliation = Task { () -> AstraJob.Phase? in
                    for cancel in [true, false] {
                        guard let answer = try? await transport([:], id, cancel),
                              let receipt = try? PersistentReasoningPolicy.validate(answer, matching: id) else { continue }
                        switch receipt.status {
                        case "cancelled": return .cancelled
                        case "completed": return .completed
                        case "failed", "incomplete": return .failed
                        default: continue
                        }
                    }
                    return nil
                }
                if let terminal = await reconciliation.value { try save(terminal) }
            }
            if stopped || Task.isCancelled { throw CancellationError() }
            throw error
        }
    }
}
