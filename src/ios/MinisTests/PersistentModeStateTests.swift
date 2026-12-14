import Foundation
import XCTest
@testable import Minis

final class PersistentModeStateTests: XCTestCase {
    func testExactOfficialRequestAndCustomFunctions() throws {
        let body = try PersistentReasoningPolicy.request(
            input: [["role":"user", "content":"test"]], instructions:"rules",
            tools:[["type":"function", "name":"read"],["type":"function", "name":"subagent_task"]],
            previous:nil,maxTokens:200_000,cacheKey:"prefix")
        let reasoning = body["reasoning"] as! [String:Any]
        let ex = reasoning["experimental"] as! [String:Any]
        let p = ex["persistent"] as! [String:Any]
        XCTAssertEqual(body["model"] as? String,"gpt-6.3-astra")
        XCTAssertEqual(body["background"] as? Bool,true)
        XCTAssertEqual(body["store"] as? Bool,true)
        XCTAssertEqual(body["stream"] as? Bool,false)
        XCTAssertEqual(p["deadline"] as? String,"24h")
        let tools = body["tools"] as! [[String:Any]]
        XCTAssertEqual(tools.count,2)
        XCTAssertEqual(tools[0]["name"] as? String,"read")
        XCTAssertEqual(tools[1]["type"] as? String,"clock")
        XCTAssertNil(reasoning["effort"])
        XCTAssertNil(try? PersistentReasoningPolicy.request(input:[],instructions:nil,tools:[],previous:nil,maxTokens:0,cacheKey:nil))
    }
    func testRouteAndDeadlineReceiptGates() throws {
        XCTAssertTrue(PersistentReasoningPolicy.eligible(id:"gpt-6.3-astra",responses:true,apiKey:true,azure:false,base:nil))
        XCTAssertFalse(PersistentReasoningPolicy.eligible(id:"gpt-6.3-astra",responses:false,apiKey:true,azure:false,base:nil))
        XCTAssertFalse(PersistentReasoningPolicy.eligible(id:"gpt-6.3-astra",responses:true,apiKey:false,azure:false,base:nil))
        XCTAssertTrue(PersistentReasoningPolicy.eligible(id:"gpt-6.3-astra",responses:true,apiKey:true,azure:false,base:"https://relay.example/v1"))
        XCTAssertThrowsError(try PersistentReasoningPolicy.result(["status":"completed","output":[]],priorDeadline:nil,allowed:[]))
        let good:[String:Any]=["status":"completed","output":[["type":"reasoning_deadline","deadline":"2026-12-14T15:00:00Z","reason":"activated"],["type":"message","content":[["type":"output_text","text":"done"]]]]]
        XCTAssertNoThrow(try PersistentReasoningPolicy.result(good,priorDeadline:nil,allowed:[]))
    }
    func testFunctionOutputRequiresExactExistingCallPair() throws {
        XCTAssertNoThrow(try PersistentReasoningPolicy.followUp([["type":"function_call_output","call_id":"call_a","output":"ok"]],expected:["call_a"]))
        XCTAssertThrowsError(try PersistentReasoningPolicy.followUp([["type":"function_call_output","call_id":"forged","output":"ok"]],expected:["call_a"]))
        XCTAssertThrowsError(try PersistentReasoningPolicy.followUp([["type":"function_call_output","call_id":"call_a","output":"ok"]],expected:["call_a","call_b"]))
    }
    @MainActor
    func testCompactHandoffKeepsConsentOnOnePrompt() throws {
        let vm = AIChatViewModel()
        vm.messages = [ChatMessage(role: .user, content: "first"),
                       ChatMessage(role: .assistant, content: "answer")]
        vm.pendingSendText = "same"
        vm.pendingSendIsFromComposer = true
        vm.pendingSendAstraRequest = "original-route"
        vm.compactAndSend()
        // Synchronous MainActor handoff only. No session or provider is needed.
        vm.compactTask?.cancel()
        XCTAssertNil(vm.pendingSendAstraRequest)
        XCTAssertNil(vm.pendingSendText)
        let first = try XCTUnwrap(vm.promptQueue.first)
        let second = QueuedPrompt(text: "same", attachments: [])
        vm.promptQueue.append(second)
        XCTAssertNil(vm.planQueueTake(at: .toolGap))
        let take = try XCTUnwrap(vm.planQueueTake(at: .turnEnd))
        XCTAssertEqual(take.deliver, [first.id])
        XCTAssertEqual(vm.removeQueueTake(take).first?.astraRequest, "original-route")
        XCTAssertEqual(vm.planQueueTake(at: .turnEnd)?.deliver, [second.id])
        XCTAssertNil(vm.promptQueue.first?.astraRequest)
    }

    @MainActor
    func testCompactCancellationAndProgrammaticSendCannotTransferConsent() {
        let vm = AIChatViewModel()
        vm.astraSelection = "armed"
        XCTAssertNil(vm.consumeAstraSelection(usingComposer: false))
        XCTAssertEqual(vm.astraSelection, "armed")
        vm.astraSelection = nil
        vm.pendingSendText = "restore me"
        vm.pendingSendIsFromComposer = true
        vm.pendingSendAstraRequest = "route"
        vm.cancelCompactBeforeSend()
        XCTAssertEqual(vm.inputText, "restore me")
        XCTAssertNil(vm.pendingSendAstraRequest)
        XCTAssertNil(vm.astraSelection)
    }

    func testQueuedOptInBoundsEarlierBatches() {
        let ordinary = QueueDeliveryPlanner.Item(id: UUID(), interruptsAtToolGap: true, scheduledJobId: nil)
        let opted = QueueDeliveryPlanner.Item(id: UUID(), interruptsAtToolGap: true,
                                              scheduledJobId: nil, requiresFreshLoop: true)
        let later = QueueDeliveryPlanner.Item(id: UUID(), interruptsAtToolGap: true, scheduledJobId: nil)
        let batch = [ordinary, opted, later]
        XCTAssertEqual(QueueDeliveryPlanner.take(batch, at: .toolGap)?.deliver, [ordinary.id])
        XCTAssertEqual(QueueDeliveryPlanner.take(batch, at: .turnEnd)?.deliver, [ordinary.id])
        XCTAssertEqual(QueueDeliveryPlanner.take([ordinary, later], at: .turnEnd)?.deliver, [ordinary.id, later.id])
    }

    @MainActor
    func testDraftEligibilityRequiresKnownFirstRoute() {
        XCTAssertNil(AIChatViewModel.astraDraftEntryID(strategy: .fallback, routableIDs: []))
        XCTAssertNil(AIChatViewModel.astraDraftEntryID(strategy: .loadBalance, routableIDs: ["astra", "other"]))
        XCTAssertEqual(AIChatViewModel.astraDraftEntryID(strategy: .loadBalance, routableIDs: ["astra"]), "astra")
        XCTAssertEqual(AIChatViewModel.astraDraftEntryID(strategy: .fallback, routableIDs: ["other", "astra"]), "other")
    }

    func testAnswerRecoveryAndExclusiveDelivery() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let key = UUID().uuidString
        let store = PersistentResponseJobStore(directory: directory)
        let run = AstraRun(key: key, route: "r", store: store)
        let answer: AstraRun.Object = ["id": "resp_one", "status": "completed", "background": true,
            "model": "gpt-6.3-astra", "output": [
                ["type": "reasoning_deadline", "deadline": "2099-01-01T00:00:00Z", "reason": "activated"],
                ["type": "message", "content": [["type": "output_text", "text": "ok"]]]]]
        _ = try await run.execute(makeBody: { _ in [:] }, allowed: [], transport: { _, id, cancel in
            XCTAssertNil(id)
            XCTAssertFalse(cancel)
            return answer
        }, pulse: {})
        XCTAssertEqual(try store.read(key)?.phase, .completed)
        let stableDeliveryID = try XCTUnwrap(try store.read(key)?.deliveryMessageID)
        XCTAssertEqual(run.pendingDeliveryMessageID, stableDeliveryID)
        XCTAssertThrowsError(try store.claim(key, owner: UUID()))
        run.abandonDelivery()
        let reopened = PersistentResponseJobStore(directory: directory)
        let retry = AstraRun(key: key, route: "r", store: reopened)
        _ = try await retry.execute(makeBody: { _ in XCTFail("Unexpected POST"); return [:] }, allowed: [],
            transport: { _, id, cancel in
                XCTAssertEqual(id, "resp_one")
                XCTAssertFalse(cancel)
                return answer
            }, pulse: {})
        XCTAssertEqual(retry.pendingDeliveryMessageID, stableDeliveryID)
        try retry.acknowledgeDelivery()
        XCTAssertEqual(try reopened.read(key)?.phase, .delivered)
        XCTAssertThrowsError(try retry.acknowledgeDelivery())
    }

    func testStopReconcilesOnlyMatchingTerminalStatus() async throws {
        let suite = UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = PersistentResponseJobStore(defaults)
        let cases: [(String, AstraJob.Phase)] = [("completed", .completed), ("cancelled", .cancelled),
            ("incomplete", .failed), ("failed", .failed), ("in_progress", .polling)]
        for (status, expected) in cases {
            let run = AstraRun(key: status, route: "r", store: store)
            do {
                _ = try await run.execute(makeBody: { _ in [:] }, allowed: [], transport: { _, id, cancel in
                    if id == nil { return ["id": "resp_one", "status": "queued"] }
                    XCTAssertEqual(id, "resp_one")
                    if cancel { return ["id": "resp_other", "status": "cancelled"] }
                    return ["id": "resp_one", "status": status]
                }, pulse: { run.stop() }, wait: { _ in })
                XCTFail("Stopped run emitted output")
            } catch is CancellationError {}
            XCTAssertEqual(try store.read(status)?.phase, expected)
        }
    }

    func testCallReplayAcrossResponsesIsRejectedBeforeDispatch() async throws {
        let suite = UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = PersistentResponseJobStore(defaults)
        let run = AstraRun(key: "job", route: "r", store: store)
        func response(_ id: String) -> AstraRun.Object {
            ["id": id, "status": "completed", "model": "gpt-6.3-astra", "background": true,
             "output": [["type": "reasoning_deadline", "reason": "activated", "deadline": "2099-01-01T00:00:00Z"],
                        ["type": "function_call", "call_id": "call_one", "id": "fc_one",
                         "name": "read", "arguments": "{}"]]]
        }
        _ = try await run.execute(makeBody: { _ in [:] }, allowed: ["read"],
            transport: { _, _, _ in response("resp_1") }, pulse: {})
        XCTAssertEqual(try store.read("job")?.phase, .tools)
        do {
            _ = try await run.execute(makeBody: { prior in
                XCTAssertEqual(prior?.calls, ["call_one"])
                return ["previous_response_id": "resp_1"]
            }, allowed: ["read"], transport: { _, _, _ in response("resp_2") }, pulse: {})
            XCTFail("Replayed tool batch was handed to caller")
        } catch AstraFailure.pairing {}
        XCTAssertEqual(try store.read("job")?.phase, .failed)
    }

    func testLostPostCannotResubmit() async throws {
        let suite = UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = PersistentResponseJobStore(defaults)
        for attempt in 1...2 {
            let run = AstraRun(key: "job", route: "r", store: store)
            do {
                _ = try await run.execute(makeBody: { _ in [:] }, allowed: [], transport: { _, _, _ in
                    XCTAssertEqual(attempt, 1)
                    throw URLError(.timedOut)
                }, pulse: {})
                XCTFail("Missing ambiguous result")
            } catch AstraFailure.ambiguous {}
            XCTAssertEqual(try store.read("job")?.phase, .submitting)
        }
    }

    func testOneShotChoiceNeverEntersStoredEffort() throws {
        let original = Data(#"{"thinkingLevel":"max"}"#.utf8)
        let config = try JSONDecoder().decode(SessionInferenceConfig.self, from: original)
        XCTAssertEqual(config.thinkingLevel, .max)
        let data = try JSONEncoder().encode(config)
        XCTAssertEqual(try JSONSerialization.jsonObject(with: data) as? [String:String], ["thinkingLevel":"max"])
    }
}
