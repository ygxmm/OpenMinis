import Foundation

/// Responses API beta, https://developers.openai.com/api/docs/guides/persistent-reasoning
/// The stored-response variant is opt-in. Fixed efforts and non-agent requests
/// never enter this builder. No server state is assumed for unverified relays.
enum PersistentReasoningPolicy {
    typealias Object = [String: Any]
    static let modelID = "gpt-6.3-astra"
    static let deadline = "24h"

    static func eligible(id: String, responses: Bool, apiKey: Bool, azure: Bool, base: String?) -> Bool {
        guard id == modelID, responses, apiKey, !azure else { return false }
        guard let base, !base.isEmpty else { return true }
        guard let u = URLComponents(string: base), let host = u.host, !host.isEmpty,
              u.user == nil, u.password == nil, u.fragment == nil else { return false }
        return u.scheme?.lowercased() == "https" || (u.scheme?.lowercased() == "http" &&
            ["localhost", "127.0.0.1", "::1", "[::1]"].contains(host.lowercased()))
    }

    static func validID(_ id: String) -> Bool {
        !id.isEmpty && id.utf8.count <= 256 && id.utf8.allSatisfy {
            (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || $0 == 45 || $0 == 95
        }
    }

    static func request(input: [Object], instructions: String?, tools: [Object],
                        previous: String?, maxTokens: Int, cacheKey: String?) throws -> Object {
        guard !input.isEmpty, previous.map(validID) ?? true else { throw AstraFailure.invalid }
        let functions = tools.filter { $0["type"] as? String == "function" && $0["name"] as? String != "subagent_task" }
        var body: Object = ["model": modelID, "input": input, "background": true,
            "store": true, "stream": false, "tool_choice": "auto",
            "tools": functions + [["type": "clock"]],
            "reasoning": ["experimental": ["persistent": ["deadline": deadline]]]]
        if let previous { body["previous_response_id"] = previous }
        if let cacheKey { body["prompt_cache_key"] = cacheKey }
        if let instructions, !instructions.isEmpty { body["instructions"] = instructions }
        if maxTokens > 0 { body["max_output_tokens"] = min(128_000, maxTokens) }
        return body
    }

    // Only send new items after the matching assistant call batch. Never send a
    // fabricated output or a previous response identifier to a different route.
    static func followUp(_ input: [Object], expected: [String]) throws -> [Object] {
        guard !expected.isEmpty, Set(expected).count == expected.count else { throw AstraFailure.pairing }
        let ids = input.compactMap { obj -> String? in
            guard obj["type"] as? String == "function_call_output" else { return nil }
            return obj["call_id"] as? String
        }
        guard ids.count == expected.count, Set(ids) == Set(expected),
              input.allSatisfy({ ($0["type"] as? String == "function_call_output" && $0["call_id"] is String && $0["output"] != nil) || $0["role"] as? String == "user" }) else {
            throw AstraFailure.pairing
        }
        return input
    }

    enum Part {
        case text(String), summary(String), refusal(String)
        case call(String, String, String, Object)
    }
    struct Result {
        let parts: [Part]
        let callIDs: [String]
        let deadline: Date
    }

    static func date(_ value: Any?) -> Date? {
        guard let text = value as? String else { return nil }
        let f = ISO8601DateFormatter()
        if let date = f.date(from: text) { return date }
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f.date(from: text)
    }

    static func validate(_ obj: Object, matching id: String?) throws -> (id: String, status: String) {
        guard let current = obj["id"] as? String, validID(current), id == nil || current == id,
              let status = obj["status"] as? String else { throw AstraFailure.invalid }
        if let model = obj["model"] as? String, model != modelID && !model.hasPrefix(modelID + "-") { throw AstraFailure.route }
        if obj["background"] as? Bool == false { throw AstraFailure.unconfirmed }
        return (current, status)
    }

    static func result(_ obj: Object, priorDeadline: Date?, allowed: Set<String>) throws -> Result {
        guard obj["status"] as? String == "completed", let output = obj["output"] as? [Object] else { throw AstraFailure.invalid }
        var deadline = priorDeadline
        var parts = [Part](), calls = [String](), hasAnswer = false, refused = false
        for item in output {
            switch item["type"] as? String {
            case "reasoning_deadline":
                guard let d = date(item["deadline"]), (deadline == nil || deadline == d),
                      ["activated", "turn_start"].contains(item["reason"] as? String ?? "") else { throw AstraFailure.unconfirmed }
                deadline = d
            case "clock_call", "clock_call_output", "current_time_reminder": break
            case "reasoning":
                for unit in item["summary"] as? [Object] ?? [] {
                    if let text = unit["text"] as? String, !text.isEmpty { parts.append(.summary(text)) }
                }
            case "message":
                guard let content = item["content"] as? [Object] else { throw AstraFailure.invalid }
                for unit in content {
                    if unit["type"] as? String == "output_text", let text = unit["text"] as? String, !text.isEmpty {
                        parts.append(.text(text)); hasAnswer = hasAnswer || !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    } else if unit["type"] as? String == "refusal", let refusal = unit["refusal"] as? String {
                        refused = true; parts.append(.refusal(refusal))
                    }
                }
            case "function_call":
                guard !refused, let id = item["call_id"] as? String, validID(id), id.utf8.count <= 64,
                      !calls.contains(id), let name = item["name"] as? String, allowed.contains(name),
                      let itemID = item["id"] as? String, validID(itemID),
                      let raw = item["arguments"] as? String,
                      let args = try? JSONSerialization.jsonObject(with: Data(raw.utf8)) as? Object else {
                    throw AstraFailure.invalid
                }
                calls.append(id); parts.append(.call(id, itemID, name, args))
            default: throw AstraFailure.invalid
            }
        }
        guard let deadline else { throw AstraFailure.unconfirmed }
        guard (!refused || calls.isEmpty) && (hasAnswer || refused || !calls.isEmpty) else { throw AstraFailure.invalid }
        return Result(parts: parts, callIDs: calls, deadline: deadline)
    }
}

enum AstraFailure: LocalizedError {
    case route, invalid, unconfirmed, pairing, expired, cancelled, ambiguous, interrupted, duplicate, pendingTools
    case http(Int), failed(String)
    var errorDescription: String? {
        switch self {
        case .route: return "∞ 请使用同一 GPT-6.3 Astra、API Key 和 Responses 服务商。模型或端点已变化，已停止发送。"
        case .invalid: return "∞ 服务商响应格式不完整或不匹配，未执行工具。"
        case .unconfirmed: return "∞ 服务商未确认持续推理时限，请检查其对 Responses Persistent 的支持。"
        case .pairing: return "∞ 工具结果与上次响应不匹配，已停止续接。"
        case .expired: return "∞ 持续推理已到截止时间，未自动延长。"
        case .cancelled: return "∞ 服务器已取消任务。"
        case .ambiguous: return "∞ 请求是否受理未知。为防止重复计费，请先向服务商核实，再决定是否新发。"
        case .interrupted: return "∞ 暂时无法查询后台任务。点重试可按原 ID 取回结果。"
        case .duplicate: return "∞ 当前任务正在处理，请勿重复提交。"
        case .pendingTools: return "∞ 上次工具执行结果尚未确认。请先检查实际结果，已阻止自动重放。"
        case .http(let code): return "∞ Responses HTTP \(code)，请检查服务商的后台创建、查询和取消支持。"
        case .failed(let status): return "∞ 持续推理任务未完成（\(status)）。"
        }
    }
}
