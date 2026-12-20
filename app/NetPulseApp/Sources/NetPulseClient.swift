limport Foundation
import SwiftUI

@MainActor
final class NetPulseClient: ObservableObject {
    @Published var snapshot: DaemonSnapshot?
    @Published var editableConfig: NetPulseConfig?
    @Published var connected: Bool = false
    @Published var statusNote: String = "جارٍ الاتصال بمحرك NetPulse المحلي..."
    @Published var isRunningSpeedTest: Bool = false
    @Published var isSaving: Bool = false
    @Published var feedbackMessage: String?
    @Published var feedbackIsError: Bool = false

    private let baseURL = URL(string: "http://127.0.0.1:8899")!
    private let session: URLSession
    private let speedSession: URLSession
    private var pollingTask: Task<Void, Never>?

    var hasUnsavedChanges: Bool {
        guard let edit = editableConfig, let live = snapshot?.config else { return false }
        return edit != live
    }

    init() {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.urlCache = nil
        cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        cfg.timeoutIntervalForRequest = 6
        cfg.timeoutIntervalForResource = 12
        self.session = URLSession(configuration: cfg)

        let spCfg = URLSessionConfiguration.ephemeral
        spCfg.urlCache = nil
        spCfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        spCfg.timeoutIntervalForRequest = 20
        spCfg.timeoutIntervalForResource = 25
        self.speedSession = URLSession(configuration: spCfg)

        startPolling()
    }

    deinit {
        pollingTask?.cancel()
    }

    func startPolling() {
        pollingTask?.cancel()
        pollingTask = Task { [weak self] in
            guard let self = self else { return }
            await self.fetchStatus(syncEditable: true)
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 2_500_000_000)
                if Task.isCancelled { break }
                if !self.isSaving {
                    await self.fetchStatus(syncEditable: false)
                }
            }
        }
    }

    func fetchStatus(syncEditable: Bool) async {
        var req = URLRequest(url: baseURL.appendingPathComponent("api/status"))
        req.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        do {
            let (data, resp) = try await session.data(for: req)
            if let http = resp as? HTTPURLResponse, http.statusCode >= 400 {
                self.connected = false
                self.statusNote = "خطأ من المحرك: HTTP \(http.statusCode)"
                return
            }
            let decoded = try JSONDecoder().decode(DaemonSnapshot.self, from: data)
            self.snapshot = decoded
            if syncEditable || self.editableConfig == nil {
                self.editableConfig = decoded.config
            }
            self.connected = true
            self.statusNote = decoded.last_pf_message
        } catch {
            self.connected = false
            self.statusNote = "تعذر الاتصال بـ netpulse-daemon (127.0.0.1:8899). تأكد من تشغيل الخدمة."
        }
    }

    @discardableResult
    private func postJSON<T: Encodable>(
        _ path: String,
        payload: T,
        useSpeedSession: Bool = false,
        syncEditableAfter: Bool = true
    ) async -> Bool {
        var req = URLRequest(url: baseURL.appendingPathComponent(path))
        req.httpMethod = "POST"
        req.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        do {
            req.httpBody = try JSONEncoder().encode(payload)
            let activeSession = useSpeedSession ? speedSession : session
            let (data, resp) = try await activeSession.data(for: req)
            if let http = resp as? HTTPURLResponse, http.statusCode >= 400 {
                let errText = String(data: data, encoding: .utf8) ?? "HTTP \(http.statusCode)"
                self.feedbackIsError = true
                self.feedbackMessage = "فشل التنفيذ (\(http.statusCode)): \(errText)"
                return false
            }
            if let apiResp = try? JSONDecoder().decode(ApiActionResponse.self, from: data) {
                if apiResp.ok == false {
                    self.feedbackIsError = true
                    self.feedbackMessage = "فشل التنفيذ: \(apiResp.error ?? "خطأ غير معروف")"
                    return false
                }
                if let savedCfg = apiResp.config {
                    self.editableConfig = savedCfg
                }
            }
            await fetchStatus(syncEditable: syncEditableAfter)
            return true
        } catch {
            self.feedbackIsError = true
            self.feedbackMessage = "خطأ في الاتصال بالمحرك: \(error.localizedDescription)"
            return false
        }
    }

    func applyConfig() async {
        guard var cfg = editableConfig, !isSaving else { return }
        isSaving = true
        defer { isSaving = false }
        cfg.deadman_switch_secs = 0
        editableConfig = cfg
        let ok = await postJSON("api/config", payload: cfg, syncEditableAfter: true)
        if ok {
            feedbackIsError = false
            feedbackMessage = "✅ تم حفظ وتطبيق جميع التعديلات نهائياً."
        }
    }

    func setSafeStandby(_ enabled: Bool) async {
        guard var cfg = editableConfig ?? snapshot?.config, !isSaving else { return }
        isSaving = true
        defer { isSaving = false }
        cfg.safe_standby = enabled
        cfg.deadman_switch_secs = 0
        editableConfig = cfg
        let ok = await postJSON("api/config", payload: cfg, syncEditableAfter: true)
        if ok {
            feedbackIsError = false
            feedbackMessage = enabled
                ? "تم تفعيل وضع الاستعداد الآمن (Safe-Standby)."
                : "✅ تم إيقاف Safe-Standby وتفعيل المحرك بالكامل."
        }
    }

    func bypass(seconds: Int) async {
        let ok = await postJSON("api/bypass", payload: ["seconds": seconds], syncEditableAfter: false)
        if ok {
            feedbackIsError = false
            feedbackMessage = "تم تفعيل التجاوز المؤقت لمدة \(seconds) ثانية."
        }
    }

    func emergencyReset() async {
        isSaving = true
        defer { isSaving = false }
        let ok = await postJSON("api/reset", payload: [String: String](), syncEditableAfter: true)
        if ok {
            feedbackIsError = false
            feedbackMessage = "تمت استعادة الطوارئ بنجاح."
        }
    }

    func saveRule(_ rule: HostRule) async {
        let ok = await postJSON("api/rule", payload: rule, syncEditableAfter: true)
        if ok {
            feedbackIsError = false
            feedbackMessage = "✅ تم حفظ القاعدة (\(rule.target))."
        }
    }

    func deleteRule(target: String) async {
        let ok = await postJSON("api/rule/delete", payload: ["target": target], syncEditableAfter: true)
        if ok {
            feedbackIsError = false
            feedbackMessage = "تم حذف القاعدة (\(target))."
        }
    }

    func connectionAction(id: UInt64, action: String) async {
        struct Act: Encodable { let id: UInt64; let action: String }
        _ = await postJSON("api/conn", payload: Act(id: id, action: action), syncEditableAfter: false)
    }

    func runSpeedTest() async {
        guard !isRunningSpeedTest else { return }
        isRunningSpeedTest = true
        defer { isRunningSpeedTest = false }
        _ = await postJSON("api/speedtest", payload: ["streams": 4], useSpeedSession: true, syncEditableAfter: false)
    }

    static func formatBytes(_ bytes: UInt64) -> String {
        let b = Double(bytes)
        if b < 1024 { return "\(bytes) B" }
        if b < 1_048_576 { return String(format: "%.1f KB", b / 1024) }
        if b < 1_073_741_824 { return String(format: "%.2f MB", b / 1_048_576) }
        return String(format: "%.2f GB", b / 1_073_741_824)
    }
}
