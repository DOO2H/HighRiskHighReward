import Foundation
import Combine

@MainActor
final class NetPulseClient: ObservableObject {
    @Published var snapshot: DaemonSnapshot?
    @Published var editableConfig: NetPulseConfig?
    @Published var connected: Bool = false
    @Published var statusNote: String = "جارٍ الاتصال بمحرك NetPulse المحلي..."
    @Published var speedTestBusy: Bool = false

    private let baseURL = URL(string: "http://127.0.0.1:8899")!
    private var timer: Timer?

    init() {
        startPolling()
    }

    deinit {
        timer?.invalidate()
    }

    func startPolling() {
        timer?.invalidate()
        Task { await fetchStatus(syncForm: true) }
        timer = Timer.scheduledTimer(withTimeInterval: 2.0, repeats: true) { [weak self] _ in
            Task { await self?.fetchStatus(syncForm: false) }
        }
    }

    func fetchStatus(syncForm: Bool) async {
        let url = baseURL.appendingPathComponent("api/status")
        var req = URLRequest(url: url)
        req.timeoutInterval = 3.0

        do {
            let (data, response) = try await URLSession.shared.data(for: req)
            if let http = response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
                self.connected = false
                self.statusNote = "خطأ من المحرك (HTTP \(http.statusCode))"
                return
            }
            let decoded = try JSONDecoder().decode(DaemonSnapshot.self, from: data)
            self.snapshot = decoded
            if self.editableConfig == nil || syncForm {
                self.editableConfig = decoded.config
            }
            self.connected = true
            self.statusNote = decoded.last_pf_message
        } catch {
            self.connected = false
            self.statusNote = "تعذر الاتصال بـ netpulse-daemon (تأكد من تشغيل الخدمة): \(error.localizedDescription)"
        }
    }

    func applyConfig() async {
        guard let cfg = editableConfig else { return }
        if await postJSON(path: "api/config", payload: cfg) {
            await fetchStatus(syncForm: true)
        }
    }

    func confirmDeadman() async {
        if await postJSON(path: "api/confirm", payload: [String: String]()) {
            await fetchStatus(syncForm: false)
        }
    }

    func bypass(seconds: Int) async {
        if await postJSON(path: "api/bypass", payload: ["seconds": seconds]) {
            await fetchStatus(syncForm: false)
        }
    }

    func emergencyReset() async {
        if await postJSON(path: "api/reset", payload: [String: String]()) {
            await fetchStatus(syncForm: true)
        }
    }

    func saveRule(_ rule: HostRule) async {
        if await postJSON(path: "api/rule", payload: rule) {
            await fetchStatus(syncForm: true)
        }
    }

    func deleteRule(target: String) async {
        if await postJSON(path: "api/rule/delete", payload: ["target": target]) {
            await fetchStatus(syncForm: true)
        }
    }

    func connectionAction(id: UInt64, action: String) async {
        struct Act: Encodable {
            let id: UInt64
            let action: String
        }
        if await postJSON(path: "api/conn", payload: Act(id: id, action: action)) {
            await fetchStatus(syncForm: false)
        }
    }

    func runSpeedTest(streams: Int = 4) async {
        speedTestBusy = true
        defer { speedTestBusy = false }
        if await postJSON(path: "api/speedtest", payload: ["streams": streams]) {
            await fetchStatus(syncForm: false)
        }
    }

    @discardableResult
    private func postJSON<T: Encodable>(path: String, payload: T) async -> Bool {
        let url = baseURL.appendingPathComponent(path)
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.timeoutInterval = 35.0
        do {
            req.httpBody = try JSONEncoder().encode(payload)
            let (data, response) = try await URLSession.shared.data(for: req)
            if let http = response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
                let bodyText = String(data: data, encoding: .utf8) ?? ""
                self.statusNote = "رفض الطلب (HTTP \(http.statusCode)): \(bodyText)"
                return false
            }
            return true
        } catch {
            self.statusNote = "فشل إرسال الأمر: \(error.localizedDescription)"
            return false
        }
    }
}
