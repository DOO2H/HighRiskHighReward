import Foundation
import SwiftUI

@MainActor
final class NetPulseClient: ObservableObject {
    @Published var snapshot: DaemonSnapshot?
    @Published var editableConfig: NetPulseConfig?
    @Published var connected: Bool = false
    @Published var statusNote: String = "جارٍ الاتصال بمحرك NetPulse المحلي..."
    @Published var isRunningSpeedTest: Bool = false

    private let baseURL = URL(string: "http://127.0.0.1:8899")!
    private var timer: Timer?

    init() {
        startPolling()
    }

    func startPolling() {
        timer?.invalidate()
        Task { await fetchStatus(syncEditable: true) }
        timer = Timer.scheduledTimer(withTimeInterval: 2.0, repeats: true) { [weak self] _ in
            Task { @MainActor in
                await self?.fetchStatus(syncEditable: false)
            }
        }
    }

    func fetchStatus(syncEditable: Bool) async {
        let url = baseURL.appendingPathComponent("api/status")
        do {
            let (data, _) = try await URLSession.shared.data(from: url)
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

    private func postJSON<T: Encodable>(_ path: String, payload: T) async {
        var req = URLRequest(url: baseURL.appendingPathComponent(path))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        do {
            req.httpBody = try JSONEncoder().encode(payload)
            _ = try await URLSession.shared.data(for: req)
            await fetchStatus(syncEditable: true)
        } catch {
            self.statusNote = "خطأ في الاتصال: \(error.localizedDescription)"
        }
    }

    func applyConfig() async {
        guard let cfg = editableConfig else { return }
        await postJSON("api/config", payload: cfg)
    }

    func confirmDeadman() async {
        await postJSON("api/confirm", payload: [String: String]())
    }

    func bypass(seconds: Int) async {
        await postJSON("api/bypass", payload: ["seconds": seconds])
    }

    func emergencyReset() async {
        await postJSON("api/reset", payload: [String: String]())
    }

    func saveRule(_ rule: HostRule) async {
        await postJSON("api/rule", payload: rule)
    }

    func deleteRule(target: String) async {
        await postJSON("api/rule/delete", payload: ["target": target])
    }

    func connectionAction(id: UInt64, action: String) async {
        struct Act: Encodable { let id: UInt64; let action: String }
        await postJSON("api/conn", payload: Act(id: id, action: action))
    }

    func runSpeedTest() async {
        isRunningSpeedTest = true
        defer { isRunningSpeedTest = false }
        await postJSON("api/speedtest", payload: ["streams": 4])
    }

    static func formatBytes(_ bytes: UInt64) -> String {
        let b = Double(bytes)
        if b < 1024 { return "\(bytes) B" }
        if b < 1_048_576 { return String(format: "%.1f KB", b / 1024) }
        if b < 1_073_741_824 { return String(format: "%.2f MB", b / 1_048_576) }
        return String(format: "%.2f GB", b / 1_073_741_824)
    }
}
