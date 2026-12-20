import SwiftUI

struct ContentView: View {
    @StateObject private var client = NetPulseClient()

    var body: some View {
        TabView {
            DashboardTab(client: client)
                .tabItem {
                    Label("الرئيسية", systemImage: "waveform.path.ecg")
                }

            EngineSettingsTab(client: client)
                .tabItem {
                    Label("المحرك وDPI", systemImage: "shield.lefthalf.filled")
                }

            RulesTab(client: client)
                .tabItem {
                    Label("القواعد والسرعة", systemImage: "speedometer")
                }

            ConnectionsTab(client: client)
                .tabItem {
                    Label("الاتصالات الحية", systemImage: "globe")
                }
        }
        .environment(\.layoutDirection, .rightToLeft)
    }
}

private struct DashboardTab: View {
    @ObservedObject var client: NetPulseClient

    var body: some View {
        NavigationView {
            List {
                if let dm = client.snapshot?.deadman, dm.pending {
                    Section {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("مؤقت الأمان (Dead-Man's Switch) نشط")
                                .font(.headline)
                                .foregroundColor(.orange)
                            Text("سيتم التراجع التلقائي خلال \(dm.remaining_secs) ثانية ما لم تؤكد.")
                                .font(.subheadline)
                            Button("تأكيد الاحتفاظ بالتعديلات") {
                                Task { await client.confirmDeadman() }
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(.green)
                        }
                        .padding(.vertical, 4)
                    }
                }

                if let warnings = client.snapshot?.lint_warnings, !warnings.isEmpty {
                    Section("تحذيرات الفحص الذكي (Config Linter)") {
                        ForEach(warnings) { w in
                            Label(w.message, systemImage: "exclamationmark.triangle.fill")
                                .foregroundColor(w.severity == "critical" ? .red : .orange)
                                .font(.footnote)
                        }
                    }
                }

                Section("حالة النظام والنواة") {
                    HStack {
                        Text("المحرك المحلي")
                        Spacer()
                        Text(client.connected ? "متصل" : "غير متصل")
                            .foregroundColor(client.connected ? .green : .red)
                            .bold()
                    }
                    if let snap = client.snapshot {
                        HStack {
                            Text("الوضع الحالي")
                            Spacer()
                            Text(snap.config.safe_standby ? "Safe-Standby (آمن)" : "نشط (Active)")
                                .foregroundColor(snap.config.safe_standby ? .orange : .green)
                                .bold()
                        }
                        HStack {
                            Text("منفذ الإنترنت (Uplink)")
                            Spacer()
                            Text(snap.capabilities.detected_uplink)
                                .font(.system(.body, design: .monospaced))
                        }
                        HStack {
                            Text("اتصالات نشطة")
                            Spacer()
                            Text("\(snap.active_connections)")
                        }
                        HStack {
                            Text("التحميل / الرفع الكلي")
                            Spacer()
                            Text("\(formatBytes(snap.total_bytes_down)) / \(formatBytes(snap.total_bytes_up))")
                                .font(.caption)
                        }
                    }
                    Text(client.statusNote)
                        .font(.caption)
                        .foregroundColor(.secondary)
                }

                Section("إجراءات سريعة") {
                    Button {
                        Task { await client.runSpeedTest(streams: 4) }
                    } label: {
                        HStack {
                            Image(systemName: "bolt.fill")
                            Text(client.speedTestBusy ? "جارٍ تنشيط الراديو وقياس السرعة..." : "اختبار وتنشيط السرعة (Trigger Speed Test)")
                        }
                    }
                    .disabled(client.speedTestBusy)

                    Button("تجاوز مؤقت للقواعد لمدة 60 ثانية") {
                        Task { await client.bypass(seconds: 60) }
                    }
                    .foregroundColor(.orange)

                    Button("استعادة الطوارئ الفورية (Reset)") {
                        Task { await client.emergencyReset() }
                    }
                    .foregroundColor(.red)
                }

                if let st = client.snapshot?.last_speedtest {
                    Section("آخر نتيجة Trigger Speed Test") {
                        Text("تنشيط الراديو: \(st.radio_warmup_streams) مسارات (\(Int(st.radio_warmup_ms))ms)")
                            .font(.caption)
                        Text("سقف المحرك المحلي: \(String(format: "%.0f Mbps", st.loopback_engine_mbps))")
                            .font(.caption)
                            .bold()
                        ForEach(st.probes) { p in
                            HStack {
                                Text(p.label).font(.caption)
                                Spacer()
                                if p.ok {
                                    Text(String(format: "%.2f Mbps (%.0fms)", p.throughput_mbps, p.connect_ms))
                                        .font(.caption)
                                        .foregroundColor(.green)
                                } else {
                                    Text(p.error ?? "فشل")
                                        .font(.caption)
                                        .foregroundColor(.red)
                                }
                            }
                        }
                        Text(st.throttle_hint_ar)
                            .font(.footnote)
                            .foregroundColor(.blue)
                    }
                }
            }
            .navigationTitle("NetPulse")
            .refreshable {
                await client.fetchStatus(syncForm: true)
            }
        }
    }
}

private struct EngineSettingsTab: View {
    @ObservedObject var client: NetPulseClient

    var body: some View {
        NavigationView {
            if let cfgBinding = Binding($client.editableConfig) {
                Form {
                    GeneralProxySection(cfg: cfgBinding)
                    AntiDpiSection(cfg: cfgBinding)
                    TtlIpv6Section(cfg: cfgBinding)
                    PerformanceSection(cfg: cfgBinding)
                    DnsUiSection(cfg: cfgBinding)
                    BypassDomainsSection(cfg: cfgBinding)

                    Section {
                        Button("حفظ وتطبيق التعديلات (مع مؤقت أمان)") {
                            Task { await client.applyConfig() }
                        }
                        .frame(maxWidth: .infinity)
                        .buttonStyle(.borderedProminent)
                    }
                }
                .navigationTitle("المحرك وAnti-DPI")
            } else {
                ProgressView("جارٍ تحميل الإعدادات...")
                    .navigationTitle("المحرك وAnti-DPI")
            }
        }
    }
}

private struct GeneralProxySection: View {
    @Binding var cfg: NetPulseConfig

    var body: some View {
        Section("الوضع العام والبروكسي الإجباري (Strict Proxy)") {
            Toggle("وضع الاستعداد الآمن (Safe-Standby)", isOn: $cfg.safe_standby)
            Stepper("مؤقت الأمان: \(cfg.deadman_switch_secs) ثانية", value: $cfg.deadman_switch_secs, in: 0...120, step: 5)
            Toggle("تفعيل البروكسي الإجباري (PF Redirect)", isOn: $cfg.proxy.strict_proxy_enabled)
            Toggle("عزل أجهزة نقطة الاتصال (Client Isolation)", isOn: $cfg.proxy.client_isolation)
            Toggle("حظر QUIC (UDP 443) لإجبار TCP", isOn: $cfg.proxy.block_quic_udp443)
            Toggle("حظر التحديثات الخلفية (Metered Mode)", isOn: $cfg.proxy.block_metered_updates)

            HStack {
                Text("واجهة Hotspot")
                Spacer()
                TextField("bridge100", text: $cfg.proxy.hotspot_interface)
                    .multilineTextAlignment(.trailing)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
            }
            HStack {
                Text("واجهة الإنترنت (Uplink)")
                Spacer()
                TextField("auto", text: $cfg.proxy.uplink_interface)
                    .multilineTextAlignment(.trailing)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
            }
            HStack {
                Text("المنافذ (HTTP / SOCKS5 / Transparent)")
                    .font(.caption)
                Spacer()
                Text("\(cfg.proxy.http_proxy_port) / \(cfg.proxy.socks5_port) / \(cfg.proxy.transparent_port)")
                    .font(.system(.caption, design: .monospaced))
                    .foregroundColor(.secondary)
            }
        }
    }
}

private struct AntiDpiSection: View {
    @Binding var cfg: NetPulseConfig

    var body: some View {
        Section("تخطي الفحص العميق (Anti-DPI)") {
            Toggle("Anti-DPI للآيفون", isOn: $cfg.antidpi.enabled_iphone)
            Toggle("Anti-DPI للأجهزة المتصلة", isOn: $cfg.antidpi.enabled_clients)
            Picker("أسلوب التجزئة", selection: $cfg.antidpi.mode) {
                Text("إيقاف").tag("off")
                Text("TLS Record Split").tag("tls_record_split")
                Text("TLS Multi-Split").tag("tls_multi_split")
                Text("TCP Fragment").tag("tcp_fragment")
                Text("Aggressive").tag("aggressive")
            }
            Stepper("موضع التجزئة: \(cfg.antidpi.split_pos) Bytes", value: $cfg.antidpi.split_pos, in: 1...64)
            Stepper("تأخير بين الأجزاء: \(cfg.antidpi.split_delay_ms) ms", value: $cfg.antidpi.split_delay_ms, in: 0...250, step: 5)
            Toggle("تجزئة ترويسة HTTP Host", isOn: $cfg.antidpi.http_host_split)
            Toggle("تفعيل Fake TTL لأول جزء (تجريبي)", isOn: $cfg.antidpi.fake_ttl_enabled)
            if cfg.antidpi.fake_ttl_enabled {
                Stepper("قيمة Fake TTL: \(cfg.antidpi.fake_ttl_value)", value: $cfg.antidpi.fake_ttl_value, in: 1...64)
            }
        }
    }
}

private struct TtlIpv6Section: View {
    @Binding var cfg: NetPulseConfig

    var body: some View {
        Section("تعديل TTL و IPv6") {
            Toggle("TTL مخصص للآيفون", isOn: $cfg.ttl.custom_iphone_ttl_enabled)
            Stepper("قيمة TTL الآيفون: \(cfg.ttl.iphone_ttl)", value: $cfg.ttl.iphone_ttl, in: 1...255)
            Toggle("TTL مخصص للعملاء (Hotspot)", isOn: $cfg.ttl.custom_clients_ttl_enabled)
            Stepper("قيمة TTL العملاء: \(cfg.ttl.clients_ttl)", value: $cfg.ttl.clients_ttl, in: 1...255)
            Toggle("Split-TTL لأول حزمة فقط", isOn: $cfg.ttl.split_ttl_enabled)
            if cfg.ttl.split_ttl_enabled {
                Stepper("TTL أول حزمة: \(cfg.ttl.split_ttl_first_packet)", value: $cfg.ttl.split_ttl_first_packet, in: 1...255)
            }

            Toggle("تفعيل IPv6 للآيفون", isOn: $cfg.ipv6.iphone_ipv6_enabled)
            Toggle("تفعيل IPv6 للعملاء", isOn: $cfg.ipv6.clients_ipv6_enabled)
            Toggle("حماية NAT64 Guard التلقائية", isOn: $cfg.ipv6.nat64_safety_guard)
            Toggle("رفض سريع للحزم المحظورة (Fast Reject)", isOn: $cfg.ipv6.fast_reject)
            Toggle("حذف سجلات AAAA عالمياً (تفضيل IPv4)", isOn: $cfg.ipv6.strip_aaaa_globally)
        }
    }
}

private struct PerformanceSection: View {
    @Binding var cfg: NetPulseConfig

    var body: some View {
        Section("الأداء واستقرار السوكيت") {
            Toggle("منع تباطؤ قفل الشاشة (Keep-Awake)", isOn: $cfg.performance.anti_lockscreen_throttle)
            Toggle("أولوية QoS (Interactive)", isOn: $cfg.performance.priority_qos)
            Toggle("تقليل الكمون (TCP_NODELAY)", isOn: $cfg.performance.tcp_nodelay)
            Toggle("أولوية حزم ACK (IPTOS_LOWDELAY)", isOn: $cfg.performance.ack_priority)
            Stepper("Keep-Alive Idle: \(cfg.performance.keepalive_idle_secs)s", value: $cfg.performance.keepalive_idle_secs, in: 5...120, step: 5)
            Stepper("Keep-Alive Interval: \(cfg.performance.keepalive_interval_secs)s", value: $cfg.performance.keepalive_interval_secs, in: 1...30)
            Stepper("Keep-Alive Count: \(cfg.performance.keepalive_count)", value: $cfg.performance.keepalive_count, in: 2...15)
            Stepper("حجم RCVBUF: \(cfg.performance.rcvbuf_fast_bytes / 1024) KB", value: $cfg.performance.rcvbuf_fast_bytes, in: 16384...2097152, step: 16384)
            Stepper("حجم SNDBUF: \(cfg.performance.sndbuf_fast_bytes / 1024) KB", value: $cfg.performance.sndbuf_fast_bytes, in: 16384...2097152, step: 16384)
        }
    }
}

private struct DnsUiSection: View {
    @Binding var cfg: NetPulseConfig

    var body: some View {
        Section("Smart DNS ولوحة الويب") {
            Toggle("تفعيل Smart DNS المحلي", isOn: $cfg.dns.enabled)
            Toggle("تقديم السجلات المخزنة مؤقتاً (Serve Stale)", isOn: $cfg.dns.serve_stale)
            Toggle("حظر DoH/DoT المدمج (Google/Cloudflare/Quad9)", isOn: $cfg.dns.block_hardcoded_doh)
            HStack {
                Text("DNS الأساسي")
                Spacer()
                TextField("1.1.1.1:53", text: $cfg.dns.upstream_primary)
                    .multilineTextAlignment(.trailing)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
            }
            HStack {
                Text("DNS الاحتياطي")
                Spacer()
                TextField("8.8.8.8:53", text: $cfg.dns.upstream_secondary)
                    .multilineTextAlignment(.trailing)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
            }
            Toggle("السماح بلوحة الويب عبر الشبكة المحلية (LAN)", isOn: $cfg.ui.allow_lan_dashboard)
            if cfg.ui.allow_lan_dashboard {
                HStack {
                    Text("كلمة مرور LAN")
                    Spacer()
                    SecureField("اختياري (موصى به)", text: $cfg.ui.lan_password)
                        .multilineTextAlignment(.trailing)
                }
            }
        }
    }
}

private struct BypassDomainsSection: View {
    @Binding var cfg: NetPulseConfig
    @State private var newDomain: String = ""

    var body: some View {
        Section("النطاقات المستثناة (Bypass Domains)") {
            HStack {
                TextField("إضافة نطاق مستثنى (مثل bank.com)", text: $newDomain)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                Button("إضافة") {
                    let clean = newDomain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    if !clean.isEmpty && !cfg.bypass_domains.contains(clean) {
                        cfg.bypass_domains.append(clean)
                    }
                    newDomain = ""
                }
            }
            ForEach(cfg.bypass_domains, id: \.self) { dom in
                Text(dom)
                    .font(.system(.footnote, design: .monospaced))
            }
            .onDelete { idx in
                cfg.bypass_domains.remove(atOffsets: idx)
            }
        }
    }
}

private struct RulesTab: View {
    @ObservedObject var client: NetPulseClient
    @State private var target: String = ""
    @State private var dlBps: String = ""
    @State private var ulBps: String = ""
    @State private var pinnedIp: String = ""
    @State private var djMs: Int = 0
    @State private var ujMs: Int = 0
    @State private var jMode: String = "uniform"
    @State private var blocked: Bool = false
    @State private var strictKeep: Bool = false
    @State private var stripAaaa: Bool = false
    @State private var bypassAntidpi: Bool = false

    var body: some View {
        NavigationView {
            List {
                Section("إضافة / تعديل قاعدة لموقع أو IP") {
                    TextField("النطاق أو IP (مثال: youtube.com)", text: $target)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("تحديد التحميل B/s (50..52428800)", text: $dlBps)
                        .keyboardType(.numberPad)
                    TextField("تحديد الرفع B/s (50..52428800)", text: $ulBps)
                        .keyboardType(.numberPad)
                    TextField("تثبيت IP مباشر (Pinned IP اختياري)", text: $pinnedIp)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Stepper("Jitter التحميل: \(djMs) ms", value: $djMs, in: 0...2000, step: 10)
                    Stepper("Jitter الرفع: \(ujMs) ms", value: $ujMs, in: 0...2000, step: 10)
                    Picker("نمط Jitter", selection: $jMode) {
                        Text("Uniform").tag("uniform")
                        Text("Gaussian").tag("gaussian")
                        Text("Burst").tag("burst")
                    }
                    Toggle("حظر الموقع كلياً", isOn: $blocked)
                    Toggle("إبقاء الاتصال الصارم (Strict Keep-Alive)", isOn: $strictKeep)
                    Toggle("حذف AAAA لهذا النطاق", isOn: $stripAaaa)
                    Toggle("استثناء هذا النطاق من Anti-DPI", isOn: $bypassAntidpi)

                    Button("حفظ القاعدة") {
                        let clean = target.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                        guard !clean.isEmpty else { return }
                        let cleanPin = pinnedIp.trimmingCharacters(in: .whitespacesAndNewlines)
                        let rule = HostRule(
                            target: clean,
                            blocked: blocked,
                            download_bps: UInt64(dlBps.trimmingCharacters(in: .whitespacesAndNewlines)),
                            upload_bps: UInt64(ulBps.trimmingCharacters(in: .whitespacesAndNewlines)),
                            download_jitter_ms: UInt32(djMs),
                            upload_jitter_ms: UInt32(ujMs),
                            jitter_mode: jMode,
                            strict_keep_alive: strictKeep,
                            pinned_ip: cleanPin.isEmpty ? nil : cleanPin,
                            strip_aaaa: stripAaaa,
                            bypass_antidpi: bypassAntidpi
                        )
                        Task {
                            await client.saveRule(rule)
                            target = ""
                            dlBps = ""
                            ulBps = ""
                            pinnedIp = ""
                            djMs = 0
                            ujMs = 0
                            blocked = false
                            strictKeep = false
                            stripAaaa = false
                            bypassAntidpi = false
                        }
                    }
                    .buttonStyle(.borderedProminent)
                }

                Section("القواعد النشطة") {
                    if let rules = client.snapshot?.config.rules, !rules.isEmpty {
                        ForEach(rules.keys.sorted(), id: \.self) { k in
                            if let r = rules[k] {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(k).font(.system(.headline, design: .monospaced))
                                    Text(ruleSummary(r)).font(.caption).foregroundColor(.secondary)
                                }
                                .swipeActions {
                                    Button("حذف", role: .destructive) {
                                        Task { await client.deleteRule(target: k) }
                                    }
                                }
                            }
                        }
                    } else {
                        Text("لا توجد قواعد مخصصة بعد.").foregroundColor(.secondary)
                    }
                }
            }
            .navigationTitle("القواعد والسرعة")
        }
    }

    private func ruleSummary(_ r: HostRule) -> String {
        var items: [String] = []
        if r.blocked { items.append("محظور") }
        if let d = r.download_bps { items.append("⬇ \(formatBytes(d))/s") }
        if let u = r.upload_bps { items.append("⬆ \(formatBytes(u))/s") }
        if r.download_jitter_ms > 0 { items.append("J⬇ \(r.download_jitter_ms)ms") }
        if r.upload_jitter_ms > 0 { items.append("J⬆ \(r.upload_jitter_ms)ms") }
        if let p = r.pinned_ip, !p.isEmpty { items.append("IP: \(p)") }
        if r.strict_keep_alive { items.append("KeepAlive") }
        if r.strip_aaaa { items.append("No-AAAA") }
        if r.bypass_antidpi { items.append("No-DPI") }
        return items.isEmpty ? "قاعدة مراقبة" : items.joined(separator: " • ")
    }
}

private struct ConnectionsTab: View {
    @ObservedObject var client: NetPulseClient

    var body: some View {
        NavigationView {
            List {
                if let conns = client.snapshot?.connections, !conns.isEmpty {
                    ForEach(conns) { c in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Text("\(c.target_host.isEmpty ? c.target_ip : c.target_host):\(c.target_port)")
                                    .font(.system(.subheadline, design: .monospaced))
                                    .bold()
                                Spacer()
                                Text(c.active ? (c.frozen ? "مجمّد" : "نشط") : "مغلق")
                                    .font(.caption)
                                    .foregroundColor(c.active ? (c.frozen ? .orange : .green) : .secondary)
                            }
                            Text("العميل: \(c.client_ip) • \(c.geo.country_ar) (\(c.geo.org))")
                                .font(.caption)
                                .foregroundColor(.secondary)
                            HStack {
                                Text("⬇ \(formatBytes(c.bytes_down))  ⬆ \(formatBytes(c.bytes_up))  RTT: \(c.srtt_ms)ms")
                                    .font(.caption2)
                                Spacer()
                                if c.active {
                                    Button(c.frozen ? "إلغاء تجميد" : "تجميد") {
                                        Task { await client.connectionAction(id: c.id, action: "freeze") }
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)

                                    Button("قطع", role: .destructive) {
                                        Task { await client.connectionAction(id: c.id, action: "kill") }
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                }
                            }
                        }
                        .padding(.vertical, 2)
                    }
                } else {
                    Text("لا توجد اتصالات مسجلة حتى الآن.")
                        .foregroundColor(.secondary)
                }
            }
            .navigationTitle("الاتصالات الحية وGeoIP")
        }
    }
}

private func formatBytes(_ bytes: UInt64) -> String {
    if bytes < 1024 { return "\(bytes) B" }
    if bytes < 1_048_576 { return String(format: "%.1f KB", Double(bytes) / 1024.0) }
    if bytes < 1_073_741_824 { return String(format: "%.2f MB", Double(bytes) / 1_048_576.0) }
    return String(format: "%.2f GB", Double(bytes) / 1_073_741_824.0)
}
