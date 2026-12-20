import SwiftUI

struct ContentView: View {
    @StateObject private var client = NetPulseClient()

    var body: some View {
        TabView {
            DashboardTab(client: client)
                .tabItem { Label("الرئيسية", systemImage: "gauge.with.dots.needle.67percent") }

            EngineSettingsTab(client: client)
                .tabItem { Label("المحرك وDPI", systemImage: "shield.lefthalf.filled") }

            RulesTab(client: client)
                .tabItem { Label("السرعة وJitter", systemImage: "slider.horizontal.3") }

            ConnectionsTab(client: client)
                .tabItem { Label("الاتصالات", systemImage: "network") }
        }
        .environment(\.layoutDirection, .rightToLeft)
        .preferredColorScheme(.dark)
    }
}

struct DashboardTab: View {
    @ObservedObject var client: NetPulseClient

    var body: some View {
        NavigationView {
            List {
                if let msg = client.feedbackMessage {
                    Section {
                        Text(msg)
                            .font(.footnote)
                            .foregroundColor(client.feedbackIsError ? .red : .green)
                    }
                }

                if let snap = client.snapshot {
                    if !snap.lint_warnings.isEmpty {
                        Section("تحذيرات الفاحص الذكي") {
                            ForEach(snap.lint_warnings) { w in
                                Label(w.message, systemImage: "exclamationmark.triangle.fill")
                                    .foregroundColor(w.severity == "critical" ? .red : .orange)
                                    .font(.footnote)
                            }
                        }
                    }

                    Section("الحالة الحية") {
                        HStack {
                            Text("حالة المحرك")
                            Spacer()
                            Text(snap.config.safe_standby ? "Safe-Standby" : "نشط (Active)")
                                .bold()
                                .foregroundColor(snap.config.safe_standby ? .orange : .green)
                        }

                        Button {
                            Task { await client.setSafeStandby(!snap.config.safe_standby) }
                        } label: {
                            HStack {
                                Image(systemName: snap.config.safe_standby ? "power.circle.fill" : "pause.circle.fill")
                                Text(snap.config.safe_standby ? "إيقاف Safe-Standby وتفعيل المحرك الآن" : "تشغيل وضع الاستعداد الآمن (Safe-Standby)")
                            }
                            .foregroundColor(snap.config.safe_standby ? .green : .orange)
                        }
                        .disabled(client.isSaving)

                        HStack { Text("الجهاز والمنفذ"); Spacer(); Text("\(snap.capabilities.hw_machine) • \(snap.capabilities.detected_uplink)").foregroundColor(.secondary) }
                        HStack { Text("الاتصالات النشطة"); Spacer(); Text("\(snap.active_connections)").bold() }
                        HStack { Text("التحميل الكلي"); Spacer(); Text(NetPulseClient.formatBytes(snap.total_bytes_down)).foregroundColor(.cyan) }
                        HStack { Text("الرفع الكلي"); Spacer(); Text(NetPulseClient.formatBytes(snap.total_bytes_up)).foregroundColor(.mint) }
                        Text(client.statusNote).font(.caption).foregroundColor(.secondary)
                    }

                    Section("إجراءات سريعة") {
                        Button {
                            Task { await client.runSpeedTest() }
                        } label: {
                            HStack {
                                Image(systemName: "bolt.fill")
                                Text(client.isRunningSpeedTest ? "جارٍ تنشيط الراديو والاختبار..." : "اختبار وتنشيط السرعة (Trigger Speed Test)")
                            }
                        }
                        .disabled(client.isRunningSpeedTest)

                        Button("تجاوز مؤقت للقواعد (60 ثانية)") {
                            Task { await client.bypass(seconds: 60) }
                        }
                        .foregroundColor(.orange)

                        Button("استعادة الطوارئ (Emergency Reset)", role: .destructive) {
                            Task { await client.emergencyReset() }
                        }
                        .disabled(client.isSaving)
                    }

                    if let st = snap.last_speedtest {
                        Section("نتيجة اختبار السرعة الأخير") {
                            Text("سقف محرك NetPulse المحلي: \(String(format: "%.0f Mbps", st.loopback_engine_mbps))")
                                .font(.subheadline).bold()
                            ForEach(st.probes) { p in
                                HStack {
                                    Text(p.label).font(.caption)
                                    Spacer()
                                    Text(p.ok ? String(format: "%.1f Mbps (%.0fms)", p.throughput_mbps, p.connect_ms) : "فشل")
                                        .font(.caption).foregroundColor(p.ok ? .green : .red)
                                }
                            }
                            Text(st.throttle_hint_ar).font(.caption).foregroundColor(.cyan)
                        }
                    }

                    Section("فحص قدرات النواة (XNU Probe)") {
                        capRow("utun Tunnel", ok: snap.capabilities.utun_ok)
                        capRow("/dev/pf Firewall", ok: snap.capabilities.pf_dev_ok)
                        capRow("Raw Socket IP_HDRINCL", ok: snap.capabilities.raw_hdrincl_ok)
                        capRow("IP_BOUND_IF (v4/v6)", ok: snap.capabilities.bound_if_v4_ok || snap.capabilities.bound_if_v6_ok)
                        capRow("NAT64 IPv6-Only Detected", ok: snap.capabilities.nat64_v6_found && !snap.capabilities.nat64_v4_found)
                    }
                } else {
                    Section {
                        Text(client.statusNote).foregroundColor(.orange)
                        Button("إعادة المحاولة") {
                            Task { await client.fetchStatus(syncEditable: true) }
                        }
                    }
                }
            }
            .navigationTitle("NetPulse")
        }
        .navigationViewStyle(.stack)
    }

    private func capRow(_ title: String, ok: Bool) -> some View {
        HStack {
            Text(title).font(.footnote)
            Spacer()
            Image(systemName: ok ? "checkmark.circle.fill" : "xmark.circle.fill")
                .foregroundColor(ok ? .green : .secondary)
        }
    }
}

struct EngineSettingsTab: View {
    @ObservedObject var client: NetPulseClient

    var body: some View {
        NavigationView {
            if let cfgBinding = Binding($client.editableConfig) {
                Form {
                    if let msg = client.feedbackMessage {
                        Section {
                            Text(msg)
                                .font(.footnote)
                                .foregroundColor(client.feedbackIsError ? .red : .green)
                        }
                    }

                    if client.hasUnsavedChanges {
                        Section {
                            Text("يوجد تعديلات غير محفوظة — اضغط «حفظ وتطبيق» لتثبيتها نهائياً.")
                                .font(.footnote)
                                .foregroundColor(.orange)
                        }
                    }

                    Section("الوضع العام والبروكسي الإجباري") {
                        Toggle("وضع الاستعداد الآمن (Safe-Standby)", isOn: cfgBinding.safe_standby)
                        Toggle("البروكسي الإجباري للعملاء (Strict Proxy)", isOn: cfgBinding.proxy.strict_proxy_enabled)
                        Toggle("عزل أجهزة نقطة الاتصال (Client Isolation)", isOn: cfgBinding.proxy.client_isolation)
                        Toggle("حظر QUIC (UDP 443)", isOn: cfgBinding.proxy.block_quic_udp443)
                        Toggle("حظر تحديثات النظام والألعاب (Metered)", isOn: cfgBinding.proxy.block_metered_updates)
                    }

                    Section("تخطي الفحص العميق (Anti-DPI)") {
                        Toggle("تفعيل Anti-DPI للآيفون", isOn: cfgBinding.antidpi.enabled_iphone)
                        Toggle("تفعيل Anti-DPI للعملاء", isOn: cfgBinding.antidpi.enabled_clients)
                        Picker("الأسلوب", selection: cfgBinding.antidpi.mode) {
                            Text("إيقاف (Off)").tag("off")
                            Text("TLS Record Split").tag("tls_record_split")
                            Text("TLS Multi-Split").tag("tls_multi_split")
                            Text("TCP Fragment").tag("tcp_fragment")
                            Text("Aggressive").tag("aggressive")
                        }
                        Stepper("موضع التجزئة: \(cfgBinding.antidpi.split_pos.wrappedValue) بايت", value: cfgBinding.antidpi.split_pos, in: 1...64)
                        Toggle("تجزئة ترويسة HTTP Host", isOn: cfgBinding.antidpi.http_host_split)
                    }

                    Section("TTL و IPv6") {
                        Toggle("تعديل TTL للآيفون", isOn: cfgBinding.ttl.custom_iphone_ttl_enabled)
                        Stepper("قيمة TTL الآيفون: \(cfgBinding.ttl.iphone_ttl.wrappedValue)", value: cfgBinding.ttl.iphone_ttl, in: 1...255)
                        Toggle("تعديل TTL للعملاء (Hotspot)", isOn: cfgBinding.ttl.custom_clients_ttl_enabled)
                        Stepper("قيمة TTL العملاء: \(cfgBinding.ttl.clients_ttl.wrappedValue)", value: cfgBinding.ttl.clients_ttl, in: 1...255)
                        Toggle("تفعيل IPv6 للآيفون", isOn: cfgBinding.ipv6.iphone_ipv6_enabled)
                        Toggle("تفعيل IPv6 للعملاء", isOn: cfgBinding.ipv6.clients_ipv6_enabled)
                        Toggle("حذف AAAA عالمياً (تفضيل IPv4)", isOn: cfgBinding.ipv6.strip_aaaa_globally)
                    }

                    Section("الأداء ومنع تباطؤ القفل") {
                        Toggle("منع تباطؤ قفل الشاشة (Keep-Awake)", isOn: cfgBinding.performance.anti_lockscreen_throttle)
                        Toggle("أولوية QoS العالية", isOn: cfgBinding.performance.priority_qos)
                        Toggle("TCP_NODELAY", isOn: cfgBinding.performance.tcp_nodelay)
                    }

                    Section {
                        Button {
                            Task { await client.applyConfig() }
                        } label: {
                            HStack {
                                Spacer()
                                if client.isSaving {
                                    ProgressView()
                                    Text("جارٍ الحفظ والتطبيق...")
                                } else {
                                    Text("حفظ وتطبيق التعديلات نهائياً")
                                        .bold()
                                }
                                Spacer()
                            }
                            .foregroundColor(.green)
                        }
                        .disabled(client.isSaving)
                    }
                }
                .navigationTitle("المحرك وAnti-DPI")
            } else {
                VStack(spacing: 12) {
                    Text(client.statusNote).foregroundColor(.orange).multilineTextAlignment(.center)
                    Button("إعادة الاتصال") {
                        Task { await client.fetchStatus(syncEditable: true) }
                    }
                    .buttonStyle(.borderedProminent)
                }
                .padding()
                .navigationTitle("المحرك")
            }
        }
        .navigationViewStyle(.stack)
    }
}

struct RulesTab: View {
    @ObservedObject var client: NetPulseClient
    @State private var target = ""
    @State private var dlBps = ""
    @State private var ulBps = ""
    @State private var dlJitter = "0"
    @State private var ulJitter = "0"
    @State private var jitterMode = "uniform"
    @State private var blocked = false
    @State private var keepAlive = false
    @State private var stripAaaa = false

    var body: some View {
        NavigationView {
            List {
                if let msg = client.feedbackMessage {
                    Section {
                        Text(msg)
                            .font(.footnote)
                            .foregroundColor(client.feedbackIsError ? .red : .green)
                    }
                }

                Section("إضافة قاعدة لموقع أو IP") {
                    TextField("النطاق أو IP (مثال: youtube.com)", text: $target)
                        .autocapitalization(.none)
                    TextField("حد التحميل (بايت/ثانية 50..52428800)", text: $dlBps)
                        .keyboardType(.numberPad)
                    TextField("حد الرفع (بايت/ثانية 50..52428800)", text: $ulBps)
                        .keyboardType(.numberPad)
                    HStack {
                        TextField("Jitter تحميل ms", text: $dlJitter).keyboardType(.numberPad)
                        TextField("Jitter رفع ms", text: $ulJitter).keyboardType(.numberPad)
                    }
                    Picker("توزيع Jitter", selection: $jitterMode) {
                        Text("Uniform").tag("uniform")
                        Text("Gaussian").tag("gaussian")
                        Text("Burst").tag("burst")
                    }
                    Toggle("حظر كامل", isOn: $blocked)
                    Toggle("إبقاء اتصال صارم (Strict Keep-Alive)", isOn: $keepAlive)
                    Toggle("حذف AAAA لهذا النطاق", isOn: $stripAaaa)

                    Button("حفظ القاعدة") {
                        let clean = target.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                        guard !clean.isEmpty else { return }
                        let rule = HostRule(
                            target: clean,
                            blocked: blocked,
                            download_bps: UInt64(dlBps),
                            upload_bps: UInt64(ulBps),
                            download_jitter_ms: UInt32(dlJitter) ?? 0,
                            upload_jitter_ms: UInt32(ulJitter) ?? 0,
                            jitter_mode: jitterMode,
                            strict_keep_alive: keepAlive,
                            pinned_ip: nil,
                            strip_aaaa: stripAaaa,
                            bypass_antidpi: false
                        )
                        Task {
                            await client.saveRule(rule)
                            target = ""
                        }
                    }
                    .foregroundColor(.green)
                }

                if let rules = client.snapshot?.config.rules, !rules.isEmpty {
                    Section("القواعد النشطة (\(rules.count))") {
                        ForEach(Array(rules.values).sorted(by: { $0.target < $1.target })) { r in
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text(r.target).bold()
                                    Spacer()
                                    if r.blocked {
                                        Text("محظور").font(.caption).foregroundColor(.red)
                                    }
                                }
                                HStack(spacing: 10) {
                                    if let d = r.download_bps {
                                        Text("⬇ \(NetPulseClient.formatBytes(d))/s").font(.caption).foregroundColor(.cyan)
                                    }
                                    if let u = r.upload_bps {
                                        Text("⬆ \(NetPulseClient.formatBytes(u))/s").font(.caption).foregroundColor(.mint)
                                    }
                                    if r.download_jitter_ms > 0 {
                                        Text("J⬇ \(r.download_jitter_ms)ms").font(.caption).foregroundColor(.orange)
                                    }
                                    if r.upload_jitter_ms > 0 {
                                        Text("J⬆ \(r.upload_jitter_ms)ms").font(.caption).foregroundColor(.yellow)
                                    }
                                }
                            }
                            .swipeActions {
                                Button("حذف", role: .destructive) {
                                    Task { await client.deleteRule(target: r.target) }
                                }
                            }
                        }
                    }
                }
            }
            .navigationTitle("السرعة وJitter")
        }
        .navigationViewStyle(.stack)
    }
}

struct ConnectionsTab: View {
    @ObservedObject var client: NetPulseClient

    var body: some View {
        NavigationView {
            List {
                if let conns = client.snapshot?.connections, !conns.isEmpty {
                    ForEach(conns) { c in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Text(c.target_host.isEmpty ? c.target_ip : c.target_host)
                                    .font(.subheadline).bold()
                                Spacer()
                                Text(c.geo.country_ar)
                                    .font(.caption2)
                                    .padding(.horizontal, 6).padding(.vertical, 2)
                                    .background(Color.blue.opacity(0.2))
                                    .cornerRadius(6)
                            }
                            Text("\(c.client_ip) ⟶ \(c.target_ip):\(c.target_port) • \(c.geo.org)")
                                .font(.caption2).foregroundColor(.secondary)
                            HStack {
                                Text("⬇ \(NetPulseClient.formatBytes(c.bytes_down))")
                                Text("⬆ \(NetPulseClient.formatBytes(c.bytes_up))")
                                if c.srtt_ms > 0 { Text("RTT \(c.srtt_ms)ms") }
                                Spacer()
                                if c.active {
                                    Button(c.frozen ? "إلغاء تجميد" : "تجميد") {
                                        Task { await client.connectionAction(id: c.id, action: "freeze") }
                                    }
                                    .font(.caption).buttonStyle(.bordered)
                                    Button("قطع") {
                                        Task { await client.connectionAction(id: c.id, action: "kill") }
                                    }
                                    .font(.caption).tint(.red).buttonStyle(.bordered)
                                } else {
                                    Text("مغلق").font(.caption2).foregroundColor(.secondary)
                                }
                            }
                            .font(.caption)
                        }
                    }
                } else {
                    Text("لا توجد اتصالات مسجلة بعد.").foregroundColor(.secondary)
                }
            }
            .navigationTitle("الاتصالات الحية")
        }
        .navigationViewStyle(.stack)
    }
}
