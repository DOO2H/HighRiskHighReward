import Foundation

struct DaemonSnapshot: Codable {
    var version: String
    var uptime_secs: UInt64
    var bypass_until_unix: UInt64
    var total_bytes_up: UInt64
    var total_bytes_down: UInt64
    var active_connections: Int
    var deadman: DeadManStatus
    var last_pf_message: String
    var lint_warnings: [LintWarning]
    var config: NetPulseConfig
    var capabilities: CapabilityReport
    var connections: [ConnectionRecord]
    var last_speedtest: SpeedTriggerReport?
}

struct DeadManStatus: Codable {
    var pending: Bool
    var remaining_secs: UInt64
}

struct LintWarning: Codable, Identifiable {
    var id: String { code + message }
    var severity: String
    var code: String
    var message: String
}

struct CapabilityReport: Codable {
    var hw_machine: String
    var os_version: String
    var target_os: String
    var has_pdp_ip0: Bool
    var has_bridge100: Bool
    var detected_uplink: String
    var utun_ok: Bool
    var pf_dev_ok: Bool
    var raw_hdrincl_ok: Bool
    var bound_if_v4_ok: Bool
    var bound_if_v6_ok: Bool
    var nat64_v4_found: Bool
    var nat64_v6_found: Bool
    var nat64_v6_sample: String
}

struct GeoInfo: Codable {
    var country_code: String
    var country_ar: String
    var org: String
    var asn: UInt32
}

struct ConnectionRecord: Codable, Identifiable {
    var id: UInt64
    var client_ip: String
    var target_host: String
    var target_ip: String
    var target_port: UInt16
    var mode: String
    var geo: GeoInfo
    var bytes_up: UInt64
    var bytes_down: UInt64
    var srtt_ms: UInt32
    var active: Bool
    var frozen: Bool
}

struct EndpointProbe: Codable, Identifiable {
    var id: String { label + host }
    var label: String
    var host: String
    var ok: Bool
    var connect_ms: Double
    var throughput_mbps: Double
    var bytes_received: Int
    var error: String?
}

struct SpeedTriggerReport: Codable {
    var radio_warmup_streams: Int
    var radio_warmup_ms: Double
    var loopback_engine_mbps: Double
    var probes: [EndpointProbe]
    var throttle_hint_ar: String
}

struct HostRule: Codable, Identifiable, Equatable {
    var id: String { target }
    var target: String
    var blocked: Bool
    var download_bps: UInt64?
    var upload_bps: UInt64?
    var download_jitter_ms: UInt32
    var upload_jitter_ms: UInt32
    var jitter_mode: String
    var strict_keep_alive: Bool
    var pinned_ip: String?
    var strip_aaaa: Bool
    var bypass_antidpi: Bool
}

struct ProxyConfig: Codable, Equatable {
    var strict_proxy_enabled: Bool
    var transparent_port: UInt16
    var http_proxy_port: UInt16
    var socks5_port: UInt16
    var hotspot_interface: String
    var uplink_interface: String
    var client_isolation: Bool
    var block_quic_udp443: Bool
    var block_metered_updates: Bool
}

struct AntiDpiConfig: Codable, Equatable {
    var enabled_iphone: Bool
    var enabled_clients: Bool
    var mode: String
    var split_pos: Int
    var split_delay_ms: UInt64
    var http_host_split: Bool
    var fake_ttl_enabled: Bool
    var fake_ttl_value: UInt8
}

struct TtlConfig: Codable, Equatable {
    var custom_iphone_ttl_enabled: Bool
    var iphone_ttl: UInt8
    var custom_clients_ttl_enabled: Bool
    var clients_ttl: UInt8
    var split_ttl_enabled: Bool
    var split_ttl_first_packet: UInt8
}

struct Ipv6Config: Codable, Equatable {
    var iphone_ipv6_enabled: Bool
    var clients_ipv6_enabled: Bool
    var nat64_safety_guard: Bool
    var fast_reject: Bool
    var strip_aaaa_globally: Bool
}

struct PerformanceConfig: Codable, Equatable {
    var anti_lockscreen_throttle: Bool
    var priority_qos: Bool
    var tcp_nodelay: Bool
    var ack_priority: Bool
    var keepalive_idle_secs: Int32
    var keepalive_interval_secs: Int32
    var keepalive_count: Int32
    var rcvbuf_fast_bytes: Int32
    var sndbuf_fast_bytes: Int32
}

struct DnsConfig: Codable, Equatable {
    var enabled: Bool
    var listen_port: UInt16
    var upstream_primary: String
    var upstream_secondary: String
    var serve_stale: Bool
    var block_hardcoded_doh: Bool
}

struct UiConfig: Codable, Equatable {
    var api_bind_addr: String
    var api_port: UInt16
    var allow_lan_dashboard: Bool
    var lan_password: String
}

struct NetPulseConfig: Codable, Equatable {
    var safe_standby: Bool
    var deadman_switch_secs: UInt64
    var proxy: ProxyConfig
    var antidpi: AntiDpiConfig
    var ttl: TtlConfig
    var ipv6: Ipv6Config
    var performance: PerformanceConfig
    var dns: DnsConfig
    var ui: UiConfig
    var rules: [String: HostRule]
    var bypass_domains: [String]
}

struct ApiActionResponse: Codable {
    var ok: Bool?
    var error: String?
    var last_pf_message: String?
    var config: NetPulseConfig?
}
