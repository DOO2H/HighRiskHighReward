use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

pub const DEFAULT_CONFIG_PATH: &str = "/var/jb/etc/netpulse/config.toml";
pub const MIN_THROTTLE_BPS: u64 = 50;
pub const MAX_THROTTLE_BPS: u64 = 50 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AntiDpiMode {
    Off,
    TlsRecordSplit,
    TlsMultiSplit,
    TcpFragment,
    Aggressive,
}

impl Default for AntiDpiMode {
    fn default() -> Self {
        AntiDpiMode::TlsRecordSplit
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum JitterMode {
    Uniform,
    Gaussian,
    Burst,
}

impl Default for JitterMode {
    fn default() -> Self {
        JitterMode::Uniform
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostRule {
    pub target: String,
    #[serde(default)]
    pub blocked: bool,
    #[serde(default)]
    pub download_bps: Option<u64>,
    #[serde(default)]
    pub upload_bps: Option<u64>,
    #[serde(default)]
    pub download_jitter_ms: u32,
    #[serde(default)]
    pub upload_jitter_ms: u32,
    #[serde(default)]
    pub jitter_mode: JitterMode,
    #[serde(default)]
    pub strict_keep_alive: bool,
    #[serde(default)]
    pub pinned_ip: Option<String>,
    #[serde(default)]
    pub strip_aaaa: bool,
    #[serde(default)]
    pub bypass_antidpi: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyConfig {
    pub strict_proxy_enabled: bool,
    pub transparent_port: u16,
    pub http_proxy_port: u16,
    pub socks5_port: u16,
    pub hotspot_interface: String,
    pub uplink_interface: String,
    pub client_isolation: bool,
    pub block_quic_udp443: bool,
    pub block_metered_updates: bool,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            strict_proxy_enabled: false,
            transparent_port: 10800,
            http_proxy_port: 10808,
            socks5_port: 10809,
            hotspot_interface: "bridge100".to_string(),
            uplink_interface: "auto".to_string(),
            client_isolation: false,
            block_quic_udp443: false,
            block_metered_updates: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AntiDpiConfig {
    pub enabled_iphone: bool,
    pub enabled_clients: bool,
    pub mode: AntiDpiMode,
    pub split_pos: usize,
    pub split_delay_ms: u64,
    pub http_host_split: bool,
    pub fake_ttl_enabled: bool,
    pub fake_ttl_value: u8,
}

impl Default for AntiDpiConfig {
    fn default() -> Self {
        Self {
            enabled_iphone: true,
            enabled_clients: true,
            mode: AntiDpiMode::TlsRecordSplit,
            split_pos: 2,
            split_delay_ms: 0,
            http_host_split: true,
            fake_ttl_enabled: false,
            fake_ttl_value: 3,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TtlConfig {
    pub custom_iphone_ttl_enabled: bool,
    pub iphone_ttl: u8,
    pub custom_clients_ttl_enabled: bool,
    pub clients_ttl: u8,
    pub split_ttl_enabled: bool,
    pub split_ttl_first_packet: u8,
}

impl Default for TtlConfig {
    fn default() -> Self {
        Self {
            custom_iphone_ttl_enabled: false,
            iphone_ttl: 64,
            custom_clients_ttl_enabled: true,
            clients_ttl: 64,
            split_ttl_enabled: false,
            split_ttl_first_packet: 65,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Ipv6Config {
    pub iphone_ipv6_enabled: bool,
    pub clients_ipv6_enabled: bool,
    pub nat64_safety_guard: bool,
    pub fast_reject: bool,
    pub strip_aaaa_globally: bool,
}

impl Default for Ipv6Config {
    fn default() -> Self {
        Self {
            iphone_ipv6_enabled: true,
            clients_ipv6_enabled: true,
            nat64_safety_guard: true,
            fast_reject: true,
            strip_aaaa_globally: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PerformanceConfig {
    pub anti_lockscreen_throttle: bool,
    pub priority_qos: bool,
    pub tcp_nodelay: bool,
    pub ack_priority: bool,
    pub keepalive_idle_secs: i32,
    pub keepalive_interval_secs: i32,
    pub keepalive_count: i32,
    pub rcvbuf_fast_bytes: i32,
    pub sndbuf_fast_bytes: i32,
}

impl Default for PerformanceConfig {
    fn default() -> Self {
        Self {
            anti_lockscreen_throttle: true,
            priority_qos: true,
            tcp_nodelay: true,
            ack_priority: true,
            keepalive_idle_secs: 15,
            keepalive_interval_secs: 5,
            keepalive_count: 5,
            rcvbuf_fast_bytes: 524_288,
            sndbuf_fast_bytes: 524_288,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsConfig {
    pub enabled: bool,
    pub listen_port: u16,
    pub upstream_primary: String,
    pub upstream_secondary: String,
    pub serve_stale: bool,
    pub block_hardcoded_doh: bool,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_port: 10553,
            upstream_primary: "1.1.1.1:53".to_string(),
            upstream_secondary: "8.8.8.8:53".to_string(),
            serve_stale: true,
            block_hardcoded_doh: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UiConfig {
    pub api_bind_addr: String,
    pub api_port: u16,
    pub allow_lan_dashboard: bool,
    pub lan_password: String,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            api_bind_addr: "127.0.0.1".to_string(),
            api_port: 8899,
            allow_lan_dashboard: false,
            lan_password: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetPulseConfig {
    pub safe_standby: bool,
    pub deadman_switch_secs: u64,
    pub proxy: ProxyConfig,
    pub antidpi: AntiDpiConfig,
    pub ttl: TtlConfig,
    pub ipv6: Ipv6Config,
    pub performance: PerformanceConfig,
    pub dns: DnsConfig,
    pub ui: UiConfig,
    pub rules: HashMap<String, HostRule>,
    pub bypass_domains: Vec<String>,
}

impl Default for NetPulseConfig {
    fn default() -> Self {
        Self {
            safe_standby: false,
            deadman_switch_secs: 0,
            proxy: ProxyConfig::default(),
            antidpi: AntiDpiConfig::default(),
            ttl: TtlConfig::default(),
            ipv6: Ipv6Config::default(),
            performance: PerformanceConfig::default(),
            dns: DnsConfig::default(),
            ui: UiConfig::default(),
            rules: HashMap::new(),
            bypass_domains: vec![
                "push.apple.com".to_string(),
                "init.push.apple.com".to_string(),
                "captive.apple.com".to_string(),
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LintWarning {
    pub severity: String,
    pub code: String,
    pub message: String,
}

impl NetPulseConfig {
    pub fn load_or_default(path: &Path) -> Self {
        match fs::read_to_string(path) {
            Ok(text) => match toml::from_str::<NetPulseConfig>(&text) {
                Ok(mut cfg) => {
                    cfg.sanitize();
                    cfg
                }
                Err(e) => {
                    eprintln!("[netpulse-config] parse error ({e}); using default config");
                    Self::default()
                }
            },
            Err(_) => Self::default(),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create_dir_all failed: {e}"))?;
        }
        let encoded =
            toml::to_string_pretty(self).map_err(|e| format!("toml serialize failed: {e}"))?;
        let tmp_path = path.with_extension("toml.tmp");
        fs::write(&tmp_path, &encoded).map_err(|e| format!("write temp config failed: {e}"))?;
        fs::rename(&tmp_path, path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            format!("rename config failed: {e}")
        })
    }

    pub fn sanitize(&mut self) {
        self.deadman_switch_secs = 0;
        if self.ttl.iphone_ttl == 0 {
            self.ttl.iphone_ttl = 64;
        }
        if self.ttl.clients_ttl == 0 {
            self.ttl.clients_ttl = 64;
        }
        if self.antidpi.split_pos == 0 {
            self.antidpi.split_pos = 1;
        }
        if self.antidpi.split_pos > 64 {
            self.antidpi.split_pos = 64;
        }
        if self.antidpi.split_delay_ms > 500 {
            self.antidpi.split_delay_ms = 500;
        }
        for rule in self.rules.values_mut() {
            if let Some(dl) = rule.download_bps {
                rule.download_bps = Some(dl.clamp(MIN_THROTTLE_BPS, MAX_THROTTLE_BPS));
            }
            if let Some(ul) = rule.upload_bps {
                rule.upload_bps = Some(ul.clamp(MIN_THROTTLE_BPS, MAX_THROTTLE_BPS));
            }
            if rule.download_jitter_ms > 2000 {
                rule.download_jitter_ms = 2000;
            }
            if rule.upload_jitter_ms > 2000 {
                rule.upload_jitter_ms = 2000;
            }
        }
    }

    pub fn match_rule(&self, host: &str, ip: &str) -> Option<HostRule> {
        let host_l = host.to_ascii_lowercase();
        if !host_l.is_empty() {
            if let Some(r) = self.rules.get(&host_l) {
                return Some(r.clone());
            }
            for (k, v) in &self.rules {
                let kl = k.to_ascii_lowercase();
                if host_l == kl || host_l.ends_with(&format!(".{kl}")) {
                    return Some(v.clone());
                }
            }
        }
        if !ip.is_empty() {
            if let Some(r) = self.rules.get(ip) {
                return Some(r.clone());
            }
        }
        None
    }

    pub fn is_bypass_domain(&self, host: &str) -> bool {
        let h = host.to_ascii_lowercase();
        self.bypass_domains.iter().any(|d| {
            let dl = d.to_ascii_lowercase();
            h == dl || h.ends_with(&format!(".{dl}"))
        })
    }

    pub fn is_metered_update_domain(host: &str) -> bool {
        let h = host.to_ascii_lowercase();
        const PATTERNS: &[&str] = &[
            "windowsupdate.com",
            "update.microsoft.com",
            "download.windowsupdate.com",
            "delivery.mp.microsoft.com",
            "swcdn.apple.com",
            "updates.cdn-apple.com",
            "steamcontent.com",
            "epicgames.com",
            "playstation.net",
            "xboxlive.com",
        ];
        PATTERNS
            .iter()
            .any(|p| h == *p || h.ends_with(&format!(".{p}")))
    }

    pub fn lint(&self, nat64_detected: bool) -> Vec<LintWarning> {
        let mut warnings = Vec::new();
        if nat64_detected && !self.ipv6.iphone_ipv6_enabled {
            warnings.push(LintWarning {
                severity: "critical".to_string(),
                code: "NAT64_IPV6_CONFLICT".to_string(),
                message: "تم رصد شبكة NAT64/IPv6-only: إيقاف IPv6 على الشريحة قد يقطع الاتصال."
                    .to_string(),
            });
        }
        for (key, rule) in &self.rules {
            let lower = key.to_ascii_lowercase();
            if (lower == "1.1.1.1" || lower == "8.8.8.8" || lower.contains("dns"))
                && (rule.blocked
                    || rule.download_bps.map(|v| v < 1024).unwrap_or(false)
                    || rule.upload_bps.map(|v| v < 1024).unwrap_or(false))
            {
                warnings.push(LintWarning {
                    severity: "warning".to_string(),
                    code: "DNS_THROTTLE_RISK".to_string(),
                    message: format!("تقييد أو حظر خادم DNS ({key}) قد يبطئ فتح جميع المواقع."),
                });
            }
            if rule.blocked && rule.strict_keep_alive {
                warnings.push(LintWarning {
                    severity: "warning".to_string(),
                    code: "BLOCK_AND_KEEPALIVE".to_string(),
                    message: format!("الهدف ({key}) يجمع بين الحظر والمحافظة الصارمة؛ سيسود الحظر."),
                });
            }
        }
        if self.antidpi.fake_ttl_enabled && self.antidpi.fake_ttl_value < 2 {
            warnings.push(LintWarning {
                severity: "warning".to_string(),
                code: "FAKE_TTL_TOO_LOW".to_string(),
                message: "قيمة Fake TTL أقل من 2 قد تسقط قبل الوصول لجهاز الفحص.".to_string(),
            });
        }
        warnings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_roundtrips_toml() {
        let cfg = NetPulseConfig::default();
        let s = toml::to_string_pretty(&cfg).expect("toml serialize");
        let parsed: NetPulseConfig = toml::from_str(&s).expect("toml parse");
        assert_eq!(parsed.proxy.transparent_port, 10800);
        assert_eq!(parsed.ttl.clients_ttl, 64);
        assert!(!parsed.safe_standby);
        assert_eq!(parsed.deadman_switch_secs, 0);
    }

    #[test]
    fn rule_matching_clamping_and_linter() {
        let mut cfg = NetPulseConfig::default();
        cfg.ipv6.iphone_ipv6_enabled = false;
        cfg.rules.insert(
            "example.com".to_string(),
            HostRule {
                target: "example.com".to_string(),
                blocked: false,
                download_bps: Some(10),
                upload_bps: Some(999_999_999),
                download_jitter_ms: 4000,
                upload_jitter_ms: 0,
                jitter_mode: JitterMode::Uniform,
                strict_keep_alive: true,
                pinned_ip: None,
                strip_aaaa: false,
                bypass_antidpi: false,
            },
        );
        cfg.sanitize();
        let matched = cfg.match_rule("sub.example.com", "93.184.216.34").unwrap();
        assert_eq!(matched.download_bps, Some(MIN_THROTTLE_BPS));
        assert_eq!(matched.upload_bps, Some(MAX_THROTTLE_BPS));
        assert_eq!(matched.download_jitter_ms, 2000);
        assert!(cfg.lint(true).iter().any(|w| w.code == "NAT64_IPV6_CONFLICT"));
    }
}
