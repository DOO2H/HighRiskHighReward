use crate::config::NetPulseConfig;
use crate::darwin;
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Command;

pub const PF_ANCHOR_NAME: &str = "netpulse";
pub const PF_RULES_TMP_PATH: &str = "/var/jb/tmp/netpulse.pf.conf";

#[derive(Debug, Clone)]
pub struct PfApplyResult {
    pub ok: bool,
    pub dry_run: bool,
    pub rules: String,
    pub message: String,
}

fn find_pfctl() -> Option<&'static str> {
    for p in ["/var/jb/sbin/pfctl", "/sbin/pfctl", "/usr/sbin/pfctl"] {
        if Path::new(p).exists() {
            return Some(p);
        }
    }
    None
}

fn detect_hotspot_gateway_v4(hotspot_if: &str) -> (String, String) {
    for iface in darwin::list_interfaces() {
        if iface.name == hotspot_if && iface.family == "v4" {
            if let Ok(ip) = iface.address.parse::<Ipv4Addr>() {
                let o = ip.octets();
                return (ip.to_string(), format!("{}.{}.{}.0/24", o[0], o[1], o[2]));
            }
        }
    }
    ("172.20.10.1".to_string(), "172.20.10.0/24".to_string())
}

pub fn generate_anchor_rules(cfg: &NetPulseConfig, nat64_detected: bool) -> String {
    if cfg.safe_standby {
        return "# NetPulse Safe-Standby: no active PF rules\n".to_string();
    }

    let hotspot = cfg.proxy.hotspot_interface.trim();
    let hotspot_if = if hotspot.is_empty() {
        "bridge100"
    } else {
        hotspot
    };
    let (gw_ip, subnet) = detect_hotspot_gateway_v4(hotspot_if);

    let mut rules = String::new();
    rules.push_str("# NetPulse Rootless PF Anchor (auto-generated)\n");

    // 1. Translation (rdr) rules MUST appear before filter rules in PF.
    if cfg.proxy.strict_proxy_enabled {
        rules.push_str(&format!(
            "rdr pass on {hotspot_if} inet proto tcp from any to ! {gw_ip} port {{80, 443}} -> 127.0.0.1 port {}\n",
            cfg.proxy.transparent_port
        ));
        if cfg.dns.enabled {
            rules.push_str(&format!(
                "rdr pass on {hotspot_if} inet proto {{udp, tcp}} from any to any port 53 -> 127.0.0.1 port {}\n",
                cfg.dns.listen_port
            ));
        }
    }

    // 2. Filter rules.
    if cfg.proxy.client_isolation {
        rules.push_str(&format!(
            "pass in quick on {hotspot_if} inet from {subnet} to {gw_ip}\n"
        ));
        rules.push_str(&format!(
            "block drop in quick on {hotspot_if} inet from {subnet} to {subnet}\n"
        ));
    }

    if cfg.proxy.block_quic_udp443 {
        let action = if cfg.ipv6.fast_reject {
            "block return-icmp"
        } else {
            "block drop"
        };
        rules.push_str(&format!(
            "{action} in quick on {hotspot_if} proto udp to any port 443\n"
        ));
    }

    if cfg.dns.block_hardcoded_doh {
        let tcp_action = if cfg.ipv6.fast_reject {
            "block return-rst"
        } else {
            "block drop"
        };
        let udp_action = if cfg.ipv6.fast_reject {
            "block return-icmp"
        } else {
            "block drop"
        };
        let doh_ips = "{1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4, 9.9.9.9, 149.112.112.112, 94.140.14.14, 94.140.15.15, 208.67.222.222, 208.67.220.220}";
        rules.push_str(&format!(
            "{tcp_action} in quick on {hotspot_if} inet proto tcp to {doh_ips} port {{443, 853}}\n"
        ));
        rules.push_str(&format!(
            "{udp_action} in quick on {hotspot_if} inet proto udp to {doh_ips} port {{443, 853}}\n"
        ));
    }

    if !cfg.ipv6.clients_ipv6_enabled {
        let tcp_action = if cfg.ipv6.fast_reject {
            "block return-rst"
        } else {
            "block drop"
        };
        let udp_action = if cfg.ipv6.fast_reject {
            "block return-icmp6"
        } else {
            "block drop"
        };
        rules.push_str(&format!(
            "{tcp_action} in quick on {hotspot_if} inet6 proto tcp from any to any\n"
        ));
        rules.push_str(&format!(
            "{udp_action} in quick on {hotspot_if} inet6 proto udp from any to any\n"
        ));
    }

    let allow_iphone_v6_block =
        !cfg.ipv6.iphone_ipv6_enabled && !(cfg.ipv6.nat64_safety_guard && nat64_detected);
    if allow_iphone_v6_block {
        let tcp_action = if cfg.ipv6.fast_reject {
            "block return-rst"
        } else {
            "block drop"
        };
        let udp_action = if cfg.ipv6.fast_reject {
            "block return-icmp6"
        } else {
            "block drop"
        };
        rules.push_str(&format!(
            "{tcp_action} out quick inet6 proto tcp from any to ! ::1\n"
        ));
        rules.push_str(&format!(
            "{udp_action} out quick inet6 proto udp from any to ! ::1\n"
        ));
    }

    rules
}

pub fn apply_pf_anchor(
    cfg: &NetPulseConfig,
    nat64_detected: bool,
    dry_run: bool,
) -> PfApplyResult {
    let rules = generate_anchor_rules(cfg, nat64_detected);
    if dry_run {
        return PfApplyResult {
            ok: true,
            dry_run: true,
            rules,
            message: "Dry-run: تم توليد قواعد PF بنجاح دون تطبيق.".to_string(),
        };
    }

    // Apply or restore iPhone system-wide TTL via Darwin sysctl regardless of pfctl availability.
    if !cfg.safe_standby && cfg.ttl.custom_iphone_ttl_enabled {
        let _ = darwin::sysctl_set_i32("net.inet.ip.ttl", cfg.ttl.iphone_ttl as i32);
        let _ = darwin::sysctl_set_i32("net.inet6.ip6.hlim", cfg.ttl.iphone_ttl as i32);
    } else {
        let _ = darwin::sysctl_set_i32("net.inet.ip.ttl", 64);
        let _ = darwin::sysctl_set_i32("net.inet6.ip6.hlim", 64);
    }

    let Some(pfctl) = find_pfctl() else {
        return PfApplyResult {
            ok: false,
            dry_run: false,
            rules,
            message: "pfctl غير متوفر على هذا النظام (وضع البروكسي الصريح يعمل بدون PF)."
                .to_string(),
        };
    };

    if !cfg.safe_standby {
        // Ensure PF engine is enabled (harmless if already enabled).
        let _ = Command::new(pfctl).arg("-e").output();
    }

    let tmp_path = if Path::new("/var/jb/tmp").exists() {
        PF_RULES_TMP_PATH
    } else {
        "/tmp/netpulse.pf.conf"
    };
    if let Err(e) = fs::write(tmp_path, &rules) {
        return PfApplyResult {
            ok: false,
            dry_run: false,
            rules,
            message: format!("تعذر كتابة ملف قواعد PF المؤقت: {e}"),
        };
    }

    let output = Command::new(pfctl)
        .args(["-a", PF_ANCHOR_NAME, "-f", tmp_path])
        .output();

    match output {
        Ok(o) if o.status.success() => PfApplyResult {
            ok: true,
            dry_run: false,
            rules,
            message: "تم تطبيق قواعد NetPulse PF بنجاح.".to_string(),
        },
        Ok(o) => PfApplyResult {
            ok: false,
            dry_run: false,
            rules,
            message: format!(
                "فشل pfctl ({}): {}",
                o.status,
                String::from_utf8_lossy(&o.stderr).trim()
            ),
        },
        Err(e) => PfApplyResult {
            ok: false,
            dry_run: false,
            rules,
            message: format!("تعذر تشغيل pfctl: {e}"),
        },
    }
}

pub fn flush_pf_anchor() -> String {
    let _ = darwin::sysctl_set_i32("net.inet.ip.ttl", 64);
    let _ = darwin::sysctl_set_i32("net.inet6.ip6.hlim", 64);
    if let Some(pfctl) = find_pfctl() {
        let _ = Command::new(pfctl)
            .args(["-a", PF_ANCHOR_NAME, "-F", "all"])
            .output();
        "تم تفريغ NetPulse PF Anchor وإعادة TTL الافتراضي (64).".to_string()
    } else {
        "تمت إعادة الإعدادات الافتراضية (لا يوجد pfctl على هذا النظام).".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_standby_generates_empty_rules() {
        let cfg = NetPulseConfig::default();
        let rules = generate_anchor_rules(&cfg, false);
        assert!(rules.contains("Safe-Standby"));
        assert!(!rules.contains("rdr pass"));
    }

    #[test]
    fn nat64_guard_prevents_iphone_ipv6_block() {
        let mut cfg = NetPulseConfig::default();
        cfg.safe_standby = false;
        cfg.ipv6.iphone_ipv6_enabled = false;
        cfg.ipv6.nat64_safety_guard = true;
        let rules = generate_anchor_rules(&cfg, true);
        assert!(!rules.contains("out quick inet6"));
    }

    #[test]
    fn client_isolation_passes_gateway_before_blocking_subnet() {
        let mut cfg = NetPulseConfig::default();
        cfg.safe_standby = false;
        cfg.proxy.client_isolation = true;
        let rules = generate_anchor_rules(&cfg, false);
        let pass_pos = rules.find("pass in quick").expect("pass rule missing");
        let block_pos = rules
            .find("block drop in quick")
            .expect("block drop rule missing");
        assert!(pass_pos < block_pos);
    }

    #[test]
    fn hardcoded_doh_block_rule_emitted() {
        let mut cfg = NetPulseConfig::default();
        cfg.safe_standby = false;
        cfg.dns.block_hardcoded_doh = true;
        let rules = generate_anchor_rules(&cfg, false);
        assert!(rules.contains("1.1.1.1"));
        assert!(rules.contains("853"));
    }
}
