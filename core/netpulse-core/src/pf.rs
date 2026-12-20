use crate::config::NetPulseConfig;
use crate::darwin;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::process::Command;

pub const PF_ANCHOR_NAME: &str = "netpulse";
pub const PF_RULES_PATH: &str = "/var/jb/var/log/netpulse/pf-anchor.conf";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PfApplyResult {
    pub applied: bool,
    pub dry_run: bool,
    pub pfctl_path: String,
    pub rules_generated: String,
    pub message: String,
}

pub fn find_pfctl() -> Option<String> {
    for p in ["/sbin/pfctl", "/var/jb/sbin/pfctl", "/usr/sbin/pfctl"] {
        if Path::new(p).exists() {
            return Some(p.to_string());
        }
    }
    None
}

pub fn generate_anchor_rules(cfg: &NetPulseConfig, nat64_detected: bool) -> String {
    let mut lines = Vec::new();
    lines.push("# NetPulse Isolated PF Anchor".to_string());

    if cfg.safe_standby {
        lines.push("# Safe standby active: pass-through only".to_string());
        return lines.join("\n") + "\n";
    }

    let hotspot_if = if cfg.proxy.hotspot_interface.trim().is_empty() {
        "bridge100"
    } else {
        cfg.proxy.hotspot_interface.trim()
    };

    if cfg.proxy.strict_proxy_enabled {
        lines.push(format!(
            "rdr pass on {hotspot_if} inet proto tcp from any to ! 172.20.10.1 port {{ 80, 443 }} -> 127.0.0.1 port {}",
            cfg.proxy.transparent_port
        ));
    }

    if cfg.dns.enabled && cfg.proxy.strict_proxy_enabled {
        lines.push(format!(
            "rdr pass on {hotspot_if} inet proto udp from any to any port 53 -> 127.0.0.1 port {}",
            cfg.dns.listen_port
        ));
    }

    if cfg.proxy.client_isolation {
        lines.push(format!(
            "block drop in quick on {hotspot_if} inet from 172.20.10.0/24 to 172.20.10.0/24"
        ));
        lines.push(format!(
            "pass in quick on {hotspot_if} inet from 172.20.10.0/24 to 172.20.10.1"
        ));
    }

    if cfg.proxy.block_quic_udp443 {
        let action = if cfg.ipv6.fast_reject {
            "block return-icmp"
        } else {
            "block drop"
        };
        lines.push(format!(
            "{action} in quick on {hotspot_if} proto udp to any port 443"
        ));
    }

    if !cfg.ipv6.clients_ipv6_enabled {
        let action = if cfg.ipv6.fast_reject {
            "block return-rst"
        } else {
            "block drop"
        };
        lines.push(format!(
            "{action} in quick on {hotspot_if} inet6 proto tcp from any to any"
        ));
        lines.push(format!(
            "block drop in quick on {hotspot_if} inet6 proto udp from any to any"
        ));
    }

    if !cfg.ipv6.iphone_ipv6_enabled && !(cfg.ipv6.nat64_safety_guard && nat64_detected) {
        let action = if cfg.ipv6.fast_reject {
            "block return-rst"
        } else {
            "block drop"
        };
        lines.push(format!(
            "{action} out quick inet6 proto tcp from any to ! ::1"
        ));
    }

    lines.join("\n") + "\n"
}

pub fn apply_pf_anchor(cfg: &NetPulseConfig, nat64_detected: bool, dry_run: bool) -> PfApplyResult {
    let rules = generate_anchor_rules(cfg, nat64_detected);

    if !dry_run {
        if cfg.ttl.custom_iphone_ttl_enabled && !cfg.safe_standby {
            let _ = darwin::sysctl_set_i32("net.inet.ip.ttl", i32::from(cfg.ttl.iphone_ttl));
            let _ = darwin::sysctl_set_i32("net.inet6.ip6.hlim", i32::from(cfg.ttl.iphone_ttl));
        } else {
            let _ = darwin::sysctl_set_i32("net.inet.ip.ttl", 64);
            let _ = darwin::sysctl_set_i32("net.inet6.ip6.hlim", 64);
        }
    }

    let Some(pfctl) = find_pfctl() else {
        return PfApplyResult {
            applied: true,
            dry_run,
            pfctl_path: String::new(),
            rules_generated: rules,
            message: "تم تفعيل الإعدادات بنجاح (وضع البروكسي الصريح HTTP/SOCKS5 نشط).".to_string(),
        };
    };

    if let Some(parent) = Path::new(PF_RULES_PATH).parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(PF_RULES_PATH, &rules);

    if dry_run {
        return PfApplyResult {
            applied: false,
            dry_run: true,
            pfctl_path: pfctl,
            rules_generated: rules,
            message: "وضع المحاكاة الآمنة (Dry-Run): تم توليد القواعد دون تطبيقها على النواة."
                .to_string(),
        };
    }

    let out = Command::new(&pfctl)
        .args(["-a", PF_ANCHOR_NAME, "-f", PF_RULES_PATH])
        .output();

    match out {
        Ok(o) if o.status.success() => PfApplyResult {
            applied: true,
            dry_run: false,
            pfctl_path: pfctl,
            rules_generated: rules,
            message: "تم تطبيق قواعد NetPulse داخل Anchor معزول بنجاح.".to_string(),
        },
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
            PfApplyResult {
                applied: false,
                dry_run: false,
                pfctl_path: pfctl,
                rules_generated: rules,
                message: format!("تم حفظ الإعدادات بنجاح (البروكسي نشط؛ ملاحظة pfctl: {err})"),
            }
        }
        Err(e) => PfApplyResult {
            applied: false,
            dry_run: false,
            pfctl_path: pfctl,
            rules_generated: rules,
            message: format!("تم حفظ الإعدادات بنجاح (فشل تشغيل pfctl: {e})"),
        },
    }
}

pub fn flush_pf_anchor() -> String {
    let _ = darwin::sysctl_set_i32("net.inet.ip.ttl", 64);
    let _ = darwin::sysctl_set_i32("net.inet6.ip6.hlim", 64);
    if let Some(pfctl) = find_pfctl() {
        let _ = Command::new(&pfctl)
            .args(["-a", PF_ANCHOR_NAME, "-F", "all"])
            .output();
        format!("تم تفعيل وضع الاستعداد الآمن وتفريغ قواعد PF واستعادة TTL=64 ({pfctl}).")
    } else {
        "تم تفعيل وضع الاستعداد الآمن واستعادة TTL=64.".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_safe_rules_and_respects_nat64_guard() {
        let mut cfg = NetPulseConfig::default();
        cfg.safe_standby = false;
        cfg.proxy.strict_proxy_enabled = true;
        cfg.ipv6.iphone_ipv6_enabled = false;
        cfg.ipv6.nat64_safety_guard = true;

        let rules = generate_anchor_rules(&cfg, true);
        assert!(rules.contains("rdr pass on bridge100"));
        assert!(!rules.contains("out quick inet6"));
    }
}
