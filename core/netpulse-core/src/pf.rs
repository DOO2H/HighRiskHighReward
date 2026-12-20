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
    lines.push("# NetPulse Isolated PF Anchor (Safe-Rollback Enabled)".to_string());

    if cfg.safe_standby {
        lines.push("# Safe-Standby active: pass-through only".to_string());
        return lines.join("\n") + "\n";
    }

    let hotspot_if = if cfg.proxy.hotspot_interface.trim().is_empty() {
        "bridge100"
    } else {
        cfg.proxy.hotspot_interface.trim()
    };

    // Translation rules (rdr) must precede filter rules (pass/block) in PF
    if cfg.proxy.strict_proxy_enabled {
        lines.push(format!(
            "rdr pass on {hotspot_if} inet proto tcp from any to ! 172.20.10.1 port {{ 80, 443 }} -> 127.0.0.1
