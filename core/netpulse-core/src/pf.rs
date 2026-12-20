fn detect_hotspot_gateway_v4(hotspot_if: &str) -> (String, String) {
    for iface in darwin::list_interfaces() {
        if iface.name == hotspot_if && iface.family == "v4" {
            let parts: Vec<&str> = iface.addr.split('.').collect();
            if parts.len() == 4 {
                let subnet = format!("{}.{}.{}.0/24", parts[0], parts[1], parts[2]);
                return (iface.addr, subnet);
            }
        }
    }
    ("172.20.10.1".to_string(), "172.20.10.0/24".to_string())
}

pub fn generate_anchor_rules(cfg: &NetPulseConfig, nat64_detected: bool) -> String {
    let mut lines = Vec::new();
    lines.push("# NetPulse Isolated PF Anchor (Safe-Rollback Enabled)".to_string());

    if cfg.safe_standby {
        lines.push("# Safe standby active: pass-through only".to_string());
        return lines.join("\n") + "\n";
    }

    let hotspot_if = if cfg.proxy.hotspot_interface.trim().is_empty() {
        "bridge100"
    } else {
        cfg.proxy.hotspot_interface.trim()
    };
    let (gw_ip, subnet) = detect_hotspot_gateway_v4(hotspot_if);

    // 1. قواعد Translation (rdr) يجب أن تأتي دائماً قبل قواعد Filter (block/pass)
    if cfg.proxy.strict_proxy_enabled {
        lines.push(format!(
            "rdr pass on {hotspot_if} inet proto tcp from any to ! {gw_ip} port {{ 80, 443 }} -> 127.0.0.1 port {}",
            cfg.proxy.transparent_port
        ));
    }

    if cfg.dns.enabled && cfg.proxy.strict_proxy_enabled {
        lines.push(format!(
            "rdr pass on {hotspot_if} inet proto udp from any to any port 53 -> 127.0.0.1 port {}",
            cfg.dns.listen_port
        ));
        lines.push(format!(
            "rdr pass on {hotspot_if} inet proto tcp from any to any port 53 -> 127.0.0.1 port {}",
            cfg.dns.listen_port
        ));
    }

    // 2. عزل العملاء: السماح للبوابة أولاً قبل حظر التواصل بين الأجهزة
    if cfg.proxy.client_isolation {
        lines.push(format!(
            "pass in quick on {hotspot_if} inet from {subnet} to {gw_ip}"
        ));
        lines.push(format!(
            "block drop in quick on {hotspot_if} inet from {subnet} to {subnet}"
        ));
    }

    // 3. حظر QUIC (UDP 443)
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

    // 4. حظر DoH/DoT المباشر (Hardcoded DoH)
    if cfg.dns.block_hardcoded_doh {
        let doh_ips = "{ 1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4, 9.9.9.9, 149.112.112.112, 94.140.14.14, 94.140.15.15 }";
        let action = if cfg.ipv6.fast_reject {
            "block return-rst"
        } else {
            "block drop"
        };
        lines.push(format!(
            "{action} in quick on {hotspot_if} inet proto tcp to {doh_ips} port {{ 443, 853 }}"
        ));
        lines.push(format!(
            "block drop in quick on {hotspot_if} inet proto udp to {doh_ips} port {{ 443, 853 }}"
        ));
    }

    // 5. IPv6 للعملاء والآيفون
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
        lines.push("block drop out quick inet6 proto udp from any to ! ::1".to_string());
    }

    lines.join("\n") + "\n"
}
