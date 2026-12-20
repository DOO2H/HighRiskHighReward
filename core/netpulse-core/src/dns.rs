use crate::config::NetPulseConfig;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::RwLock;

#[derive(Debug, Clone)]
struct CacheEntry {
    response: Vec<u8>,
    expires_at: Instant,
}

pub fn is_hardcoded_doh_domain(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    const DOH_HOSTS: &[&str] = &[
        "dns.google",
        "dns.google.com",
        "dns64.dns.google",
        "cloudflare-dns.com",
        "mozilla.cloudflare-dns.com",
        "one.one.one.one",
        "dns.quad9.net",
        "dns.adguard.com",
        "dns.adguard-dns.com",
        "doh.opendns.com",
        "dns.nextdns.io",
        "doh.cleanbrowsing.org",
        "mask.icloud.com",
        "mask-h2.icloud.com",
    ];
    DOH_HOSTS
        .iter()
        .any(|d| h == *d || h.ends_with(&format!(".{d}")))
}

fn question_section_end(pkt: &[u8]) -> Option<usize> {
    if pkt.len() < 12 {
        return None;
    }
    let mut pos = 12usize;
    while pos < pkt.len() {
        let len = pkt[pos] as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        if (len & 0xC0) == 0xC0 {
            pos += 2;
            break;
        }
        pos += 1 + len;
        if pos > pkt.len() {
            return None;
        }
    }
    if pos + 4 > pkt.len() {
        return None;
    }
    Some(pos + 4)
}

pub fn parse_dns_question(pkt: &[u8]) -> Option<(String, u16)> {
    if pkt.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels = Vec::new();
    while pos < pkt.len() {
        let len = pkt[pos] as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        if (len & 0xC0) != 0 || pos + 1 + len > pkt.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&pkt[pos + 1..pos + 1 + len]).to_ascii_lowercase());
        pos += 1 + len;
    }
    if pos + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    Some((labels.join("."), qtype))
}

pub fn build_empty_noerror_response(query: &[u8], rcode: u8) -> Vec<u8> {
    let q_end = question_section_end(query).unwrap_or(query.len());
    let mut resp = query[..q_end].to_vec();
    if resp.len() < 12 {
        return resp;
    }
    resp[2] = 0x81; // QR=1, RD=1
    resp[3] = 0x80 | (rcode & 0x0F); // RA=1, RCODE
    resp[4] = 0;
    resp[5] = 1; // QDCOUNT = 1
    resp[6] = 0;
    resp[7] = 0; // ANCOUNT = 0
    resp[8] = 0;
    resp[9] = 0; // NSCOUNT = 0
    resp[10] = 0;
    resp[11] = 0; // ARCOUNT = 0 (EDNS0 OPT stripped cleanly via q_end)
    resp
}

pub fn build_pinned_ip_response(query: &[u8], qtype: u16, ip_str: &str) -> Option<Vec<u8>> {
    let ip: IpAddr = ip_str.trim().parse().ok()?;
    let q_end = question_section_end(query)?;
    let mut resp = build_empty_noerror_response(&query[..q_end], 0);

    match (ip, qtype) {
        (IpAddr::V4(v4), 1) => {
            resp[7] = 1; // ANCOUNT = 1
            resp.extend_from_slice(&[0xC0, 0x0C]); // Name pointer to offset 12
            resp.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
            resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
            resp.extend_from_slice(&60u32.to_be_bytes()); // TTL 60s
            resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
            resp.extend_from_slice(&v4.octets());
            Some(resp)
        }
        (IpAddr::V6(v6), 28) => {
            resp[7] = 1; // ANCOUNT = 1
            resp.extend_from_slice(&[0xC0, 0x0C]);
            resp.extend_from_slice(&28u16.to_be_bytes()); // TYPE AAAA
            resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
            resp.extend_from_slice(&60u32.to_be_bytes()); // TTL 60s
            resp.extend_from_slice(&16u16.to_be_bytes()); // RDLENGTH
            resp.extend_from_slice(&v6.octets());
            Some(resp)
        }
        // If pinned to IPv4 and client asks for AAAA (or vice versa), return empty NOERROR so client uses pinned family.
        (IpAddr::V4(_), 28) | (IpAddr::V6(_), 1) => Some(resp),
        _ => None,
    }
}

async fn forward_udp(query: &[u8], upstream: &str) -> Option<Vec<u8>> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    sock.send_to(query, upstream).await.ok()?;
    let mut buf = vec![0u8; 4096];
    let res = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf)).await;
    match res {
        Ok(Ok((n, _))) => {
            buf.truncate(n);
            Some(buf)
        }
        _ => None,
    }
}

pub async fn run_smart_dns_server(
    bind_addr: String,
    cfg: Arc<RwLock<NetPulseConfig>>,
) -> std::io::Result<()> {
    let socket = Arc::new(UdpSocket::bind(&bind_addr).await?);
    let cache: Arc<RwLock<HashMap<(String, u16), CacheEntry>>> =
        Arc::new(RwLock::new(HashMap::new()));

    let mut buf = vec![0u8; 4096];
    loop {
        let (n, peer) = socket.recv_from(&mut buf).await?;
        let query = buf[..n].to_vec();
        let sock_c = Arc::clone(&socket);
        let cfg_c = Arc::clone(&cfg);
        let cache_c = Arc::clone(&cache);

        tokio::spawn(async move {
            let current_cfg = cfg_c.read().await.clone();
            let parsed = parse_dns_question(&query);
            let active_filtering = !current_cfg.safe_standby && current_cfg.dns.enabled;

            if active_filtering {
                if let Some((ref domain, qtype)) = parsed {
                    let bypass = current_cfg.is_bypass_domain(domain);
                    if !bypass {
                        if current_cfg.dns.block_hardcoded_doh && is_hardcoded_doh_domain(domain) {
                            let resp = build_empty_noerror_response(&query, 3); // NXDOMAIN
                            let _ = sock_c.send_to(&resp, peer).await;
                            return;
                        }
                        if current_cfg.proxy.block_metered_updates
                            && NetPulseConfig::is_metered_update_domain(domain)
                        {
                            let resp = build_empty_noerror_response(&query, 3); // NXDOMAIN
                            let _ = sock_c.send_to(&resp, peer).await;
                            return;
                        }
                        if let Some(rule) = current_cfg.match_rule(domain, "") {
                            if rule.blocked {
                                let resp = build_empty_noerror_response(&query, 3); // NXDOMAIN
                                let _ = sock_c.send_to(&resp, peer).await;
                                return;
                            }
                            if let Some(ref pinned) = rule.pinned_ip {
                                if !pinned.trim().is_empty() {
                                    if let Some(resp) =
                                        build_pinned_ip_response(&query, qtype, pinned)
                                    {
                                        let _ = sock_c.send_to(&resp, peer).await;
                                        return;
                                    }
                                }
                            }
                            if qtype == 28 && rule.strip_aaaa {
                                let resp = build_empty_noerror_response(&query, 0);
                                let _ = sock_c.send_to(&resp, peer).await;
                                return;
                            }
                        }
                        if qtype == 28 && current_cfg.ipv6.strip_aaaa_globally {
                            let resp = build_empty_noerror_response(&query, 0);
                            let _ = sock_c.send_to(&resp, peer).await;
                            return;
                        }
                    }
                }
            }

            if let Some(ref key) = parsed {
                let guard = cache_c.read().await;
                if let Some(entry) = guard.get(key) {
                    if Instant::now() < entry.expires_at {
                        let mut cached = entry.response.clone();
                        if cached.len() >= 2 && query.len() >= 2 {
                            cached[0] = query[0];
                            cached[1] = query[1];
                        }
                        let _ = sock_c.send_to(&cached, peer).await;
                        return;
                    }
                }
            }

            let upstream_resp = match forward_udp(&query, ¤t_cfg.dns.upstream_primary).await {
                Some(r) => Some(r),
                None => forward_udp(&query, ¤t_cfg.dns.upstream_secondary).await,
            };

            if let Some(resp) = upstream_resp {
                if let Some(key) = parsed {
                    let mut guard = cache_c.write().await;
                    if guard.len() > 2048 {
                        guard.clear();
                    }
                    guard.insert(
                        key,
                        CacheEntry {
                            response: resp.clone(),
                            expires_at: Instant::now() + Duration::from_secs(120),
                        },
                    );
                }
                let _ = sock_c.send_to(&resp, peer).await;
            } else if current_cfg.dns.serve_stale {
                if let Some(ref key) = parsed {
                    let guard = cache_c.read().await;
                    if let Some(entry) = guard.get(key) {
                        let mut stale = entry.response.clone();
                        if stale.len() >= 2 && query.len() >= 2 {
                            stale[0] = query[0];
                            stale[1] = query[1];
                        }
                        let _ = sock_c.send_to(&stale, peer).await;
                        return;
                    }
                }
                let fail = build_empty_noerror_response(&query, 2); // SERVFAIL
                let _ = sock_c.send_to(&fail, peer).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_query_with_edns() -> Vec<u8> {
        let mut pkt = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
            0x00, 0x01, 0x00, 0x01,
        ];
        // EDNS0 OPT pseudo-record
        pkt.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        pkt
    }

    #[test]
    fn parses_dns_question_domain_and_type() {
        let pkt = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 7, b'e', b'x',
            b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x00, 0x1C, 0x00, 0x01,
        ];
        let (dom, qtype) = parse_dns_question(&pkt).unwrap();
        assert_eq!(dom, "example.com");
        assert_eq!(qtype, 28);
    }

    #[test]
    fn strips_edns_trailing_bytes_on_empty_response() {
        let pkt = sample_query_with_edns();
        let resp = build_empty_noerror_response(&pkt, 0);
        assert_eq!(resp.len(), 29);
        assert_eq!(resp[10], 0);
        assert_eq!(resp[11], 0);
    }

    #[test]
    fn builds_valid_pinned_ipv4_answer() {
        let pkt = sample_query_with_edns();
        let resp = build_pinned_ip_response(&pkt, 1, "1.2.3.4").unwrap();
        assert_eq!(resp[7], 1); // ANCOUNT = 1
        assert_eq!(&resp[resp.len() - 4..], &[1, 2, 3, 4]);
    }
}
