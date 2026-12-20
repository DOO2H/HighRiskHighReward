use crate::config::NetPulseConfig;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::RwLock;

#[derive(Debug, Clone)]
pub struct DnsQuestion {
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    response: Vec<u8>,
    expires_at: Instant,
}

pub fn parse_dns_question(packet: &[u8]) -> Option<DnsQuestion> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels = Vec::new();
    let mut steps = 0usize;
    while pos < packet.len() && steps < 128 {
        steps += 1;
        let len = packet[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 || pos + len > packet.len() {
            return None;
        }
        let label = String::from_utf8_lossy(&packet[pos..pos + len]).to_ascii_lowercase();
        labels.push(label);
        pos += len;
    }
    if pos + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
    let qclass = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
    Some(DnsQuestion {
        qname: labels.join("."),
        qtype,
        qclass,
    })
}

pub fn build_empty_noerror_response(query: &[u8]) -> Vec<u8> {
    if query.len() < 12 {
        return Vec::new();
    }
    let mut resp = query.to_vec();
    resp[2] = (query[2] & 0x01) | 0x80;
    resp[3] = 0x80;
    resp[6] = 0;
    resp[7] = 0;
    resp[8] = 0;
    resp[9] = 0;
    resp[10] = 0;
    resp[11] = 0;
    resp
}

pub fn build_nxdomain_response(query: &[u8]) -> Vec<u8> {
    let mut resp = build_empty_noerror_response(query);
    if resp.len() >= 4 {
        resp[3] = 0x83;
    }
    resp
}

pub async fn run_smart_dns_server(
    bind_addr: String,
    cfg: Arc<RwLock<NetPulseConfig>>,
) -> Result<(), String> {
    let socket = UdpSocket::bind(&bind_addr)
        .await
        .map_err(|e| format!("DNS bind {bind_addr} failed: {e}"))?;
    let socket = Arc::new(socket);
    let cache: Arc<RwLock<HashMap<(String, u16), CacheEntry>>> =
        Arc::new(RwLock::new(HashMap::new()));

    let mut buf = vec![0u8; 4096];
    loop {
        let (len, peer) = match socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(_) => continue,
        };
        let query = buf[..len].to_vec();
        let sock_clone = Arc::clone(&socket);
        let cfg_clone = Arc::clone(&cfg);
        let cache_clone = Arc::clone(&cache);

        tokio::spawn(async move {
            let Some(q) = parse_dns_question(&query) else {
                return;
            };
            let current_cfg = cfg_clone.read().await.clone();

            if !current_cfg.safe_standby {
                if let Some(rule) = current_cfg.match_rule(&q.qname, "") {
                    if rule.blocked {
                        let resp = build_nxdomain_response(&query);
                        let _ = sock_clone.send_to(&resp, peer).await;
                        return;
                    }
                    if q.qtype == 28 && rule.strip_aaaa {
                        let resp = build_empty_noerror_response(&query);
                        let _ = sock_clone.send_to(&resp, peer).await;
                        return;
                    }
                }

                if current_cfg.proxy.block_metered_updates
                    && NetPulseConfig::is_metered_update_domain(&q.qname)
                {
                    let resp = build_nxdomain_response(&query);
                    let _ = sock_clone.send_to(&resp, peer).await;
                    return;
                }

                if q.qtype == 28 && current_cfg.ipv6.strip_aaaa_globally {
                    let resp = build_empty_noerror_response(&query);
                    let _ = sock_clone.send_to(&resp, peer).await;
                    return;
                }
            }

            let key = (q.qname.clone(), q.qtype);
            let mut stale_candidate: Option<Vec<u8>> = None;
            {
                let guard = cache_clone.read().await;
                if let Some(entry) = guard.get(&key) {
                    if Instant::now() < entry.expires_at {
                        let mut resp = entry.response.clone();
                        if resp.len() >= 2 && query.len() >= 2 {
                            resp[0] = query[0];
                            resp[1] = query[1];
                        }
                        let _ = sock_clone.send_to(&resp, peer).await;
                        return;
                    } else if current_cfg.dns.serve_stale {
                        stale_candidate = Some(entry.response.clone());
                    }
                }
            }

            let upstreams = [
                current_cfg.dns.upstream_primary.clone(),
                current_cfg.dns.upstream_secondary.clone(),
            ];
            for up in &upstreams {
                if let Some(mut resp) = forward_udp_dns(up, &query).await {
                    if resp.len() >= 12 {
                        {
                            let mut w = cache_clone.write().await;
                            if w.len() > 2048 {
                                w.clear();
                            }
                            w.insert(
                                key.clone(),
                                CacheEntry {
                                    response: resp.clone(),
                                    expires_at: Instant::now() + Duration::from_secs(60),
                                },
                            );
                        }
                        resp[0] = query[0];
                        resp[1] = query[1];
                        let _ = sock_clone.send_to(&resp, peer).await;
                        return;
                    }
                }
            }

            if let Some(mut stale) = stale_candidate {
                if stale.len() >= 2 && query.len() >= 2 {
                    stale[0] = query[0];
                    stale[1] = query[1];
                }
                let _ = sock_clone.send_to(&stale, peer).await;
            }
        });
    }
}

async fn forward_udp_dns(upstream: &str, query: &[u8]) -> Option<Vec<u8>> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    sock.send_to(query, upstream).await.ok()?;
    let mut resp = vec![0u8; 4096];
    let recv = tokio::time::timeout(Duration::from_millis(2500), sock.recv_from(&mut resp)).await;
    if let Ok(Ok((n, _))) = recv {
        resp.truncate(n);
        return Some(resp);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dns_aaaa_query_and_builds_empty_noerror() {
        let pkt: Vec<u8> = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e',
            0x03, b'c', b'o', b'm', 0x00,
            0x00, 0x1c, 0x00, 0x01,
        ];
        let q = parse_dns_question(&pkt).expect("valid dns query");
        assert_eq!(q.qname, "example.com");
        assert_eq!(q.qtype, 28);
        let resp = build_empty_noerror_response(&pkt);
        assert_eq!(resp[0], 0x12);
        assert_eq!(resp[1], 0x34);
        assert_eq!(resp[2] & 0x80, 0x80);
    }
}
