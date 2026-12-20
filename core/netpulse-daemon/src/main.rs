mod dashboard;

use netpulse_core::antidpi::{
    parse_http_host, parse_tls_client_hello_sni, write_initial_with_antidpi_and_ttl,
};
use netpulse_core::config::{HostRule, NetPulseConfig, DEFAULT_CONFIG_PATH};
use netpulse_core::darwin::{self, CapabilityReport};
use netpulse_core::dns;
use netpulse_core::geoip::GeoDb;
use netpulse_core::pf;
use netpulse_core::shaper::{sample_jitter_ms, FastRng, TokenBucket};
use netpulse_core::speedtest;
use netpulse_core::state::{now_unix_secs, RuntimeState};
use serde::Deserialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpListener, TcpSocket, TcpStream};
use tokio::sync::RwLock;
use tokio::time::{sleep, Duration};

struct AppContext {
    config_path: PathBuf,
    config: RwLock<NetPulseConfig>,
    state: RwLock<RuntimeState>,
    geo: GeoDb,
    caps: RwLock<CapabilityReport>,
}

fn parse_config_path() -> PathBuf {
    let args: Vec<String> = std::env::args().collect();
    for i in 0..args.len() {
        if args[i] == "--config" {
            if let Some(p) = args.get(i + 1) {
                return PathBuf::from(p);
            }
        }
    }
    PathBuf::from(DEFAULT_CONFIG_PATH)
}

#[tokio::main]
async fn main() {
    let config_path = parse_config_path();
    let cfg = NetPulseConfig::load_or_default(&config_path);
    let _ = cfg.save(&config_path);

    let caps = darwin::probe_capabilities();
    if cfg.performance.anti_lockscreen_throttle {
        let _ = darwin::keep_awake_set(true);
    }

    let ctx = Arc::new(AppContext {
        config_path,
        config: RwLock::new(cfg.clone()),
        state: RwLock::new(RuntimeState::new()),
        geo: GeoDb::new(),
        caps: RwLock::new(caps.clone()),
    });

    if !cfg.safe_standby {
        let nat64 = caps.nat64_v6_found && !caps.nat64_v4_found;
        let res = pf::apply_pf_anchor(&cfg, nat64, false);
        ctx.state.write().await.last_pf_message = res.message;
    }

    // Dead-Man's Switch watchdog
    {
        let ctx_dm = Arc::clone(&ctx);
        tokio::spawn(async move {
            loop {
                sleep(Duration::from_secs(1)).await;
                let should_revert = {
                    let st = ctx_dm.state.read().await;
                    st.deadman_deadline_unix
                        .map(|dl| now_unix_secs() >= dl)
                        .unwrap_or(false)
                };
                if should_revert {
                    let prev_cfg = {
                        let mut st = ctx_dm.state.write().await;
                        st.deadman_deadline_unix = None;
                        st.previous_safe_config.take()
                    };
                    if let Some(prev) = prev_cfg {
                        *ctx_dm.config.write().await = prev.clone();
                        let _ = prev.save(&ctx_dm.config_path);
                        let _ =
                            darwin::keep_awake_set(prev.performance.anti_lockscreen_throttle);
                        let msg = if prev.safe_standby {
                            pf::flush_pf_anchor()
                        } else {
                            let c = ctx_dm.caps.read().await.clone();
                            let nat64 = c.nat64_v6_found && !c.nat64_v4_found;
                            pf::apply_pf_anchor(&prev, nat64, false).message
                        };
                        ctx_dm.state.write().await.last_pf_message =
                            format!("تم التراجع التلقائي (Dead-Man's Switch): {msg}");
                    }
                }
            }
        });
    }

    // Smart DNS server (always spawned so runtime toggle of dns.enabled takes effect immediately)
    {
        let dns_bind = format!("0.0.0.0:{}", cfg.dns.listen_port);
        let cfg_arc = Arc::new(RwLock::new(cfg.clone()));
        let ctx_sync = Arc::clone(&ctx);
        let cfg_sync = Arc::clone(&cfg_arc);
        tokio::spawn(async move {
            loop {
                sleep(Duration::from_secs(2)).await;
                let latest = ctx_sync.config.read().await.clone();
                *cfg_sync.write().await = latest;
            }
        });
        tokio::spawn(async move {
            if let Err(e) = dns::run_smart_dns_server(dns_bind, cfg_arc).await {
                eprintln!("[netpulse-dns] {e}");
            }
        });
    }

    // Transparent TCP proxy listener
    {
        let ctx_t = Arc::clone(&ctx);
        let port = cfg.proxy.transparent_port;
        tokio::spawn(async move {
            if let Ok(listener) = TcpListener::bind(("0.0.0.0", port)).await {
                loop {
                    if let Ok((stream, peer)) = listener.accept().await {
                        let c = Arc::clone(&ctx_t);
                        tokio::spawn(async move {
                            let _ = handle_transparent_client(c, stream, peer).await;
                        });
                    }
                }
            }
        });
    }

    // Explicit HTTP / HTTPS CONNECT proxy listener
    {
        let ctx_h = Arc::clone(&ctx);
        let port = cfg.proxy.http_proxy_port;
        tokio::spawn(async move {
            if let Ok(listener) = TcpListener::bind(("0.0.0.0", port)).await {
                loop {
                    if let Ok((stream, peer)) = listener.accept().await {
                        let c = Arc::clone(&ctx_h);
                        tokio::spawn(async move {
                            let _ = handle_http_proxy_client(c, stream, peer).await;
                        });
                    }
                }
            }
        });
    }

    // SOCKS5 proxy listener
    {
        let ctx_s = Arc::clone(&ctx);
        let port = cfg.proxy.socks5_port;
        tokio::spawn(async move {
            if let Ok(listener) = TcpListener::bind(("0.0.0.0", port)).await {
                loop {
                    if let Ok((stream, peer)) = listener.accept().await {
                        let c = Arc::clone(&ctx_s);
                        tokio::spawn(async move {
                            let _ = handle_socks5_client(c, stream, peer).await;
                        });
                    }
                }
            }
        });
    }

    // Local API & Web Dashboard listener
    // Binds 0.0.0.0 so toggling allow_lan_dashboard works live; non-loopback is strictly blocked unless enabled.
    {
        let ctx_api = Arc::clone(&ctx);
        let port = cfg.ui.api_port;
        tokio::spawn(async move {
            let listener = match TcpListener::bind(("0.0.0.0", port)).await {
                Ok(l) => Ok(l),
                Err(_) => TcpListener::bind((cfg.ui.api_bind_addr.as_str(), port)).await,
            };
            if let Ok(listener) = listener {
                loop {
                    if let Ok((stream, peer)) = listener.accept().await {
                        let c = Arc::clone(&ctx_api);
                        tokio::spawn(async move {
                            let _ = handle_api_client(c, stream, peer).await;
                        });
                    }
                }
            }
        });
    }

    let _ = tokio::signal::ctrl_c().await;
    let _ = pf::flush_pf_anchor();
    let _ = darwin::keep_awake_set(false);
}

#[cfg(unix)]
fn configure_socket_fd_pre_connect(
    fd: i32,
    is_v6: bool,
    cfg: &NetPulseConfig,
    is_client_flow: bool,
    rule: Option<&HostRule>,
    detected_uplink: &str,
) {
    let uplink = if cfg.proxy.uplink_interface == "auto" {
        detected_uplink
    } else {
        cfg.proxy.uplink_interface.as_str()
    };
    if uplink != "lo0" && !uplink.is_empty() {
        let _ = darwin::bind_socket_if(fd, is_v6, uplink);
    }

    if is_client_flow && cfg.ttl.custom_clients_ttl_enabled {
        let _ = darwin::set_socket_ttl(fd, is_v6, cfg.ttl.clients_ttl);
    } else if !is_client_flow && cfg.ttl.custom_iphone_ttl_enabled {
        let _ = darwin::set_socket_ttl(fd, is_v6, cfg.ttl.iphone_ttl);
    }

    if cfg.performance.priority_qos {
        // NET_SERVICE_TYPE_VO (4) when ACK priority is also active, else VI (3)
        let svc = if cfg.performance.ack_priority { 4 } else { 3 };
        let _ = darwin::set_net_service_type(fd, svc);
    }

    if cfg.performance.ack_priority {
        let _ = darwin::set_ack_priority(fd, is_v6, true);
    }

    let rcvbuf = rule
        .and_then(|r| r.download_bps)
        .map(TokenBucket::recommended_rcvbuf)
        .unwrap_or(cfg.performance.rcvbuf_fast_bytes);
    let _ = darwin::set_socket_buffers(fd, rcvbuf, cfg.performance.sndbuf_fast_bytes);

    let (idle, intvl, cnt) = if rule.map(|r| r.strict_keep_alive).unwrap_or(false) {
        (5, 3, 6)
    } else {
        (
            cfg.performance.keepalive_idle_secs,
            cfg.performance.keepalive_interval_secs,
            cfg.performance.keepalive_count,
        )
    };
    darwin::set_socket_keepalive(fd, idle, intvl, cnt);
}

#[allow(clippy::too_many_arguments)]
async fn connect_upstream_configured(
    connect_host: &str,
    target_port: u16,
    cfg: &NetPulseConfig,
    is_client_flow: bool,
    rule: Option<&HostRule>,
    detected_uplink: &str,
    bypass: bool,
    nat64_detected: bool,
) -> Result<TcpStream, String> {
    let mut addrs: Vec<SocketAddr> = if let Ok(ip) = connect_host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, target_port)]
    } else {
        lookup_host((connect_host, target_port))
            .await
            .map_err(|e| format!("dns lookup failed for {connect_host}: {e}"))?
            .collect()
    };

    if addrs.is_empty() {
        return Err(format!("no addresses resolved for {connect_host}"));
    }

    if !bypass {
        let block_v6 = (is_client_flow && !cfg.ipv6.clients_ipv6_enabled)
            || (!is_client_flow
                && !cfg.ipv6.iphone_ipv6_enabled
                && !(cfg.ipv6.nat64_safety_guard && nat64_detected));
        let prefer_v4 = cfg.ipv6.strip_aaaa_globally
            || rule.map(|r| r.strip_aaaa).unwrap_or(false)
            || block_v6;

        if block_v6 {
            addrs.retain(|a| a.is_ipv4());
            if addrs.is_empty() {
                return Err("IPv6 blocked by policy and no IPv4 address available".to_string());
            }
        } else if prefer_v4 {
            addrs.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });
        }
    }

    let mut last_err = String::from("upstream connect failed");
    for addr in addrs {
        let is_v6 = addr.is_ipv6();
        let sock = if is_v6 {
            TcpSocket::new_v6()
        } else {
            TcpSocket::new_v4()
        }
        .map_err(|e| format!("socket create failed: {e}"))?;

        #[cfg(unix)]
        configure_socket_fd_pre_connect(
            sock.as_raw_fd(),
            is_v6,
            cfg,
            is_client_flow,
            rule,
            detected_uplink,
        );

        match tokio::time::timeout(Duration::from_secs(10), sock.connect(addr)).await {
            Ok(Ok(stream)) => {
                if cfg.performance.tcp_nodelay {
                    let _ = stream.set_nodelay(true);
                }
                return Ok(stream);
            }
            Ok(Err(e)) => last_err = format!("upstream connect to {addr} failed: {e}"),
            Err(_) => last_err = format!("upstream connect to {addr} timed out"),
        }
    }
    Err(last_err)
}

#[allow(clippy::too_many_arguments)]
async fn relay_bidirectional(
    ctx: Arc<AppContext>,
    client: TcpStream,
    peer: SocketAddr,
    target_host: String,
    target_addr: String,
    target_port: u16,
    initial_payload: Vec<u8>,
    mode: &str,
) -> Result<(), String> {
    let cfg = ctx.config.read().await.clone();
    let bypass = ctx.state.read().await.is_bypass_active()
        || cfg.safe_standby
        || cfg.is_bypass_domain(&target_host);

    let rule = if bypass {
        None
    } else {
        cfg.match_rule(&target_host, &target_addr)
    };

    if rule.as_ref().map(|r| r.blocked).unwrap_or(false) {
        return Err("blocked by rule".to_string());
    }
    if !bypass
        && cfg.proxy.block_metered_updates
        && NetPulseConfig::is_metered_update_domain(&target_host)
    {
        return Err("blocked metered update".to_string());
    }
    if !bypass
        && cfg.dns.block_hardcoded_doh
        && dns::is_hardcoded_doh_domain(&target_host)
    {
        return Err("blocked hardcoded DoH".to_string());
    }

    let connect_host = rule
        .as_ref()
        .and_then(|r| r.pinned_ip.clone())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            if !target_addr.is_empty() {
                target_addr.clone()
            } else {
                target_host.clone()
            }
        });

    let is_client_flow = !peer.ip().is_loopback();
    let (detected_uplink, nat64_detected) = {
        let c = ctx.caps.read().await;
        (
            c.detected_uplink.clone(),
            c.nat64_v6_found && !c.nat64_v4_found,
        )
    };

    let mut upstream = connect_upstream_configured(
        &connect_host,
        target_port,
        &cfg,
        is_client_flow,
        rule.as_ref(),
        &detected_uplink,
        bypass,
        nat64_detected,
    )
    .await?;

    if cfg.performance.tcp_nodelay {
        let _ = client.set_nodelay(true);
    }

    let upstream_peer = upstream.peer_addr().ok();
    let upstream_is_v6 = upstream_peer.map(|a| a.is_ipv6()).unwrap_or(false);
    let resolved_ip = upstream_peer
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|| connect_host.clone());
    let geo = ctx.geo.lookup(&resolved_ip);

    let normal_ttl = if is_client_flow && cfg.ttl.custom_clients_ttl_enabled {
        cfg.ttl.clients_ttl
    } else if !is_client_flow && cfg.ttl.custom_iphone_ttl_enabled {
        cfg.ttl.iphone_ttl
    } else {
        64
    };

    let conn_id = ctx.state.write().await.register_connection(
        peer.ip().to_string(),
        target_host.clone(),
        resolved_ip,
        target_port,
        mode.to_string(),
        geo,
    );

    let use_antidpi = !bypass
        && !rule.as_ref().map(|r| r.bypass_antidpi).unwrap_or(false)
        && ((is_client_flow && cfg.antidpi.enabled_clients)
            || (!is_client_flow && cfg.antidpi.enabled_iphone));
    let use_split_ttl = !bypass && cfg.ttl.split_ttl_enabled;

    #[cfg(unix)]
    let initial_fd = Some(upstream.as_raw_fd());
    #[cfg(not(unix))]
    let initial_fd: Option<i32> = None;

    if !initial_payload.is_empty() {
        let write_ok = if use_antidpi || use_split_ttl {
            write_initial_with_antidpi_and_ttl(
                &mut upstream,
                initial_fd,
                upstream_is_v6,
                normal_ttl,
                &initial_payload,
                &cfg.antidpi,
                &cfg.ttl,
                use_antidpi,
            )
            .await
            .is_ok()
        } else {
            upstream.write_all(&initial_payload).await.is_ok()
        };
        if !write_ok {
            ctx.state.write().await.close_connection(conn_id);
            return Ok(());
        }
        ctx.state
            .write()
            .await
            .add_traffic(conn_id, initial_payload.len() as u64, 0, 0);
    }

    let (mut c_read, mut c_write) = client.into_split();
    let (mut u_read, mut u_write) = upstream.into_split();

    let ctx_up = Arc::clone(&ctx);
    let rule_up = rule.clone();
    let antidpi_cfg = cfg.antidpi.clone();
    let ttl_cfg = cfg.ttl.clone();
    let up_task = tokio::spawn(async move {
        let mut tb = rule_up
            .as_ref()
            .and_then(|r| r.upload_bps)
            .map(TokenBucket::new);
        let mut rng = FastRng::new();
        let mut buf = vec![0u8; 32 * 1024];
        let mut first_packet = initial_payload.is_empty();
        let mut chunks_seen: u32 = 0;

        loop {
            {
                let st = ctx_up.state.read().await;
                if st.killed_ids.contains(&conn_id) {
                    break;
                }
                if st.frozen_ids.contains(&conn_id) {
                    drop(st);
                    sleep(Duration::from_millis(120)).await;
                    continue;
                }
            }

            let max_read = tb
                .as_ref()
                .map(|b| b.recommended_chunk_size().min(buf.len()))
                .unwrap_or(buf.len());
            let n = match c_read.read(&mut buf[..max_read]).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };

            if let Some(ref mut bucket) = tb {
                bucket.consume(n).await;
            }
            if let Some(ref r) = rule_up {
                let j = sample_jitter_ms(&mut rng, r.upload_jitter_ms, r.jitter_mode);
                if j > 0 {
                    sleep(Duration::from_millis(j)).await;
                }
            }

            let write_res = if first_packet && (use_antidpi || use_split_ttl) {
                first_packet = false;
                #[cfg(unix)]
                let fd = Some(u_write.as_ref().as_raw_fd());
                #[cfg(not(unix))]
                let fd: Option<i32> = None;
                write_initial_with_antidpi_and_ttl(
                    &mut u_write,
                    fd,
                    upstream_is_v6,
                    normal_ttl,
                    &buf[..n],
                    &antidpi_cfg,
                    &ttl_cfg,
                    use_antidpi,
                )
                .await
            } else {
                first_packet = false;
                u_write.write_all(&buf[..n]).await
            };
            if write_res.is_err() {
                break;
            }

            chunks_seen = chunks_seen.wrapping_add(1);
            let srtt = if chunks_seen == 1 || chunks_seen % 16 == 0 {
                #[cfg(unix)]
                {
                    darwin::get_tcp_metrics(u_write.as_ref().as_raw_fd()).srtt_ms
                }
                #[cfg(not(unix))]
                {
                    0u32
                }
            } else {
                0u32
            };

            ctx_up
                .state
                .write()
                .await
                .add_traffic(conn_id, n as u64, 0, srtt);
        }
        let _ = u_write.shutdown().await;
    });

    let ctx_dn = Arc::clone(&ctx);
    let rule_dn = rule;
    let dn_task = tokio::spawn(async move {
        let mut tb = rule_dn
            .as_ref()
            .and_then(|r| r.download_bps)
            .map(TokenBucket::new);
        let mut rng = FastRng::new();
        let mut buf = vec![0u8; 32 * 1024];
        let mut chunks_seen: u32 = 0;

        loop {
            {
                let st = ctx_dn.state.read().await;
                if st.killed_ids.contains(&conn_id) {
                    break;
                }
                if st.frozen_ids.contains(&conn_id) {
                    drop(st);
                    sleep(Duration::from_millis(120)).await;
                    continue;
                }
            }

            let max_read = tb
                .as_ref()
                .map(|b| b.recommended_chunk_size().min(buf.len()))
                .unwrap_or(buf.len());
            let n = match u_read.read(&mut buf[..max_read]).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };

            if let Some(ref mut bucket) = tb {
                bucket.consume(n).await;
            }
            if let Some(ref r) = rule_dn {
                let j = sample_jitter_ms(&mut rng, r.download_jitter_ms, r.jitter_mode);
                if j > 0 {
                    sleep(Duration::from_millis(j)).await;
                }
            }

            if c_write.write_all(&buf[..n]).await.is_err() {
                break;
            }

            chunks_seen = chunks_seen.wrapping_add(1);
            let srtt = if chunks_seen == 1 || chunks_seen % 16 == 0 {
                #[cfg(unix)]
                {
                    darwin::get_tcp_metrics(u_read.as_ref().as_raw_fd()).srtt_ms
                }
                #[cfg(not(unix))]
                {
                    0u32
                }
            } else {
                0u32
            };

            ctx_dn
                .state
                .write()
                .await
                .add_traffic(conn_id, 0, n as u64, srtt);
        }
        let _ = c_write.shutdown().await;
    });

    let _ = tokio::join!(up_task, dn_task);
    ctx.state.write().await.close_connection(conn_id);
    Ok(())
}

async fn handle_transparent_client(
    ctx: Arc<AppContext>,
    mut client: TcpStream,
    peer: SocketAddr,
) -> Result<(), String> {
    let local_addr = client
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?;

    let orig_dst = darwin::pf_natlook_v4(peer, local_addr);

    let mut peek_buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(3), client.read(&mut peek_buf))
        .await
        .map_err(|_| "initial read timeout".to_string())?
        .map_err(|e| format!("initial read failed: {e}"))?;
    if n == 0 {
        return Ok(());
    }
    peek_buf.truncate(n);

    let sni = parse_tls_client_hello_sni(&peek_buf).map(|s| s.hostname);
    let http_host = parse_http_host(&peek_buf);

    let target_host = sni.or(http_host).unwrap_or_default();
    let (target_ip, target_port) = match orig_dst {
        Some(addr) => (addr.ip().to_string(), addr.port()),
        None => {
            if target_host.is_empty() {
                return Err("unable to resolve original destination".to_string());
            }
            let port = if peek_buf[0] == 0x16 { 443 } else { 80 };
            (String::new(), port)
        }
    };

    relay_bidirectional(
        ctx,
        client,
        peer,
        target_host,
        target_ip,
        target_port,
        peek_buf,
        "transparent",
    )
    .await
}

fn parse_http_host_and_port(req_text: &str, target_uri: &str) -> Option<(String, u16)> {
    // 1. Check absolute URI like "http://example.com:8080/path"
    if let Some(rest) = target_uri
        .strip_prefix("http://")
        .or_else(|| target_uri.strip_prefix("HTTP://"))
    {
        let authority = rest.split('/').next().unwrap_or("");
        if !authority.is_empty() {
            if let Some((h, p)) = authority.rsplit_once(':') {
                if let Ok(port) = p.parse::<u16>() {
                    return Some((h.trim_matches(['[', ']']).to_ascii_lowercase(), port));
                }
            }
            return Some((authority.trim_matches(['[', ']']).to_ascii_lowercase(), 80));
        }
    }
    // 2. Fallback to Host header (may include :port)
    for line in req_text.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                let val = v.trim();
                if let Some((h, p)) = val.rsplit_once(':') {
                    if let Ok(port) = p.parse::<u16>() {
                        return Some((h.trim_matches(['[', ']']).to_ascii_lowercase(), port));
                    }
                }
                return Some((val.trim_matches(['[', ']']).to_ascii_lowercase(), 80));
            }
        }
    }
    None
}

async fn handle_http_proxy_client(
    ctx: Arc<AppContext>,
    mut client: TcpStream,
    peer: SocketAddr,
) -> Result<(), String> {
    let mut buf = vec![0u8; 8192];
    let n = client
        .read(&mut buf)
        .await
        .map_err(|e| format!("http proxy read failed: {e}"))?;
    if n == 0 {
        return Ok(());
    }
    buf.truncate(n);

    let text = String::from_utf8_lossy(&buf);
    let first_line = text.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = if let Some((h, p)) = target.rsplit_once(':') {
            (
                h.trim_matches(['[', ']']).to_string(),
                p.parse::<u16>().unwrap_or(443),
            )
        } else {
            (target.to_string(), 443)
        };
        let _ = client
            .write_all(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: NetPulse/1.0\r\n\r\n")
            .await;
        relay_bidirectional(
            ctx,
            client,
            peer,
            host,
            String::new(),
            port,
            Vec::new(),
            "http-connect",
        )
        .await
    } else {
        let (host, port) = parse_http_host_and_port(&text, target)
            .ok_or_else(|| "missing Host header".to_string())?;
        relay_bidirectional(
            ctx,
            client,
            peer,
            host,
            String::new(),
            port,
            buf,
            "http-proxy",
        )
        .await
    }
}

async fn handle_socks5_client(
    ctx: Arc<AppContext>,
    mut client: TcpStream,
    peer: SocketAddr,
) -> Result<(), String> {
    let mut hdr = [0u8; 2];
    client.read_exact(&mut hdr).await.map_err(|e| e.to_string())?;
    if hdr[0] != 0x05 {
        return Err("not socks5".to_string());
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    client
        .read_exact(&mut methods)
        .await
        .map_err(|e| e.to_string())?;
    client
        .write_all(&[0x05, 0x00])
        .await
        .map_err(|e| e.to_string())?;

    let mut req = [0u8; 4];
    client.read_exact(&mut req).await.map_err(|e| e.to_string())?;
    if req[1] != 0x01 {
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err("only CONNECT supported".to_string());
    }

    let (host, ip_str) = match req[3] {
        0x01 => {
            let mut a = [0u8; 4];
            client.read_exact(&mut a).await.map_err(|e| e.to_string())?;
            let ip = IpAddr::V4(Ipv4Addr::from(a)).to_string();
            (String::new(), ip)
        }
        0x03 => {
            let mut l = [0u8; 1];
            client.read_exact(&mut l).await.map_err(|e| e.to_string())?;
            let mut d = vec![0u8; l[0] as usize];
            client.read_exact(&mut d).await.map_err(|e| e.to_string())?;
            (String::from_utf8_lossy(&d).to_string(), String::new())
        }
        0x04 => {
            let mut a = [0u8; 16];
            client.read_exact(&mut a).await.map_err(|e| e.to_string())?;
            let ip = IpAddr::V6(Ipv6Addr::from(a)).to_string();
            (String::new(), ip)
        }
        _ => return Err("unsupported atyp".to_string()),
    };

    let mut port_b = [0u8; 2];
    client
        .read_exact(&mut port_b)
        .await
        .map_err(|e| e.to_string())?;
    let port = u16::from_be_bytes(port_b);

    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .map_err(|e| e.to_string())?;

    relay_bidirectional(ctx, client, peer, host, ip_str, port, Vec::new(), "socks5").await
}

#[derive(Deserialize)]
struct BypassReq {
    seconds: u64,
}

#[derive(Deserialize)]
struct DeleteRuleReq {
    target: String,
}

#[derive(Deserialize)]
struct ConnActReq {
    id: u64,
    action: String,
}

#[derive(Deserialize)]
struct SpeedReq {
    streams: Option<usize>,
}

fn base64_decode(input: &str) -> Option<String> {
    let mut out = Vec::new();
    let mut val: u32 = 0;
    let mut bits: i32 = -8;
    for b in input.trim().bytes() {
        if b == b'=' {
            break;
        }
        let d = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b' ' | b'\r' | b'\n' | b'\t' => continue,
            _ => return None,
        };
        val = (val << 6) | (d as u32);
        bits += 6;
        if bits >= 0 {
            out.push(((val >> bits) & 0xFF) as u8);
            bits -= 8;
        }
    }
    String::from_utf8(out).ok()
}

fn check_lan_auth(head: &str, expected_pass: &str) -> bool {
    if expected_pass.is_empty() {
        return true;
    }
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim();
            if k.eq_ignore_ascii_case("x-netpulse-password") && val == expected_pass {
                return true;
            }
            if k.eq_ignore_ascii_case("authorization") {
                if let Some(b64) = val
                    .strip_prefix("Basic ")
                    .or_else(|| val.strip_prefix("basic "))
                {
                    if let Some(decoded) = base64_decode(b64) {
                        if decoded == expected_pass
                            || decoded
                                .split_once(':')
                                .map(|(_, p)| p == expected_pass)
                                .unwrap_or(false)
                        {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

async fn read_full_http_request(stream: &mut TcpStream) -> Result<(String, String), String> {
    const MAX_REQ_BYTES: usize = 512 * 1024;
    let mut data = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_len: usize = 0;

    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
            .await
            .map_err(|_| "http read timeout".to_string())?
            .map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        data.extend_from_slice(&chunk[..n]);
        if data.len() > MAX_REQ_BYTES {
            return Err("request too large".to_string());
        }

        if header_end.is_none() {
            if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                let end = pos + 4;
                header_end = Some(end);
                let head_str = String::from_utf8_lossy(&data[..pos]);
                for line in head_str.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse::<usize>().unwrap_or(0);
                        }
                    }
                }
            }
        }

        if let Some(end) = header_end {
            if data.len() >= end + content_len {
                let head = String::from_utf8_lossy(&data[..end - 4]).to_string();
                let body_end = (end + content_len).min(data.len());
                let body = String::from_utf8_lossy(&data[end..body_end]).to_string();
                return Ok((head, body));
            }
        }
    }

    if data.is_empty() {
        return Err("empty request".to_string());
    }
    let text = String::from_utf8_lossy(&data);
    let (h, b) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    Ok((h.to_string(), b.to_string()))
}

async fn handle_api_client(
    ctx: Arc<AppContext>,
    mut stream: TcpStream,
    peer: SocketAddr,
) -> Result<(), String> {
    let (head, body) = match read_full_http_request(&mut stream).await {
        Ok(v) => v,
        Err(_) => return Ok(()),
    };

    if !peer.ip().is_loopback() {
        let ui_cfg = ctx.config.read().await.ui.clone();
        if !ui_cfg.allow_lan_dashboard {
            let msg = "{\"error\":\"LAN dashboard is disabled\"}";
            let resp = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                msg.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            return Ok(());
        }
        if !check_lan_auth(&head, &ui_cfg.lan_password) {
            let msg = "Authentication required for NetPulse LAN Dashboard.";
            let resp = format!(
                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"NetPulse\"\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                msg.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            return Ok(());
        }
    }

    let first_line = head.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let raw_path = parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or(raw_path);

    let (status, content_type, resp_body) = match (method, path) {
        ("OPTIONS", _) => ("204 No Content", "text/plain", String::new()),
        ("GET", "/") | ("GET", "/index.html") => (
            "200 OK",
            "text/html; charset=utf-8",
            dashboard::DASHBOARD_HTML.to_string(),
        ),
        ("GET", "/api/status") => {
            let cfg = ctx.config.read().await.clone();
            let caps = ctx.caps.read().await.clone();
            let snap = ctx.state.read().await.snapshot(&cfg, &caps);
            (
                "200 OK",
                "application/json; charset=utf-8",
                serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_string()),
            )
        }
        ("POST", "/api/config") => match serde_json::from_str::<NetPulseConfig>(&body) {
            Ok(mut new_cfg) => {
                new_cfg.sanitize();
                let old_cfg = ctx.config.read().await.clone();
                let _ = new_cfg.save(&ctx.config_path);
                let _ = darwin::keep_awake_set(new_cfg.performance.anti_lockscreen_throttle);
                *ctx.config.write().await = new_cfg.clone();

                let caps = ctx.caps.read().await.clone();
                let nat64 = caps.nat64_v6_found && !caps.nat64_v4_found;
                let pf_msg = if new_cfg.safe_standby {
                    pf::flush_pf_anchor()
                } else {
                    pf::apply_pf_anchor(&new_cfg, nat64, false).message
                };

                {
                    let mut st = ctx.state.write().await;
                    st.last_pf_message = pf_msg;
                    if !new_cfg.safe_standby && new_cfg.deadman_switch_secs > 0 {
                        st.previous_safe_config = Some(old_cfg);
                        st.deadman_deadline_unix =
                            Some(now_unix_secs() + new_cfg.deadman_switch_secs);
                    } else {
                        st.deadman_deadline_unix = None;
                        st.previous_safe_config = None;
                    }
                }
                ("200 OK", "application/json", "{\"ok\":true}".to_string())
            }
            Err(e) => (
                "400 Bad Request",
                "application/json",
                format!("{{\"ok\":false,\"error\":{:?}}}", e.to_string()),
            ),
        },
        ("POST", "/api/confirm") => {
            let mut st = ctx.state.write().await;
            st.deadman_deadline_unix = None;
            st.previous_safe_config = None;
            st.last_pf_message = "تم تأكيد الإعدادات وحفظها نهائياً.".to_string();
            ("200 OK", "application/json", "{\"ok\":true}".to_string())
        }
        ("POST", "/api/bypass") => {
            let secs = serde_json::from_str::<BypassReq>(&body)
                .map(|b| b.seconds)
                .unwrap_or(60);
            ctx.state.write().await.bypass_until_unix = now_unix_secs() + secs.min(3600);
            ("200 OK", "application/json", "{\"ok\":true}".to_string())
        }
        ("POST", "/api/reset") => {
            let mut def = NetPulseConfig::default();
            def.safe_standby = true;
            let _ = def.save(&ctx.config_path);
            let _ = darwin::keep_awake_set(def.performance.anti_lockscreen_throttle);
            *ctx.config.write().await = def;
            let msg = pf::flush_pf_anchor();
            let mut st = ctx.state.write().await;
            st.deadman_deadline_unix = None;
            st.previous_safe_config = None;
            st.bypass_until_unix = 0;
            st.last_pf_message = format!("استعادة الطوارئ: {msg}");
            ("200 OK", "application/json", "{\"ok\":true}".to_string())
        }
        ("POST", "/api/rule") => match serde_json::from_str::<HostRule>(&body) {
            Ok(rule) => {
                let key = rule.target.trim().to_ascii_lowercase();
                let mut cfg = ctx.config.write().await;
                cfg.rules.insert(key, rule);
                cfg.sanitize();
                let _ = cfg.save(&ctx.config_path);
                ("200 OK", "application/json", "{\"ok\":true}".to_string())
            }
            Err(e) => (
                "400 Bad Request",
                "application/json",
                format!("{{\"ok\":false,\"error\":{:?}}}", e.to_string()),
            ),
        },
        ("POST", "/api/rule/delete") => match serde_json::from_str::<DeleteRuleReq>(&body) {
            Ok(req) => {
                let mut cfg = ctx.config.write().await;
                cfg.rules.remove(&req.target.trim().to_ascii_lowercase());
                let _ = cfg.save(&ctx.config_path);
                ("200 OK", "application/json", "{\"ok\":true}".to_string())
            }
            Err(e) => (
                "400 Bad Request",
                "application/json",
                format!("{{\"ok\":false,\"error\":{:?}}}", e.to_string()),
            ),
        },
        ("POST", "/api/conn") => match serde_json::from_str::<ConnActReq>(&body) {
            Ok(req) => {
                let mut st = ctx.state.write().await;
                if req.action == "kill" {
                    st.killed_ids.insert(req.id);
                } else if req.action == "freeze" {
                    if st.frozen_ids.contains(&req.id) {
                        st.frozen_ids.remove(&req.id);
                        if let Some(c) = st.connections.get_mut(&req.id) {
                            c.frozen = false;
                        }
                    } else {
                        st.frozen_ids.insert(req.id);
                        if let Some(c) = st.connections.get_mut(&req.id) {
                            c.frozen = true;
                        }
                    }
                }
                ("200 OK", "application/json", "{\"ok\":true}".to_string())
            }
            Err(e) => (
                "400 Bad Request",
                "application/json",
                format!("{{\"ok\":false,\"error\":{:?}}}", e.to_string()),
            ),
        },
        ("POST", "/api/speedtest") => {
            let streams = serde_json::from_str::<SpeedReq>(&body)
                .ok()
                .and_then(|r| r.streams)
                .unwrap_or(4);
            let report = speedtest::run_speed_trigger(streams).await;
            ctx.state.write().await.last_speedtest = Some(report.clone());
            (
                "200 OK",
                "application/json",
                serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string()),
            )
        }
        _ => (
            "404 Not Found",
            "application/json",
            "{\"error\":\"not found\"}".to_string(),
        ),
    };

    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: Content-Type, Authorization, X-NetPulse-Password\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nConnection: close\r\n\r\n{resp_body}",
        resp_body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    Ok(())
}
