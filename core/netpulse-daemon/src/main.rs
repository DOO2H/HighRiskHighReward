mod dashboard;

use netpulse_core::antidpi::{parse_http_host, parse_tls_client_hello_sni, write_initial_with_antidpi};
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
use tokio::net::{TcpListener, TcpStream};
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

    if cfg.dns.enabled {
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

    {
        let ctx_api = Arc::clone(&ctx);
        let bind_ip = if cfg.ui.allow_lan_dashboard {
            "0.0.0.0".to_string()
        } else {
            cfg.ui.api_bind_addr.clone()
        };
        let port = cfg.ui.api_port;
        tokio::spawn(async move {
            if let Ok(listener) = TcpListener::bind((bind_ip.as_str(), port)).await {
                loop {
                    if let Ok((stream, _peer)) = listener.accept().await {
                        let c = Arc::clone(&ctx_api);
                        tokio::spawn(async move {
                            let _ = handle_api_client(c, stream).await;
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

fn configure_upstream_socket(
    stream: &TcpStream,
    cfg: &NetPulseConfig,
    is_client_flow: bool,
    rule: Option<&HostRule>,
    detected_uplink: &str,
) {
    if cfg.performance.tcp_nodelay {
        let _ = stream.set_nodelay(true);
    }

    #[cfg(unix)]
    {
        let fd = stream.as_raw_fd();
        let is_v6 = stream.peer_addr().map(|a| a.is_ipv6()).unwrap_or(false);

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
            let _ = darwin::set_net_service_type(fd, 3);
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
        let _ = darwin::set_socket_keepalive(fd, idle, intvl, cnt);
    }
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

    let connect_host = rule
        .as_ref()
        .and_then(|r| r.pinned_ip.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if !target_addr.is_empty() {
                target_addr.clone()
            } else {
                target_host.clone()
            }
        });

    let mut upstream = TcpStream::connect((connect_host.as_str(), target_port))
        .await
        .map_err(|e| format!("upstream connect failed: {e}"))?;

    let is_client_flow = !peer.ip().is_loopback();
    let detected_uplink = ctx.caps.read().await.detected_uplink.clone();
    configure_upstream_socket(
        &upstream,
        &cfg,
        is_client_flow,
        rule.as_ref(),
        &detected_uplink,
    );
    let _ = client.set_nodelay(true);

    let resolved_ip = upstream
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| connect_host.clone());
    let geo = ctx.geo.lookup(&resolved_ip);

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

    if !initial_payload.is_empty() {
        if use_antidpi {
            if write_initial_with_antidpi(&mut upstream, &initial_payload, &cfg.antidpi)
                .await
                .is_err()
            {
                ctx.state.write().await.close_connection(conn_id);
                return Ok(());
            }
        } else if upstream.write_all(&initial_payload).await.is_err() {
            ctx.state.write().await.close_connection(conn_id);
            return Ok(());
        }
        ctx.state
            .write()
            .await
            .add_traffic(conn_id, initial_payload.len() as u64, 0, 0);
    }

    #[cfg(unix)]
    let upstream_srtt = darwin::get_tcp_metrics(upstream.as_raw_fd()).srtt_ms;
    #[cfg(not(unix))]
    let upstream_srtt = 0u32;

    let (mut c_read, mut c_write) = client.into_split();
    let (mut u_read, mut u_write) = upstream.into_split();

    let ctx_up = Arc::clone(&ctx);
    let rule_up = rule.clone();
    let up_task = tokio::spawn(async move {
        let mut tb = rule_up.as_ref().and_then(|r| r.upload_bps).map(TokenBucket::new);
        let mut rng = FastRng::new();
        let mut buf = vec![0u8; 32 * 1024];
        let mut first_packet = initial_payload.is_empty();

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

            let write_res = if first_packet && use_antidpi {
                first_packet = false;
                write_initial_with_antidpi(&mut u_write, &buf[..n], &cfg.antidpi).await
            } else {
                first_packet = false;
                u_write.write_all(&buf[..n]).await
            };
            if write_res.is_err() {
                break;
            }
            ctx_up
                .state
                .write()
                .await
                .add_traffic(conn_id, n as u64, 0, upstream_srtt);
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
            ctx_dn
                .state
                .write()
                .await
                .add_traffic(conn_id, 0, n as u64, upstream_srtt);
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
        let host = parse_http_host(&buf).ok_or_else(|| "missing Host header".to_string())?;
        relay_bidirectional(ctx, client, peer, host, String::new(), 80, buf, "http-proxy").await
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

async fn read_http_request(stream: &mut TcpStream) -> Result<(String, String), String> {
    let mut data = Vec::with_capacity(8192);
    let mut chunk = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_length: usize = 0;

    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
            .await
            .map_err(|_| "http read timeout".to_string())?
            .map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        data.extend_from_slice(&chunk[..n]);

        if header_end.is_none() {
            if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                let end = pos + 4;
                header_end = Some(end);
                let head_str = String::from_utf8_lossy(&data[..pos]);
                for line in head_str.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_length = v.trim().parse::<usize>().unwrap_or(0);
                        }
                    }
                }
            }
        }

        if let Some(end) = header_end {
            if data.len() >= end + content_length {
                break;
            }
        }
        if data.len() > 512 * 1024 {
            break;
        }
    }

    if data.is_empty() {
        return Ok((String::new(), String::new()));
    }

    let Some(end) = header_end else {
        return Ok((String::from_utf8_lossy(&data).to_string(), String::new()));
    };

    let head = String::from_utf8_lossy(&data[..end.saturating_sub(4)]).to_string();
    let body_end = if content_length > 0 {
        (end + content_length).min(data.len())
    } else {
        data.len()
    };
    let body = String::from_utf8_lossy(&data[end..body_end]).to_string();
    Ok((head, body))
}

async fn handle_api_client(ctx: Arc<AppContext>, mut stream: TcpStream) -> Result<(), String> {
    let (head, body) = read_http_request(&mut stream).await?;
    if head.is_empty() {
        return Ok(());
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
                let save_err = new_cfg.save(&ctx.config_path).err();
                let _ = darwin::keep_awake_set(new_cfg.performance.anti_lockscreen_throttle);
                *ctx.config.write().await = new_cfg.clone();

                let caps = ctx.caps.read().await.clone();
                let nat64 = caps.nat64_v6_found && !caps.nat64_v4_found;
                let mut pf_msg = if new_cfg.safe_standby {
                    pf::flush_pf_anchor()
                } else {
                    pf::apply_pf_anchor(&new_cfg, nat64, false).message
                };
                if let Some(se) = save_err {
                    pf_msg = format!("{pf_msg} (تنبيه حفظ الملف: {se})");
                }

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
            Err(e) => {
                ctx.state.write().await.last_pf_message = format!("فشل قراءة الإعدادات: {e}");
                (
                    "400 Bad Request",
                    "application/json",
                    format!("{{\"ok\":false,\"error\":{:?}}}", e.to_string()),
                )
            }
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
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nConnection: close\r\n\r\n{resp_body}",
        resp_body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    Ok(())
}
