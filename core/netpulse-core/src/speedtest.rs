use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpeedProbeResult {
    pub label: String,
    pub host: String,
    pub ok: bool,
    pub connect_ms: f64,
    pub throughput_mbps: f64,
    pub bytes_received: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpeedTestReport {
    pub radio_warmup_streams: usize,
    pub radio_warmup_ms: f64,
    pub loopback_engine_mbps: f64,
    pub probes: Vec<SpeedProbeResult>,
    pub throttle_hint_ar: String,
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
}

fn parse_http_status_code(header_bytes: &[u8]) -> Option<u16> {
    let text = std::str::from_utf8(header_bytes).ok()?;
    let first_line = text.lines().next()?;
    let code_str = first_line.split_whitespace().nth(1)?;
    code_str.parse::<u16>().ok()
}

pub async fn run_loopback_benchmark(total_bytes: usize) -> f64 {
    let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
        return 0.0;
    };
    let Ok(addr) = listener.local_addr() else {
        return 0.0;
    };

    let server = tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let chunk = vec![0x5Au8; 64 * 1024];
            let mut sent = 0usize;
            while sent < total_bytes {
                let to_send = (total_bytes - sent).min(chunk.len());
                if s.write_all(&chunk[..to_send]).await.is_err() {
                    break;
                }
                sent += to_send;
            }
        }
    });

    let start = Instant::now();
    let mut recvd = 0usize;
    if let Ok(mut client) = TcpStream::connect(addr).await {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match client.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => recvd += n,
            }
        }
    }
    let _ = server.await;
    let secs = start.elapsed().as_secs_f64().max(0.0001);
    (recvd as f64 * 8.0) / (secs * 1_000_000.0)
}

async fn probe_http_endpoint(
    label: &str,
    host: &str,
    path: &str,
    max_bytes: usize,
) -> SpeedProbeResult {
    let t0 = Instant::now();
    let conn = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect((host, 80))).await;
    let mut stream = match conn {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return SpeedProbeResult {
                label: label.to_string(),
                host: host.to_string(),
                ok: false,
                connect_ms: t0.elapsed().as_secs_f64() * 1000.0,
                throughput_mbps: 0.0,
                bytes_received: 0,
                error: Some(e.to_string()),
            };
        }
        Err(_) => {
            return SpeedProbeResult {
                label: label.to_string(),
                host: host.to_string(),
                ok: false,
                connect_ms: t0.elapsed().as_secs_f64() * 1000.0,
                throughput_mbps: 0.0,
                bytes_received: 0,
                error: Some("انتهت مهلة الاتصال".to_string()),
            };
        }
    };
    let connect_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: NetPulse/1.0\r\nConnection: close\r\n\r\n"
    );
    if let Err(e) = stream.write_all(req.as_bytes()).await {
        return SpeedProbeResult {
            label: label.to_string(),
            host: host.to_string(),
            ok: false,
            connect_ms,
            throughput_mbps: 0.0,
            bytes_received: 0,
            error: Some(e.to_string()),
        };
    }

    let dl_start = Instant::now();
    let mut buf = vec![0u8; 32 * 1024];
    let mut header_acc = Vec::with_capacity(2048);
    let mut headers_done = false;
    let mut status_code: Option<u16> = None;
    let mut body_bytes = 0usize;

    let deadline = Instant::now() + Duration::from_secs(6);
    while body_bytes < max_bytes && Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(remaining, stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                if !headers_done {
                    header_acc.extend_from_slice(&buf[..n]);
                    if let Some(hdr_end) = find_header_end(&header_acc) {
                        status_code = parse_http_status_code(&header_acc[..hdr_end]);
                        headers_done = true;
                        body_bytes += header_acc.len().saturating_sub(hdr_end);
                        header_acc.clear();
                    } else if header_acc.len() > 16 * 1024 {
                        break;
                    }
                } else {
                    body_bytes += n;
                }
            }
            _ => break,
        }
    }

    let http_ok = status_code.map(|c| (200..=399).contains(&c)).unwrap_or(false);
    if !headers_done || !http_ok {
        let err_msg = match status_code {
            Some(code) => format!("استجابة HTTP غير صالحة ({code})"),
            None => "لم تصل ترويسة HTTP صالحة".to_string(),
        };
        return SpeedProbeResult {
            label: label.to_string(),
            host: host.to_string(),
            ok: false,
            connect_ms,
            throughput_mbps: 0.0,
            bytes_received: body_bytes,
            error: Some(err_msg),
        };
    }

    let secs = dl_start.elapsed().as_secs_f64().max(0.001);
    let mbps = (body_bytes as f64 * 8.0) / (secs * 1_000_000.0);

    SpeedProbeResult {
        label: label.to_string(),
        host: host.to_string(),
        ok: body_bytes > 0,
        connect_ms,
        throughput_mbps: mbps,
        bytes_received: body_bytes,
        error: if body_bytes == 0 {
            Some("لم تُستلم بيانات في جسم الاستجابة".to_string())
        } else {
            None
        },
    }
}

pub async fn run_speed_trigger(parallel_streams: usize) -> SpeedTestReport {
    let streams = parallel_streams.clamp(1, 8);
    let warm_t0 = Instant::now();
    let mut handles = Vec::with_capacity(streams);
    for _ in 0..streams {
        handles.push(tokio::spawn(async {
            probe_http_endpoint(
                "Cloudflare Warmup",
                "speed.cloudflare.com",
                "/__down?bytes=500000",
                500_000,
            )
            .await
        }));
    }
    for h in handles {
        let _ = h.await;
    }
    let radio_warmup_ms = warm_t0.elapsed().as_secs_f64() * 1000.0;

    let loopback_engine_mbps = run_loopback_benchmark(8 * 1024 * 1024).await;

    let p_cf = probe_http_endpoint(
        "قياس CDN عالمي (Cloudflare)",
        "speed.cloudflare.com",
        "/__down?bytes=3000000",
        3_000_000,
    )
    .await;
    let p_cdn = probe_http_endpoint(
        "قياس مسار فيديو/ملفات (Hetzner/Cache)",
        "proof.ovh.net",
        "/files/1Mb.dat",
        1_048_576,
    )
    .await;

    let hint = if p_cf.ok && p_cdn.ok {
        if p_cf.throughput_mbps > p_cdn.throughput_mbps * 2.2 {
            "تنبيه: مسار Cloudflare أسرع بأكثر من الضعف مقارنة بالمسار العام — قد يوجد تقييد انتقائي على بعض المنافذ/النطاقات؛ جرّب تفعيل Anti-DPI."
                .to_string()
        } else {
            "تم تنشيط الراديو بنجاح والسرعات متوازنة بين المسارات.".to_string()
        }
    } else {
        "تم تنشيط الراديو، لكن أحد خوادم القياس لم يستجب — تحقق من الاتصال أو قواعد الحظر."
            .to_string()
    };

    SpeedTestReport {
        radio_warmup_streams: streams,
        radio_warmup_ms,
        loopback_engine_mbps,
        probes: vec![p_cf, p_cdn],
        throttle_hint_ar: hint,
    }
}
