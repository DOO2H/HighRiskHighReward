use serde::{Deserialize, Serialize};
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Duration;

fn finite_or_zero(v: f64) -> f64 {
    if v.is_finite() && v >= 0.0 {
        v
    } else {
        0.0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointProbe {
    pub label: String,
    pub host: String,
    pub ok: bool,
    pub connect_ms: f64,
    pub throughput_mbps: f64,
    pub bytes_received: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpeedTriggerReport {
    pub radio_warmup_streams: usize,
    pub radio_warmup_ms: f64,
    pub loopback_engine_mbps: f64,
    pub probes: Vec<EndpointProbe>,
    pub throttle_hint_ar: String,
}

pub async fn run_loopback_benchmark(total_bytes: usize) -> f64 {
    let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
        return 0.0;
    };
    let Ok(addr) = listener.local_addr() else {
        return 0.0;
    };

    let server = tokio::spawn(async move {
        if let Ok(Ok((mut sock, _))) =
            tokio::time::timeout(Duration::from_secs(3), listener.accept()).await
        {
            let _ = sock.set_nodelay(true);
            let mut buf = vec![0u8; 64 * 1024];
            let mut got = 0usize;
            while got < total_bytes {
                match tokio::time::timeout(Duration::from_secs(3), sock.read(&mut buf)).await {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                    Ok(Ok(n)) => got += n,
                }
            }
        }
    });

    let start = Instant::now();
    if let Ok(Ok(mut client)) =
        tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr)).await
    {
        let _ = client.set_nodelay(true);
        let chunk = vec![0x5Au8; 64 * 1024];
        let mut sent = 0usize;
        while sent < total_bytes {
            let n = (total_bytes - sent).min(chunk.len());
            if client.write_all(&chunk[..n]).await.is_err() {
                break;
            }
            sent += n;
        }
        drop(client);
    }
    let _ = server.await;
    let secs = start.elapsed().as_secs_f64().max(1e-6);
    finite_or_zero((total_bytes as f64 * 8.0) / (secs * 1_000_000.0))
}

async fn probe_http_endpoint(label: &str, host: &str, path: &str, max_bytes: usize) -> EndpointProbe {
    let addr = format!("{host}:80");
    let start = Instant::now();
    let conn = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(&addr)).await;
    let mut stream = match conn {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return EndpointProbe {
                label: label.to_string(),
                host: host.to_string(),
                ok: false,
                connect_ms: finite_or_zero(start.elapsed().as_secs_f64() * 1000.0),
                throughput_mbps: 0.0,
                bytes_received: 0,
                error: Some(e.to_string()),
            };
        }
        Err(_) => {
            return EndpointProbe {
                label: label.to_string(),
                host: host.to_string(),
                ok: false,
                connect_ms: finite_or_zero(start.elapsed().as_secs_f64() * 1000.0),
                throughput_mbps: 0.0,
                bytes_received: 0,
                error: Some("timeout".to_string()),
            };
        }
    };

    let connect_ms = finite_or_zero(start.elapsed().as_secs_f64() * 1000.0);
    let _ = stream.set_nodelay(true);
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: NetPulse/1.1\r\nConnection: close\r\n\r\n"
    );
    if let Err(e) = tokio::time::timeout(Duration::from_secs(2), stream.write_all(req.as_bytes())).await {
        return EndpointProbe {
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
    let mut total = 0usize;
    let deadline = Instant::now() + Duration::from_secs(3);
    while total < max_bytes && Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => total += n,
            _ => break,
        }
    }

    let dl_secs = dl_start.elapsed().as_secs_f64().max(1e-4);
    let mbps = finite_or_zero((total as f64 * 8.0) / (dl_secs * 1_000_000.0));
    EndpointProbe {
        label: label.to_string(),
        host: host.to_string(),
        ok: total > 0,
        connect_ms,
        throughput_mbps: mbps,
        bytes_received: total,
        error: None,
    }
}

pub async fn run_speed_trigger(streams: usize) -> SpeedTriggerReport {
    let n_streams = streams.clamp(2, 8);
    let warm_start = Instant::now();
    let mut handles = Vec::with_capacity(n_streams);
    for _ in 0..n_streams {
        handles.push(tokio::spawn(async {
            let _ = probe_http_endpoint(
                "Warmup",
                "speed.cloudflare.com",
                "/__down?bytes=262144",
                262_144,
            )
            .await;
        }));
    }
    for h in handles {
        let _ = h.await;
    }
    let radio_warmup_ms = finite_or_zero(warm_start.elapsed().as_secs_f64() * 1000.0);

    let loopback_mbps = run_loopback_benchmark(8 * 1024 * 1024).await;

    let (p_speed, p_cdn) = tokio::join!(
        probe_http_endpoint(
            "Speed Server (Cloudflare)",
            "speed.cloudflare.com",
            "/__down?bytes=2097152",
            2 * 1024 * 1024,
        ),
        probe_http_endpoint(
            "General Web / CDN (Apple)",
            "captive.apple.com",
            "/hotspot-detect.html",
            65_536,
        )
    );

    let hint = if !p_speed.ok {
        "تعذر الوصول لخادم الاختبار الخارجي؛ تأكد من اتصال الإنترنت.".to_string()
    } else if p_speed.throughput_mbps > 50.0 {
        "الراديو نشط بأقصى حالة (CA/5G) ولا يظهر اختناق واضح على خادم الاختبار.".to_string()
    } else if p_speed.throughput_mbps < 5.0 && loopback_mbps > 500.0 {
        "محرك NetPulse سريع جداً محلياً، لكن الاتصال الفردي الخارجي بطيء (قد يوجد تقييد مزود أو ضعف إشارة).".to_string()
    } else {
        "تم تنشيط الراديو وإتمام مقارنة الاستجابة بنجاح.".to_string()
    };

    SpeedTriggerReport {
        radio_warmup_streams: n_streams,
        radio_warmup_ms,
        loopback_engine_mbps: loopback_mbps,
        probes: vec![p_speed, p_cdn],
        throttle_hint_ar: hint,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn loopback_benchmark_measures_positive_speed() {
        let mbps = run_loopback_benchmark(1024 * 1024).await;
        assert!(mbps > 1.0);
    }
}
