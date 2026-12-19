use netpulse_core::config::{NetPulseConfig, DEFAULT_CONFIG_PATH};
use netpulse_core::darwin;
use netpulse_core::pf;
use netpulse_core::speedtest;
use std::path::Path;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn api_call(method: &str, path: &str, body: &str) -> Result<String, String> {
    let mut s = TcpStream::connect("127.0.0.1:8899")
        .await
        .map_err(|e| format!("تعذر الاتصال بـ netpulse-daemon على 127.0.0.1:8899: {e}"))?;
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:8899\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).await.map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&resp).to_string();
    Ok(text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or(text))
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("help");

    match cmd {
        "--reset" | "reset" => {
            let msg = pf::flush_pf_anchor();
            let _ = darwin::keep_awake_set(false);
            let mut def = NetPulseConfig::default();
            def.safe_standby = true;
            let _ = def.save(Path::new(DEFAULT_CONFIG_PATH));
            let _ = api_call("POST", "/api/reset", "{}").await;
            println!("[NetPulse Emergency Reset] {msg}");
        }
        "status" => match api_call("GET", "/api/status", "").await {
            Ok(json) => println!("{json}"),
            Err(e) => eprintln!("{e}"),
        },
        "confirm" => match api_call("POST", "/api/confirm", "{}").await {
            Ok(json) => println!("{json}"),
            Err(e) => eprintln!("{e}"),
        },
        "bypass" => {
            let secs: u64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(60);
            let body = format!("{{\"seconds\":{secs}}}");
            match api_call("POST", "/api/bypass", &body).await {
                Ok(json) => println!("{json}"),
                Err(e) => eprintln!("{e}"),
            }
        }
        "speedtest" => {
            let report = speedtest::run_speed_trigger(4).await;
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_default()
            );
        }
        "probe" => {
            let caps = darwin::probe_capabilities();
            println!("{}", serde_json::to_string_pretty(&caps).unwrap_or_default());
        }
        _ => {
            println!("NetPulse CLI (netpulse-ctl)");
            println!("  netpulse-ctl status      Show daemon JSON status");
            println!("  netpulse-ctl confirm     Confirm Dead-Man's Switch changes");
            println!("  netpulse-ctl bypass 60   Temporarily bypass rules for N seconds");
            println!("  netpulse-ctl speedtest   Run Trigger Speed Test & radio warm-up");
            println!("  netpulse-ctl probe       Run Darwin XNU capability probe");
            println!("  netpulse-ctl --reset     Emergency PF rollback & Safe-Standby");
        }
    }
}
