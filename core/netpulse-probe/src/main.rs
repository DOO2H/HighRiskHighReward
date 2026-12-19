use netpulse_core::darwin;
use netpulse_core::pf;
use netpulse_core::speedtest;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--reset") {
        println!("{}", pf::flush_pf_anchor());
        return;
    }

    let report = darwin::probe_capabilities();
    let json_only = args.iter().any(|a| a == "--json");
    let run_bench = args.iter().any(|a| a == "--bench");

    let bench_mbps = if run_bench {
        Some(speedtest::run_loopback_benchmark(16 * 1024 * 1024).await)
    } else {
        None
    };

    if json_only {
        let mut val = serde_json::to_value(&report).unwrap_or_default();
        if let Some(mbps) = bench_mbps {
            if let Some(obj) = val.as_object_mut() {
                obj.insert("loopback_bench_mbps".to_string(), serde_json::json!(mbps));
            }
        }
        println!("{}", serde_json::to_string_pretty(&val).unwrap_or_default());
        return;
    }

    println!("=== NetPulse Darwin/XNU Capability Probe ===");
    println!("Device / OS       : {} / {} ({})", report.hw_machine, report.os_version, report.target_os);
    println!("Detected Uplink   : {} (pdp_ip0={}, bridge100={})", report.detected_uplink, report.has_pdp_ip0, report.has_bridge100);
    println!("utun control      : {} (name={}, errno={})", report.utun_ok, report.utun_name, report.utun_errno);
    println!("/dev/pf access    : {} (errno={})", report.pf_dev_ok, report.pf_dev_errno);
    println!("RAW IP_HDRINCL    : {} (errno={})", report.raw_hdrincl_ok, report.raw_hdrincl_errno);
    println!("IP_BOUND_IF       : v4={} v6={} (errno={})", report.bound_if_v4_ok, report.bound_if_v6_ok, report.bound_if_errno);
    println!("pcblist_n / proc  : pcblist={} ({}B), libproc={} ({} pids)", report.pcblist_ok, report.pcblist_bytes, report.libproc_ok, report.libproc_pid_count);
    println!("Frameworks        : IOKit={} (IOPM={}), CoreTelephony={} (sym={})", report.iokit_ok, report.iopm_sym_ok, report.core_telephony_ok, report.ct_sym_ok);
    println!("NAT64 (ipv4only)  : checked={} v4={} v6={} sample={}", report.nat64_checked, report.nat64_v4_found, report.nat64_v6_found, report.nat64_v6_sample);
    println!("sysctl            : ip.ttl={:?}, ip6.hlim={:?}, forwarding={:?}, tfo={:?}", report.sysctl_ip_ttl, report.sysctl_ip6_hlim, report.sysctl_ip_forwarding, report.sysctl_tcp_tfo);
    if let Some(mbps) = bench_mbps {
        println!("Loopback Bench    : {:.1} Mbps", mbps);
    }
}
