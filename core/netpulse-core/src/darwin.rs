use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceAddr {
    pub name: String,
    pub family: String,
    pub address: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TcpMetrics {
    pub ok: bool,
    pub srtt_ms: u32,
    pub rttvar_ms: u32,
    pub tx_retransmit: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityReport {
    pub target_os: String,
    pub hw_machine: String,
    pub os_version: String,
    pub detected_uplink: String,
    pub has_pdp_ip0: bool,
    pub has_bridge100: bool,
    pub utun_ok: bool,
    pub utun_name: String,
    pub utun_errno: i32,
    pub pf_dev_ok: bool,
    pub pf_dev_errno: i32,
    pub raw_hdrincl_ok: bool,
    pub raw_hdrincl_errno: i32,
    pub bound_if_v4_ok: bool,
    pub bound_if_v6_ok: bool,
    pub bound_if_errno: i32,
    pub pcblist_ok: bool,
    pub pcblist_bytes: u32,
    pub libproc_ok: bool,
    pub libproc_pid_count: i32,
    pub iokit_ok: bool,
    pub iopm_sym_ok: bool,
    pub core_telephony_ok: bool,
    pub ct_sym_ok: bool,
    pub nat64_checked: bool,
    pub nat64_v4_found: bool,
    pub nat64_v6_found: bool,
    pub nat64_v6_sample: String,
    pub sysctl_ip_ttl: Option<i32>,
    pub sysctl_ip6_hlim: Option<i32>,
    pub sysctl_ip_forwarding: Option<i32>,
    pub sysctl_tcp_tfo: Option<i32>,
    pub interfaces: Vec<InterfaceAddr>,
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
mod ffi {
    use super::*;
    use std::ffi::{CStr, CString};
    use std::net::Ipv4Addr;
    use std::os::raw::c_char;

    #[repr(C)]
    #[derive(Default)]
    struct NpUtunProbe {
        ok: i32,
        err: i32,
        ifname: [c_char; 32],
    }

    #[repr(C)]
    #[derive(Default)]
    struct NpBytesProbe {
        ok: i32,
        err: i32,
        bytes: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct NpBoundIfProbe {
        v4_ok: i32,
        v6_ok: i32,
        err: i32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct NpFrameworksProbe {
        iokit_ok: i32,
        iopm_sym_ok: i32,
        ct_ok: i32,
        ct_sym_ok: i32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct NpTcpMetrics {
        ok: i32,
        srtt_ms: u32,
        rttvar_ms: u32,
        tx_retransmit: u32,
    }

    extern "C" {
        fn np_probe_utun(out: *mut NpUtunProbe) -> i32;
        fn np_probe_pf_dev(err_out: *mut i32) -> i32;
        fn np_probe_raw_hdrincl(err_out: *mut i32) -> i32;
        fn np_probe_bound_if(
            ifname: *const c_char,
            out: *mut NpBoundIfProbe,
        ) -> i32;
        fn np_probe_pcblist_n(out: *mut NpBytesProbe) -> i32;
        fn np_probe_libproc(pid_count_out: *mut i32, err_out: *mut i32) -> i32;
        fn np_probe_frameworks(out: *mut NpFrameworksProbe);
        fn np_sysctl_get_i32(name: *const c_char, val_out: *mut i32) -> i32;
        fn np_sysctl_set_i32(
            name: *const c_char,
            val: i32,
            err_out: *mut i32,
        ) -> i32;
        fn np_sysctl_get_str(
            name: *const c_char,
            buf: *mut c_char,
            buf_len: usize,
        ) -> i32;
        fn np_list_interfaces(buf: *mut c_char, buf_len: usize) -> i32;
        fn np_bind_socket_if(
            fd: i32,
            is_v6: i32,
            ifname: *const c_char,
            err_out: *mut i32,
        ) -> i32;
        fn np_set_socket_ttl(
            fd: i32,
            is_v6: i32,
            ttl: i32,
            err_out: *mut i32,
        ) -> i32;
        fn np_set_net_service_type(
            fd: i32,
            svc_type: i32,
            err_out: *mut i32,
        ) -> i32;
        fn np_set_ack_priority(
            fd: i32,
            is_v6: i32,
            enable: i32,
            err_out: *mut i32,
        ) -> i32;
        fn np_set_socket_buffers(
            fd: i32,
            rcvbuf: i32,
            sndbuf: i32,
            err_out: *mut i32,
        ) -> i32;
        fn np_set_socket_keepalive(
            fd: i32,
            idle: i32,
            interval: i32,
            count: i32,
        ) -> i32;
        fn np_get_tcp_metrics(fd: i32, out: *mut NpTcpMetrics) -> i32;
        fn np_keep_awake_set(enable: i32) -> i32;
        fn np_pf_natlook_v4(
            src_ip_be: u32,
            src_port_be: u16,
            dst_ip_be: u32,
            dst_port_be: u16,
            orig_ip_be_out: *mut u32,
            orig_port_be_out: *mut u16,
        ) -> i32;
    }

    pub fn sysctl_get_i32(name: &str) -> Option<i32> {
        let c = CString::new(name).ok()?;
        let mut val = 0i32;
        if unsafe { np_sysctl_get_i32(c.as_ptr(), &mut val) } == 1 {
            Some(val)
        } else {
            None
        }
    }

    pub fn sysctl_set_i32(name: &str, val: i32) -> Result<(), i32> {
        let c = CString::new(name).map_err(|_| 22)?;
        let mut err = 0i32;
        if unsafe { np_sysctl_set_i32(c.as_ptr(), val, &mut err) } == 1 {
            Ok(())
        } else {
            Err(err)
        }
    }

    pub fn sysctl_get_str(name: &str) -> String {
        let Ok(c) = CString::new(name) else {
            return String::new();
        };
        let mut buf = [0u8; 128];
        let ok = unsafe {
            np_sysctl_get_str(
                c.as_ptr(),
                buf.as_mut_ptr() as *mut c_char,
                buf.len(),
            )
        };
        if ok == 1 {
            unsafe { CStr::from_ptr(buf.as_ptr() as *const c_char) }
                .to_string_lossy()
                .to_string()
        } else {
            String::new()
        }
    }

    pub fn list_interfaces() -> Vec<InterfaceAddr> {
        let mut buf = vec![0u8; 16384];
        let ok = unsafe {
            np_list_interfaces(buf.as_mut_ptr() as *mut c_char, buf.len())
        };
        if ok != 1 {
            return Vec::new();
        }
        let s = unsafe { CStr::from_ptr(buf.as_ptr() as *const c_char) }
            .to_string_lossy()
            .to_string();
        s.lines()
            .filter_map(|line| {
                let mut parts = line.split('|');
                Some(InterfaceAddr {
                    name: parts.next()?.to_string(),
                    family: parts.next()?.to_string(),
                    address: parts.next()?.to_string(),
                })
            })
            .collect()
    }

    pub fn probe_native() -> CapabilityReport {
        let interfaces = list_interfaces();
        let has_pdp_ip0 = interfaces.iter().any(|i| i.name == "pdp_ip0");
        let has_bridge100 = interfaces.iter().any(|i| i.name == "bridge100");
        let detected_uplink = if has_pdp_ip0 {
            "pdp_ip0".to_string()
        } else if interfaces.iter().any(|i| i.name == "en0") {
            "en0".to_string()
        } else {
            interfaces
                .first()
                .map(|i| i.name.clone())
                .unwrap_or_else(|| "lo0".to_string())
        };

        let mut utun = NpUtunProbe::default();
        unsafe { np_probe_utun(&mut utun) };
        let utun_name = unsafe { CStr::from_ptr(utun.ifname.as_ptr()) }
            .to_string_lossy()
            .to_string();

        let mut pf_err = 0i32;
        let pf_ok = unsafe { np_probe_pf_dev(&mut pf_err) } == 1;

        let mut raw_err = 0i32;
        let raw_ok = unsafe { np_probe_raw_hdrincl(&mut raw_err) } == 1;

        let mut bound = NpBoundIfProbe::default();
        if let Ok(c_if) = CString::new(detected_uplink.as_str()) {
            unsafe { np_probe_bound_if(c_if.as_ptr(), &mut bound) };
        }

        let mut pcb = NpBytesProbe::default();
        unsafe { np_probe_pcblist_n(&mut pcb) };

        let mut pid_cnt = 0i32;
        let mut lp_err = 0i32;
        let lp_ok = unsafe { np_probe_libproc(&mut pid_cnt, &mut lp_err) } == 1;

        let mut fw = NpFrameworksProbe::default();
        unsafe { np_probe_frameworks(&mut fw) };

        let (nat64_checked, nat64_v4, nat64_v6, nat64_sample) = detect_nat64();

        CapabilityReport {
            target_os: std::env::consts::OS.to_string(),
            hw_machine: sysctl_get_str("hw.machine"),
            os_version: sysctl_get_str("kern.osproductversion"),
            detected_uplink,
            has_pdp_ip0,
            has_bridge100,
            utun_ok: utun.ok == 1,
            utun_name,
            utun_errno: utun.err,
            pf_dev_ok: pf_ok,
            pf_dev_errno: pf_err,
            raw_hdrincl_ok: raw_ok,
            raw_hdrincl_errno: raw_err,
            bound_if_v4_ok: bound.v4_ok == 1,
            bound_if_v6_ok: bound.v6_ok == 1,
            bound_if_errno: bound.err,
            pcblist_ok: pcb.ok == 1,
            pcblist_bytes: pcb.bytes,
            libproc_ok: lp_ok,
            libproc_pid_count: pid_cnt,
            iokit_ok: fw.iokit_ok == 1,
            iopm_sym_ok: fw.iopm_sym_ok == 1,
            core_telephony_ok: fw.ct_ok == 1,
            ct_sym_ok: fw.ct_sym_ok == 1,
            nat64_checked,
            nat64_v4_found: nat64_v4,
            nat64_v6_found: nat64_v6,
            nat64_v6_sample: nat64_sample,
            sysctl_ip_ttl: sysctl_get_i32("net.inet.ip.ttl"),
            sysctl_ip6_hlim: sysctl_get_i32("net.inet6.ip6.hlim"),
            sysctl_ip_forwarding: sysctl_get_i32("net.inet.ip.forwarding"),
            sysctl_tcp_tfo: sysctl_get_i32("net.inet.tcp.fastopen"),
            interfaces,
        }
    }

    pub fn bind_socket_if(
        fd: i32,
        is_v6: bool,
        ifname: &str,
    ) -> Result<(), i32> {
        let c = CString::new(ifname).map_err(|_| 22)?;
        let mut err = 0i32;
        let ok = unsafe {
            np_bind_socket_if(
                fd,
                if is_v6 { 1 } else { 0 },
                c.as_ptr(),
                &mut err,
            )
        };
        if ok == 1 { Ok(()) } else { Err(err) }
    }

    pub fn set_socket_ttl(fd: i32, is_v6: bool, ttl: u8) -> Result<(), i32> {
        let mut err = 0i32;
        let ok = unsafe {
            np_set_socket_ttl(
                fd,
                if is_v6 { 1 } else { 0 },
                ttl as i32,
                &mut err,
            )
        };
        if ok == 1 { Ok(()) } else { Err(err) }
    }

    pub fn set_net_service_type(fd: i32, svc_type: i32) -> Result<(), i32> {
        let mut err = 0i32;
        if unsafe { np_set_net_service_type(fd, svc_type, &mut err) } == 1 {
            Ok(())
        } else {
            Err(err)
        }
    }

    pub fn set_ack_priority(
        fd: i32,
        is_v6: bool,
        enable: bool,
    ) -> Result<(), i32> {
        let mut err = 0i32;
        let ok = unsafe {
            np_set_ack_priority(
                fd,
                if is_v6 { 1 } else { 0 },
                if enable { 1 } else { 0 },
                &mut err,
            )
        };
        if ok == 1 { Ok(()) } else { Err(err) }
    }

    pub fn set_socket_buffers(
        fd: i32,
        rcvbuf: i32,
        sndbuf: i32,
    ) -> Result<(), i32> {
        let mut err = 0i32;
        let ok = unsafe {
            np_set_socket_buffers(fd, rcvbuf, sndbuf, &mut err)
        };
        if ok == 1 { Ok(()) } else { Err(err) }
    }

    pub fn set_socket_keepalive(
        fd: i32,
        idle: i32,
        interval: i32,
        count: i32,
    ) {
        unsafe {
            np_set_socket_keepalive(fd, idle, interval, count);
        }
    }

    pub fn get_tcp_metrics(fd: i32) -> TcpMetrics {
        let mut m = NpTcpMetrics::default();
        if unsafe { np_get_tcp_metrics(fd, &mut m) } == 1 {
            TcpMetrics {
                ok: true,
                srtt_ms: m.srtt_ms,
                rttvar_ms: m.rttvar_ms,
                tx_retransmit: m.tx_retransmit,
            }
        } else {
            TcpMetrics::default()
        }
    }

    pub fn keep_awake_set(enable: bool) -> bool {
        unsafe { np_keep_awake_set(if enable { 1 } else { 0 }) == 1 }
    }

    pub fn pf_natlook_v4(
        src: SocketAddr,
        dst: SocketAddr,
    ) -> Option<SocketAddr> {
        let (IpAddr::V4(s4), IpAddr::V4(d4)) = (src.ip(), dst.ip()) else {
            return None;
        };
        let mut orig_ip_be = 0u32;
        let mut orig_port_be = 0u16;
        let ok = unsafe {
            np_pf_natlook_v4(
                u32::from_ne_bytes(s4.octets()),
                src.port().to_be(),
                u32::from_ne_bytes(d4.octets()),
                dst.port().to_be(),
                &mut orig_ip_be,
                &mut orig_port_be,
            )
        };
        if ok == 1 {
            let ip = Ipv4Addr::from(orig_ip_be.to_ne_bytes());
            let port = u16::from_be(orig_port_be);
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        } else {
            None
        }
    }
}

#[cfg(not(any(target_os = "ios", target_os = "macos")))]
mod ffi {
    use super::*;

    pub fn sysctl_get_i32(_name: &str) -> Option<i32> {
        None
    }
    pub fn sysctl_set_i32(_name: &str, _val: i32) -> Result<(), i32> {
        Ok(())
    }
    pub fn list_interfaces() -> Vec<InterfaceAddr> {
        vec![InterfaceAddr {
            name: "lo0".to_string(),
            family: "v4".to_string(),
            address: "127.0.0.1".to_string(),
        }]
    }
    pub fn probe_native() -> CapabilityReport {
        let (nat64_checked, nat64_v4, nat64_v6, nat64_sample) = detect_nat64();
        CapabilityReport {
            target_os: std::env::consts::OS.to_string(),
            hw_machine: std::env::consts::ARCH.to_string(),
            os_version: "non-darwin-host".to_string(),
            detected_uplink: "lo0".to_string(),
            has_pdp_ip0: false,
            has_bridge100: false,
            utun_ok: false,
            utun_name: String::new(),
            utun_errno: 0,
            pf_dev_ok: false,
            pf_dev_errno: 0,
            raw_hdrincl_ok: false,
            raw_hdrincl_errno: 0,
            bound_if_v4_ok: false,
            bound_if_v6_ok: false,
            bound_if_errno: 0,
            pcblist_ok: false,
            pcblist_bytes: 0,
            libproc_ok: false,
            libproc_pid_count: 0,
            iokit_ok: false,
            iopm_sym_ok: false,
            core_telephony_ok: false,
            ct_sym_ok: false,
            nat64_checked,
            nat64_v4_found: nat64_v4,
            nat64_v6_found: nat64_v6,
            nat64_v6_sample: nat64_sample,
            sysctl_ip_ttl: Some(64),
            sysctl_ip6_hlim: Some(64),
            sysctl_ip_forwarding: Some(0),
            sysctl_tcp_tfo: None,
            interfaces: list_interfaces(),
        }
    }
    pub fn bind_socket_if(
        _fd: i32,
        _is_v6: bool,
        _ifname: &str,
    ) -> Result<(), i32> {
        Ok(())
    }
    pub fn set_socket_ttl(
        _fd: i32,
        _is_v6: bool,
        _ttl: u8,
    ) -> Result<(), i32> {
        Ok(())
    }
    pub fn set_net_service_type(
        _fd: i32,
        _svc_type: i32,
    ) -> Result<(), i32> {
        Ok(())
    }
    pub fn set_ack_priority(
        _fd: i32,
        _is_v6: bool,
        _enable: bool,
    ) -> Result<(), i32> {
        Ok(())
    }
    pub fn set_socket_buffers(
        _fd: i32,
        _rcvbuf: i32,
        _sndbuf: i32,
    ) -> Result<(), i32> {
        Ok(())
    }
    pub fn set_socket_keepalive(
        _fd: i32,
        _idle: i32,
        _interval: i32,
        _count: i32,
    ) {
    }
    pub fn get_tcp_metrics(_fd: i32) -> TcpMetrics {
        TcpMetrics::default()
    }
    pub fn keep_awake_set(_enable: bool) -> bool {
        true
    }
    pub fn pf_natlook_v4(
        _src: SocketAddr,
        _dst: SocketAddr,
    ) -> Option<SocketAddr> {
        None
    }
}

pub fn detect_nat64() -> (bool, bool, bool, String) {
    match ("ipv4only.arpa", 80u16).to_socket_addrs() {
        Ok(iter) => {
            let mut v4 = false;
            let mut v6 = false;
            let mut sample = String::new();
            for addr in iter {
                match addr.ip() {
                    IpAddr::V4(_) => v4 = true,
                    IpAddr::V6(ip6) => {
                        v6 = true;
                        if sample.is_empty() {
                            sample = ip6.to_string();
                        }
                    }
                }
            }
            (true, v4, v6, sample)
        }
        Err(_) => (false, false, false, String::new()),
    }
}

pub fn probe_capabilities() -> CapabilityReport {
    ffi::probe_native()
}

pub fn sysctl_get_i32(name: &str) -> Option<i32> {
    ffi::sysctl_get_i32(name)
}

pub fn sysctl_set_i32(name: &str, val: i32) -> Result<(), i32> {
    ffi::sysctl_set_i32(name, val)
}

pub fn list_interfaces() -> Vec<InterfaceAddr> {
    ffi::list_interfaces()
}

pub fn bind_socket_if(fd: i32, is_v6: bool, ifname: &str) -> Result<(), i32> {
    ffi::bind_socket_if(fd, is_v6, ifname)
}

pub fn set_socket_ttl(fd: i32, is_v6: bool, ttl: u8) -> Result<(), i32> {
    ffi::set_socket_ttl(fd, is_v6, ttl)
}

pub fn set_net_service_type(fd: i32, svc_type: i32) -> Result<(), i32> {
    ffi::set_net_service_type(fd, svc_type)
}

pub fn set_ack_priority(fd: i32, is_v6: bool, enable: bool) -> Result<(), i32> {
    ffi::set_ack_priority(fd, is_v6, enable)
}

pub fn set_socket_buffers(
    fd: i32,
    rcvbuf: i32,
    sndbuf: i32,
) -> Result<(), i32> {
    ffi::set_socket_buffers(fd, rcvbuf, sndbuf)
}

pub fn set_socket_keepalive(fd: i32, idle: i32, interval: i32, count: i32) {
    ffi::set_socket_keepalive(fd, idle, interval, count);
}

pub fn get_tcp_metrics(fd: i32) -> TcpMetrics {
    ffi::get_tcp_metrics(fd)
}

pub fn keep_awake_set(enable: bool) -> bool {
    ffi::keep_awake_set(enable)
}

pub fn pf_natlook_v4(src: SocketAddr, dst: SocketAddr) -> Option<SocketAddr> {
    ffi::pf_natlook_v4(src, dst)
}
