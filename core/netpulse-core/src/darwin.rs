use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

#[cfg(any(target_os = "ios", target_os = "macos"))]
use std::ffi::{CStr, CString};
#[cfg(any(target_os = "ios", target_os = "macos"))]
use std::os::raw::c_char;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetInterface {
    pub name: String,
    pub flags_hex: String,
    pub family: String,
    pub addr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TcpMetrics {
    pub ok: bool,
    pub srtt_ms: u32,
    pub cwnd: u32,
    pub retrans_bytes: u64,
    pub raw_len: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityReport {
    pub hw_machine: String,
    pub os_version: String,
    pub target_os: String,
    pub interfaces: Vec<NetInterface>,
    pub has_pdp_ip0: bool,
    pub has_bridge100: bool,
    pub detected_uplink: String,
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
    pub pcblist_bytes: u64,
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
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
mod ffi {
    use super::*;

    extern "C" {
        fn np_probe_utun(ifname_out: *mut c_char, ifname_cap: usize, err_out: *mut i32) -> i32;
        fn np_probe_pf_dev(err_out: *mut i32) -> i32;
        fn np_probe_raw_hdrincl(err_out: *mut i32) -> i32;
        fn np_probe_bound_if(
            ifname: *const c_char,
            v4_ok: *mut i32,
            v6_ok: *mut i32,
            err_out: *mut i32,
        ) -> i32;
        fn np_probe_pcblist(bytes_out: *mut u64, err_out: *mut i32) -> i32;
        fn np_probe_libproc(pid_count_out: *mut i32, self_path_ok: *mut i32) -> i32;
        fn np_probe_frameworks(
            iokit_ok: *mut i32,
            iopm_sym_ok: *mut i32,
            ct_ok: *mut i32,
            ct_sym_ok: *mut i32,
        ) -> i32;
        fn np_probe_nat64(
            v6_addr_out: *mut c_char,
            cap: usize,
            v4_found: *mut i32,
            v6_found: *mut i32,
        ) -> i32;
        fn np_set_socket_ttl(fd: i32, is_v6: i32, ttl: i32, err_out: *mut i32) -> i32;
        fn np_bind_socket_if(
            fd: i32,
            is_v6: i32,
            ifname: *const c_char,
            err_out: *mut i32,
        ) -> i32;
        fn np_set_socket_buffers(fd: i32, rcvbuf: i32, sndbuf: i32, err_out: *mut i32) -> i32;
        fn np_set_socket_keepalive(
            fd: i32,
            idle_secs: i32,
            intvl_secs: i32,
            cnt: i32,
            err_out: *mut i32,
        ) -> i32;
        fn np_set_net_service_type(fd: i32, service_class: i32, err_out: *mut i32) -> i32;
        fn np_get_tcp_metrics(
            fd: i32,
            srtt_ms_out: *mut u32,
            cwnd_out: *mut u32,
            retrans_bytes_out: *mut u64,
            raw_len_out: *mut u32,
            err_out: *mut i32,
        ) -> i32;
        fn np_pf_natlook_v4(
            src_ip: *const c_char,
            src_port: u16,
            dst_ip: *const c_char,
            dst_port: u16,
            orig_ip_out: *mut c_char,
            orig_ip_cap: usize,
            orig_port_out: *mut u16,
            err_out: *mut i32,
        ) -> i32;
        fn np_sysctl_str(name: *const c_char, out: *mut c_char, cap: usize) -> i32;
        fn np_sysctl_get_i32(name: *const c_char, val_out: *mut i32, err_out: *mut i32) -> i32;
        fn np_sysctl_set_i32(name: *const c_char, val: i32, err_out: *mut i32) -> i32;
        fn np_list_interfaces(out_buf: *mut c_char, cap: usize) -> i32;
        fn np_keep_awake_set(enable: i32) -> i32;
    }

    fn buf_to_string(buf: &[u8]) -> String {
        let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        String::from_utf8_lossy(&buf[..nul]).to_string()
    }

    pub fn probe_utun() -> (bool, String, i32) {
        let mut buf = [0u8; 64];
        let mut err = 0;
        let ok = unsafe { np_probe_utun(buf.as_mut_ptr() as *mut c_char, buf.len(), &mut err) };
        (ok != 0, buf_to_string(&buf), err)
    }

    pub fn probe_pf_dev() -> (bool, i32) {
        let mut err = 0;
        let ok = unsafe { np_probe_pf_dev(&mut err) };
        (ok != 0, err)
    }

    pub fn probe_raw_hdrincl() -> (bool, i32) {
        let mut err = 0;
        let ok = unsafe { np_probe_raw_hdrincl(&mut err) };
        (ok != 0, err)
    }

    pub fn probe_bound_if(ifname: &str) -> (bool, bool, i32) {
        let Ok(c_if) = CString::new(ifname) else {
            return (false, false, -1);
        };
        let (mut v4, mut v6, mut err) = (0, 0, 0);
        unsafe { np_probe_bound_if(c_if.as_ptr(), &mut v4, &mut v6, &mut err) };
        (v4 != 0, v6 != 0, err)
    }

    pub fn probe_pcblist() -> (bool, u64, i32) {
        let (mut bytes, mut err) = (0u64, 0);
        let ok = unsafe { np_probe_pcblist(&mut bytes, &mut err) };
        (ok != 0, bytes, err)
    }

    pub fn probe_libproc() -> (bool, i32) {
        let (mut count, mut self_ok) = (0, 0);
        let ok = unsafe { np_probe_libproc(&mut count, &mut self_ok) };
        (ok != 0, count)
    }

    pub fn probe_frameworks() -> (bool, bool, bool, bool) {
        let (mut io, mut iopm, mut ct, mut ct_sym) = (0, 0, 0, 0);
        unsafe { np_probe_frameworks(&mut io, &mut iopm, &mut ct, &mut ct_sym) };
        (io != 0, iopm != 0, ct != 0, ct_sym != 0)
    }

    pub fn probe_nat64() -> (bool, bool, bool, String) {
        let mut buf = [0u8; 128];
        let (mut v4, mut v6) = (0, 0);
        let ok = unsafe {
            np_probe_nat64(
                buf.as_mut_ptr() as *mut c_char,
                buf.len(),
                &mut v4,
                &mut v6,
            )
        };
        (ok != 0, v4 != 0, v6 != 0, buf_to_string(&buf))
    }

    pub fn set_socket_ttl(fd: i32, is_v6: bool, ttl: u8) -> bool {
        let mut err = 0;
        unsafe { np_set_socket_ttl(fd, i32::from(is_v6), i32::from(ttl), &mut err) != 0 }
    }

    pub fn bind_socket_if(fd: i32, is_v6: bool, ifname: &str) -> bool {
        let Ok(c_if) = CString::new(ifname) else {
            return false;
        };
        let mut err = 0;
        unsafe { np_bind_socket_if(fd, i32::from(is_v6), c_if.as_ptr(), &mut err) != 0 }
    }

    pub fn set_socket_buffers(fd: i32, rcvbuf: i32, sndbuf: i32) -> bool {
        let mut err = 0;
        unsafe { np_set_socket_buffers(fd, rcvbuf, sndbuf, &mut err) != 0 }
    }

    pub fn set_socket_keepalive(fd: i32, idle: i32, intvl: i32, cnt: i32) -> bool {
        let mut err = 0;
        unsafe { np_set_socket_keepalive(fd, idle, intvl, cnt, &mut err) != 0 }
    }

    pub fn set_net_service_type(fd: i32, service_class: i32) -> bool {
        let mut err = 0;
        unsafe { np_set_net_service_type(fd, service_class, &mut err) != 0 }
    }

    pub fn get_tcp_metrics(fd: i32) -> TcpMetrics {
        let (mut srtt, mut cwnd, mut raw_len, mut err) = (0u32, 0u32, 0u32, 0i32);
        let mut retrans = 0u64;
        let ok = unsafe {
            np_get_tcp_metrics(
                fd,
                &mut srtt,
                &mut cwnd,
                &mut retrans,
                &mut raw_len,
                &mut err,
            ) != 0
        };
        TcpMetrics {
            ok,
            srtt_ms: srtt,
            cwnd,
            retrans_bytes: retrans,
            raw_len,
        }
    }

    pub fn pf_natlook_v4(src: SocketAddr, dst: SocketAddr) -> Option<SocketAddr> {
        let (IpAddr::V4(s), IpAddr::V4(d)) = (src.ip(), dst.ip()) else {
            return None;
        };
        let c_src = CString::new(s.to_string()).ok()?;
        let c_dst = CString::new(d.to_string()).ok()?;
        let mut orig_ip = [0u8; 64];
        let mut orig_port = 0u16;
        let mut err = 0i32;
        let ok = unsafe {
            np_pf_natlook_v4(
                c_src.as_ptr(),
                src.port(),
                c_dst.as_ptr(),
                dst.port(),
                orig_ip.as_mut_ptr() as *mut c_char,
                orig_ip.len(),
                &mut orig_port,
                &mut err,
            )
        };
        if ok == 0 {
            return None;
        }
        let ip_str = buf_to_string(&orig_ip);
        let ip: IpAddr = ip_str.parse().ok()?;
        Some(SocketAddr::new(ip, orig_port))
    }

    pub fn sysctl_str(name: &str) -> String {
        let Ok(c_name) = CString::new(name) else {
            return String::new();
        };
        let mut buf = [0u8; 128];
        let ok =
            unsafe { np_sysctl_str(c_name.as_ptr(), buf.as_mut_ptr() as *mut c_char, buf.len()) };
        if ok != 0 {
            unsafe { CStr::from_ptr(buf.as_ptr() as *const c_char) }
                .to_string_lossy()
                .to_string()
        } else {
            String::new()
        }
    }

    pub fn sysctl_get_i32(name: &str) -> Option<i32> {
        let c_name = CString::new(name).ok()?;
        let (mut val, mut err) = (0, 0);
        let ok = unsafe { np_sysctl_get_i32(c_name.as_ptr(), &mut val, &mut err) };
        if ok != 0 { Some(val) } else { None }
    }

    pub fn sysctl_set_i32(name: &str, val: i32) -> bool {
        let Ok(c_name) = CString::new(name) else {
            return false;
        };
        let mut err = 0;
        unsafe { np_sysctl_set_i32(c_name.as_ptr(), val, &mut err) != 0 }
    }

    pub fn list_interfaces_raw() -> String {
        let mut buf = vec![0u8; 16384];
        let ok = unsafe { np_list_interfaces(buf.as_mut_ptr() as *mut c_char, buf.len()) };
        if ok != 0 {
            buf_to_string(&buf)
        } else {
            String::new()
        }
    }

    pub fn keep_awake_set(enable: bool) -> bool {
        unsafe { np_keep_awake_set(i32::from(enable)) != 0 }
    }
}

#[cfg(not(any(target_os = "ios", target_os = "macos")))]
mod ffi {
    use super::*;

    pub fn probe_utun() -> (bool, String, i32) { (false, String::new(), 0) }
    pub fn probe_pf_dev() -> (bool, i32) { (false, 0) }
    pub fn probe_raw_hdrincl() -> (bool, i32) { (false, 0) }
    pub fn probe_bound_if(_ifname: &str) -> (bool, bool, i32) { (false, false, 0) }
    pub fn probe_pcblist() -> (bool, u64, i32) { (false, 0, 0) }
    pub fn probe_libproc() -> (bool, i32) { (false, 0) }
    pub fn probe_frameworks() -> (bool, bool, bool, bool) { (false, false, false, false) }
    pub fn probe_nat64() -> (bool, bool, bool, String) { (false, true, false, String::new()) }
    pub fn set_socket_ttl(_fd: i32, _is_v6: bool, _ttl: u8) -> bool { true }
    pub fn bind_socket_if(_fd: i32, _is_v6: bool, _ifname: &str) -> bool { true }
    pub fn set_socket_buffers(_fd: i32, _rcvbuf: i32, _sndbuf: i32) -> bool { true }
    pub fn set_socket_keepalive(_fd: i32, _idle: i32, _intvl: i32, _cnt: i32) -> bool { true }
    pub fn set_net_service_type(_fd: i32, _service_class: i32) -> bool { true }
    pub fn get_tcp_metrics(_fd: i32) -> TcpMetrics { TcpMetrics::default() }
    pub fn pf_natlook_v4(_src: SocketAddr, _dst: SocketAddr) -> Option<SocketAddr> { None }
    pub fn sysctl_str(_name: &str) -> String { "linux-ci".to_string() }
    pub fn sysctl_get_i32(_name: &str) -> Option<i32> { Some(64) }
    pub fn sysctl_set_i32(_name: &str, _val: i32) -> bool { true }
    pub fn list_interfaces_raw() -> String { "lo0|8049|v4|127.0.0.1\n".to_string() }
    pub fn keep_awake_set(_enable: bool) -> bool { true }
}

pub fn parse_interfaces(raw: &str) -> Vec<NetInterface> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let mut p = line.split('|');
        if let (Some(name), Some(flags_hex), Some(family), Some(addr)) =
            (p.next(), p.next(), p.next(), p.next())
        {
            out.push(NetInterface {
                name: name.to_string(),
                flags_hex: flags_hex.to_string(),
                family: family.to_string(),
                addr: addr.to_string(),
            });
        }
    }
    out
}

pub fn list_interfaces() -> Vec<NetInterface> {
    parse_interfaces(&ffi::list_interfaces_raw())
}

pub fn detect_uplink_interface(interfaces: &[NetInterface]) -> String {
    if interfaces
        .iter()
        .any(|i| i.name == "pdp_ip0" && i.family == "v4")
    {
        return "pdp_ip0".to_string();
    }
    if interfaces.iter().any(|i| i.name == "pdp_ip0") {
        return "pdp_ip0".to_string();
    }
    if interfaces.iter().any(|i| i.name == "en0") {
        return "en0".to_string();
    }
    "lo0".to_string()
}

pub fn set_socket_ttl(fd: i32, is_v6: bool, ttl: u8) -> bool {
    ffi::set_socket_ttl(fd, is_v6, ttl)
}

pub fn bind_socket_if(fd: i32, is_v6: bool, ifname: &str) -> bool {
    ffi::bind_socket_if(fd, is_v6, ifname)
}

pub fn set_socket_buffers(fd: i32, rcvbuf: i32, sndbuf: i32) -> bool {
    ffi::set_socket_buffers(fd, rcvbuf, sndbuf)
}

pub fn set_socket_keepalive(fd: i32, idle: i32, intvl: i32, cnt: i32) -> bool {
    ffi::set_socket_keepalive(fd, idle, intvl, cnt)
}

pub fn set_net_service_type(fd: i32, service_class: i32) -> bool {
    ffi::set_net_service_type(fd, service_class)
}

pub fn get_tcp_metrics(fd: i32) -> TcpMetrics {
    ffi::get_tcp_metrics(fd)
}

pub fn pf_natlook_v4(src: SocketAddr, dst: SocketAddr) -> Option<SocketAddr> {
    ffi::pf_natlook_v4(src, dst)
}

pub fn sysctl_get_i32(name: &str) -> Option<i32> {
    ffi::sysctl_get_i32(name)
}

pub fn sysctl_set_i32(name: &str, val: i32) -> bool {
    ffi::sysctl_set_i32(name, val)
}

pub fn keep_awake_set(enable: bool) -> bool {
    ffi::keep_awake_set(enable)
}

pub fn probe_capabilities() -> CapabilityReport {
    let interfaces = list_interfaces();
    let has_pdp_ip0 = interfaces.iter().any(|i| i.name == "pdp_ip0");
    let has_bridge100 = interfaces.iter().any(|i| i.name == "bridge100");
    let detected_uplink = detect_uplink_interface(&interfaces);
    let (utun_ok, utun_name, utun_errno) = ffi::probe_utun();
    let (pf_dev_ok, pf_dev_errno) = ffi::probe_pf_dev();
    let (raw_hdrincl_ok, raw_hdrincl_errno) = ffi::probe_raw_hdrincl();
    let (bound_if_v4_ok, bound_if_v6_ok, bound_if_errno) = ffi::probe_bound_if(&detected_uplink);
    let (pcblist_ok, pcblist_bytes, _) = ffi::probe_pcblist();
    let (libproc_ok, libproc_pid_count) = ffi::probe_libproc();
    let (iokit_ok, iopm_sym_ok, core_telephony_ok, ct_sym_ok) = ffi::probe_frameworks();
    let (nat64_checked, nat64_v4_found, nat64_v6_found, nat64_v6_sample) = ffi::probe_nat64();

    CapabilityReport {
        hw_machine: ffi::sysctl_str("hw.machine"),
        os_version: ffi::sysctl_str("kern.osversion"),
        target_os: std::env::consts::OS.to_string(),
        interfaces,
        has_pdp_ip0,
        has_bridge100,
        detected_uplink,
        utun_ok,
        utun_name,
        utun_errno,
        pf_dev_ok,
        pf_dev_errno,
        raw_hdrincl_ok,
        raw_hdrincl_errno,
        bound_if_v4_ok,
        bound_if_v6_ok,
        bound_if_errno,
        pcblist_ok,
        pcblist_bytes,
        libproc_ok,
        libproc_pid_count,
        iokit_ok,
        iopm_sym_ok,
        core_telephony_ok,
        ct_sym_ok,
        nat64_checked,
        nat64_v4_found,
        nat64_v6_found,
        nat64_v6_sample,
        sysctl_ip_ttl: ffi::sysctl_get_i32("net.inet.ip.ttl"),
        sysctl_ip6_hlim: ffi::sysctl_get_i32("net.inet6.ip6.hlim"),
        sysctl_ip_forwarding: ffi::sysctl_get_i32("net.inet.ip.forwarding"),
        sysctl_tcp_tfo: ffi::sysctl_get_i32("net.inet.tcp.tfo"),
    }
}
