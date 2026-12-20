#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <dlfcn.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/sysctl.h>
#include <sys/kern_control.h>
#include <sys/sys_domain.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>

#ifndef UTUN_CONTROL_NAME
#define UTUN_CONTROL_NAME "com.apple.net.utun_control"
#endif

#ifndef UTUN_OPT_IFNAME
#define UTUN_OPT_IFNAME 2
#endif

#ifndef IP_BOUND_IF
#define IP_BOUND_IF 25
#endif

#ifndef IPV6_BOUND_IF
#define IPV6_BOUND_IF 125
#endif

#ifndef SO_NET_SERVICE_TYPE
#define SO_NET_SERVICE_TYPE 0x1116
#endif

#ifndef IP_TOS
#define IP_TOS 3
#endif

#ifndef IPTOS_LOWDELAY
#define IPTOS_LOWDELAY 0x10
#endif

#ifndef IPV6_TCLASS
#define IPV6_TCLASS 36
#endif

#ifndef TCP_CONNECTION_INFO
#define TCP_CONNECTION_INFO 0x106
#endif

#ifndef TCP_KEEPALIVE
#define TCP_KEEPALIVE 0x10
#endif

#ifndef TCP_KEEPINTVL
#define TCP_KEEPINTVL 0x101
#endif

#ifndef TCP_KEEPCNT
#define TCP_KEEPCNT 0x102
#endif

typedef struct {
    int32_t ok;
    int32_t err;
    char ifname[32];
} np_utun_probe_t;

typedef struct {
    int32_t ok;
    int32_t err;
    uint32_t bytes;
} np_bytes_probe_t;

typedef struct {
    int32_t v4_ok;
    int32_t v6_ok;
    int32_t err;
} np_bound_if_probe_t;

typedef struct {
    int32_t iokit_ok;
    int32_t iopm_sym_ok;
    int32_t ct_ok;
    int32_t ct_sym_ok;
} np_frameworks_probe_t;

typedef struct {
    int32_t ok;
    uint32_t srtt_ms;
    uint32_t rttvar_ms;
    uint32_t tx_retransmit;
} np_tcp_metrics_t;

int32_t np_probe_utun(np_utun_probe_t *out) {
    memset(out, 0, sizeof(*out));
    int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (fd < 0) {
        out->err = errno;
        return 0;
    }

    struct ctl_info info;
    memset(&info, 0, sizeof(info));
    strncpy(info.ctl_name, UTUN_CONTROL_NAME, sizeof(info.ctl_name) - 1);
    if (ioctl(fd, CTLIOCGINFO, &info) < 0) {
        out->err = errno;
        close(fd);
        return 0;
    }

    struct sockaddr_ctl sc;
    memset(&sc, 0, sizeof(sc));
    sc.sc_len = sizeof(sc);
    sc.sc_family = AF_SYSTEM;
    sc.ss_sysaddr = AF_SYS_CONTROL;
    sc.sc_id = info.ctl_id;
    sc.sc_unit = 0;

    if (connect(fd, (struct sockaddr *)&sc, sizeof(sc)) < 0) {
        out->err = errno;
        close(fd);
        return 0;
    }

    socklen_t len = sizeof(out->ifname);
    if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, out->ifname, &len) < 0) {
        strncpy(out->ifname, "utun?", sizeof(out->ifname) - 1);
    }

    close(fd);
    out->ok = 1;
    return 1;
}

int32_t np_probe_pf_dev(int32_t *err_out) {
    int fd = open("/dev/pf", O_RDWR);
    if (fd < 0) {
        fd = open("/dev/pf", O_RDONLY);
    }
    if (fd < 0) {
        *err_out = errno;
        return 0;
    }
    close(fd);
    *err_out = 0;
    return 1;
}

int32_t np_probe_raw_hdrincl(int32_t *err_out) {
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (fd < 0) {
        *err_out = errno;
        return 0;
    }
    int one = 1;
    if (setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) < 0) {
        *err_out = errno;
        close(fd);
        return 0;
    }
    close(fd);
    *err_out = 0;
    return 1;
}

int32_t np_probe_bound_if(const char *ifname, np_bound_if_probe_t *out) {
    memset(out, 0, sizeof(*out));
    unsigned int idx = if_nametoindex(ifname);
    if (idx == 0) {
        out->err = ENXIO;
        return 0;
    }

    int fd4 = socket(AF_INET, SOCK_STREAM, 0);
    if (fd4 >= 0) {
        if (setsockopt(fd4, IPPROTO_IP, IP_BOUND_IF, &idx, sizeof(idx)) == 0) {
            out->v4_ok = 1;
        } else {
            out->err = errno;
        }
        close(fd4);
    }

    int fd6 = socket(AF_INET6, SOCK_STREAM, 0);
    if (fd6 >= 0) {
        if (setsockopt(fd6, IPPROTO_IPV6, IPV6_BOUND_IF, &idx, sizeof(idx)) == 0) {
            out->v6_ok = 1;
        } else if (out->err == 0) {
            out->err = errno;
        }
        close(fd6);
    }
    return (out->v4_ok || out->v6_ok) ? 1 : 0;
}

int32_t np_probe_pcblist_n(np_bytes_probe_t *out) {
    memset(out, 0, sizeof(*out));
    size_t len = 0;
    if (sysctlbyname("net.inet.tcp.pcblist_n", NULL, &len, NULL, 0) < 0) {
        out->err = errno;
        return 0;
    }
    out->ok = 1;
    out->bytes = (uint32_t)len;
    return 1;
}

int32_t np_probe_libproc(int32_t *pid_count_out, int32_t *err_out) {
    *pid_count_out = 0;
    *err_out = 0;
    void *h = dlopen("/usr/lib/libSystem.B.dylib", RTLD_LAZY);
    if (!h) {
        *err_out = ENOENT;
        return 0;
    }
    typedef int (*proc_listpids_fn)(uint32_t, uint32_t, void *, int);
    proc_listpids_fn fn = (proc_listpids_fn)dlsym(h, "proc_listpids");
    if (!fn) {
        dlclose(h);
        *err_out = ENOSYS;
        return 0;
    }
    int bytes = fn(1 /* PROC_ALL_PIDS */, 0, NULL, 0);
    dlclose(h);
    if (bytes <= 0) {
        *err_out = errno;
        return 0;
    }
    *pid_count_out = bytes / (int)sizeof(pid_t);
    return 1;
}

void np_probe_frameworks(np_frameworks_probe_t *out) {
    memset(out, 0, sizeof(*out));
    void *iokit = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY);
    if (iokit) {
        out->iokit_ok = 1;
        if (dlsym(iokit, "IOPMAssertionCreateWithName") != NULL) {
            out->iopm_sym_ok = 1;
        }
        dlclose(iokit);
    }
    void *ct = dlopen("/System/Library/Frameworks/CoreTelephony.framework/CoreTelephony", RTLD_LAZY);
    if (ct) {
        out->ct_ok = 1;
        if (dlsym(ct, "_CTServerConnectionCreate") != NULL ||
            dlsym(ct, "CTTelephonyNetworkInfo") != NULL) {
            out->ct_sym_ok = 1;
        }
        dlclose(ct);
    }
}

int32_t np_sysctl_get_i32(const char *name, int32_t *val_out) {
    size_t len = sizeof(*val_out);
    if (sysctlbyname(name, val_out, &len, NULL, 0) < 0) {
        return 0;
    }
    return 1;
}

int32_t np_sysctl_set_i32(const char *name, int32_t val, int32_t *err_out) {
    if (sysctlbyname(name, NULL, NULL, &val, sizeof(val)) < 0) {
        *err_out = errno;
        return 0;
    }
    *err_out = 0;
    return 1;
}

int32_t np_sysctl_get_str(const char *name, char *buf, size_t buf_len) {
    size_t len = buf_len;
    if (sysctlbyname(name, buf, &len, NULL, 0) < 0) {
        return 0;
    }
    if (buf_len > 0) {
        buf[buf_len - 1] = '\0';
    }
    return 1;
}

int32_t np_list_interfaces(char *buf, size_t buf_len) {
    if (buf_len == 0) return 0;
    buf[0] = '\0';
    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) < 0) {
        return 0;
    }
    size_t used = 0;
    for (struct ifaddrs *ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || !ifa->ifa_addr) continue;
        int fam = ifa->ifa_addr->sa_family;
        if (fam != AF_INET && fam != AF_INET6) continue;
        char addr_str[INET6_ADDRSTRLEN] = {0};
        if (fam == AF_INET) {
            struct sockaddr_in *s4 = (struct sockaddr_in *)ifa->ifa_addr;
            inet_ntop(AF_INET, &s4->sin_addr, addr_str, sizeof(addr_str));
        } else {
            struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)ifa->ifa_addr;
            inet_ntop(AF_INET6, &s6->sin6_addr, addr_str, sizeof(addr_str));
        }
        int n = snprintf(buf + used, buf_len - used, "%s|%s|%s\n",
                         ifa->ifa_name, (fam == AF_INET ? "v4" : "v6"), addr_str);
        if (n < 0 || (size_t)n >= buf_len - used) break;
        used += (size_t)n;
    }
    freeifaddrs(ifap);
    return 1;
}

int32_t np_bind_socket_if(int32_t fd, int32_t is_v6, const char *ifname, int32_t *err_out) {
    unsigned int idx = if_nametoindex(ifname);
    if (idx == 0) {
        *err_out = ENXIO;
        return 0;
    }
    int rc;
    if (is_v6) {
        rc = setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &idx, sizeof(idx));
    } else {
        rc = setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, sizeof(idx));
    }
    if (rc < 0) {
        *err_out = errno;
        return 0;
    }
    *err_out = 0;
    return 1;
}

int32_t np_set_socket_ttl(int32_t fd, int32_t is_v6, int32_t ttl, int32_t *err_out) {
    int rc;
    if (is_v6) {
        rc = setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &ttl, sizeof(ttl));
    } else {
        rc = setsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl));
    }
    if (rc < 0) {
        *err_out = errno;
        return 0;
    }
    *err_out = 0;
    return 1;
}

int32_t np_set_net_service_type(int32_t fd, int32_t svc_type, int32_t *err_out) {
    if (setsockopt(fd, SOL_SOCKET, SO_NET_SERVICE_TYPE, &svc_type, sizeof(svc_type)) < 0) {
        *err_out = errno;
        return 0;
    }
    *err_out = 0;
    return 1;
}

int32_t np_set_ack_priority(int32_t fd, int32_t is_v6, int32_t enable, int32_t *err_out) {
    int tos = enable ? IPTOS_LOWDELAY : 0;
    int rc;
    if (is_v6) {
        rc = setsockopt(fd, IPPROTO_IPV6, IPV6_TCLASS, &tos, sizeof(tos));
    } else {
        rc = setsockopt(fd, IPPROTO_IP, IP_TOS, &tos, sizeof(tos));
    }
    if (enable) {
        int one = 1;
        (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    }
    if (rc < 0) {
        *err_out = errno;
        return 0;
    }
    *err_out = 0;
    return 1;
}

int32_t np_set_socket_buffers(int32_t fd, int32_t rcvbuf, int32_t sndbuf, int32_t *err_out) {
    *err_out = 0;
    if (rcvbuf > 0) {
        if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)) < 0) {
            *err_out = errno;
        }
    }
    if (sndbuf > 0) {
        if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf)) < 0) {
            *err_out = errno;
        }
    }
    return (*err_out == 0) ? 1 : 0;
}

int32_t np_set_socket_keepalive(int32_t fd, int32_t idle_secs, int32_t interval_secs, int32_t count) {
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
    if (idle_secs > 0) {
        (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPALIVE, &idle_secs, sizeof(idle_secs));
    }
    if (interval_secs > 0) {
        (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &interval_secs, sizeof(interval_secs));
    }
    if (count > 0) {
        (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &count, sizeof(count));
    }
    return 1;
}

int32_t np_get_tcp_metrics(int32_t fd, np_tcp_metrics_t *out) {
    memset(out, 0, sizeof(*out));
    struct tcp_connection_info info;
    socklen_t len = sizeof(info);
    memset(&info, 0, sizeof(info));
    if (getsockopt(fd, IPPROTO_TCP, TCP_CONNECTION_INFO, &info, &len) < 0) {
        return 0;
    }
    out->ok = 1;
    out->srtt_ms = info.tcpi_srtt;
    out->rttvar_ms = info.tcpi_rttvar;
    out->tx_retransmit = info.tcpi_txretransmitpackets;
    return 1;
}

static uint32_t g_iopm_assertion_id = 0;
static int g_iopm_active = 0;

int32_t np_keep_awake_set(int32_t enable) {
    void *iokit = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY);
    void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_LAZY);
    if (!iokit || !cf) {
        if (iokit) dlclose(iokit);
        if (cf) dlclose(cf);
        return 0;
    }

    typedef const void *(*cfstr_fn)(const void *, const char *, uint32_t);
    typedef void (*cfrel_fn)(const void *);
    typedef int (*create_fn)(const void *, uint32_t, const void *, uint32_t *);
    typedef int (*release_fn)(uint32_t);

    cfstr_fn make_str = (cfstr_fn)dlsym(cf, "CFStringCreateWithCString");
    cfrel_fn rel_cf = (cfrel_fn)dlsym(cf, "CFRelease");
    create_fn create_assert = (create_fn)dlsym(iokit, "IOPMAssertionCreateWithName");
    release_fn release_assert = (release_fn)dlsym(iokit, "IOPMAssertionRelease");

    int32_t ok = 0;
    if (enable && !g_iopm_active && make_str && rel_cf && create_assert) {
        const void *atype = make_str(NULL, "PreventUserIdleSystemSleep", 0x08000100);
        const void *reason = make_str(NULL, "NetPulse Active Network Proxy", 0x08000100);
        if (atype && reason) {
            if (create_assert(atype, 255 /* kIOPMAssertionLevelOn */, reason, &g_iopm_assertion_id) == 0) {
                g_iopm_active = 1;
                ok = 1;
            }
        }
        if (atype) rel_cf(atype);
        if (reason) rel_cf(reason);
    } else if (!enable && g_iopm_active && release_assert) {
        release_assert(g_iopm_assertion_id);
        g_iopm_active = 0;
        g_iopm_assertion_id = 0;
        ok = 1;
    } else {
        ok = 1;
    }

    dlclose(iokit);
    dlclose(cf);
    return ok;
}

/*
 * XNU DIOCNATLOOK (PF original destination lookup for transparent TCP proxy).
 * Mirrors BSD/Darwin struct pfioc_natlook layout.
 */
struct np_pf_addr {
    union {
        struct in_addr v4;
        struct in6_addr v6;
        uint8_t addr8[16];
    } pfa;
};

struct np_pfioc_natlook {
    struct np_pf_addr saddr;
    struct np_pf_addr daddr;
    struct np_pf_addr rsaddr;
    struct np_pf_addr rdaddr;
    uint16_t sxport;
    uint16_t dxport;
    uint16_t rsxport;
    uint16_t rdxport;
    uint8_t af;
    uint8_t proto;
    uint8_t proto_variant;
    uint8_t direction;
};

#define NP_PF_OUT 2
#define NP_DIOCNATLOOK _IOWR('D', 23, struct np_pfioc_natlook)

int32_t np_pf_natlook_v4(
    uint32_t src_ip_be,
    uint16_t src_port_be,
    uint32_t dst_ip_be,
    uint16_t dst_port_be,
    uint32_t *orig_ip_be_out,
    uint16_t *orig_port_be_out
) {
    int fd = open("/dev/pf", O_RDONLY);
    if (fd < 0) return 0;

    struct np_pfioc_natlook nl;
    memset(&nl, 0, sizeof(nl));
    nl.af = AF_INET;
    nl.proto = IPPROTO_TCP;
    nl.direction = NP_PF_OUT;
    nl.saddr.pfa.v4.s_addr = src_ip_be;
    nl.sxport = src_port_be;
    nl.daddr.pfa.v4.s_addr = dst_ip_be;
    nl.dxport = dst_port_be;

    int rc = ioctl(fd, NP_DIOCNATLOOK, &nl);
    close(fd);
    if (rc < 0) return 0;

    *orig_ip_be_out = nl.rdaddr.pfa.v4.s_addr;
    *orig_port_be_out = nl.rdxport;
    return 1;
}
