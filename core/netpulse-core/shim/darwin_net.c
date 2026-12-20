#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef PF_SYSTEM
#define PF_SYSTEM 32
#endif
#ifndef AF_SYSTEM
#define AF_SYSTEM 32
#endif
#ifndef SYSPROTO_CONTROL
#define SYSPROTO_CONTROL 2
#endif
#ifndef AF_SYS_CONTROL
#define AF_SYS_CONTROL 2
#endif
#ifndef UTUN_OPT_IFNAME
#define UTUN_OPT_IFNAME 2
#endif
#ifndef IP_HDRINCL
#define IP_HDRINCL 2
#endif
#ifndef IP_TOS
#define IP_TOS 3
#endif
#ifndef IP_TTL
#define IP_TTL 4
#endif
#ifndef IPV6_UNICAST_HOPS
#define IPV6_UNICAST_HOPS 4
#endif
#ifndef IP_BOUND_IF
#define IP_BOUND_IF 25
#endif
#ifndef IPV6_TCLASS
#define IPV6_TCLASS 36
#endif
#ifndef IPV6_BOUND_IF
#define IPV6_BOUND_IF 125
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
#ifndef TCP_CONNECTION_INFO
#define TCP_CONNECTION_INFO 0x106
#endif
#ifndef SO_NET_SERVICE_TYPE
#define SO_NET_SERVICE_TYPE 0x1116
#endif

struct np_utun_probe {
    int32_t ok;
    int32_t err;
    char ifname[32];
};

struct np_bytes_probe {
    int32_t ok;
    int32_t err;
    uint32_t bytes;
};

struct np_bound_if_probe {
    int32_t v4_ok;
    int32_t v6_ok;
    int32_t err;
};

struct np_frameworks_probe {
    int32_t iokit_ok;
    int32_t iopm_sym_ok;
    int32_t ct_ok;
    int32_t ct_sym_ok;
};

struct np_tcp_metrics {
    int32_t ok;
    uint32_t srtt_ms;
    uint32_t rttvar_ms;
    uint32_t tx_retransmit;
};

struct np_ctl_info {
    uint32_t ctl_id;
    char ctl_name[96];
};

struct np_sockaddr_ctl {
    uint8_t sc_len;
    uint8_t sc_family;
    uint16_t ss_sysaddr;
    uint32_t sc_id;
    uint32_t sc_unit;
    uint32_t sc_reserved[5];
};

#define NP_CTLIOCGINFO _IOWR('N', 3, struct np_ctl_info)

struct np_pf_addr {
    union {
        struct in_addr v4;
        struct in6_addr v6;
        uint8_t addr8[16];
    } pfa;
};

union np_pf_state_xport {
    uint16_t port;
    uint16_t call_id;
    uint32_t spi;
};

struct np_pfioc_natlook {
    struct np_pf_addr saddr;
    struct np_pf_addr daddr;
    struct np_pf_addr rsaddr;
    struct np_pf_addr rdaddr;
    union np_pf_state_xport sxport;
    union np_pf_state_xport dxport;
    union np_pf_state_xport rsxport;
    union np_pf_state_xport rdxport;
    uint8_t af;
    uint8_t proto;
    uint8_t proto_variant;
    uint8_t direction;
};

#define NP_PF_INOUT 0
#define NP_PF_IN 1
#define NP_PF_OUT 2
#define NP_DIOCNATLOOK _IOWR('D', 23, struct np_pfioc_natlook)

struct np_tcp_conn_info_prefix {
    uint8_t tcpi_state;
    uint8_t tcpi_snd_wscale;
    uint8_t tcpi_rcv_wscale;
    uint8_t __pad1;
    uint32_t tcpi_options;
    uint32_t tcpi_flags;
    uint32_t tcpi_rto;
    uint32_t tcpi_maxseg;
    uint32_t tcpi_snd_ssthresh;
    uint32_t tcpi_snd_cwnd;
    uint32_t tcpi_snd_wnd;
    uint32_t tcpi_snd_sbbytes;
    uint32_t tcpi_rcv_wnd;
    uint32_t tcpi_rttcur;
    uint32_t tcpi_srtt;
    uint32_t tcpi_rttvar;
    uint32_t tcpi_tfo_cookie_req;
    uint64_t tcpi_txpackets;
    uint64_t tcpi_txbytes;
    uint64_t tcpi_txretransmitbytes;
    uint64_t tcpi_rxpackets;
    uint64_t tcpi_rxbytes;
};

int32_t np_probe_utun(struct np_utun_probe *out) {
    if (out == NULL) {
        return 0;
    }
    memset(out, 0, sizeof(*out));

    int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (fd < 0) {
        out->err = errno;
        return 0;
    }

    struct np_ctl_info info;
    memset(&info, 0, sizeof(info));
    snprintf(
        info.ctl_name,
        sizeof(info.ctl_name),
        "%s",
        "com.apple.net.utun_control"
    );
    if (ioctl(fd, NP_CTLIOCGINFO, &info) < 0) {
        out->err = errno;
        close(fd);
        return 0;
    }

    struct np_sockaddr_ctl sc;
    memset(&sc, 0, sizeof(sc));
    sc.sc_len = (uint8_t)sizeof(sc);
    sc.sc_family = AF_SYSTEM;
    sc.ss_sysaddr = AF_SYS_CONTROL;
    sc.sc_id = info.ctl_id;
    sc.sc_unit = 0;

    if (connect(fd, (struct sockaddr *)&sc, sizeof(sc)) < 0) {
        out->err = errno;
        close(fd);
        return 0;
    }

    socklen_t optlen = (socklen_t)sizeof(out->ifname);
    if (getsockopt(
            fd,
            SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            out->ifname,
            &optlen
        ) < 0) {
        snprintf(out->ifname, sizeof(out->ifname), "utun?");
    }
    out->ifname[sizeof(out->ifname) - 1] = '\0';

    close(fd);
    out->ok = 1;
    out->err = 0;
    return 1;
}

int32_t np_probe_pf_dev(int32_t *err_out) {
    int fd = open("/dev/pf", O_RDONLY);
    if (fd < 0) {
        if (err_out != NULL) {
            *err_out = errno;
        }
        return 0;
    }
    close(fd);
    if (err_out != NULL) {
        *err_out = 0;
    }
    return 1;
}

int32_t np_probe_raw_hdrincl(int32_t *err_out) {
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (fd < 0) {
        if (err_out != NULL) {
            *err_out = errno;
        }
        return 0;
    }
    int one = 1;
    if (setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) < 0) {
        if (err_out != NULL) {
            *err_out = errno;
        }
        close(fd);
        return 0;
    }
    close(fd);
    if (err_out != NULL) {
        *err_out = 0;
    }
    return 1;
}

int32_t np_probe_bound_if(
    const char *ifname,
    struct np_bound_if_probe *out
) {
    if (out == NULL) {
        return 0;
    }
    memset(out, 0, sizeof(*out));

    if (ifname == NULL || ifname[0] == '\0') {
        out->err = EINVAL;
        return 0;
    }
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
        if (setsockopt(
                fd6,
                IPPROTO_IPV6,
                IPV6_BOUND_IF,
                &idx,
                sizeof(idx)
            ) == 0) {
            out->v6_ok = 1;
        } else if (out->err == 0) {
            out->err = errno;
        }
        close(fd6);
    }

    return (out->v4_ok || out->v6_ok) ? 1 : 0;
}

int32_t np_probe_pcblist_n(struct np_bytes_probe *out) {
    if (out == NULL) {
        return 0;
    }
    memset(out, 0, sizeof(*out));

    size_t len = 0;
    if (sysctlbyname("net.inet.tcp.pcblist_n", NULL, &len, NULL, 0) < 0) {
        out->err = errno;
        return 0;
    }
    out->ok = 1;
    out->err = 0;
    out->bytes = (len > 0xFFFFFFFFu) ? 0xFFFFFFFFu : (uint32_t)len;
    return 1;
}

int32_t np_probe_libproc(int32_t *pid_count_out, int32_t *err_out) {
    typedef int (*fn_proc_listallpids)(void *buffer, int buffersize);

    if (pid_count_out != NULL) {
        *pid_count_out = 0;
    }
    if (err_out != NULL) {
        *err_out = 0;
    }

    fn_proc_listallpids list_fn =
        (fn_proc_listallpids)dlsym(RTLD_DEFAULT, "proc_listallpids");
    if (list_fn == NULL) {
        if (err_out != NULL) {
            *err_out = ENOSYS;
        }
        return 0;
    }

    int n = list_fn(NULL, 0);
    if (n <= 0) {
        if (err_out != NULL) {
            *err_out = (errno != 0) ? errno : EPERM;
        }
        return 0;
    }

    if (pid_count_out != NULL) {
        *pid_count_out = n;
    }
    return 1;
}

void np_probe_frameworks(struct np_frameworks_probe *out) {
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));

    const char *iokit_path =
        "/System/Library/Frameworks/IOKit.framework/IOKit";
    void *iokit = dlopen(iokit_path, RTLD_LAZY);
    if (iokit != NULL) {
        out->iokit_ok = 1;
        if (dlsym(iokit, "IOPMAssertionCreateWithName") != NULL) {
            out->iopm_sym_ok = 1;
        }
        dlclose(iokit);
    }

    const char *ct_path =
        "/System/Library/Frameworks/CoreTelephony.framework/CoreTelephony";
    void *ct = dlopen(ct_path, RTLD_LAZY);
    if (ct != NULL) {
        out->ct_ok = 1;
        if (dlsym(ct, "_CTServerConnectionCreateOnTargetQueue") != NULL ||
            dlsym(ct, "_CTServerConnectionCreate") != NULL) {
            out->ct_sym_ok = 1;
        }
        dlclose(ct);
    }
}

int32_t np_sysctl_get_i32(const char *name, int32_t *val_out) {
    if (name == NULL || val_out == NULL) {
        return 0;
    }
    int32_t v = 0;
    size_t len = sizeof(v);
    if (sysctlbyname(name, &v, &len, NULL, 0) < 0) {
        return 0;
    }
    *val_out = v;
    return 1;
}

int32_t np_sysctl_set_i32(
    const char *name,
    int32_t val,
    int32_t *err_out
) {
    if (name == NULL) {
        if (err_out != NULL) {
            *err_out = EINVAL;
        }
        return 0;
    }
    if (sysctlbyname(name, NULL, NULL, &val, sizeof(val)) < 0) {
        if (err_out != NULL) {
            *err_out = errno;
        }
        return 0;
    }
    if (err_out != NULL) {
        *err_out = 0;
    }
    return 1;
}

int32_t np_sysctl_get_str(const char *name, char *buf, size_t buf_len) {
    if (name == NULL || buf == NULL || buf_len == 0) {
        return 0;
    }
    size_t len = buf_len - 1;
    memset(buf, 0, buf_len);
    if (sysctlbyname(name, buf, &len, NULL, 0) < 0) {
        return 0;
    }
    buf[buf_len - 1] = '\0';
    return 1;
}

int32_t np_list_interfaces(char *buf, size_t buf_len) {
    if (buf == NULL || buf_len == 0) {
        return 0;
    }
    buf[0] = '\0';

    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0 || ifap == NULL) {
        return 0;
    }

    size_t used = 0;
    for (struct ifaddrs *ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
        if (ifa->ifa_name == NULL || ifa->ifa_addr == NULL) {
            continue;
        }
        int fam = ifa->ifa_addr->sa_family;
        if (fam != AF_INET && fam != AF_INET6) {
            continue;
        }

        char addr_str[INET6_ADDRSTRLEN];
        memset(addr_str, 0, sizeof(addr_str));
        if (fam == AF_INET) {
            struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
            if (inet_ntop(
                    AF_INET,
                    &sin->sin_addr,
                    addr_str,
                    sizeof(addr_str)
                ) == NULL) {
                continue;
            }
        } else {
            struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ifa->ifa_addr;
            if (inet_ntop(
                    AF_INET6,
                    &sin6->sin6_addr,
                    addr_str,
                    sizeof(addr_str)
                ) == NULL) {
                continue;
            }
        }

        size_t rem = buf_len - used;
        if (rem <= 1) {
            break;
        }
        int n = snprintf(
            buf + used,
            rem,
            "%s|%s|%s\n",
            ifa->ifa_name,
            (fam == AF_INET) ? "v4" : "v6",
            addr_str
        );
        if (n < 0 || (size_t)n >= rem) {
            break;
        }
        used += (size_t)n;
    }

    freeifaddrs(ifap);
    return 1;
}

int32_t np_bind_socket_if(
    int32_t fd,
    int32_t is_v6,
    const char *ifname,
    int32_t *err_out
) {
    if (ifname == NULL || ifname[0] == '\0') {
        if (err_out != NULL) {
            *err_out = EINVAL;
        }
        return 0;
    }
    unsigned int idx = if_nametoindex(ifname);
    if (idx == 0) {
        if (err_out != NULL) {
            *err_out = ENXIO;
        }
        return 0;
    }
    int rc;
    if (is_v6) {
        rc = setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &idx, sizeof(idx));
    } else {
        rc = setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, sizeof(idx));
    }
    if (rc < 0) {
        if (err_out != NULL) {
            *err_out = errno;
        }
        return 0;
    }
    if (err_out != NULL) {
        *err_out = 0;
    }
    return 1;
}

int32_t np_set_socket_ttl(
    int32_t fd,
    int32_t is_v6,
    int32_t ttl,
    int32_t *err_out
) {
    int opt = (int)ttl;
    int rc;
    if (is_v6) {
        rc = setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &opt, sizeof(opt));
    } else {
        rc = setsockopt(fd, IPPROTO_IP, IP_TTL, &opt, sizeof(opt));
    }
    if (rc < 0) {
        if (err_out != NULL) {
            *err_out = errno;
        }
        return 0;
    }
    if (err_out != NULL) {
        *err_out = 0;
    }
    return 1;
}

int32_t np_set_net_service_type(
    int32_t fd,
    int32_t svc_type,
    int32_t *err_out
) {
    int val = (int)svc_type;
    if (setsockopt(fd, SOL_SOCKET, SO_NET_SERVICE_TYPE, &val, sizeof(val)) < 0) {
        if (err_out != NULL) {
            *err_out = errno;
        }
        return 0;
    }
    if (err_out != NULL) {
        *err_out = 0;
    }
    return 1;
}

int32_t np_set_ack_priority(
    int32_t fd,
    int32_t is_v6,
    int32_t enable,
    int32_t *err_out
) {
    int tos = enable ? 0x10 : 0;
    int rc;
    if (is_v6) {
        rc = setsockopt(fd, IPPROTO_IPV6, IPV6_TCLASS, &tos, sizeof(tos));
    } else {
        rc = setsockopt(fd, IPPROTO_IP, IP_TOS, &tos, sizeof(tos));
    }
    if (rc < 0) {
        if (err_out != NULL) {
            *err_out = errno;
        }
        return 0;
    }
    if (err_out != NULL) {
        *err_out = 0;
    }
    return 1;
}

int32_t np_set_socket_buffers(
    int32_t fd,
    int32_t rcvbuf,
    int32_t sndbuf,
    int32_t *err_out
) {
    if (err_out != NULL) {
        *err_out = 0;
    }
    if (rcvbuf > 0) {
        int val = (int)rcvbuf;
        if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &val, sizeof(val)) < 0) {
            if (err_out != NULL) {
                *err_out = errno;
            }
            return 0;
        }
    }
    if (sndbuf > 0) {
        int val = (int)sndbuf;
        if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &val, sizeof(val)) < 0) {
            if (err_out != NULL) {
                *err_out = errno;
            }
            return 0;
        }
    }
    return 1;
}

int32_t np_set_socket_keepalive(
    int32_t fd,
    int32_t idle,
    int32_t interval,
    int32_t count
) {
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one)) < 0) {
        return 0;
    }
    if (idle > 0) {
        int v = (int)idle;
        (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPALIVE, &v, sizeof(v));
    }
    if (interval > 0) {
        int v = (int)interval;
        (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &v, sizeof(v));
    }
    if (count > 0) {
        int v = (int)count;
        (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &v, sizeof(v));
    }
    return 1;
}

int32_t np_get_tcp_metrics(int32_t fd, struct np_tcp_metrics *out) {
    if (out == NULL) {
        return 0;
    }
    memset(out, 0, sizeof(*out));

    uint8_t buf[512];
    socklen_t len = (socklen_t)sizeof(buf);
    memset(buf, 0, sizeof(buf));
    if (getsockopt(fd, IPPROTO_TCP, TCP_CONNECTION_INFO, buf, &len) < 0) {
        return 0;
    }
    if ((size_t)len >= sizeof(struct np_tcp_conn_info_prefix)) {
        struct np_tcp_conn_info_prefix info;
        memcpy(&info, buf, sizeof(info));
        out->ok = 1;
        out->srtt_ms = info.tcpi_srtt;
        out->rttvar_ms = info.tcpi_rttvar;
        out->tx_retransmit = (uint32_t)info.tcpi_txretransmitbytes;
        return 1;
    }
    return 0;
}

static uint32_t g_iopm_assertion_id = 0;

int32_t np_keep_awake_set(int32_t enable) {
    typedef void *(*fn_cfstr_create)(
        void *alloc,
        const char *cstr,
        uint32_t encoding
    );
    typedef void (*fn_cf_release)(void *cf);
    typedef int (*fn_iopm_create)(
        void *type,
        uint32_t level,
        void *name,
        uint32_t *id_out
    );
    typedef int (*fn_iopm_release)(uint32_t id);

    const char *cf_path =
        "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation";
    const char *iokit_path =
        "/System/Library/Frameworks/IOKit.framework/IOKit";

    void *cf = dlopen(cf_path, RTLD_LAZY);
    void *iokit = dlopen(iokit_path, RTLD_LAZY);
    if (!cf || !iokit) {
        if (cf) {
            dlclose(cf);
        }
        if (iokit) {
            dlclose(iokit);
        }
        return 0;
    }

    fn_cfstr_create cfstr =
        (fn_cfstr_create)dlsym(cf, "CFStringCreateWithCString");
    fn_cf_release cfrel = (fn_cf_release)dlsym(cf, "CFRelease");
    fn_iopm_create iopm_create =
        (fn_iopm_create)dlsym(iokit, "IOPMAssertionCreateWithName");
    fn_iopm_release iopm_release =
        (fn_iopm_release)dlsym(iokit, "IOPMAssertionRelease");

    int32_t ok = 0;
    if (cfstr && cfrel && iopm_create && iopm_release) {
        if (enable) {
            if (g_iopm_assertion_id != 0) {
                ok = 1;
            } else {
                void *atype = cfstr(NULL, "NoIdleSleepAssertion", 0x08000100);
                void *aname = cfstr(
                    NULL,
                    "NetPulse High-Speed Network Priority",
                    0x08000100
                );
                if (atype && aname) {
                    uint32_t aid = 0;
                    if (iopm_create(atype, 255, aname, &aid) == 0) {
                        g_iopm_assertion_id = aid;
                        ok = 1;
                    }
                }
                if (atype) {
                    cfrel(atype);
                }
                if (aname) {
                    cfrel(aname);
                }
            }
        } else {
            if (g_iopm_assertion_id != 0) {
                iopm_release(g_iopm_assertion_id);
                g_iopm_assertion_id = 0;
            }
            ok = 1;
        }
    }

    dlclose(iokit);
    dlclose(cf);
    return ok;
}

int32_t np_pf_natlook_v4(
    uint32_t src_ip_be,
    uint16_t src_port_be,
    uint32_t dst_ip_be,
    uint16_t dst_port_be,
    uint32_t *orig_ip_be_out,
    uint16_t *orig_port_be_out
) {
    if (orig_ip_be_out == NULL || orig_port_be_out == NULL) {
        return 0;
    }

    int fd = open("/dev/pf", O_RDWR);
    if (fd < 0) {
        fd = open("/dev/pf", O_RDONLY);
    }
    if (fd < 0) {
        return 0;
    }

    const uint8_t dirs[3] = { NP_PF_OUT, NP_PF_IN, NP_PF_INOUT };
    struct np_pfioc_natlook nl;
    int found = 0;

    for (size_t i = 0; i < 3; i++) {
        memset(&nl, 0, sizeof(nl));
        nl.af = AF_INET;
        nl.proto = IPPROTO_TCP;
        nl.direction = dirs[i];
        nl.saddr.pfa.v4.s_addr = src_ip_be;
        nl.daddr.pfa.v4.s_addr = dst_ip_be;
        nl.sxport.port = src_port_be;
        nl.dxport.port = dst_port_be;

        if (ioctl(fd, NP_DIOCNATLOOK, &nl) == 0) {
            found = 1;
            break;
        }
    }
    close(fd);

    if (!found) {
        return 0;
    }

    *orig_ip_be_out = nl.rdaddr.pfa.v4.s_addr;
    *orig_port_be_out = nl.rdxport.port;
    return 1;
}
