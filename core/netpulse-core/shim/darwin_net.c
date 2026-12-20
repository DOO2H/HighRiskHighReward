#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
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
#ifndef IP_TTL
#define IP_TTL 4
#endif
#ifndef IPV6_UNICAST_HOPS
#define IPV6_UNICAST_HOPS 4
#endif
#ifndef IP_BOUND_IF
#define IP_BOUND_IF 25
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
#ifndef NET_SERVICE_TYPE_BE
#define NET_SERVICE_TYPE_BE 0
#endif
#ifndef NET_SERVICE_TYPE_BK
#define NET_SERVICE_TYPE_BK 1
#endif
#ifndef NET_SERVICE_TYPE_VI
#define NET_SERVICE_TYPE_VI 3
#endif
#ifndef NET_SERVICE_TYPE_VO
#define NET_SERVICE_TYPE_VO 4
#endif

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

int32_t np_probe_utun(
    char *ifname_out,
    size_t ifname_cap,
    int32_t *err_out
) {
    int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (fd < 0) {
        *err_out = errno;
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
        *err_out = errno;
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
        *err_out = errno;
        close(fd);
        return 0;
    }

    socklen_t optlen = (socklen_t)ifname_cap;
    if (ifname_out != NULL && ifname_cap > 0) {
        memset(ifname_out, 0, ifname_cap);
        if (getsockopt(
                fd,
                SYSPROTO_CONTROL,
                UTUN_OPT_IFNAME,
                ifname_out,
                &optlen
            ) < 0) {
            snprintf(ifname_out, ifname_cap, "utun?");
        }
    }

    close(fd);
    *err_out = 0;
    return 1;
}

int32_t np_probe_pf_dev(int32_t *err_out) {
    int fd = open("/dev/pf", O_RDONLY);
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

int32_t np_probe_bound_if(
    const char *ifname,
    int32_t *v4_ok,
    int32_t *v6_ok,
    int32_t *err_out
) {
    *v4_ok = 0;
    *v6_ok = 0;
    *err_out = 0;
    if (ifname == NULL) {
        *err_out = EINVAL;
        return 0;
    }
    unsigned int idx = if_nametoindex(ifname);
    if (idx == 0) {
        *err_out = ENXIO;
        return 0;
    }

    int fd4 = socket(AF_INET, SOCK_STREAM, 0);
    if (fd4 >= 0) {
        if (setsockopt(fd4, IPPROTO_IP, IP_BOUND_IF, &idx, sizeof(idx)) == 0) {
            *v4_ok = 1;
        } else {
            *err_out = errno;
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
            *v6_ok = 1;
        } else if (*err_out == 0) {
            *err_out = errno;
        }
        close(fd6);
    }
    return (*v4_ok || *v6_ok) ? 1 : 0;
}

int32_t np_probe_pcblist(uint64_t *bytes_out, int32_t *err_out) {
    size_t len = 0;
    if (sysctlbyname("net.inet.tcp.pcblist_n", NULL, &len, NULL, 0) < 0) {
        *err_out = errno;
        *bytes_out = 0;
        return 0;
    }
    *bytes_out = (uint64_t)len;
    *err_out = 0;
    return 1;
}

int32_t np_probe_libproc(int32_t *pid_count_out, int32_t *self_path_ok) {
    typedef int (*fn_proc_listallpids)(void *buffer, int buffersize);
    typedef int (*fn_proc_pidpath)(int pid, void *buffer, uint32_t buffersize);

    *pid_count_out = 0;
    *self_path_ok = 0;

    fn_proc_listallpids list_fn =
        (fn_proc_listallpids)dlsym(RTLD_DEFAULT, "proc_listallpids");
    fn_proc_pidpath path_fn =
        (fn_proc_pidpath)dlsym(RTLD_DEFAULT, "proc_pidpath");

    if (list_fn != NULL) {
        int n = list_fn(NULL, 0);
        if (n > 0) {
            *pid_count_out = n;
        }
    }
    if (path_fn != NULL) {
        char pathbuf[1024];
        memset(pathbuf, 0, sizeof(pathbuf));
        if (path_fn(getpid(), pathbuf, (uint32_t)sizeof(pathbuf)) > 0) {
            *self_path_ok = 1;
        }
    }
    return (*pid_count_out > 0 && *self_path_ok) ? 1 : 0;
}

int32_t np_probe_frameworks(
    int32_t *iokit_ok,
    int32_t *iopm_sym_ok,
    int32_t *ct_ok,
    int32_t *ct_sym_ok
) {
    *iokit_ok = 0;
    *iopm_sym_ok = 0;
    *ct_ok = 0;
    *ct_sym_ok = 0;

    const char *iokit_path =
        "/System/Library/Frameworks/IOKit.framework/IOKit";
    void *iokit = dlopen(iokit_path, RTLD_LAZY);
    if (iokit != NULL) {
        *iokit_ok = 1;
        if (dlsym(iokit, "IOPMAssertionCreateWithName") != NULL) {
            *iopm_sym_ok = 1;
        }
        dlclose(iokit);
    }

    const char *ct_path =
        "/System/Library/Frameworks/CoreTelephony.framework/CoreTelephony";
    void *ct = dlopen(ct_path, RTLD_LAZY);
    if (ct != NULL) {
        *ct_ok = 1;
        if (dlsym(ct, "_CTServerConnectionCreateOnTargetQueue") != NULL ||
            dlsym(ct, "_CTServerConnectionCreate") != NULL) {
            *ct_sym_ok = 1;
        }
        dlclose(ct);
    }
    return 1;
}

int32_t np_probe_nat64(
    char *v6_addr_out,
    size_t cap,
    int32_t *v4_found,
    int32_t *v6_found
) {
    *v4_found = 0;
    *v6_found = 0;
    if (v6_addr_out != NULL && cap > 0) {
        v6_addr_out[0] = '\0';
    }

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    if (getaddrinfo("ipv4only.arpa", NULL, &hints, &res) != 0 || res == NULL) {
        return 0;
    }

    for (struct addrinfo *p = res; p != NULL; p = p->ai_next) {
        if (p->ai_family == AF_INET) {
            *v4_found = 1;
        } else if (p->ai_family == AF_INET6) {
            *v6_found = 1;
            if (v6_addr_out != NULL && cap > 0 && v6_addr_out[0] == '\0') {
                struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)p->ai_addr;
                inet_ntop(
                    AF_INET6,
                    &sin6->sin6_addr,
                    v6_addr_out,
                    (socklen_t)cap
                );
            }
        }
    }
    freeaddrinfo(res);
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
        *err_out = errno;
        return 0;
    }
    *err_out = 0;
    return 1;
}

int32_t np_bind_socket_if(
    int32_t fd,
    int32_t is_v6,
    const char *ifname,
    int32_t *err_out
) {
    if (ifname == NULL || ifname[0] == '\0') {
        *err_out = EINVAL;
        return 0;
    }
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

int32_t np_set_socket_buffers(
    int32_t fd,
    int32_t rcvbuf,
    int32_t sndbuf,
    int32_t *err_out
) {
    *err_out = 0;
    if (rcvbuf > 0) {
        int val = (int)rcvbuf;
        if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &val, sizeof(val)) < 0) {
            *err_out = errno;
            return 0;
        }
    }
    if (sndbuf > 0) {
        int val = (int)sndbuf;
        if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &val, sizeof(val)) < 0) {
            *err_out = errno;
            return 0;
        }
    }
    return 1;
}

int32_t np_set_socket_keepalive(
    int32_t fd,
    int32_t idle_secs,
    int32_t intvl_secs,
    int32_t cnt,
    int32_t *err_out
) {
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one)) < 0) {
        *err_out = errno;
        return 0;
    }
    if (idle_secs > 0) {
        int v = (int)idle_secs;
        (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPALIVE, &v, sizeof(v));
    }
    if (intvl_secs > 0) {
        int v = (int)intvl_secs;
        (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &v, sizeof(v));
    }
    if (cnt > 0) {
        int v = (int)cnt;
        (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &v, sizeof(v));
    }
    *err_out = 0;
    return 1;
}

int32_t np_set_net_service_type(
    int32_t fd,
    int32_t service_class,
    int32_t *err_out
) {
    int val = NET_SERVICE_TYPE_BE;
    if (service_class == 1) {
        val = NET_SERVICE_TYPE_BK;
    } else if (service_class == 3) {
        val = NET_SERVICE_TYPE_VI;
    } else if (service_class == 4) {
        val = NET_SERVICE_TYPE_VO;
    }
    if (setsockopt(fd, SOL_SOCKET, SO_NET_SERVICE_TYPE, &val, sizeof(val)) < 0) {
        *err_out = errno;
        return 0;
    }
    *err_out = 0;
    return 1;
}

int32_t np_get_tcp_metrics(
    int32_t fd,
    uint32_t *srtt_ms_out,
    uint32_t *cwnd_out,
    uint64_t *retrans_bytes_out,
    uint32_t *raw_len_out,
    int32_t *err_out
) {
    uint8_t buf[512];
    socklen_t len = (socklen_t)sizeof(buf);
    memset(buf, 0, sizeof(buf));
    if (getsockopt(fd, IPPROTO_TCP, TCP_CONNECTION_INFO, buf, &len) < 0) {
        *err_out = errno;
        *raw_len_out = 0;
        return 0;
    }
    *raw_len_out = (uint32_t)len;
    if ((size_t)len >= sizeof(struct np_tcp_conn_info_prefix)) {
        struct np_tcp_conn_info_prefix info;
        memcpy(&info, buf, sizeof(info));
        *srtt_ms_out = info.tcpi_srtt;
        *cwnd_out = info.tcpi_snd_cwnd;
        *retrans_bytes_out = info.tcpi_txretransmitbytes;
    } else {
        *srtt_ms_out = 0;
        *cwnd_out = 0;
        *retrans_bytes_out = 0;
    }
    *err_out = 0;
    return 1;
}

int32_t np_pf_natlook_v4(
    const char *src_ip,
    uint16_t src_port,
    const char *dst_ip,
    uint16_t dst_port,
    char *orig_ip_out,
    size_t orig_ip_cap,
    uint16_t *orig_port_out,
    int32_t *err_out
) {
    if (src_ip == NULL || dst_ip == NULL || orig_ip_out == NULL ||
        orig_ip_cap == 0 || orig_port_out == NULL) {
        *err_out = EINVAL;
        return 0;
    }

    int fd = open("/dev/pf", O_RDWR);
    if (fd < 0) {
        fd = open("/dev/pf", O_RDONLY);
    }
    if (fd < 0) {
        *err_out = errno;
        return 0;
    }

    const uint8_t dirs[3] = { NP_PF_OUT, NP_PF_IN, NP_PF_INOUT };
    struct np_pfioc_natlook nl;
    int found = 0;
    int last_err = 0;

    for (size_t i = 0; i < 3; i++) {
        memset(&nl, 0, sizeof(nl));
        nl.af = AF_INET;
        nl.proto = IPPROTO_TCP;
        nl.direction = dirs[i];

        if (inet_pton(AF_INET, src_ip, &nl.saddr.pfa.v4) != 1 ||
            inet_pton(AF_INET, dst_ip, &nl.daddr.pfa.v4) != 1) {
            *err_out = EINVAL;
            close(fd);
            return 0;
        }
        nl.sxport.port = htons(src_port);
        nl.dxport.port = htons(dst_port);

        if (ioctl(fd, NP_DIOCNATLOOK, &nl) == 0) {
            found = 1;
            break;
        }
        last_err = errno;
    }
    close(fd);

    if (!found) {
        *err_out = last_err;
        return 0;
    }

    if (inet_ntop(
            AF_INET,
            &nl.rdaddr.pfa.v4,
            orig_ip_out,
            (socklen_t)orig_ip_cap
        ) == NULL) {
        *err_out = errno;
        return 0;
    }
    *orig_port_out = ntohs(nl.rdxport.port);
    *err_out = 0;
    return 1;
}

int32_t np_sysctl_str(const char *name, char *out, size_t cap) {
    if (name == NULL || out == NULL || cap == 0) {
        return 0;
    }
    size_t len = cap - 1;
    memset(out, 0, cap);
    if (sysctlbyname(name, out, &len, NULL, 0) < 0) {
        return 0;
    }
    out[cap - 1] = '\0';
    return 1;
}

int32_t np_sysctl_get_i32(
    const char *name,
    int32_t *val_out,
    int32_t *err_out
) {
    int32_t v = 0;
    size_t len = sizeof(v);
    if (sysctlbyname(name, &v, &len, NULL, 0) < 0) {
        *err_out = errno;
        return 0;
    }
    *val_out = v;
    *err_out = 0;
    return 1;
}

int32_t np_sysctl_set_i32(
    const char *name,
    int32_t val,
    int32_t *err_out
) {
    if (sysctlbyname(name, NULL, NULL, &val, sizeof(val)) < 0) {
        *err_out = errno;
        return 0;
    }
    *err_out = 0;
    return 1;
}

int32_t np_list_interfaces(char *out_buf, size_t cap) {
    if (out_buf == NULL || cap == 0) {
        return 0;
    }
    out_buf[0] = '\0';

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

        size_t rem = cap - used;
        if (rem <= 1) {
            break;
        }
        int n = snprintf(
            out_buf + used,
            rem,
            "%s|%x|%s|%s\n",
            ifa->ifa_name,
            ifa->ifa_flags,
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
