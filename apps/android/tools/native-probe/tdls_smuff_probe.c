/*
 * Debug-only native feasibility probe (stock NDK public Linux headers).
 * Read-only: SO_MEMINFO on this process's own loopback TCP sockets, and
 * RTM_GETQDISC for the loopback interface ("lo") only. No privileges, no
 * workarounds, no other interfaces, no persistent state.
 */
#include <jni.h>

#include <arpa/inet.h>
#include <asm/socket.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sock_diag.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static void append(char **p, char *end, const char *fmt, ...) {
    size_t avail = (size_t)(end - *p);
    if (avail <= 1) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(*p, avail, fmt, ap);
    va_end(ap);
    if (n < 0) {
        return;
    }
    *p = ((size_t)n >= avail) ? (end - 1) : (*p + n);
}

static const char *errno_name(int e) {
    if (e == EACCES) return "EACCES";
    if (e == EPERM) return "EPERM";
    if (e == ENOPROTOOPT) return "ENOPROTOOPT";
    if (e == EOPNOTSUPP) return "EOPNOTSUPP";
    if (e == EAFNOSUPPORT) return "EAFNOSUPPORT";
    if (e == EPROTONOSUPPORT) return "EPROTONOSUPPORT";
    if (e == ETIMEDOUT) return "ETIMEDOUT";
    if (e == EAGAIN) return "EAGAIN";
    if (e == EINVAL) return "EINVAL";
    if (e == ENOENT) return "ENOENT";
    if (e == ENOMEM) return "ENOMEM";
    if (e == EBADF) return "EBADF";
    if (e == EFAULT) return "EFAULT";
    if (e == ENODEV) return "ENODEV";
    if (e == ECONNREFUSED) return "ECONNREFUSED";
    if (e == ECONNRESET) return "ECONNRESET";
    if (e == EMSGSIZE) return "EMSGSIZE";
    if (e == ENOBUFS) return "ENOBUFS";
    if (e == ENOSYS) return "ENOSYS";
    if (e == EOVERFLOW) return "EOVERFLOW";
    return "ERRNO";
}

static int64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int wait_fd_until(int fd, short events, int64_t deadline) {
    for (;;) {
        int64_t remaining = deadline - now_ms();
        if (remaining <= 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = events;
        pfd.revents = 0;
        int rc = poll(&pfd, 1, (int)remaining);
        if (rc > 0) {
            return 0;
        }
        if (rc == 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        if (errno != EINTR) {
            return -1;
        }
    }
}

static int set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static int connect_loopback(int fd, const struct sockaddr_in *addr, int64_t deadline) {
    if (set_nonblocking(fd) != 0) {
        return -1;
    }
    int rc = connect(fd, (const struct sockaddr *)addr, sizeof(*addr));
    if (rc == 0) {
        return 0;
    }
    if (errno != EINPROGRESS) {
        return -1;
    }
    if (wait_fd_until(fd, POLLOUT, deadline) != 0) {
        return -1;
    }
    int err = 0;
    socklen_t len = sizeof(err);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0) {
        return -1;
    }
    if (err != 0) {
        errno = err;
        return -1;
    }
    return 0;
}

static void query_meminfo(int fd, const char *label, char **p, char *end) {
    static const char *names[SK_MEMINFO_VARS] = {
            "rmem_alloc", "rcvbuf", "wmem_alloc", "sndbuf", "fwd_alloc",
            "wmem_queued", "optmem", "backlog", "drops",
    };
    /* Linux net/core/sock.c: flat u32 meminfo[SK_MEMINFO_VARS], indexed by enum. */
    uint32_t raw[SK_MEMINFO_VARS];
    socklen_t len = sizeof(raw);
    memset(raw, 0, sizeof(raw));
    if (getsockopt(fd, SOL_SOCKET, SO_MEMINFO, raw, &len) != 0) {
        int e = errno;
        append(p, end, "native.so_meminfo.%s=error errno=%s errno_num=%d\n",
               label, errno_name(e), e);
        return;
    }

    size_t returned = (size_t)len;
    size_t usable = returned < sizeof(raw) ? returned : sizeof(raw);
    unsigned count = (unsigned)(usable / sizeof(raw[0]));
    if (count > SK_MEMINFO_VARS) {
        count = SK_MEMINFO_VARS;
    }

    append(p, end, "native.so_meminfo.%s=ok optlen=%u decoded_u32=%u",
           label, (unsigned)returned, count);
    for (unsigned i = 0; i < SK_MEMINFO_VARS; i++) {
        if (i < count) {
            append(p, end, " %s=%u", names[i], (unsigned)raw[i]);
        } else {
            append(p, end, " %s=na", names[i]);
        }
    }
    append(p, end, "\n");
}

static void probe_so_meminfo(char **p, char *end) {
    int lfd = -1, cfd = -1, sfd = -1;
    const char *stage = "socket";
    int saved = 0;

    lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) goto fail;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    stage = "bind";
    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) goto fail;

    socklen_t alen = sizeof(addr);
    stage = "getsockname";
    if (getsockname(lfd, (struct sockaddr *)&addr, &alen) != 0) goto fail;

    stage = "listen";
    if (listen(lfd, 1) != 0) goto fail;

    stage = "set_nonblocking";
    if (set_nonblocking(lfd) != 0) goto fail;

    int64_t deadline = now_ms() + 1500;

    stage = "socket_client";
    cfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (cfd < 0) goto fail;

    stage = "connect";
    if (connect_loopback(cfd, &addr, deadline) != 0) goto fail;

    stage = "accept";
    if (wait_fd_until(lfd, POLLIN, deadline) != 0) goto fail;
    sfd = accept(lfd, NULL, NULL);
    if (sfd < 0) goto fail;
    stage = "set_nonblocking_server";
    if (set_nonblocking(sfd) != 0) goto fail;

    static unsigned char payload[16384];
    size_t sent = 0;
    int io_errno = 0;
    while (sent < sizeof(payload)) {
        ssize_t n = send(cfd, payload + sent, sizeof(payload) - sent, MSG_NOSIGNAL);
        if (n > 0) {
            sent += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (wait_fd_until(cfd, POLLOUT, deadline) == 0) continue;
        }
        io_errno = errno;
        break;
    }

    /* Query while the peer has not read yet so queued bytes are visible. */
    query_meminfo(cfd, "client", p, end);
    query_meminfo(sfd, "server", p, end);

    size_t received = 0;
    unsigned char buf[4096];
    while (received < sent) {
        ssize_t n = recv(sfd, buf, sizeof(buf), 0);
        if (n > 0) {
            received += (size_t)n;
            continue;
        }
        if (n == 0) {
            io_errno = ECONNRESET;
            break;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (wait_fd_until(sfd, POLLIN, deadline) == 0) continue;
        }
        io_errno = errno;
        break;
    }

    if (sent == sizeof(payload) && received == sent) {
        append(p, end, "native.loopback.tcp=ok payload=%u sent=%u received=%u\n",
               (unsigned)sizeof(payload), (unsigned)sent, (unsigned)received);
    } else {
        append(p, end,
               "native.loopback.tcp=partial payload=%u sent=%u received=%u errno=%s errno_num=%d\n",
               (unsigned)sizeof(payload), (unsigned)sent, (unsigned)received,
               errno_name(io_errno), io_errno);
    }
    goto done;

fail:
    saved = errno;
    append(p, end, "native.loopback.tcp=error stage=%s errno=%s errno_num=%d\n",
           stage, errno_name(saved), saved);
    append(p, end, "native.so_meminfo.client=UNKNOWN(loopback_setup_failed)\n");
    append(p, end, "native.so_meminfo.server=UNKNOWN(loopback_setup_failed)\n");
done:
    if (sfd >= 0) close(sfd);
    if (cfd >= 0) close(cfd);
    if (lfd >= 0) close(lfd);
}

static void probe_rtm_getqdisc(char **p, char *end) {
    int fd = -1;
    const char *stage = "socket";
    int saved = 0;

    fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
    if (fd < 0) goto fail;

    stage = "if_nametoindex";
    unsigned int ifindex = if_nametoindex("lo");
    if (ifindex == 0) {
        if (errno == 0) errno = ENODEV;
        goto fail;
    }

    stage = "bind";
    struct sockaddr_nl local;
    memset(&local, 0, sizeof(local));
    local.nl_family = AF_NETLINK;
    if (bind(fd, (struct sockaddr *)&local, sizeof(local)) != 0) goto fail;

    struct {
        struct nlmsghdr nlh;
        struct tcmsg tcm;
    } req;
    memset(&req, 0, sizeof(req));
    req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct tcmsg));
    req.nlh.nlmsg_type = RTM_GETQDISC;
    req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.nlh.nlmsg_seq = 1;
    req.tcm.tcm_family = AF_UNSPEC;
    req.tcm.tcm_ifindex = (int)ifindex;

    struct sockaddr_nl kernel;
    memset(&kernel, 0, sizeof(kernel));
    kernel.nl_family = AF_NETLINK;

    int64_t deadline = now_ms() + 1500;
    stage = "send";
    if (wait_fd_until(fd, POLLOUT, deadline) != 0) goto fail;
    if (sendto(fd, &req, req.nlh.nlmsg_len, 0,
               (struct sockaddr *)&kernel, sizeof(kernel)) < 0) goto fail;

    int qdiscs = 0;
    int done = 0;
    int kernel_errno = 0;
    int netlink_messages = 0;
    stage = "recv";
    while (!done && netlink_messages < 16) {
        if (wait_fd_until(fd, POLLIN, deadline) != 0) goto fail;

        unsigned char buf[8192];
        ssize_t len = recv(fd, buf, sizeof(buf), 0);
        if (len < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            goto fail;
        }
        if (len == 0) {
            errno = ECONNRESET;
            goto fail;
        }
        netlink_messages++;

        unsigned int remaining = (unsigned int)len;
        struct nlmsghdr *nh = (struct nlmsghdr *)buf;
        while (remaining >= sizeof(*nh)
               && nh->nlmsg_len >= sizeof(*nh)
               && nh->nlmsg_len <= remaining) {
            if (nh->nlmsg_seq == 1) {
                if (nh->nlmsg_type == NLMSG_DONE) {
                    done = 1;
                    break;
                }
                if (nh->nlmsg_type == NLMSG_ERROR) {
                    if (nh->nlmsg_len >= NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
                        const struct nlmsgerr *err = (const struct nlmsgerr *)NLMSG_DATA(nh);
                        if (err->error != 0) {
                            kernel_errno = err->error;
                            done = 1;
                            break;
                        }
                    }
                } else if ((nh->nlmsg_type == RTM_NEWQDISC || nh->nlmsg_type == RTM_DELQDISC)
                           && nh->nlmsg_len >= NLMSG_LENGTH(sizeof(struct tcmsg))) {
                    struct tcmsg *tcm = (struct tcmsg *)NLMSG_DATA(nh);
                    if (tcm->tcm_ifindex == (int)ifindex) {
                        char kind[32] = "unknown";
                        int attrlen = TCA_PAYLOAD(nh);
                        struct rtattr *rta = TCA_RTA(tcm);
                        for (; RTA_OK(rta, attrlen); rta = RTA_NEXT(rta, attrlen)) {
                            if (rta->rta_type == TCA_KIND) {
                                size_t l = (size_t)RTA_PAYLOAD(rta);
                                if (l >= sizeof(kind)) l = sizeof(kind) - 1;
                                memcpy(kind, RTA_DATA(rta), l);
                                kind[l] = '\0';
                            }
                        }
                        for (char *q = kind; *q; ++q) {
                            if (*q < 0x20 || *q > 0x7e) *q = '?';
                        }
                        append(p, end,
                               "native.rtm_getqdisc.lo.qdisc.%d=kind=%s handle=0x%08x parent=0x%08x\n",
                               qdiscs++, kind, tcm->tcm_handle, tcm->tcm_parent);
                    }
                }
            }
            unsigned int step = NLMSG_ALIGN(nh->nlmsg_len);
            if (step == 0 || step > remaining) break;
            remaining -= step;
            nh = (struct nlmsghdr *)((char *)nh + step);
        }
    }

    if (kernel_errno != 0) {
        errno = kernel_errno < 0 ? -kernel_errno : kernel_errno;
        stage = "netlink";
        goto fail;
    }
    if (!done) {
        errno = ETIMEDOUT;
        goto fail;
    }
    append(p, end, "native.rtm_getqdisc.lo=ok qdisc_count=%d\n", qdiscs);
    goto done;

fail:
    saved = errno;
    append(p, end, "native.rtm_getqdisc.lo=error stage=%s errno=%s errno_num=%d\n",
           stage, errno_name(saved), saved);
done:
    if (fd >= 0) close(fd);
}

JNIEXPORT jstring JNICALL
Java_com_fastshare_app_TdlsSmuffProbeActivity_nativeProbe(JNIEnv *env, jclass clazz) {
    (void)clazz;
    char out[8192];
    char *p = out;
    char *end = out + sizeof(out);
    out[0] = '\0';

    append(&p, end, "native.scope=loopback_only_read_only\n");
    probe_so_meminfo(&p, end);
    probe_rtm_getqdisc(&p, end);
    append(&p, end, "native.probe=complete\n");
    return (*env)->NewStringUTF(env, out);
}
