/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * Description: urma_diag TCP control plane implementation
 * Author: qianguoxin
 * Create: 2026-12-07
 * Note:
 * History: 2026-12-07   create file
 */

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "diag.h"
#include "diag_ctrl.h"

#define DIAG_MAX_CONNECTIONS (10)
/* max length of a decimal port/service string (uint16 port + '\0') */
#define DIAG_SERVICE_STR_LEN (32)
/* sync tags are short literals ("start"/"end"/"warm") */
#define DIAG_SYNC_TAG_MAX (16)

typedef struct diag_ctrl_ctx {
    int listen_fd;
    int *sock_fd;
    uint32_t sock_num;
} diag_ctrl_ctx_t;

static diag_ctrl_ctx_t g_ctrl = { .listen_fd = -1, .sock_fd = NULL, .sock_num = 0 };

static int send_all(int fd, const char *buf, int size)
{
    int total = 0;

    while (total < size) {
        struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
        ssize_t n;
        int pr;

        pr = poll(&pfd, 1, DIAG_SYNC_TIMEOUT_MS);
        if (pr == 0) {
            DIAG_ERROR("urma_diag: send timeout\n");
            return -1;
        }
        if (pr < 0) {
            if (errno == EINTR) {
                /* poll() is never restarted after a signal: without this check
                 * a Ctrl-C would be swallowed and the wait resumed. */
                if (g_diag_stop) {
                    DIAG_ERROR("urma_diag: send interrupted\n");
                    return -1;
                }
                continue;
            }
            DIAG_ERROR("urma_diag: send poll failed, errno=%d\n", errno);
            return -1;
        }
        n = send(fd, buf + total, (size_t)(size - total), MSG_NOSIGNAL);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) {
                if (g_diag_stop) {
                    DIAG_ERROR("urma_diag: send interrupted\n");
                    return -1;
                }
                continue;
            }
            DIAG_ERROR("urma_diag: send failed, errno=%d\n", errno);
            return -1;
        }
        total += (int)n;
    }
    return 0;
}

static int recv_all(int fd, char *buf, int size, int timeout_ms)
{
    int total = 0;

    while (total < size) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        ssize_t n;
        int pr;

        pr = poll(&pfd, 1, timeout_ms);
        if (pr == 0) {
            DIAG_ERROR("urma_diag: recv timeout\n");
            return -1;
        }
        if (pr < 0) {
            if (errno == EINTR) {
                /* also covers the infinite read-tail wait: Ctrl-C must be able
                 * to break it (poll() is never restarted after a signal). */
                if (g_diag_stop) {
                    DIAG_ERROR("urma_diag: recv interrupted\n");
                    return -1;
                }
                continue;
            }
            DIAG_ERROR("urma_diag: recv poll failed, errno=%d\n", errno);
            return -1;
        }
        n = recv(fd, buf + total, (size_t)(size - total), 0);
        if (n == 0) {
            DIAG_ERROR("urma_diag: peer closed connection\n");
            return -1;
        }
        if (n < 0) {
            if (errno == EINTR) {
                if (g_diag_stop) {
                    DIAG_ERROR("urma_diag: recv interrupted\n");
                    return -1;
                }
                continue;
            }
            DIAG_ERROR("urma_diag: recv failed, errno=%d\n", errno);
            return -1;
        }
        total += (int)n;
    }
    return 0;
}

/* SO_REUSEADDR lets a restarted server rebind during TIME_WAIT. SO_REUSEPORT
 * is deliberately not set: two servers started by mistake on the same port
 * would both bind successfully and the kernel would spread the clients over
 * them, which is exactly the kind of misconfiguration a diag tool should surface. */
static int ip_set_sockopts(int fd)
{
    int one = 1;

    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) < 0) {
        DIAG_ERROR("urma_diag: setsockopt SO_REUSEADDR failed\n");
        return -1;
    }
    if (setsockopt(fd, SOL_TCP, TCP_NODELAY, &one, sizeof(one)) < 0) {
        DIAG_ERROR("urma_diag: setsockopt TCP_NODELAY failed\n");
        return -1;
    }
    return 0;
}

/* connect() with a bounded wait: a blocking connect to an unreachable peer
 * otherwise sits in the kernel SYN retry for minutes before failing. */
static int connect_timeout(int fd, const struct sockaddr *addr, socklen_t addrlen, int timeout_ms)
{
    struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
    int flags = fcntl(fd, F_GETFL, 0);
    int ret;

    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        return -1;
    }
    ret = connect(fd, addr, addrlen);
    if (ret != 0 && errno == EINPROGRESS) {
        int pr;
        int err = 0;
        socklen_t errlen = sizeof(err);

        do {
            pr = poll(&pfd, 1, timeout_ms);
        } while (pr < 0 && errno == EINTR && !g_diag_stop);
        if (pr == 1 && getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &errlen) == 0 && err == 0) {
            ret = 0;
        } else {
            ret = -1;
        }
    }
    (void)fcntl(fd, F_SETFL, flags);
    return ret;
}

static int alloc_sock(uint32_t num)
{
    g_ctrl.sock_fd = calloc(num, sizeof(int));
    if (g_ctrl.sock_fd == NULL) {
        return -1;
    }
    g_ctrl.sock_num = num;
    for (uint32_t i = 0; i < num; i++) {
        g_ctrl.sock_fd[i] = -1;
    }
    g_ctrl.listen_fd = -1;
    return 0;
}

static void cleanup_sock(void)
{
    if (g_ctrl.listen_fd >= 0) {
        (void)close(g_ctrl.listen_fd);
        g_ctrl.listen_fd = -1;
    }
    if (g_ctrl.sock_fd != NULL) {
        for (uint32_t i = 0; i < g_ctrl.sock_num; i++) {
            if (g_ctrl.sock_fd[i] >= 0) {
                (void)close(g_ctrl.sock_fd[i]);
                g_ctrl.sock_fd[i] = -1;
            }
        }
        free(g_ctrl.sock_fd);
    }
    g_ctrl.sock_fd = NULL;
    g_ctrl.sock_num = 0;
}

static int client_connect(const diag_config_t *cfg)
{
    struct addrinfo hints = { 0 }, *res = NULL, *tmp;
    char service[DIAG_SERVICE_STR_LEN];
    uint32_t i;

    if (alloc_sock(cfg->pair_num) != 0) {
        return -1;
    }
    hints.ai_family = cfg->enable_ipv6 ? AF_INET6 : AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    for (i = 0; i < cfg->pair_num; i++) {
        (void)snprintf(service, sizeof(service), "%u", cfg->port + i);
        if (getaddrinfo(cfg->server_ip, service, &hints, &res) != 0) {
            DIAG_ERROR("urma_diag: resolve %s:%s failed\n", cfg->server_ip, service);
            goto err;
        }
        for (tmp = res; tmp != NULL; tmp = tmp->ai_next) {
            g_ctrl.sock_fd[i] = socket(tmp->ai_family, tmp->ai_socktype, tmp->ai_protocol);
            if (g_ctrl.sock_fd[i] < 0) {
                continue;
            }
            if (cfg->bind_ip != NULL) {
                struct addrinfo bh = { 0 }, *bres = NULL;
                bh.ai_family = hints.ai_family;
                bh.ai_socktype = SOCK_STREAM;
                if (getaddrinfo(cfg->bind_ip, NULL, &bh, &bres) != 0 || bres == NULL) {
                    DIAG_ERROR("urma_diag: resolve bind_ip %s failed\n", cfg->bind_ip);
                    (void)close(g_ctrl.sock_fd[i]);
                    g_ctrl.sock_fd[i] = -1;
                    goto err;
                }
                if (bind(g_ctrl.sock_fd[i], bres->ai_addr, bres->ai_addrlen) != 0) {
                    DIAG_ERROR("urma_diag: bind %s failed errno=%d\n", cfg->bind_ip, errno);
                    freeaddrinfo(bres);
                    (void)close(g_ctrl.sock_fd[i]);
                    g_ctrl.sock_fd[i] = -1;
                    goto err;
                }
                freeaddrinfo(bres);
            }
            if (connect_timeout(g_ctrl.sock_fd[i], tmp->ai_addr, tmp->ai_addrlen,
                                DIAG_CONNECT_TIMEOUT_MS) == 0) {
                break;
            }
            (void)close(g_ctrl.sock_fd[i]);
            g_ctrl.sock_fd[i] = -1;
        }
        freeaddrinfo(res);
        res = NULL;
        if (g_ctrl.sock_fd[i] < 0) {
            DIAG_ERROR("urma_diag: connect %s:%u failed\n", cfg->server_ip, cfg->port + i);
            goto err;
        }
        (void)ip_set_sockopts(g_ctrl.sock_fd[i]);
    }
    return 0;
err:
    if (res != NULL) {
        freeaddrinfo(res);
    }
    cleanup_sock();
    return -1;
}

static int server_connect(const diag_config_t *cfg)
{
    struct addrinfo hints = { 0 }, *res = NULL, *tmp;
    char service[DIAG_SERVICE_STR_LEN];
    uint32_t accept_num = 0;

    if (alloc_sock(cfg->pair_num) != 0) {
        return -1;
    }
    hints.ai_flags = AI_PASSIVE;
    hints.ai_family = cfg->enable_ipv6 ? AF_INET6 : AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    (void)snprintf(service, sizeof(service), "%u", cfg->port);
    if (getaddrinfo(cfg->bind_ip, service, &hints, &res) != 0) {
        DIAG_ERROR("urma_diag: resolve listen addr failed\n");
        goto err;
    }
    for (tmp = res; tmp != NULL; tmp = tmp->ai_next) {
        g_ctrl.listen_fd = socket(tmp->ai_family, tmp->ai_socktype, tmp->ai_protocol);
        if (g_ctrl.listen_fd < 0) {
            continue;
        }
        if (ip_set_sockopts(g_ctrl.listen_fd) == 0 &&
            bind(g_ctrl.listen_fd, tmp->ai_addr, tmp->ai_addrlen) == 0) {
            break;
        }
        (void)close(g_ctrl.listen_fd);
        g_ctrl.listen_fd = -1;
    }
    if (g_ctrl.listen_fd < 0 || listen(g_ctrl.listen_fd, DIAG_MAX_CONNECTIONS) != 0) {
        DIAG_ERROR("urma_diag: listen on port %u failed\n", cfg->port);
        goto err;
    }
    DIAG_INFO("-------------------------------\n");
    DIAG_INFO("   Waiting for client to connect...\n");

    while (accept_num < cfg->pair_num) {
        g_ctrl.sock_fd[accept_num] = accept(g_ctrl.listen_fd, NULL, 0);
        if (g_ctrl.sock_fd[accept_num] < 0) {
            DIAG_ERROR("urma_diag: accept failed\n");
            goto err;
        }
        (void)ip_set_sockopts(g_ctrl.sock_fd[accept_num]);
        accept_num++;
    }
    freeaddrinfo(res);
    (void)close(g_ctrl.listen_fd);
    g_ctrl.listen_fd = -1;
    return 0;
err:
    if (res != NULL) {
        freeaddrinfo(res);
    }
    cleanup_sock();
    return -1;
}

int diag_ctrl_establish(const diag_config_t *cfg)
{
    if (cfg->server_ip != NULL) {
        return client_connect(cfg);
    }
    return server_connect(cfg);
}

void diag_ctrl_close(void)
{
    cleanup_sock();
    /* cfg->server_ip / bind_ip / pattern_str are owned and freed by
     * diag_destroy_cfg (single ownership, avoid double-free). */
}

/* return the connected socket of pair @index, or -1 when it is not open */
static int sock_fd_get(uint32_t index)
{
    if (g_ctrl.sock_fd == NULL || index >= g_ctrl.sock_num) {
        return -1;
    }
    return g_ctrl.sock_fd[index];
}

int diag_sync_data_timeout(const diag_config_t *cfg, uint32_t index, int size,
                           char *local, char *remote, int timeout_ms)
{
    int fd = sock_fd_get(index);

    (void)cfg;
    if (fd < 0) {
        return -1;
    }
    if (send_all(fd, local, size) != 0 || recv_all(fd, remote, size, timeout_ms) != 0) {
        return -1;
    }
    return 0;
}

int diag_sync_data(const diag_config_t *cfg, uint32_t index, int size, char *local, char *remote)
{
    return diag_sync_data_timeout(cfg, index, size, local, remote, DIAG_SYNC_TIMEOUT_MS);
}

int diag_sync_time_timeout(const diag_config_t *cfg, uint32_t index, const char *tag,
                           int timeout_ms)
{
    /* sync tags are short literals ("start"/"end"/"warm") */
    char buf[DIAG_SYNC_TAG_MAX];
    int len = (int)strlen(tag);
    int ret;

    if ((size_t)len >= sizeof(buf)) {
        DIAG_ERROR("urma_diag: sync tag too long\n");
        return -1;
    }
    ret = diag_sync_data_timeout(cfg, index, len, (char *)tag, buf, timeout_ms);
    if (ret == 0) {
        ret = (memcmp(tag, buf, (size_t)len) == 0) ? 0 : -1;
    }
    return ret;
}

int diag_sync_time(const diag_config_t *cfg, uint32_t index, const char *tag)
{
    return diag_sync_time_timeout(cfg, index, tag, DIAG_SYNC_TIMEOUT_MS);
}

ssize_t diag_comm_send(const diag_config_t *cfg, uint32_t index, const void *buf, size_t size)
{
    int fd = sock_fd_get(index);

    (void)cfg;
    if (fd < 0) {
        return -1;
    }
    return send(fd, buf, size, MSG_NOSIGNAL);
}

ssize_t diag_comm_recv(const diag_config_t *cfg, uint32_t index, void *buf, size_t size)
{
    int fd = sock_fd_get(index);

    (void)cfg;
    if (fd < 0) {
        return -1;
    }
    return recv(fd, buf, size, 0);
}

ssize_t diag_comm_peek(const diag_config_t *cfg, uint32_t index, void *buf, size_t size)
{
    int fd = sock_fd_get(index);

    (void)cfg;
    if (fd < 0) {
        return -1;
    }
    return recv(fd, buf, size, MSG_PEEK);
}

int diag_comm_poll(const diag_config_t *cfg, uint32_t index, int timeout_ms)
{
    struct pollfd pfd;
    int fd = sock_fd_get(index);

    (void)cfg;
    if (fd < 0) {
        return -1;
    }
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    return poll(&pfd, 1, timeout_ms);
}

int diag_ctrl_handshake(const diag_config_t *cfg)
{
    diag_hello_t local, remote;
    uint32_t i;

    local.magic = DIAG_MAGIC;
    local.ver_major = DIAG_VER_MAJOR;
    local.ver_minor = DIAG_VER_MINOR;
    /* capability is static (tool supported features), not per-run config */
    local.capability = DIAG_CAP_PATTERN_STR | DIAG_CAP_PAIR_NUM;

    for (i = 0; i < cfg->pair_num; i++) {
        if (diag_sync_data(cfg, i, (int)sizeof(diag_hello_t), (char *)&local, (char *)&remote) != 0) {
            return -1;
        }
        if (remote.magic != DIAG_MAGIC) {
            DIAG_ERROR("urma_diag: handshake magic mismatch\n");
            return -1;
        }
        if (remote.ver_major != DIAG_VER_MAJOR) {
            DIAG_ERROR("urma_diag: version major mismatch (peer %u.%u)\n",
                       remote.ver_major, remote.ver_minor);
            return -1;
        }
        if ((local.capability & remote.capability) != local.capability) {
            DIAG_ERROR("urma_diag: peer lacks required capability\n");
            return -1;
        }
    }
    return 0;
}

int diag_ctrl_exchange_cfg(diag_config_t *cfg)
{
    diag_cfg_exchange_t local, remote;
    bool is_client = (cfg->server_ip != NULL);
    uint32_t i;

    local.op = (uint32_t)cfg->op;
    local.size = cfg->size;
    local.l = cfg->l;
    local.jettys = cfg->jettys;
    local.pair_flag = cfg->pair_flag ? 1U : 0U;
    local.cq_mod = cfg->cq_mod;
    local.trans_mode = (uint32_t)cfg->trans_mode;
    local.pattern_index = cfg->pattern.pattern_index;
    local.pattern_seed = cfg->pattern.pattern_seed;
    local.iters = cfg->iters;

    for (i = 0; i < cfg->pair_num; i++) {
        if (diag_sync_data(cfg, i, (int)sizeof(diag_cfg_exchange_t),
                           (char *)&local, (char *)&remote) != 0) {
            return -1;
        }
        /* Hard fields must match */
        if (remote.op != local.op || remote.size != local.size || remote.l != local.l ||
            remote.cq_mod != local.cq_mod || remote.trans_mode != local.trans_mode ||
            remote.pattern_index != local.pattern_index ||
            remote.pattern_seed != local.pattern_seed) {
            DIAG_ERROR("urma_diag: hard config mismatch with peer\n");
            return -1;
        }
        /* jettys must match only when both ends run non-pair mode: a pair-mode
         * server may legitimately face non-pair clients with jettys=1 (N->1) */
        if (!cfg->pair_flag && remote.pair_flag == 0 && remote.jettys != local.jettys) {
            DIAG_ERROR("urma_diag: jettys mismatch with peer\n");
            return -1;
        }
        /* Soft: iters, client wins */
        if (!is_client) {
            cfg->iters = remote.iters;
            DIAG_INFO("urma_diag: iters follows client = %u\n", (unsigned)remote.iters);
        }

        /* Hard: pattern_str content must match when pattern_index == 4 */
        if (cfg->pattern.pattern_index == DIAG_PATTERN_STR) {
            uint32_t local_len;
            uint32_t remote_len = 0;
            char *remote_str;

            if (cfg->pattern.pattern_str == NULL) {
                DIAG_ERROR("urma_diag: pattern_str is NULL\n");
                return -1;
            }
            local_len = (uint32_t)strlen(cfg->pattern.pattern_str);

            if (diag_sync_data(cfg, i, (int)sizeof(uint32_t),
                               (char *)&local_len, (char *)&remote_len) != 0) {
                return -1;
            }
            if (remote_len != local_len) {
                DIAG_ERROR("urma_diag: pattern_str length mismatch\n");
                return -1;
            }
            remote_str = calloc(1, (size_t)remote_len + 1);
            if (remote_str == NULL) {
                return -1;
            }
            if (diag_sync_data(cfg, i, (int)local_len,
                               (char *)cfg->pattern.pattern_str, remote_str) != 0 ||
                strcmp(cfg->pattern.pattern_str, remote_str) != 0) {
                DIAG_ERROR("urma_diag: pattern_str content mismatch\n");
                free(remote_str);
                return -1;
            }
            free(remote_str);
        }
    }
    return 0;
}
