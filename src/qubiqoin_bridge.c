#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "json_mini.h"
#include "kh_common.h"
#include "kh_ref.h"
#include "qbq_addr.h"

#define MAX_JOBS        16
#define MAX_CLIENTS     128
#define HTTP_BUF_SZ     (256 * 1024)
#define LINE_BUF_SZ     (16 * 1024)

typedef struct {
    uint64_t stratum_id;
    uint64_t node_job_id;
    uint64_t height;
    uint64_t epoch;
    uint32_t pairs;
    uint64_t diff_lo, diff_hi;
    uint64_t share_diff_lo, share_diff_hi;
    uint32_t pow_hash_words[8];
    uint32_t share_target[8];
    uint32_t block_target[8];
    char job_id_str[32];
    char pow_hash_hex[65];
    char seed_hex[65];
    char prev_hex[65];
    char share_target_hex[65];
    bool valid;
} BridgeJob;

/* All wallet membership and job rings are protected by g_clients_lock.
 * A poller copies the address before doing I/O and checks it again on return. */
typedef struct {
    char address[91];
    uint8_t commitment[32];
    unsigned clients;
    BridgeJob jobs[MAX_JOBS];
    size_t head;
} Wallet;

static Wallet g_wallets[MAX_CLIENTS];

typedef struct {
    Wallet *wallet;
    int fd;
    bool active;
    bool subscribed;
    bool authorized;
    uint16_t extranonce1;
    char worker[64];
    unsigned accepted, stale, invalid, blocks;
    double since, last, work;
    char peer[64];
    pthread_mutex_t send_lock;
} StratumClient;

static volatile sig_atomic_t g_stop = 0;

static char g_node_host[256];
static char g_node_port[16];
static char g_listen_ip[64];
static int  g_listen_port;
static int  g_poll_ms;
static uint8_t g_genesis_hash[32];
static QbqNetwork g_network = QBQ_NET_MAINNET;
static KhParams g_pow_params;

static uint64_t g_next_stratum_id = 1;

static pthread_mutex_t g_cache_lock = PTHREAD_MUTEX_INITIALIZER;
static KhCache g_cache;
static bool g_cache_ready = false;
static uint64_t g_cache_epoch = UINT64_MAX;

static pthread_mutex_t g_poll_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_poll_cond = PTHREAD_COND_INITIALIZER;
static bool g_poll_wake = false;

static pthread_mutex_t g_clients_lock = PTHREAD_MUTEX_INITIALIZER;
static StratumClient g_clients[MAX_CLIENTS];
static uint16_t g_next_en1 = 1;

static atomic_uint_fast64_t g_shares_accepted = 0;
static atomic_uint_fast64_t g_blocks_accepted = 0;
static atomic_uint_fast64_t g_shares_stale    = 0;
static atomic_uint_fast64_t g_shares_rejected = 0;
static atomic_uint_fast64_t g_work_sum        = 0;
static double g_start_time = 0.0;

static double now_mono(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void get_latest_job(BridgeJob *out);
static void wake_poller(void);
#include "dashboard.h"

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool hex2bin(const char *hex, uint8_t *out, size_t n) {
    if (strlen(hex) != 2u * n) return false;
    for (size_t i = 0; i < n; i++) {
        int hi = hexval(hex[2 * i]);
        int lo = hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static void bin2hex(const uint8_t *in, size_t n, char *out) {
    static const char H[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i]     = H[(in[i] >> 4) & 0xf];
        out[2 * i + 1] = H[in[i] & 0xf];
    }
    out[2 * n] = '\0';
}

static void words_to_hex_le(const uint32_t w[8], char out[65]) {
    uint8_t b[32];
    for (int i = 0; i < 8; i++) {
        b[4 * i + 0] = (uint8_t)(w[i] & 0xffu);
        b[4 * i + 1] = (uint8_t)((w[i] >> 8) & 0xffu);
        b[4 * i + 2] = (uint8_t)((w[i] >> 16) & 0xffu);
        b[4 * i + 3] = (uint8_t)((w[i] >> 24) & 0xffu);
    }
    bin2hex(b, 32u, out);
}

static uint64_t read_le64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= ((uint64_t)p[i]) << (8 * i);
    return v;
}

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

/* =========================================================================
 * TCP & HTTP/1.1 Helpers
 * ========================================================================= */

static int tcp_connect(const char *host, const char *port, int timeout_sec) {
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    int rc = getaddrinfo(host, port, &hints, &res);
    if (rc != 0 || !res) return -1;

    int fd = -1;
    for (struct addrinfo *p = res; p; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv = { timeout_sec, 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        if (connect(fd, p->ai_addr, p->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

static bool send_all(int fd, const char *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return false;
        }
        sent += (size_t)n;
    }
    return true;
}

static int http_request(const char *method, const char *path, const char *body,
                        char *resp_buf, size_t resp_cap, size_t *resp_len_out) {
    int fd = tcp_connect(g_node_host, g_node_port, 5);
    if (fd < 0) return -1;

    size_t blen = body ? strlen(body) : 0;
    char req[4096];
    int hlen;
    if (body) {
        hlen = snprintf(req, sizeof(req),
                        "%s %s HTTP/1.1\r\n"
                        "Host: %s:%s\r\n"
                        "Content-Type: application/json\r\n"
                        "Content-Length: %zu\r\n"
                        "Connection: close\r\n\r\n",
                        method, path, g_node_host, g_node_port, blen);
    } else {
        hlen = snprintf(req, sizeof(req),
                        "%s %s HTTP/1.1\r\n"
                        "Host: %s:%s\r\n"
                        "Connection: close\r\n\r\n",
                        method, path, g_node_host, g_node_port);
    }
    if (hlen <= 0 || (size_t)hlen >= sizeof(req) ||
        !send_all(fd, req, (size_t)hlen) ||
        (blen > 0 && !send_all(fd, body, blen))) {
        close(fd);
        return -1;
    }

    char *raw = (char *)malloc(HTTP_BUF_SZ);
    if (!raw) { close(fd); return -1; }
    size_t total = 0;
    while (total + 1 < HTTP_BUF_SZ) {
        ssize_t n = recv(fd, raw + total, HTTP_BUF_SZ - 1 - total, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    raw[total] = '\0';
    close(fd);

    char *hdr_end = strstr(raw, "\r\n\r\n");
    if (!hdr_end) { free(raw); return -1; }

    int status = 0;
    if (sscanf(raw, "HTTP/%*d.%*d %d", &status) != 1) {
        free(raw);
        return -1;
    }

    size_t body_off = (size_t)(hdr_end + 4 - raw);
    size_t body_len = total - body_off;
    if (body_len >= resp_cap) body_len = resp_cap - 1;
    memcpy(resp_buf, raw + body_off, body_len);
    resp_buf[body_len] = '\0';
    if (resp_len_out) *resp_len_out = body_len;
    free(raw);
    return status;
}

/* =========================================================================
 * Template Verification & Cache Management
 * ========================================================================= */

static void ensure_cache_epoch(uint64_t epoch) {
    pthread_mutex_lock(&g_cache_lock);
    if (!g_cache_ready || g_cache_epoch != epoch) {
        double t0 = now_mono();
        if (g_cache_ready) kh_cache_free(&g_cache);
        kh_cache_init(&g_cache, &g_pow_params, g_genesis_hash, epoch);
        g_cache_epoch = epoch;
        g_cache_ready = true;
        bridge_log(stdout, "[bridge] Built KryptoHash epoch %llu cache in %.3f s\n",
               (unsigned long long)epoch, now_mono() - t0);
        fflush(stdout);
    }
    pthread_mutex_unlock(&g_cache_lock);
}

static bool verify_and_build_job(const char *json, size_t len, const uint8_t commitment[32], BridgeJob *out) {
    memset(out, 0, sizeof(*out));
    char hdr_hex[602], seed_hex[66], prev_hex[66];
    uint64_t node_job_id = 0, height = 0, epoch = 0;
    uint64_t d_lo = 0, d_hi = 0, sd_lo = 0, sd_hi = 0;

    if (!jm_get_u64(json, len, "job_id", &node_job_id) ||
        !jm_get_str(json, len, "header", hdr_hex, sizeof(hdr_hex)) ||
        !jm_get_u64(json, len, "height", &height) ||
        !jm_get_u64(json, len, "epoch", &epoch) ||
        !jm_get_u128(json, len, "difficulty", &d_lo, &d_hi) ||
        !jm_get_u128(json, len, "share_difficulty", &sd_lo, &sd_hi) ||
        !jm_get_str(json, len, "seed", seed_hex, sizeof(seed_hex)) ||
        !jm_get_str(json, len, "prev", prev_hex, sizeof(prev_hex))) {
        return false;
    }

    uint8_t hdr_bytes[300], seed_bytes[32];
    if (!hex2bin(hdr_hex, hdr_bytes, 300u) || !hex2bin(seed_hex, seed_bytes, 32u)) {
        return false;
    }

    /* Verify header integrity & payout commitment */
    if (memcmp(hdr_bytes + 236, commitment, 32u) != 0) {
        bridge_log(stderr, "[bridge] REFUSING template: header.miner != requesting wallet\n");
        return false;
    }
    if (read_le64(hdr_bytes + 4) != height || height == 0) {
        bridge_log(stderr, "[bridge] REFUSING template: height mismatch\n");
        return false;
    }
    if (read_le64(hdr_bytes + 292) != 0ULL) {
        bridge_log(stderr, "[bridge] REFUSING template: non-zero initial nonce\n");
        return false;
    }
    if (read_le64(hdr_bytes + 276) != d_lo || read_le64(hdr_bytes + 284) != d_hi ||
        (d_lo == 0 && d_hi == 0)) {
        bridge_log(stderr, "[bridge] REFUSING template: difficulty mismatch\n");
        return false;
    }
    if (kh_epoch_of(height) != epoch) {
        bridge_log(stderr, "[bridge] REFUSING template: epoch mismatch\n");
        return false;
    }

    uint8_t exp_seed[32];
    kh_epoch_seed(g_genesis_hash, epoch, exp_seed);
    if (memcmp(seed_bytes, exp_seed, 32u) != 0) {
        bridge_log(stderr, "[bridge] REFUSING template: epoch_seed mismatch (wrong network/chain)\n");
        return false;
    }

    __uint128_t full_d = ((__uint128_t)d_hi << 64) | (__uint128_t)d_lo;
    __uint128_t exp_sd = full_d / 32u;
    if (exp_sd == 0) exp_sd = 1;
    __uint128_t got_sd = ((__uint128_t)sd_hi << 64) | (__uint128_t)sd_lo;
    if (got_sd != exp_sd) {
        bridge_log(stderr, "[bridge] REFUSING template: share_difficulty mismatch\n");
        return false;
    }

    /* pow_hash = H("Qubiqoin/header/pow", header[0..292]) */
    uint8_t pow_hash[32];
    kh_tagged("Qubiqoin/header/pow", hdr_bytes, 292u, pow_hash);

    out->node_job_id = node_job_id;
    out->height = height;
    out->epoch = epoch;
    out->pairs = kh_dataset_pairs(&g_pow_params, epoch);
    out->diff_lo = d_lo;
    out->diff_hi = d_hi;
    out->share_diff_lo = sd_lo;
    out->share_diff_hi = sd_hi;
    kh_header_words(pow_hash, out->pow_hash_words);
    kh_target_from_difficulty(sd_lo, sd_hi, out->share_target);
    kh_target_from_difficulty(d_lo, d_hi, out->block_target);
    bin2hex(pow_hash, 32u, out->pow_hash_hex);
    memcpy(out->seed_hex, seed_hex, 65u);
    memcpy(out->prev_hex, prev_hex, 65u);
    words_to_hex_le(out->share_target, out->share_target_hex);
    out->valid = true;
    return true;
}

/* =========================================================================
 * Stratum Client Broadcast & Handler
 * ========================================================================= */

static void client_send_line(StratumClient *c, const char *line) {
    size_t len = strlen(line);
    pthread_mutex_lock(&c->send_lock);
    if (c->active && c->fd >= 0) {
        send_all(c->fd, line, len);
    }
    pthread_mutex_unlock(&c->send_lock);
}

static void format_notify(const BridgeJob *job, bool clean, char *out, size_t cap) {
    snprintf(out, cap,
             "{\"id\":null,\"method\":\"mining.notify\",\"params\":[\"%s\",\"%s\",\"%s\",%llu,%llu,\"%s\",%s]}\n",
             job->job_id_str,
             job->pow_hash_hex,
             job->seed_hex,
             (unsigned long long)job->height,
             (unsigned long long)job->epoch,
             job->share_target_hex,
             clean ? "true" : "false");
}

static void send_job(StratumClient *c, const BridgeJob *job, bool clean) {
    char msg[1024];
    snprintf(msg, sizeof(msg),
             "{\"id\":null,\"method\":\"mining.set_target\",\"params\":[\"%s\"]}\n",
             job->share_target_hex);
    client_send_line(c, msg);
    format_notify(job, clean, msg, sizeof(msg));
    client_send_line(c, msg);
}

static BridgeJob *latest(Wallet *w) {
    return &w->jobs[(w->head + MAX_JOBS - 1) % MAX_JOBS];
}

/* Dashboard only. Never use a global latest job to serve a miner. */
static void get_latest_job(BridgeJob *out) {
    pthread_mutex_lock(&g_clients_lock);
    for (size_t i = 0; i < MAX_CLIENTS; i++) {
        Wallet *w = &g_wallets[i];
        if (w->clients && latest(w)->stratum_id > out->stratum_id) *out = *latest(w);
    }
    pthread_mutex_unlock(&g_clients_lock);
}

static bool lookup_job(Wallet *w, const char *id, BridgeJob *out) {
    bool found = false;
    pthread_mutex_lock(&g_clients_lock);
    for (size_t i = 0; i < MAX_JOBS; i++) {
        if (w->jobs[i].valid && !strcmp(w->jobs[i].job_id_str, id)) {
            *out = w->jobs[i];
            found = true;
            break;
        }
    }
    pthread_mutex_unlock(&g_clients_lock);
    return found;
}

static void detach_wallet(StratumClient *c) {
    if (c->wallet) c->wallet->clients--;
    c->wallet = NULL;
    c->authorized = false;
}

static Wallet *find_wallet(const char *address, const uint8_t commitment[32]) {
    Wallet *unused = NULL;
    for (size_t i = 0; i < MAX_CLIENTS; i++) {
        Wallet *w = &g_wallets[i];
        if (!w->clients) unused = w;
        else if (!strcmp(w->address, address)) return w;
    }
    /* At most MAX_CLIENTS - 1 other authorized connections exist. */
    if (!unused) return NULL;
    memset(unused, 0, sizeof(*unused));
    strcpy(unused->address, address);
    memcpy(unused->commitment, commitment, 32);
    return unused;
}

static bool parse_login(const char *line, size_t len, char address[91],
                        uint8_t commitment[32], char worker[64]) {
    const char *params, *login;
    size_t plen, n;
    if (!jm_find_key(line, len, "params", &params, &plen) ||
        !jm_array_get(params, plen, 0, &login, &n) || n < 3 ||
        login[0] != '"' || login[n-1] != '"') return false;
    login++;
    n -= 2;
    const char *dot = memchr(login, '.', n);
    size_t alen = dot ? (size_t)(dot - login) : n;
    if (!alen || alen > 90 || memchr(login, '\0', n)) return false;
    memcpy(address, login, alen);
    address[alen] = '\0';
    QbqNetwork net;
    if (!qbq_address_decode(address, &net, commitment) || net != g_network) return false;
    for (size_t i = 0; i < alen; i++) address[i] = (char)tolower((unsigned char)address[i]);
    if (dot && n > alen + 1) {
        size_t count = n - alen - 1;
        if (count > 63) count = 63;
        memcpy(worker, dot + 1, count);
        worker[count] = '\0';
        printable(worker);
    } else strcpy(worker, "worker");
    return true;
}

static bool parse_nonce_str(const char *s, uint16_t en1, uint64_t *nonce_out) {
    size_t len = strlen(s);
    if (len == 16u) {
        char *endp = NULL;
        uint64_t v = strtoull(s, &endp, 16);
        if (!endp || *endp != '\0') return false;
        *nonce_out = v;
        return true;
    }
    if (len == 12u) {
        char *endp = NULL;
        uint64_t lo = strtoull(s, &endp, 16);
        if (!endp || *endp != '\0') return false;
        *nonce_out = ((uint64_t)en1 << 48) | (lo & 0x0000ffffffffffffULL);
        return true;
    }
    return false;
}

static void handle_stratum_line(StratumClient *c, const char *line, size_t len) {
    const char *id_vs = NULL; size_t id_vl = 0;
    char id_raw[64] = "null";
    if (jm_find_key(line, len, "id", &id_vs, &id_vl) && id_vl < sizeof(id_raw)) {
        memcpy(id_raw, id_vs, id_vl);
        id_raw[id_vl] = '\0';
    }

    char method[64];
    if (!jm_get_str(line, len, "method", method, sizeof(method))) return;

    char reply[1024];
    if (strcmp(method, "mining.subscribe") == 0) {
        c->subscribed = true;
        snprintf(reply, sizeof(reply),
                 "{\"id\":%s,\"result\":[[[\"mining.notify\",\"%04x\"]],\"%04x\",6],\"error\":null}\n",
                 id_raw, c->extranonce1, c->extranonce1);
        client_send_line(c, reply);
        return;
    }

    if (strcmp(method, "mining.authorize") == 0) {
        char address[91], worker[64];
        uint8_t commitment[32];
        bool valid = parse_login(line, len, address, commitment, worker);
        pthread_mutex_lock(&g_clients_lock);
        if (!valid || !c->wallet || strcmp(c->wallet->address, address)) {
            detach_wallet(c);
            if (valid) c->wallet = find_wallet(address, commitment);
            if (c->wallet) {
                c->wallet->clients++;
                c->since = now_mono();
                c->last = c->work = 0;
                c->accepted = c->stale = c->invalid = c->blocks = 0;
            }
        }
        if (!c->wallet) {
            pthread_mutex_unlock(&g_clients_lock);
            snprintf(reply, sizeof(reply),
                     "{\"id\":%s,\"result\":false,\"error\":[24,\"Invalid payout address or network\",null]}\n", id_raw);
            client_send_line(c, reply);
            return;
        }
        strcpy(c->worker, worker);
        c->authorized = true;
        snprintf(reply, sizeof(reply), "{\"id\":%s,\"result\":true,\"error\":null}\n", id_raw);
        client_send_line(c, reply);
        BridgeJob *job = latest(c->wallet);
        bool pending = !job->valid;
        if (!pending) send_job(c, job, true);
        pthread_mutex_unlock(&g_clients_lock);
        if (pending) wake_poller();
        bridge_log(stdout, "[stratum] Authorized %s (%s) en1=%04x\n", c->worker, c->peer, c->extranonce1);
        fflush(stdout);
        return;
    }

    if (strcmp(method, "mining.submit") == 0) {
        if (!c->authorized) {
            snprintf(reply, sizeof(reply),
                     "{\"id\":%s,\"result\":false,\"error\":[24,\"Unauthorized worker\",null]}\n", id_raw);
            client_send_line(c, reply);
            return;
        }
        const char *p_vs = NULL; size_t p_vl = 0;
        const char *e1 = NULL, *e2 = NULL; size_t e1l = 0, e2l = 0;
        char job_id_str[32], nonce_hex[32];
        if (!jm_find_key(line, len, "params", &p_vs, &p_vl) ||
            !jm_array_get(p_vs, p_vl, 1, &e1, &e1l) ||
            !jm_array_get(p_vs, p_vl, 2, &e2, &e2l) ||
            !jm_elem_str(e1, e1l, job_id_str, sizeof(job_id_str)) ||
            !jm_elem_str(e2, e2l, nonce_hex, sizeof(nonce_hex))) {
            snprintf(reply, sizeof(reply),
                     "{\"id\":%s,\"result\":false,\"error\":[20,\"Invalid submit params\",null]}\n", id_raw);
            client_send_line(c, reply);
            return;
        }

        uint64_t nonce = 0;
        if (!parse_nonce_str(nonce_hex, c->extranonce1, &nonce)) {
            atomic_fetch_add(&g_shares_rejected, 1);
            pthread_mutex_lock(&g_clients_lock);
            c->invalid++;
            pthread_mutex_unlock(&g_clients_lock);
            snprintf(reply, sizeof(reply),
                     "{\"id\":%s,\"result\":false,\"error\":[20,\"Malformed nonce hex\",null]}\n", id_raw);
            client_send_line(c, reply);
            return;
        }

        BridgeJob job;
        if (!lookup_job(c->wallet, job_id_str, &job)) {
            atomic_fetch_add(&g_shares_stale, 1);
            pthread_mutex_lock(&g_clients_lock);
            c->stale++;
            pthread_mutex_unlock(&g_clients_lock);
            snprintf(reply, sizeof(reply),
                     "{\"id\":%s,\"result\":false,\"error\":[21,\"Stale/unknown job\",null]}\n", id_raw);
            client_send_line(c, reply);
            return;
        }

        /* Local CPU light verification (~1 ms) before hitting the node */
        uint8_t hash[32];
        pthread_mutex_lock(&g_cache_lock);
        bool cache_ok = (g_cache_ready && g_cache_epoch == job.epoch);
        if (cache_ok) {
            kh_hash_light(&g_cache, job.pairs, job.pow_hash_words, nonce, hash);
        }
        pthread_mutex_unlock(&g_cache_lock);

        if (!cache_ok || !kh_hash_le_target(hash, job.share_target)) {
            atomic_fetch_add(&g_shares_rejected, 1);
            pthread_mutex_lock(&g_clients_lock);
            c->invalid++;
            pthread_mutex_unlock(&g_clients_lock);
            snprintf(reply, sizeof(reply),
                     "{\"id\":%s,\"result\":false,\"error\":[23,\"Low difficulty / invalid share\",null]}\n", id_raw);
            client_send_line(c, reply);
            return;
        }

        bool is_block_cand = kh_hash_le_target(hash, job.block_target);
        char submit_body[128];
        snprintf(submit_body, sizeof(submit_body),
                 "{\"job_id\":%llu,\"nonce\":\"%llu\"}",
                 (unsigned long long)job.node_job_id,
                 (unsigned long long)nonce);

        char *resp = (char *)calloc(8192, 1);
        if (!resp) return;
        int status = -1;
        for (int attempt = 0; attempt < 3; attempt++) {
            size_t rlen = 0;
            status = http_request("POST", "/v1/mining/submit", submit_body, resp, 8192, &rlen);
            if (status == 429 || status == 503) {
                struct timespec ts = { 0, 200000000L };
                nanosleep(&ts, NULL);
                continue;
            }
            break;
        }

        bool accepted = false;
        char kind[32] = "share";
        if (status >= 200 && status < 300) {
            jm_get_bool(resp, strlen(resp), "accepted", &accepted);
            jm_get_str(resp, strlen(resp), "kind", kind, sizeof(kind));
        }
        if (accepted) {
            pthread_mutex_lock(&g_clients_lock);
            c->last = now_mono();
            c->work += job.share_diff_lo;
            if (strcmp(kind, "block") == 0 || is_block_cand) c->blocks++;
            else c->accepted++;
            pthread_mutex_unlock(&g_clients_lock);
            if (strcmp(kind, "block") == 0 || is_block_cand) {
                atomic_fetch_add(&g_blocks_accepted, 1);
                bridge_log(stdout, "[BLOCK] ACCEPTED by node! worker=%s height=%llu nonce=%llu\n",
                       c->worker, (unsigned long long)job.height, (unsigned long long)nonce);
            } else {
                atomic_fetch_add(&g_shares_accepted, 1);
            }
            atomic_fetch_add(&g_work_sum, job.share_diff_lo);
            snprintf(reply, sizeof(reply), "{\"id\":%s,\"result\":true,\"error\":null}\n", id_raw);
        } else {
            char reason[256] = "rejected";
            jm_get_str(resp, strlen(resp), "reason", reason, sizeof(reason));
            bridge_log(stderr, "[node] Submit rejected (HTTP %d): %s\n", status, resp);
            if (status == 404 || status == 409 || strstr(reason, "stale") != NULL) {
                atomic_fetch_add(&g_shares_stale, 1);
                pthread_mutex_lock(&g_clients_lock);
                c->stale++;
                pthread_mutex_unlock(&g_clients_lock);
                snprintf(reply, sizeof(reply),
                         "{\"id\":%s,\"result\":false,\"error\":[21,\"%s\",null]}\n", id_raw, reason);
            } else {
                atomic_fetch_add(&g_shares_rejected, 1);
                pthread_mutex_lock(&g_clients_lock);
                c->invalid++;
                pthread_mutex_unlock(&g_clients_lock);
                snprintf(reply, sizeof(reply),
                         "{\"id\":%s,\"result\":false,\"error\":[20,\"%s\",null]}\n", id_raw, reason);
            }
        }
        free(resp);
        client_send_line(c, reply);
    }
}

static void *client_thread(void *arg) {
    StratumClient *c = (StratumClient *)arg;
    char *buf = (char *)malloc(LINE_BUF_SZ);
    size_t pos = 0;
    while (buf && !g_stop) {
        ssize_t n = recv(c->fd, buf + pos, LINE_BUF_SZ - 1 - pos, 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            break;
        }
        if (n == 0) break;
        pos += (size_t)n;
        buf[pos] = '\0';

        char *start = buf;
        char *nl;
        while ((nl = memchr(start, '\n', (size_t)(buf + pos - start))) != NULL) {
            size_t llen = (size_t)(nl - start);
            if (llen > 0 && start[llen - 1] == '\r') llen--;
            if (llen > 0) {
                start[llen] = '\0';
                handle_stratum_line(c, start, llen);
            }
            start = nl + 1;
        }
        size_t rem = (size_t)(buf + pos - start);
        memmove(buf, start, rem);
        pos = rem;
        if (pos + 1 >= LINE_BUF_SZ) break;
    }
    free(buf);
    bridge_log(stdout, "[stratum] Disconnected %s (%s)\n", c->worker[0] ? c->worker : "client", c->peer);
    fflush(stdout);
    pthread_mutex_lock(&g_clients_lock);
    pthread_mutex_lock(&c->send_lock);
    close(c->fd);
    detach_wallet(c);
    c->fd = -1;
    c->active = false;
    pthread_mutex_unlock(&c->send_lock);
    pthread_mutex_destroy(&c->send_lock);
    pthread_mutex_unlock(&g_clients_lock);
    return NULL;
}

/* =========================================================================
 * WebSocket Tip Watcher & Template Poller
 * ========================================================================= */

static void wake_poller(void) {
    pthread_mutex_lock(&g_poll_lock);
    g_poll_wake = true;
    pthread_cond_signal(&g_poll_cond);
    pthread_mutex_unlock(&g_poll_lock);
}

static void *ws_watcher_thread(void *arg) {
    (void)arg;
    while (!g_stop) {
        int fd = tcp_connect(g_node_host, g_node_port, 10);
        if (fd < 0) {
            sleep(2);
            continue;
        }
        char req[512];
        int n = snprintf(req, sizeof(req),
                         "GET /v1/ws HTTP/1.1\r\n"
                         "Host: %s:%s\r\n"
                         "Upgrade: websocket\r\n"
                         "Connection: Upgrade\r\n"
                         "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                         "Sec-WebSocket-Version: 13\r\n\r\n",
                         g_node_host, g_node_port);
        if (!send_all(fd, req, (size_t)n)) {
            close(fd);
            sleep(2);
            continue;
        }

        char hbuf[2048];
        size_t hpos = 0;
        bool upgraded = false;
        while (hpos + 1 < sizeof(hbuf)) {
            ssize_t r = recv(fd, hbuf + hpos, 1, 0);
            if (r <= 0) break;
            hpos++;
            hbuf[hpos] = '\0';
            if (hpos >= 4 && memcmp(hbuf + hpos - 4, "\r\n\r\n", 4) == 0) {
                upgraded = (strstr(hbuf, "101") != NULL);
                break;
            }
        }
        if (!upgraded) {
            close(fd);
            sleep(2);
            continue;
        }
        bridge_log(stdout, "[ws] Connected to ws://%s:%s/v1/ws\n", g_node_host, g_node_port);
        fflush(stdout);

        struct timeval tv = { 30, 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        while (!g_stop) {
            uint8_t hdr[2];
            ssize_t r = recv(fd, hdr, 2, MSG_WAITALL);
            if (r != 2) {
                if (r < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
                break;
            }
            uint8_t opcode = hdr[0] & 0x0f;
            uint64_t plen = hdr[1] & 0x7f;
            if (plen == 126) {
                uint8_t ext[2];
                if (recv(fd, ext, 2, MSG_WAITALL) != 2) break;
                plen = ((uint64_t)ext[0] << 8) | ext[1];
            } else if (plen == 127) {
                uint8_t ext[8];
                if (recv(fd, ext, 8, MSG_WAITALL) != 8) break;
                plen = 0;
                for (int i = 0; i < 8; i++) plen = (plen << 8) | ext[i];
            }
            if (plen > 65536u) break;
            char *payload = (char *)malloc((size_t)plen + 1u);
            if (!payload) break;
            if (plen > 0 && recv(fd, payload, (size_t)plen, MSG_WAITALL) != (ssize_t)plen) {
                free(payload);
                break;
            }
            payload[plen] = '\0';
            if (opcode == 0x08) { free(payload); break; }
            if (opcode == 0x09) {
                uint8_t pong[2] = { 0x8A, 0x00 };
                send_all(fd, (const char *)pong, 2);
            } else if (opcode == 0x01) {
                char typ[32];
                if (jm_get_str(payload, (size_t)plen, "type", typ, sizeof(typ)) &&
                    (strcmp(typ, "block") == 0 || strcmp(typ, "reorg") == 0)) {
                    wake_poller();
                }
            }
            free(payload);
        }
        close(fd);
        if (!g_stop) sleep(2);
    }
    return NULL;
}

static bool poll_wallet(Wallet *w, char *resp) {
    char address[91], body[128];
    uint8_t commitment[32];
    pthread_mutex_lock(&g_clients_lock);
    if (!w->clients) {
        pthread_mutex_unlock(&g_clients_lock);
        return true;
    }
    strcpy(address, w->address);
    memcpy(commitment, w->commitment, sizeof(commitment));
    pthread_mutex_unlock(&g_clients_lock);

    snprintf(body, sizeof(body), "{\"address\":\"%s\"}", address);
    size_t len = 0;
    int status = http_request("POST", "/v1/mining/template", body, resp, HTTP_BUF_SZ, &len);
    if (status < 200 || status >= 300) {
        bridge_log(stderr, "[bridge] Template fetch failed (HTTP %d)\n", status);
        return false;
    }
    BridgeJob job;
    if (!verify_and_build_job(resp, len, commitment, &job)) return false;
    ensure_cache_epoch(job.epoch);

    pthread_mutex_lock(&g_clients_lock);
    /* A disconnect or reauthorization can recycle this slot during the POST. */
    if (w->clients && !strcmp(address, w->address)) {
        BridgeJob *prev = latest(w);
        bool clean = !prev->valid || strcmp(job.prev_hex, prev->prev_hex);
        if (clean || job.node_job_id != prev->node_job_id || strcmp(job.pow_hash_hex, prev->pow_hash_hex)) {
            job.stratum_id = g_next_stratum_id++;
            snprintf(job.job_id_str, sizeof(job.job_id_str), "%llx", (unsigned long long)job.stratum_id);
            w->jobs[w->head] = job;
            w->head = (w->head + 1) % MAX_JOBS;
            if (clean) {
                bridge_log(stdout, "[template] New tip height=%llu epoch=%llu diff=%llu share_diff=%llu\n",
                           (unsigned long long)job.height, (unsigned long long)job.epoch,
                           (unsigned long long)job.diff_lo, (unsigned long long)job.share_diff_lo);
                fflush(stdout);
            }
            for (size_t i = 0; i < MAX_CLIENTS; i++) {
                StratumClient *c = &g_clients[i];
                if (c->wallet == w) send_job(c, &job, clean);
            }
        }
    }
    pthread_mutex_unlock(&g_clients_lock);
    return true;
}

static void *poller_thread(void *arg) {
    (void)arg;
    char *resp = malloc(HTTP_BUF_SZ);
    if (!resp) return NULL;
    double last_stats = now_mono();
    while (!g_stop) {
        bool ok = true;
        for (size_t i = 0; i < MAX_CLIENTS && !g_stop; i++) {
            if (!poll_wallet(&g_wallets[i], resp)) ok = false;
        }
        atomic_store(&node_state, ok ? 1 : -1);
        double tnow = now_mono();
        if (!tui && tnow - last_stats >= 15.0) {
            BridgeJob cur = {0};
            get_latest_job(&cur);
            int active_clients = 0;
            pthread_mutex_lock(&g_clients_lock);
            for (int i = 0; i < MAX_CLIENTS; i++) {
                if (g_clients[i].active && g_clients[i].authorized) active_clients++;
            }
            pthread_mutex_unlock(&g_clients_lock);
            double elapsed = tnow - g_start_time;
            double mhs = (elapsed > 1.0) ? ((double)atomic_load(&g_work_sum) / (elapsed * 1e6)) : 0.0;
            bridge_log(stdout, "[status] height=%llu clients=%d shares=%llu/%llu/%llu (ok/stale/rej) blocks=%llu est=%.2f MH/s\n",
                   (unsigned long long)cur.height,
                   active_clients,
                   (unsigned long long)atomic_load(&g_shares_accepted),
                   (unsigned long long)atomic_load(&g_shares_stale),
                   (unsigned long long)atomic_load(&g_shares_rejected),
                   (unsigned long long)atomic_load(&g_blocks_accepted),
                   mhs);
            fflush(stdout);
            last_stats = tnow;
        }

        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += g_poll_ms / 1000;
        ts.tv_nsec += (long)(g_poll_ms % 1000) * 1000000L;
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1000000000L;
        }
        pthread_mutex_lock(&g_poll_lock);
        while (!g_poll_wake && !g_stop) {
            if (pthread_cond_timedwait(&g_poll_cond, &g_poll_lock, &ts) == ETIMEDOUT) break;
        }
        g_poll_wake = false;
        pthread_mutex_unlock(&g_poll_lock);
    }
    free(resp);
    return NULL;
}

int main(int argc, char **argv) {
    if (!options(argc, argv)) return 2;

    qbq_network_genesis(g_network, g_genesis_hash);
    if (!strcmp(g_node_host, "192.168.1.11"))
        fprintf(stderr, "%s\n", NODE_WARNING);

    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    g_start_time = now_mono();

    printf("qubiqoin-bridge " BRIDGE_VERSION " starting:\n"
           "  node:    http://%s:%s\n"
           "  payout:  per Stratum login\n"
           "  stratum: stratum+tcp://%s:%d\n",
           g_node_host, g_node_port, g_listen_ip, g_listen_port);
    fflush(stdout);

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) { perror("socket"); return 1; }
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)g_listen_port);
    if (inet_pton(AF_INET, g_listen_ip, &sa.sin_addr) != 1) {
        fprintf(stderr, "Invalid listen IP: %s\n", g_listen_ip);
        return 1;
    }
    if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) < 0 || listen(lfd, 64) < 0) {
        perror("bind/listen");
        close(lfd);
        return 1;
    }

    start_terminal();
    pthread_t th_poll, th_ws;
    pthread_create(&th_poll, NULL, poller_thread, NULL);
    pthread_create(&th_ws, NULL, ws_watcher_thread, NULL);

    double refresh = 0;
    while (!g_stop) {
        if (tui && now_mono() >= refresh) {
            draw();
            refresh = now_mono() + 1;
        }
        struct pollfd fds[] = {{lfd, POLLIN, 0}, {STDIN_FILENO, POLLIN, 0}};
        int ready = poll(fds, tui ? 2 : 1, 250);
        if (ready < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (fds[1].revents) {
            terminal_input();
            refresh = 0;
        }
        if (!(fds[0].revents & POLLIN) || g_stop) continue;
        struct sockaddr_in peer_sa;
        socklen_t plen = sizeof(peer_sa);
        int cfd = accept(lfd, (struct sockaddr *)&peer_sa, &plen);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        struct timeval send_tv = { 2, 0 };
        setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &send_tv, sizeof(send_tv));
        struct timeval tv = { 60, 0 };
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        pthread_mutex_lock(&g_clients_lock);
        int slot = -1;
        for (int i = 0; i < MAX_CLIENTS; i++) {
            if (!g_clients[i].active) { slot = i; break; }
        }
        if (slot >= 0) {
            StratumClient *c = &g_clients[slot];
            memset(c, 0, sizeof(*c));
            c->fd = cfd;
            c->active = true;
            c->extranonce1 = g_next_en1++;
            if (g_next_en1 == 0) g_next_en1 = 1;
            pthread_mutex_init(&c->send_lock, NULL);
            char ipstr[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &peer_sa.sin_addr, ipstr, sizeof(ipstr));
            snprintf(c->peer, sizeof(c->peer), "%s:%u", ipstr, ntohs(peer_sa.sin_port));

            pthread_t cth;
            if (pthread_create(&cth, NULL, client_thread, c) == 0) {
                pthread_detach(cth);
            } else {
                c->active = false;
                pthread_mutex_destroy(&c->send_lock);
                close(cfd);
            }
        } else {
            close(cfd);
        }
        pthread_mutex_unlock(&g_clients_lock);
    }

    g_stop = 1;
    close(lfd);
    wake_poller();
    pthread_join(th_poll, NULL);
    pthread_cancel(th_ws);
    pthread_join(th_ws, NULL);
    return 0;
}
