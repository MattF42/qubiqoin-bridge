#include <ctype.h>
#include <strings.h>

static const char *config_path = "settings.yaml";
static const char *keys[] = {"node", "address", "listen", "poll_ms", "devnet"};
enum { NODE, ADDRESS, LISTEN, INTERVAL, DEVNET, NKEYS };
typedef struct {
    char value[NKEYS][280];
} Settings;
#define DEFAULT_ADDRESS "qbq1q0lf6dn3yfn6grwvygf28cfv9a8evf2uzr4sj7fedtd9nrz4qgaes2t5uu7"
#define PAYOUT_WARNING "WARNING: Change the default payout address to your own before mining!"
#define NODE_WARNING "WARNING: Set node to your qubiqoind IP (127.0.0.1 if local)."
static Settings settings = {.value = {"192.168.1.11:40334", DEFAULT_ADDRESS, "0.0.0.0:3333", "4000", "false"}};
static Settings file_settings;

static bool number(const char *v, long max) {
    return *v && !v[strspn(v, "0123456789")] && strtol(v, NULL, 10) > 0 && strtol(v, NULL, 10) <= max;
}

static bool set_value(Settings *s, int key, const char *v) {
    if (strlen(v) >= sizeof(s->value[0]))
        return false;
    char buf[280];
    if (key == NODE || key == LISTEN) {
        if (!strchr(v, ':')) {
            if (strlen(v) > 255)
                return false;
            if (key == NODE)
                snprintf(buf, sizeof buf, "%s:40334", v);
            else
                snprintf(buf, sizeof buf, "0.0.0.0:%s", v);
            v = buf;
        }
        const char *p = strchr(v, ':');
        if (!p || p == v || p - v >= 256 || !number(p + 1, 65535) || strlen(p + 1) > 5)
            return false;
        char host[256] = {0};
        memcpy(host, v, p - v);
        for (char *q = host; *q; q++)
            if (!isalnum((unsigned char)*q) && !strchr(".-_", *q))
                return false;
        struct in_addr ip;
        if (key == LISTEN && inet_pton(AF_INET, host, &ip) != 1)
            return false;
    } else if (key == ADDRESS) {
        QbqNetwork net;
        uint8_t commitment[32];
        if (strlen(v) >= sizeof(g_wallet_addr) || (*v && !qbq_address_decode(v, &net, commitment)))
            return false;
    } else if (key == INTERVAL) {
        if (!number(v, 2147483647))
            return false;
    } else if (key == DEVNET) {
        if (!strcasecmp(v, "true"))
            v = "true";
        else if (!strcasecmp(v, "false"))
            v = "false";
        else
            return false;
    } else
        return false;
    strcpy(s->value[key], v);
    return true;
}

static char *trim(char *p) {
    while (isspace((unsigned char)*p))
        p++;
    size_t n = strlen(p);
    while (n && isspace((unsigned char)p[n - 1]))
        p[--n] = 0;
    return p;
}

static bool load_settings(bool required) {
    FILE *f = fopen(config_path, "r");
    if (!f) {
        if (!required && errno == ENOENT)
            return true;
        perror(config_path);
        return false;
    }
    bool seen[NKEYS] = {0};
    char line[512];
    unsigned n = 0;
    while (fgets(line, sizeof line, f)) {
        n++;
        if (!strchr(line, '\n') && !feof(f))
            goto bad;
        line[strcspn(line, "#")] = 0;
        char *k = trim(line);
        if (!*k)
            continue;
        char *v = strchr(k, ':');
        if (!v)
            goto bad;
        *v++ = 0;
        k = trim(k);
        v = trim(v);
        size_t len = strlen(v);
        if (len >= 2 && (*v == '"' || *v == '\'') && v[len - 1] == *v) {
            v[len - 1] = 0;
            v++;
        }
        int i = 0;
        while (i < NKEYS && strcmp(k, keys[i]))
            i++;
        if (i == NKEYS || seen[i] || !set_value(&settings, i, v))
            goto bad;
        seen[i] = true;
    }
    if (ferror(f))
        goto bad;
    fclose(f);
    return true;
bad:
    fprintf(stderr, "%s:%u: invalid or duplicate setting\n", config_path, n);
    fclose(f);
    return false;
}

static bool options(int argc, char **argv) {
    bool explicit_path = false;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
            printf("Usage: %s [--config settings.yaml] [--node host:port] [--address qbq1...]\n"
                   "       [--listen ip:port] [--poll-ms ms] [--devnet] [--no-tui]\n",
                   argv[0]);
            exit(0);
        }
        if (!strcmp(argv[i], "--config") && i + 1 < argc) {
            config_path = argv[++i];
            explicit_path = true;
        }
    }
    if (!load_settings(explicit_path))
        return false;
    file_settings = settings;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--config") && i + 1 < argc) {
            i++;
            continue;
        }
        if (!strcmp(argv[i], "--no-tui")) {
            tui_disabled = true;
            continue;
        }
        if (!strcmp(argv[i], "--devnet")) {
            set_value(&settings, DEVNET, "true");
            continue;
        }
        const char *flags[] = {"--node", "--address", "--listen", "--poll-ms"};
        int k = 0;
        while (k < DEVNET && strcmp(argv[i], flags[k]))
            k++;
        if (k == DEVNET || i + 1 >= argc || !set_value(&settings, k, argv[i + 1])) {
            fprintf(stderr, "Invalid option or value: %s (see --help)\n", argv[i]);
            return false;
        }
        i++;
    }
    char (*v)[280] = settings.value;
    sscanf(v[NODE], "%255[^:]:%15s", g_node_host, g_node_port);
    sscanf(v[LISTEN], "%63[^:]:%d", g_listen_ip, &g_listen_port);
    strcpy(g_wallet_addr, v[ADDRESS]);
    g_poll_ms = atoi(v[INTERVAL]);
    g_pow_params = !strcmp(v[DEVNET], "true") ? KH_PARAMS_DEVNET : KH_PARAMS_STANDARD;
    return true;
}

static bool save_settings(void) {
    char path[4096];
    if (snprintf(path, sizeof path, "%s.XXXXXX", config_path) >= (int)sizeof path)
        return false;
    int fd = mkstemp(path);
    if (fd < 0)
        return false;
    FILE *f = fdopen(fd, "w");
    if (!f) {
        close(fd);
        unlink(path);
        return false;
    }
    fprintf(f, "# %s\n", NODE_WARNING);
    if (!strcasecmp(file_settings.value[ADDRESS], DEFAULT_ADDRESS))
        fprintf(f, "# %s\n", PAYOUT_WARNING);
    for (int i = 0; i < NKEYS; i++)
        fprintf(f, "%s: %s\n", keys[i], *file_settings.value[i] ? file_settings.value[i] : "\"\"");
    bool ok = !ferror(f);
    if (fclose(f) || !ok || rename(path, config_path)) {
        unlink(path);
        return false;
    }
    return true;
}
