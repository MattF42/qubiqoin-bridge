#include <ctype.h>
#include <strings.h>

static const char *config_path = "settings.yaml";
static const char *keys[] = {"node", "listen", "poll_ms", "devnet"};
enum { NODE, LISTEN, INTERVAL, DEVNET, NKEYS };
typedef struct {
    char value[NKEYS][280];
} Settings;
#define NODE_WARNING "WARNING: Set node to your qubiqoind IP (127.0.0.1 if local)."
static Settings settings = {.value = {"192.168.1.11:40334", "0.0.0.0:3333", "4000", "false"}};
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
        if (!strcmp(k, "address")) {
            fprintf(stderr, "%s:%u: ignoring obsolete address; payouts use Stratum logins\n", config_path, n);
            continue;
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
        if (!strcmp(argv[i], "--version") || !strcmp(argv[i], "-V")) {
            puts("qubiqoin-bridge " BRIDGE_VERSION);
            exit(0);
        }
        if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
            printf("qubiqoin-bridge " BRIDGE_VERSION "\n"
                   "Usage: %s [--config PATH] [--node host:port] [--testnet] [--version]\n"
                   "       [--listen ip:port] [--poll-ms ms] [--devnet] [--no-tui]\n",
                   argv[0]);
            exit(0);
        }
        if (!strcmp(argv[i], "--config") && i + 1 < argc) {
            config_path = argv[++i];
            explicit_path = true;
        }
    }
    if (!explicit_path && access(config_path, F_OK) != 0 && errno == ENOENT &&
        access("config.yaml", F_OK) == 0)
        config_path = "config.yaml";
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
        if (!strcmp(argv[i], "--testnet")) {
            g_network = QBQ_NET_TESTNET;
            continue;
        }
        if (!strcmp(argv[i], "--devnet")) {
            set_value(&settings, DEVNET, "true");
            continue;
        }
        const char *flags[] = {"--node", "--listen", "--poll-ms"};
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
    if (!strcmp(v[DEVNET], "true")) {
        if (g_network == QBQ_NET_TESTNET) {
            fprintf(stderr, "Cannot combine testnet and devnet\n");
            return false;
        }
        g_network = QBQ_NET_DEVNET;
    }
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
    for (int i = 0; i < NKEYS; i++)
        fprintf(f, "%s: %s\n", keys[i], *file_settings.value[i] ? file_settings.value[i] : "\"\"");
    bool ok = !ferror(f);
    if (fclose(f) || !ok || rename(path, config_path)) {
        unlink(path);
        return false;
    }
    return true;
}
