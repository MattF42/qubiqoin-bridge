#include <inttypes.h>
#include <poll.h>
#include <stdarg.h>
#include <sys/ioctl.h>
#include <termios.h>

static bool tui, tui_disabled;
#include "settings.h"
static struct termios saved_term;
static atomic_int node_state;
static pthread_mutex_t log_lock = PTHREAD_MUTEX_INITIALIZER;
#define HISTORY 256
static struct {
    char text[512];
    int color;
} history[HISTORY];
static size_t events;
static void printable(char *s) {
    for (; *s; s++)
        if (*s < 32 || *s > 126)
            *s = '?';
}
static void bridge_log(FILE *stream, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    if (!tui)
        vfprintf(stream, fmt, ap);
    else {
        time_t t = time(NULL);
        struct tm tm;
        localtime_r(&t, &tm);
        pthread_mutex_lock(&log_lock);
        size_t i = events++ % HISTORY;
        char *line = history[i].text;
        strftime(line, 11, "%H:%M:%S  ", &tm);
        vsnprintf(line + 10, sizeof(history[i].text) - 10, fmt, ap);
        line[strcspn(line, "\r\n")] = 0;
        printable(line);
        history[i].color = stream == stderr ? 31 : strstr(fmt, "[BLOCK]") ? 32 : 0;
        pthread_mutex_unlock(&log_lock);
    }
    va_end(ap);
}
static void restore_terminal(void) {
    tcsetattr(0, TCSANOW, &saved_term);
    fputs("\033[0m\033[?25h\033[?1049l", stdout);
    fflush(stdout);
}
static void start_terminal(void) {
    if (tui_disabled || !isatty(0) || !isatty(1) ||
        (getenv("TERM") && !strcmp(getenv("TERM"), "dumb")) || tcgetattr(0, &saved_term))
        return;
    struct termios raw = saved_term;
    raw.c_lflag &= ~(ICANON | ECHO);
    if (tcsetattr(0, TCSANOW, &raw))
        return;
    tui = true;
    atexit(restore_terminal);
    fputs("\033[?1049h\033[?25l", stdout);
}
static int width, height, row;
static void line(int color, const char *fmt, ...) {
    if (row >= height)
        return;
    char text[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(text, sizeof text, fmt, ap);
    va_end(ap);
    printable(text);
    printf("\033[%d;1H\033[2K", ++row);
    if (color && !getenv("NO_COLOR"))
        printf("\033[1;%dm", color);
    printf("%.*s", width, text);
    if (color && !getenv("NO_COLOR"))
        fputs("\033[0m", stdout);
}
static enum { HOME, LOG, CONFIG } page;
static bool confirming, editing;
static int selected, scroll;
static char input[280];
static const char *message = "";
static void show_log(void) {
    pthread_mutex_lock(&log_lock);
    int count = events < HISTORY ? (int)events : HISTORY;
    int room = height - row - 1;
    if (scroll > count - room)
        scroll = count - room;
    if (scroll < 0)
        scroll = 0;
    int n = count - scroll < room ? count - scroll : room;
    for (int j = n; j > 0; j--) {
        size_t i = (events - scroll - j) % HISTORY;
        line(history[i].color, "  %s", history[i].text);
    }
    pthread_mutex_unlock(&log_lock);
}
static void show_home(double now) {
    if (!strcmp(g_node_host, "192.168.1.11"))
        line(33, "  %s", NODE_WARNING);
    BridgeJob job = {0};
    get_latest_job(&job);
    int state = atomic_load(&node_state);
    line(state > 0   ? 32
         : state < 0 ? 31
                     : 33,
         "  Node     %s   %s", settings.value[NODE],
         state > 0   ? (job.valid ? "Template verified" : "Waiting for work")
         : state < 0 ? "Template unavailable"
                     : "Connecting...");
    line(0, "  Stratum  %s    Payout  per worker wallet", settings.value[LISTEN]);
    line(0, "  Height   %" PRIu64 "   Epoch  %" PRIu64 "   Diff  %" PRIu64 "   Share diff  %" PRIu64,
         job.height, job.epoch, job.diff_lo, job.share_diff_lo);
    line(36, "  %.3f MH/s   Accepted %ju   Stale %ju   Invalid %ju   Blocks %ju",
         (double)atomic_load(&g_work_sum) / (now - g_start_time + 0.001) / 1e6,
         (uintmax_t)atomic_load(&g_shares_accepted), (uintmax_t)atomic_load(&g_shares_stale),
         (uintmax_t)atomic_load(&g_shares_rejected), (uintmax_t)atomic_load(&g_blocks_accepted));
    int total = 0;
    pthread_mutex_lock(&g_clients_lock);
    for (int i = 0; i < MAX_CLIENTS; i++)
        if (g_clients[i].active && g_clients[i].authorized)
            total++;
    int room = height - row - 4;
    if (room < 1)
        room = 1;
    if (scroll > total - room)
        scroll = total - room;
    if (scroll < 0)
        scroll = 0;
    /* Reserve space for both identities before adding optional statistics. */
    bool compact = width < 72;
    int names = width - (compact ? 11 : 43);
    int worker_cols = names < 34 ? 12 : 17;
    int wallet_cols = names - worker_cols;
    int address_len = g_network == QBQ_NET_MAINNET ? 63 : 64;
    if (wallet_cols > address_len) {
        worker_cols = names - address_len;
        if (worker_cols > 63) worker_cols = 63;
        wallet_cols = address_len;
    }
    char heading[24];
    snprintf(heading, sizeof heading, "Worker (%d)", total);
    line(36, "  %-*s %-*s %7s%s", worker_cols, heading, wallet_cols, "Wallet", "MH/s",
         compact ? "" : "     OK Stale   Bad   Blk   Last");
    int skip = scroll;
    for (int i = 0; i < MAX_CLIENTS && room > 0; i++) {
        StratumClient *c = &g_clients[i];
        if (!c->active || !c->authorized || skip-- > 0)
            continue;
        char age[32] = "-";
        if (c->last)
            snprintf(age, sizeof age, "%.0fs", now - c->last);
        int color = c->invalid ? 31 : now - (c->last ? c->last : c->since) > 120 ? 33 : 32;
        const char *address = c->wallet->address;
        int len = (int)strlen(address);
        char wallet[91], stats[96] = "";
        if (len > wallet_cols) {
            int suffix = (wallet_cols - 3) / 2;
            snprintf(wallet, sizeof wallet, "%.*s...%s", wallet_cols - 3 - suffix,
                     address, address + len - suffix);
            address = wallet;
        }
        if (!compact)
            snprintf(stats, sizeof stats, " %6u %5u %5u %5u %6s",
                     c->accepted, c->stale, c->invalid, c->blocks, age);
        line(color, "  %-*.*s %-*s %7.3f%s", worker_cols, worker_cols, c->worker,
             wallet_cols, address, c->work / 1e6 / (now > c->since ? now - c->since : 1), stats);
        room--;
    }
    pthread_mutex_unlock(&g_clients_lock);
    if (!total)
        line(33, "  Waiting for workers...");
    line(36, "  Recent activity");
    int offset = scroll;
    scroll = 0;
    show_log();
    scroll = offset;
}
static void draw(void) {
    struct winsize w = {0};
    ioctl(1, TIOCGWINSZ, &w);
    width = w.ws_col ? w.ws_col : 100;
    height = w.ws_row ? w.ws_row : 24;
    row = 0;
    double now = now_mono();
    unsigned up = (unsigned)(now - g_start_time);
    line(36, "  QUBIQOIN  /  SOLO BRIDGE  v" BRIDGE_VERSION "   |   Up %02u:%02u:%02u   |   %s", up / 3600,
         up / 60 % 60, up % 60, !strcmp(settings.value[DEVNET], "true") ? "Devnet PoW" : "Standard PoW");
    if (height < 11 || width < 40)
        line(33, "  Enlarge terminal (80 x 16 recommended)");
    else if (page == HOME)
        show_home(now);
    else if (page == LOG) {
        line(36, "  Event log   /   Up, Down or PgUp, PgDn to scroll");
        show_log();
    } else {
        const char *help[] = {
            "qubiqoind API host:port", "Stratum IPv4:port for workers",
            "Fallback template interval in milliseconds", "Use devnet KryptoHash parameters"};
        line(36, "  Settings  /  %s  (restart to apply)", config_path);
        for (int i = 0; i < NKEYS; i++)
            line(i == selected ? 36 : 0, " %c %-8s %s", i == selected ? '>' : ' ', keys[i],
                 file_settings.value[i]);
        line(33, "  %s", help[selected]);
        if (editing)
            line(32, "  > %s_", input);
        else
            line(0, "  %s",
                 *message ? message : "File values only. Command-line overrides are temporary.");
    }
    while (row < height - 1)
        line(0, " ");
    line(confirming ? 31 : 36, "  %s",
         confirming       ? "Quit bridge? [Y] Yes / any other key cancels"
         : editing        ? "[Enter] Accept   [Esc] Cancel"
         : page == CONFIG ? "[Up/Down] Select   [Enter] Edit   [W] Save   [Esc] Back"
                          : "[S] Settings   [L] Log   [Up/Down] Scroll   [Esc] Home   [Q] Quit");
    fflush(stdout);
}
static void keypress(unsigned char ch) {
    if (confirming) {
        g_stop = tolower(ch) == 'y';
        confirming = false;
        return;
    }
    if (editing) {
        size_t n = strlen(input);
        if (ch == 27)
            editing = false;
        else if (ch == '\r' || ch == '\n') {
            message = set_value(&file_settings, selected, input)
                          ? "Changed. Press W to save."
                          : "Invalid value. Previous setting kept.";
            editing = false;
        } else if ((ch == 127 || ch == 8) && n)
            input[n - 1] = 0;
        else if (ch >= 32 && ch <= 126 && n + 1 < sizeof input) {
            input[n] = ch;
            input[n + 1] = 0;
        }
        return;
    }
    ch = tolower(ch);
    if (ch == 'q')
        confirming = true;
    else if (ch == 27 || ch == 's' || ch == 'l') {
        page = ch == 's' ? CONFIG : ch == 'l' ? LOG : HOME;
        scroll = 0;
    } else if (page == CONFIG) {
        if (ch == 'w')
            message = save_settings() ? "Saved. Restart to apply." : "Save failed";
        if (ch == '\r' || ch == '\n') {
            if (selected == DEVNET) {
                set_value(&file_settings, DEVNET,
                          !strcmp(file_settings.value[DEVNET], "true") ? "false" : "true");
                message = "Changed. Press W to save.";
            } else {
                editing = true;
                input[0] = 0;
            }
        }
    }
}
static void terminal_input(void) {
    unsigned char b[512];
    ssize_t n = read(0, b, sizeof b);
    if (n <= 0) {
        if (!n || errno != EINTR)
            g_stop = 1;
        return;
    }
    for (ssize_t i = 0; i < n; i++) {
        if (b[i] == 27 && i + 2 < n && b[i + 1] == '[') {
            unsigned char code = b[i + 2];
            i += 2;
            if (i + 1 < n && b[i + 1] == '~')
                i++;
            int delta = code == 'A' ? -1 : code == 'B' ? 1 : code == '5' ? -10 : code == '6' ? 10 : 0;
            if (confirming)
                confirming = false;
            else if (!editing) {
                if (page == CONFIG)
                    selected = (selected + NKEYS + delta % NKEYS) % NKEYS;
                else
                    scroll += page == LOG ? -delta : delta;
            }
        } else
            keypress(b[i]);
    }
}
