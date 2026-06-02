#define _GNU_SOURCE
#include <ncurses.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <errno.h>
#include <time.h>
#include <poll.h>
#include <stdarg.h>

#define MAX_DEVICES 64
#define MAC_LEN 18
#define NAME_LEN 128
#define STATUS_LEN 256
#define INFO_LINES 20
#define INFO_LINE_LEN 128
#define RESP_BUF 16384
#define INPUT_TIMEOUT_MS 500
#define ESC_SEQUENCE_TIMEOUT_MS 50
#define PAIR_TIMEOUT_SECS 90
#define PAIR_AGENT_CAPABILITY "DisplayOnly"
#define LEGACY_PAIR_PIN "0000"
#define LEGACY_PAIR_PASSKEY "000000"

typedef struct {
    char mac[MAC_LEN];
    char name[NAME_LEN];
    int paired;
    int connected;
    int trusted;
    int blocked;
    int battery; 
} bt_device_t;

static bt_device_t devices[MAX_DEVICES];
static int device_count = 0;
static int selected = 0;
static int scroll_offset = 0;
static char status_msg[STATUS_LEN] = "";
static int adapter_powered = 0;
static char adapter_name[64] = "hci0";
static int scanning = 0;
static int show_info = 0;
static char info_buf[INFO_LINES][INFO_LINE_LEN];
static int info_line_count = 0;
static int ui_active = 0;
static char last_progress_msg[STATUS_LEN] = "";
static int pair_prompt_active = 0;
static char pair_prompt_kind[16] = "";
static char pair_prompt_code[16] = "";
static char pair_prompt_device[NAME_LEN] = "";

static volatile sig_atomic_t need_resize = 0;

static void draw_ui(void);

static pid_t bt_pid = -1;
static int bt_stdin_fd = -1;  
static int bt_stdout_fd = -1; 
static int bt_ready = 0;      

static void handle_winch(int sig) {
    (void)sig;
    need_resize = 1;
}

static void set_status(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(status_msg, STATUS_LEN, fmt, ap);
    va_end(ap);
}

static void strip_ansi(char *s) {
    char *r = s, *w = s;
    while (*r) {
        if (*r == '\033') {
            r++;
            if (*r == '[') {
                r++;
                while (*r && (unsigned char)*r >= 0x20 &&
                       (unsigned char)*r <= 0x3F)
                    r++;
                if (*r && (unsigned char)*r >= 0x40 &&
                    (unsigned char)*r <= 0x7E)
                    r++;
            } else if (*r == ']') {
                r++;
                while (*r && *r != '\007' && *r != '\033')
                    r++;
                if (*r == '\007') r++;
                else if (*r == '\033' && *(r+1) == '\\') r += 2;
            }
        } else if (*r == '\r') {
            r++;
        } else {
            *w++ = *r++;
        }
    }
    *w = '\0';
}

static int bt_session_start(void) {
    int pipe_in[2], pipe_out[2];
    if (pipe(pipe_in) < 0 || pipe(pipe_out) < 0) return -1;

    bt_pid = fork();
    if (bt_pid == 0) {
        close(pipe_in[1]);
        close(pipe_out[0]);
        dup2(pipe_in[0], STDIN_FILENO);
        dup2(pipe_out[1], STDOUT_FILENO);
        dup2(pipe_out[1], STDERR_FILENO);
        close(pipe_in[0]);
        close(pipe_out[1]);
        execlp("bluetoothctl", "bluetoothctl", "--agent",
               PAIR_AGENT_CAPABILITY, NULL);
        _exit(1);
    }
    close(pipe_in[0]);
    close(pipe_out[1]);
    bt_stdin_fd = pipe_in[1];
    bt_stdout_fd = pipe_out[0];

    int flags = fcntl(bt_stdout_fd, F_GETFL, 0);
    fcntl(bt_stdout_fd, F_SETFL, flags | O_NONBLOCK);

    return 0;
}

static void bt_session_stop(void) {
    if (bt_stdin_fd >= 0) {
        const char quit_cmd[] = "quit\n";
        size_t remaining = sizeof(quit_cmd) - 1;
        const char *p = quit_cmd;
        while (remaining > 0) {
            ssize_t n = write(bt_stdin_fd, p, remaining);
            if (n < 0) {
                if (errno == EINTR)
                    continue;
                break;
            }
            if (n == 0)
                break;
            p += n;
            remaining -= (size_t)n;
        }
        close(bt_stdin_fd);
        bt_stdin_fd = -1;
    }
    if (bt_stdout_fd >= 0) {
        close(bt_stdout_fd);
        bt_stdout_fd = -1;
    }
    if (bt_pid > 0) {
        kill(bt_pid, SIGTERM);
        waitpid(bt_pid, NULL, 0);
        bt_pid = -1;
    }
    bt_ready = 0;
}

static int write_all(int fd, const char *buf, size_t len) {
    while (len > 0) {
        ssize_t n = write(fd, buf, len);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        buf += n;
        len -= (size_t)n;
    }
    return 0;
}

static void bt_send(const char *cmd) {
    if (bt_stdin_fd < 0) return;
    if (write_all(bt_stdin_fd, cmd, strlen(cmd)) < 0 ||
        write_all(bt_stdin_fd, "\n", 1) < 0) {
        set_status("Failed to send bluetoothctl command.");
    }
}

static int bt_read(char *buf, size_t bufsz, int timeout_ms) {
    if (bt_stdout_fd < 0) return 0;
    size_t total = 0;
    struct pollfd pfd = { .fd = bt_stdout_fd, .events = POLLIN };

    while (total < bufsz - 1) {
        int ret = poll(&pfd, 1, timeout_ms);
        if (ret <= 0) break;
        ssize_t n = read(bt_stdout_fd, buf + total, bufsz - 1 - total);
        if (n <= 0) break;
        total += n;
        timeout_ms = 100;
    }
    buf[total] = '\0';
    return (int)total;
}

static void bt_drain(void) {
    char tmp[4096];
    bt_read(tmp, sizeof(tmp), 50);
}

static int bt_cmd(const char *cmd, char *out, size_t outsz, int wait_ms) {
    bt_drain(); 
    bt_send(cmd);
    return bt_read(out, outsz, wait_ms);
}

static void append_output(char *dst, size_t dstsz, const char *src) {
    size_t used = strlen(dst);
    if (used >= dstsz - 1)
        return;
    snprintf(dst + used, dstsz - used, "%s", src);
}

static int copy_number_after(const char *text, const char *needle,
                             char *dst, size_t dstsz) {
    const char *p = strstr(text, needle);
    if (!p)
        return 0;

    p += strlen(needle);
    while (*p && (*p < '0' || *p > '9'))
        p++;

    size_t i = 0;
    while (p[i] >= '0' && p[i] <= '9' && i < dstsz - 1) {
        dst[i] = p[i];
        i++;
    }
    dst[i] = '\0';

    return i > 0;
}

static void copy_line_containing(const char *text, const char *needle,
                                 char *dst, size_t dstsz) {
    const char *p = strstr(text, needle);
    if (!p) {
        snprintf(dst, dstsz, "%s", needle);
        return;
    }

    const char *start = p;
    while (start > text && start[-1] != '\n')
        start--;

    const char *end = p;
    while (*end && *end != '\n')
        end++;

    while (*start == ' ' || *start == '\t')
        start++;

    size_t len = (size_t)(end - start);
    if (len >= dstsz)
        len = dstsz - 1;
    memcpy(dst, start, len);
    dst[len] = '\0';
}

static int bt_wait_ready(int max_secs) {
    char buf[RESP_BUF];
    time_t start = time(NULL);

    while (time(NULL) - start < max_secs) {
        int n = bt_read(buf, sizeof(buf), 1000);
        if (n > 0) {
            strip_ansi(buf);
            if (strstr(buf, "Powered: yes")) {
                bt_ready = 1;
                return 1;
            }
            if (strstr(buf, "Agent registered") && !bt_ready) {
                bt_send("show");
                n = bt_read(buf, sizeof(buf), 2000);
                if (n > 0) {
                    strip_ansi(buf);
                    if (strstr(buf, "Powered: yes")) {
                        bt_ready = 1;
                        return 1;
                    }
                }
                bt_send("power on");
            }
        }
    }
    bt_send("show");
    int n = bt_read(buf, sizeof(buf), 2000);
    if (n > 0) {
        strip_ansi(buf);
        if (strstr(buf, "Powered: yes")) {
            bt_ready = 1;
            return 1;
        }
    }
    return 0;
}

static void query_adapter(void) {
    char out[RESP_BUF];
    bt_cmd("show", out, sizeof(out), 1500);

    char *line = strtok(out, "\n");
    while (line) {
        strip_ansi(line);
        if (strncmp(line, "Controller ", 11) == 0) {
            char *sp = line + 11;
            char *sp2 = strchr(sp, ' ');
            if (sp2) {
                int len = sp2 - sp;
                if (len > 0 && len < (int)sizeof(adapter_name)) {
                    strncpy(adapter_name, sp, len);
                    adapter_name[len] = '\0';
                }
            }
        }
        if (strstr(line, "Powered:") && !strstr(line, "[CHG]")) {
            adapter_powered = strstr(line, "yes") ? 1 : 0;
        }
        line = strtok(NULL, "\n");
    }
}

static int find_device(const char *mac) {
    for (int i = 0; i < device_count; i++) {
        if (strcmp(devices[i].mac, mac) == 0) return i;
    }
    return -1;
}

static char *find_device_in_line(char *line) {
    if (strstr(line, "[DEL]")) return NULL;
    char *p = strstr(line, "Device ");
    if (p && strlen(p) > 24) {
        char *mac = p + 7;
        if (mac[2] == ':' && mac[5] == ':' && mac[8] == ':')
            return p;
    }
    return NULL;
}

static void parse_devices(char *out, int append) {
    if (!append) device_count = 0;

    char *line = strtok(out, "\n");
    while (line && device_count < MAX_DEVICES) {
        strip_ansi(line);
        char *dp = find_device_in_line(line);
        if (dp) {
            char mac[MAC_LEN];
            memcpy(mac, dp + 7, 17);
            mac[17] = '\0';
            if (find_device(mac) == -1) {
                bt_device_t *d = &devices[device_count];
                memset(d, 0, sizeof(*d));
                d->battery = -1;
                memcpy(d->mac, mac, MAC_LEN);
                char *name_start = dp + 25;
                if (strlen(name_start) > 0)
                    snprintf(d->name, NAME_LEN, "%s", name_start);
                else
                    memcpy(d->name, d->mac, MAC_LEN);
                device_count++;
            }
        }
        line = strtok(NULL, "\n");
    }
}

static void query_device_info(bt_device_t *dev) {
    char cmd[32];
    snprintf(cmd, sizeof(cmd), "info %.17s", dev->mac);
    char out[RESP_BUF];
    bt_cmd(cmd, out, sizeof(out), 1500);

    dev->paired = 0;
    dev->connected = 0;
    dev->trusted = 0;
    dev->blocked = 0;
    dev->battery = -1;

    char *line = strtok(out, "\n");
    while (line) {
        strip_ansi(line);
        if (strstr(line, "Name:") && !strstr(line, "[CHG]")) {
            char *val = strstr(line, "Name:");
            if (val) {
                val += 5;
                while (*val == ' ') val++;
                if (strlen(val) > 0)
                    snprintf(dev->name, NAME_LEN, "%s", val);
            }
        } else if (strstr(line, "Paired:") && !strstr(line, "[CHG]")) {
            dev->paired = strstr(line, "yes") ? 1 : 0;
        } else if (strstr(line, "Connected:") && !strstr(line, "[CHG]")) {
            dev->connected = strstr(line, "yes") ? 1 : 0;
        } else if (strstr(line, "Trusted:") && !strstr(line, "[CHG]")) {
            dev->trusted = strstr(line, "yes") ? 1 : 0;
        } else if (strstr(line, "Blocked:") && !strstr(line, "[CHG]")) {
            dev->blocked = strstr(line, "yes") ? 1 : 0;
        } else if (strstr(line, "Battery Percentage:")) {
            char *paren = strchr(line, '(');
            if (paren) {
                dev->battery = atoi(paren + 1);
            }
        }
        line = strtok(NULL, "\n");
    }
}

static void refresh_devices(void) {
    char out[RESP_BUF];
    char previous_selection[MAC_LEN] = "";

    if (device_count > 0 && selected >= 0 && selected < device_count)
        memcpy(previous_selection, devices[selected].mac, MAC_LEN);

    bt_cmd("devices Paired", out, sizeof(out), 1500);
    parse_devices(out, 0);

    bt_cmd("devices", out, sizeof(out), 1500);
    parse_devices(out, 1);

    for (int i = 0; i < device_count; i++) {
        query_device_info(&devices[i]);
    }

    if (previous_selection[0]) {
        int kept = find_device(previous_selection);
        if (kept >= 0)
            selected = kept;
    }

    if (selected >= device_count && device_count > 0)
        selected = device_count - 1;
    if (device_count == 0)
        selected = 0;
}

static void device_action(const char *action) {
    if (device_count == 0) return;
    bt_device_t *d = &devices[selected];
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "%s %s", action, d->mac);

    int wait_ms = 2000;
    if (strcmp(action, "connect") == 0 || strcmp(action, "pair") == 0)
        wait_ms = 8000;
    else if (strcmp(action, "disconnect") == 0)
        wait_ms = 3000;

    char out[RESP_BUF];
    bt_cmd(cmd, out, sizeof(out), wait_ms);
    strip_ansi(out);

    if (strstr(out, "successful") || strstr(out, "Successful") ||
        strstr(out, "Connection successful")) {
        set_status("%s %s: OK", action, d->name);
    } else if (strstr(out, "Failed") || strstr(out, "error") ||
               strstr(out, "not available")) {
        char *nl = strchr(out, '\n');
        if (nl) *nl = '\0';
        set_status("%s %s: %s", action, d->name, out);
    } else {
        set_status("%s %s: done", action, d->name);
    }
}

static void show_device_info(void) {
    if (device_count == 0) return;
    bt_device_t *d = &devices[selected];
    char cmd[64];
    snprintf(cmd, sizeof(cmd), "info %s", d->mac);
    char out[RESP_BUF];
    bt_cmd(cmd, out, sizeof(out), 1500);

    info_line_count = 0;
    char *line = strtok(out, "\n");
    while (line && info_line_count < INFO_LINES) {
        strip_ansi(line);
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p && !strstr(p, "[bluetoothctl]") && !strstr(p, "[CHG]") &&
            !strstr(p, "[NEW]") && !strstr(p, "[DEL]")) {
            snprintf(info_buf[info_line_count], INFO_LINE_LEN, "%s", p);
            info_line_count++;
        }
        line = strtok(NULL, "\n");
    }
    show_info = 1;
}

static void select_delta(int delta) {
    if (device_count <= 0) {
        selected = 0;
        return;
    }

    selected += delta;
    if (selected < 0)
        selected = 0;
    if (selected >= device_count)
        selected = device_count - 1;
}

static void select_page(int direction) {
    int rows, cols;
    getmaxyx(stdscr, rows, cols);
    (void)cols;

    int step = rows - 5;
    if (step < 1)
        step = 1;

    select_delta(direction * step);
}

static int read_escape_sequence(void) {
    char seq[16];
    int len = 0;

    wtimeout(stdscr, ESC_SEQUENCE_TIMEOUT_MS);
    int ch = getch();
    if (ch == ERR) {
        wtimeout(stdscr, INPUT_TIMEOUT_MS);
        return 27;
    }

    seq[len++] = (char)ch;
    if (ch != '[' && ch != 'O') {
        wtimeout(stdscr, INPUT_TIMEOUT_MS);
        return 27;
    }

    while (len < (int)sizeof(seq) - 1) {
        ch = getch();
        if (ch == ERR)
            break;

        seq[len++] = (char)ch;
        if ((ch >= 'A' && ch <= 'Z') || ch == '~')
            break;
    }
    seq[len] = '\0';
    wtimeout(stdscr, INPUT_TIMEOUT_MS);

    if (seq[0] == 'O' && len >= 2) {
        switch (seq[1]) {
        case 'A': return KEY_UP;
        case 'B': return KEY_DOWN;
        case 'H': return KEY_HOME;
        case 'F': return KEY_END;
        default: return 27;
        }
    }

    if (seq[0] == '[' && len >= 2) {
        char final = seq[len - 1];
        switch (final) {
        case 'A': return KEY_UP;
        case 'B': return KEY_DOWN;
        case 'H': return KEY_HOME;
        case 'F': return KEY_END;
        case '~': {
            int code = atoi(seq + 1);
            switch (code) {
            case 1:
            case 7:
                return KEY_HOME;
            case 4:
            case 8:
                return KEY_END;
            case 5:
                return KEY_PPAGE;
            case 6:
                return KEY_NPAGE;
            default:
                return 27;
            }
        }
        default:
            return 27;
        }
    }

    return 27;
}

static int read_key(void) {
    int ch = getch();
    if (ch == 27)
        return read_escape_sequence();
    return ch;
}

static void redraw_if_ui(void) {
    if (ui_active) {
        draw_ui();
    } else if (status_msg[0] && strcmp(status_msg, last_progress_msg) != 0) {
        fprintf(stderr, "%s\n", status_msg);
        snprintf(last_progress_msg, sizeof(last_progress_msg), "%s", status_msg);
    }
}

static void set_pair_prompt(bt_device_t *dev, const char *kind,
                            const char *code) {
    pair_prompt_active = 1;
    snprintf(pair_prompt_kind, sizeof(pair_prompt_kind), "%s", kind);
    snprintf(pair_prompt_code, sizeof(pair_prompt_code), "%s", code);
    snprintf(pair_prompt_device, sizeof(pair_prompt_device), "%s", dev->name);
    set_status("Type %s %s on %s, then Enter.",
               pair_prompt_kind, pair_prompt_code, pair_prompt_device);
}

static int ensure_pairing_agent(void) {
    char out[RESP_BUF];

    bt_cmd("default-agent", out, sizeof(out), 1000);
    strip_ansi(out);
    if (strstr(out, "No agent") || strstr(out, "not registered") ||
        strstr(out, "Failed")) {
        bt_cmd("agent " PAIR_AGENT_CAPABILITY, out, sizeof(out), 1000);
        bt_cmd("default-agent", out, sizeof(out), 1000);
        strip_ansi(out);
        if (strstr(out, "No agent") || strstr(out, "not registered") ||
            strstr(out, "Failed")) {
            set_status("Could not register bluetooth pairing agent.");
            return 0;
        }
    }

    bt_cmd("pairable on", out, sizeof(out), 1500);
    strip_ansi(out);
    if (strstr(out, "Failed") || strstr(out, "not available")) {
        char line[STATUS_LEN];
        copy_line_containing(out, "Failed", line, sizeof(line));
        set_status("Could not enable pairing: %s", line);
        return 0;
    }

    return 1;
}

static void handle_pair_prompt(const char *out, bt_device_t *dev,
                               int *sent_confirm, int *sent_authorize,
                               int *sent_pin, int *sent_passkey) {
    char code[16];

    if (copy_number_after(out, "Passkey:", code, sizeof(code))) {
        set_pair_prompt(dev, "passkey", code);
    } else if (copy_number_after(out, "PIN code:", code, sizeof(code))) {
        set_pair_prompt(dev, "PIN", code);
    }

    if (strstr(out, "Confirm passkey") && !*sent_confirm) {
        bt_send("yes");
        *sent_confirm = 1;
        if (copy_number_after(out, "Confirm passkey", code, sizeof(code)))
            set_status("Confirmed passkey %s for %s.", code, dev->name);
        else
            set_status("Confirmed passkey for %s.", dev->name);
    }

    if ((strstr(out, "Authorize service") || strstr(out, "Accept pairing")) &&
        strstr(out, "(yes/no)") && !*sent_authorize) {
        bt_send("yes");
        *sent_authorize = 1;
        set_status("Authorized pairing for %s.", dev->name);
    }

    if (strstr(out, "Enter PIN code") && !*sent_pin) {
        bt_send(LEGACY_PAIR_PIN);
        *sent_pin = 1;
        set_pair_prompt(dev, "PIN", LEGACY_PAIR_PIN);
    }

    if (strstr(out, "Enter passkey") && !*sent_passkey) {
        bt_send(LEGACY_PAIR_PASSKEY);
        *sent_passkey = 1;
        set_pair_prompt(dev, "passkey", LEGACY_PAIR_PASSKEY);
    }
}

static int pair_device(bt_device_t *dev) {
    if (!dev)
        return 0;

    char out[RESP_BUF];
    char cmd[128];
    pair_prompt_active = 0;

    query_adapter();
    if (!adapter_powered) {
        set_status("Powering on adapter before pairing %s...", dev->name);
        redraw_if_ui();
        bt_cmd("power on", out, sizeof(out), 3000);
        query_adapter();
        if (!adapter_powered) {
            set_status("Adapter is off; cannot pair %s.", dev->name);
            redraw_if_ui();
            return 0;
        }
    }

    int scan_was_active = scanning;
    if (scanning) {
        set_status("Pairing %s while scan is active.", dev->name);
        redraw_if_ui();
    }

    if (!ensure_pairing_agent()) {
        redraw_if_ui();
        return 0;
    }

    int retried_stale_record = 0;
    for (;;) {
        set_status("Pairing %s. Keep the keyboard in pairing mode.", dev->name);
        redraw_if_ui();

        snprintf(cmd, sizeof(cmd), "pair %.17s", dev->mac);
        bt_drain();
        bt_send(cmd);

        char log[RESP_BUF] = "";
        char fail_line[STATUS_LEN] = "";
        int sent_confirm = 0;
        int sent_authorize = 0;
        int sent_pin = 0;
        int sent_passkey = 0;
        int success = 0;
        int failed = 0;
        time_t deadline = time(NULL) + PAIR_TIMEOUT_SECS;

        while (time(NULL) < deadline) {
            char chunk[4096];
            int n = bt_read(chunk, sizeof(chunk), INPUT_TIMEOUT_MS);
            if (n > 0) {
                strip_ansi(chunk);
                append_output(log, sizeof(log), chunk);
                handle_pair_prompt(chunk, dev, &sent_confirm, &sent_authorize,
                                   &sent_pin, &sent_passkey);

                if (strstr(log, "Pairing successful") ||
                    strstr(log, "Already Paired")) {
                    success = 1;
                    break;
                }

                if (strstr(chunk, "Failed") ||
                    strstr(chunk, "AlreadyExists") ||
                    strstr(chunk, "AuthenticationFailed") ||
                    strstr(chunk, "AuthenticationCanceled")) {
                    if (strstr(chunk, "AlreadyExists"))
                        copy_line_containing(chunk, "AlreadyExists", fail_line,
                                             sizeof(fail_line));
                    else
                        copy_line_containing(chunk, "Failed", fail_line,
                                             sizeof(fail_line));
                    failed = 1;
                    break;
                }
            }

            redraw_if_ui();
        }

        if (success)
            break;

        if (failed && strstr(fail_line, "AlreadyExists") &&
            !retried_stale_record) {
            retried_stale_record = 1;
            set_status("Removing stale record for %s; keep it in pairing mode.",
                       dev->name);
            redraw_if_ui();
            snprintf(cmd, sizeof(cmd), "remove %.17s", dev->mac);
            bt_cmd(cmd, out, sizeof(out), 2000);

            if (!scanning) {
                bt_cmd("scan on", out, sizeof(out), 2000);
                scanning = 1;
                scan_was_active = 1;
            }

            set_status("Waiting for %s to advertise again...", dev->name);
            redraw_if_ui();
            time_t rediscover_deadline = time(NULL) + 6;
            while (time(NULL) < rediscover_deadline) {
                char chunk[4096];
                int n = bt_read(chunk, sizeof(chunk), INPUT_TIMEOUT_MS);
                if (n > 0) {
                    strip_ansi(chunk);
                    if (strstr(chunk, dev->mac))
                        break;
                }
                redraw_if_ui();
            }
            continue;
        }

        snprintf(cmd, sizeof(cmd), "cancel-pairing %.17s", dev->mac);
        bt_cmd(cmd, out, sizeof(out), 1000);

        pair_prompt_active = 0;
        if (failed && fail_line[0])
            set_status("Pairing failed for %s: %s", dev->name, fail_line);
        else
            set_status("Pairing timed out. Put %s in pairing mode and retry.",
                       dev->name);
        redraw_if_ui();
        return 0;
    }

    pair_prompt_active = 0;
    set_status("Paired %s. Trusting device...", dev->name);
    redraw_if_ui();
    if (scan_was_active) {
        bt_cmd("scan off", out, sizeof(out), 2000);
        scanning = 0;
    }

    snprintf(cmd, sizeof(cmd), "trust %.17s", dev->mac);
    bt_cmd(cmd, out, sizeof(out), 2000);

    set_status("Paired and trusted %s. Connecting...", dev->name);
    redraw_if_ui();
    snprintf(cmd, sizeof(cmd), "connect %.17s", dev->mac);
    bt_cmd(cmd, out, sizeof(out), 8000);
    strip_ansi(out);

    if (strstr(out, "Failed") || strstr(out, "not available")) {
        char line[STATUS_LEN];
        copy_line_containing(out, "Failed", line, sizeof(line));
        set_status("Paired/trusted %s; connect failed: %s", dev->name, line);
    } else if (strstr(out, "Connection successful") ||
               strstr(out, "successful")) {
        set_status("Paired and connected %s.", dev->name);
    } else {
        set_status("Paired and trusted %s.", dev->name);
    }

    redraw_if_ui();
    return 1;
}

static void toggle_power(void) {
    const char *cmd = adapter_powered ? "power off" : "power on";
    char out[RESP_BUF];
    bt_cmd(cmd, out, sizeof(out), 3000);
    query_adapter();
    set_status("Adapter %s", adapter_powered ? "powered on" : "powered off");
}

static void toggle_scan(void) {
    if (scanning) {
        char out[RESP_BUF];
        bt_cmd("scan off", out, sizeof(out), 2000);
        scanning = 0;
        set_status("Scanning stopped.");
    } else {
        char out[RESP_BUF];
        bt_cmd("scan on", out, sizeof(out), 2000);
        scanning = 1;
        set_status("Scanning started...");
    }
}

static void draw_ui(void) {
    int rows, cols;
    getmaxyx(stdscr, rows, cols);

    erase();

    attron(A_BOLD);
    mvprintw(0, 0, " bt-man");
    attroff(A_BOLD);

    mvprintw(0, cols / 2 - 15, "Adapter: %s", adapter_name);
    if (adapter_powered) {
        attron(COLOR_PAIR(2));
        printw(" [ON]");
        attroff(COLOR_PAIR(2));
    } else {
        attron(COLOR_PAIR(1));
        printw(" [OFF]");
        attroff(COLOR_PAIR(1));
    }

    if (scanning) {
        attron(COLOR_PAIR(3) | A_BLINK);
        mvprintw(0, cols - 12, " SCANNING ");
        attroff(COLOR_PAIR(3) | A_BLINK);
    }

    mvhline(1, 0, ACS_HLINE, cols);

    int list_start = 2;
    int list_height = rows - 5;
    if (list_height < 1) list_height = 1;

    if (selected < scroll_offset)
        scroll_offset = selected;
    if (selected >= scroll_offset + list_height)
        scroll_offset = selected - list_height + 1;

    if (device_count == 0) {
        mvprintw(list_start + list_height / 2, cols / 2 - 10,
                 "No devices found.");
        mvprintw(list_start + list_height / 2 + 1, cols / 2 - 12,
                 "Press 's' to start scanning");
    }

    for (int i = 0; i < list_height && (i + scroll_offset) < device_count; i++) {
        int idx = i + scroll_offset;
        bt_device_t *d = &devices[idx];

        if (idx == selected)
            attron(A_REVERSE);

        mvhline(list_start + i, 0, ' ', cols);

        if (d->connected) {
            attron(COLOR_PAIR(2));
            mvprintw(list_start + i, 1, "*");
            attroff(COLOR_PAIR(2));
        } else {
            mvprintw(list_start + i, 1, " ");
        }

        mvprintw(list_start + i, 3, "%-*.*s", cols / 2 - 5, cols / 2 - 5,
                 d->name);

        int x = cols / 2;
        if (d->connected) {
            attron(COLOR_PAIR(2));
            mvprintw(list_start + i, x, "Connected ");
            attroff(COLOR_PAIR(2));
            x += 10;
        }
        if (d->paired) {
            attron(COLOR_PAIR(4));
            mvprintw(list_start + i, x, "Paired ");
            attroff(COLOR_PAIR(4));
            x += 7;
        }
        if (d->trusted) {
            attron(COLOR_PAIR(3));
            mvprintw(list_start + i, x, "Trusted ");
            attroff(COLOR_PAIR(3));
            x += 8;
        }
        if (d->blocked) {
            attron(COLOR_PAIR(1));
            mvprintw(list_start + i, x, "Blocked ");
            attroff(COLOR_PAIR(1));
            x += 8;
        }
        if (d->battery >= 0) {
            if (d->battery > 50)
                attron(COLOR_PAIR(2));
            else if (d->battery > 20)
                attron(COLOR_PAIR(3));
            else
                attron(COLOR_PAIR(1));
            mvprintw(list_start + i, cols - 6, "%3d%%", d->battery);
            attroff(COLOR_PAIR(1) | COLOR_PAIR(2) | COLOR_PAIR(3));
        }

        if (idx == selected)
            attroff(A_REVERSE);
    }

    mvhline(rows - 3, 0, ACS_HLINE, cols);

    attron(A_DIM);
    const char *help =
        "[up/down or j/k] move [pgup/pgdn] page [s]can [c]onnect "
        "[d]isconnect [p]air [u]npair [t]rust [i]nfo [P]ower [r]efresh [q]uit";
    mvprintw(rows - 2, 1, "%.*s", cols > 2 ? cols - 2 : 0, help);
    attroff(A_DIM);

    if (status_msg[0]) {
        attron(COLOR_PAIR(5));
        mvprintw(rows - 1, 1, " %.*s ", cols - 3, status_msg);
        attroff(COLOR_PAIR(5));
    }

    if (show_info && info_line_count > 0) {
        int pw = cols - 10;
        if (pw < 40) pw = cols - 4;
        int ph = info_line_count + 2;
        if (ph > rows - 4) ph = rows - 4;
        int px = (cols - pw) / 2;
        int py = (rows - ph) / 2;

        attron(COLOR_PAIR(6));
        for (int y = py; y < py + ph; y++)
            mvhline(y, px, ' ', pw);

        mvhline(py, px, ACS_HLINE, pw);
        mvhline(py + ph - 1, px, ACS_HLINE, pw);
        mvvline(py, px, ACS_VLINE, ph);
        mvvline(py, px + pw - 1, ACS_VLINE, ph);
        mvaddch(py, px, ACS_ULCORNER);
        mvaddch(py, px + pw - 1, ACS_URCORNER);
        mvaddch(py + ph - 1, px, ACS_LLCORNER);
        mvaddch(py + ph - 1, px + pw - 1, ACS_LRCORNER);

        mvprintw(py, px + 2, " Device Info ");

        for (int j = 0; j < info_line_count && j < ph - 2; j++) {
            mvprintw(py + 1 + j, px + 2, "%-*.*s",
                     pw - 4, pw - 4, info_buf[j]);
        }
        attroff(COLOR_PAIR(6));

        mvprintw(py + ph - 1, px + pw - 18, " ESC to close ");
    }

    if (pair_prompt_active && rows >= 8 && cols >= 28) {
        int pw = cols - 6;
        if (pw > 60) pw = 60;
        if (pw < 28) pw = cols - 2;
        int ph = 7;
        int px = (cols - pw) / 2;
        int py = (rows - ph) / 2;
        char msg[STATUS_LEN];

        attron(COLOR_PAIR(6));
        for (int y = py; y < py + ph; y++)
            mvhline(y, px, ' ', pw);

        mvhline(py, px, ACS_HLINE, pw);
        mvhline(py + ph - 1, px, ACS_HLINE, pw);
        mvvline(py, px, ACS_VLINE, ph);
        mvvline(py, px + pw - 1, ACS_VLINE, ph);
        mvaddch(py, px, ACS_ULCORNER);
        mvaddch(py, px + pw - 1, ACS_URCORNER);
        mvaddch(py + ph - 1, px, ACS_LLCORNER);
        mvaddch(py + ph - 1, px + pw - 1, ACS_LRCORNER);

        snprintf(msg, sizeof(msg), "Bluetooth Keyboard Pairing");
        mvprintw(py, px + 2, " %.*s ", pw - 4, msg);

        snprintf(msg, sizeof(msg), "Type this %s on %s:",
                 pair_prompt_kind, pair_prompt_device);
        mvprintw(py + 2, px + 2, "%.*s", pw - 4, msg);

        attron(A_BOLD);
        int code_len = (int)strlen(pair_prompt_code);
        int code_x = px + (pw - code_len) / 2;
        if (code_x < px + 2)
            code_x = px + 2;
        mvprintw(py + 3, code_x, "%.*s", pw - 4, pair_prompt_code);
        attroff(A_BOLD);

        snprintf(msg, sizeof(msg), "Then press Enter on that keyboard.");
        mvprintw(py + 5, px + 2, "%.*s", pw - 4, msg);
        attroff(COLOR_PAIR(6));
    }

    refresh();
}

static void print_status(void) {
    query_adapter();
    printf("Adapter: %s [%s]\n", adapter_name,
           adapter_powered ? "ON" : "OFF");
    printf("---\n");
    refresh_devices();
    if (device_count == 0) {
        printf("No devices found.\n");
        return;
    }
    for (int i = 0; i < device_count; i++) {
        bt_device_t *d = &devices[i];
        printf("%s%-30s  %s", d->connected ? "* " : "  ", d->name, d->mac);
        if (d->connected) printf("  Connected");
        if (d->paired)    printf("  Paired");
        if (d->trusted)   printf("  Trusted");
        if (d->blocked)   printf("  Blocked");
        if (d->battery >= 0) printf("  %d%%", d->battery);
        printf("\n");
    }
}

int main(int argc, char *argv[]) {
    if (system("which bluetoothctl >/dev/null 2>&1") != 0) {
        fprintf(stderr, "Error: bluetoothctl not found. Install bluez-utils.\n");
        return 1;
    }

    if (bt_session_start() < 0) {
        fprintf(stderr, "Error: failed to start bluetoothctl session.\n");
        return 1;
    }

    if (!bt_wait_ready(15)) {
        fprintf(stderr, "Warning: adapter may not be ready.\n");
    }

    if (argc > 1) {
        if (strcmp(argv[1], "--status") == 0) {
            print_status();
        } else if (strcmp(argv[1], "--power-on") == 0) {
            query_adapter();
            if (adapter_powered) {
                printf("Adapter already on.\n");
            } else {
                char out[RESP_BUF];
                bt_cmd("power on", out, sizeof(out), 3000);
                query_adapter();
                printf("Adapter: %s [%s]\n", adapter_name,
                       adapter_powered ? "ON" : "OFF");
            }
        } else if (strcmp(argv[1], "--connect") == 0 && argc > 2) {
            char cmd[128];
            snprintf(cmd, sizeof(cmd), "connect %.17s", argv[2]);
            char out[RESP_BUF];
            bt_cmd(cmd, out, sizeof(out), 8000);
            strip_ansi(out);
            char *p = strstr(out, "Connection successful");
            if (!p) p = strstr(out, "Failed");
            if (!p) p = strstr(out, "not available");
            if (p) {
                char *nl = strchr(p, '\n');
                if (nl) *nl = '\0';
                printf("%s\n", p);
            } else {
                printf("Connect command sent.\n");
            }
        } else if (strcmp(argv[1], "--disconnect") == 0 && argc > 2) {
            char cmd[128];
            snprintf(cmd, sizeof(cmd), "disconnect %.17s", argv[2]);
            char out[RESP_BUF];
            bt_cmd(cmd, out, sizeof(out), 3000);
            strip_ansi(out);
            char *p = strstr(out, "Successful");
            if (!p) p = strstr(out, "successful");
            if (!p) p = strstr(out, "Failed");
            if (p) {
                char *nl = strchr(p, '\n');
                if (nl) *nl = '\0';
                printf("%s\n", p);
            } else {
                printf("Disconnect command sent.\n");
            }
        } else if (strcmp(argv[1], "--pair") == 0 && argc > 2) {
            bt_device_t dev;
            memset(&dev, 0, sizeof(dev));
            snprintf(dev.mac, sizeof(dev.mac), "%.17s", argv[2]);
            snprintf(dev.name, sizeof(dev.name), "%.17s", argv[2]);
            dev.battery = -1;
            pair_device(&dev);
            printf("%s\n", status_msg[0] ? status_msg : "Pair command sent.");
        } else {
            fprintf(stderr, "Usage: %s [--status|--power-on|--connect MAC|--disconnect MAC|--pair MAC]\n", argv[0]);
            bt_session_stop();
            return 1;
        }
        bt_session_stop();
        return 0;
    }

    initscr();
    ui_active = 1;
    cbreak();
    noecho();
    keypad(stdscr, TRUE);
#ifdef NCURSES_VERSION
    set_escdelay(ESC_SEQUENCE_TIMEOUT_MS);
#endif
    curs_set(0);
    timeout(INPUT_TIMEOUT_MS);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_winch;
    sigaction(SIGWINCH, &sa, NULL);

    if (has_colors()) {
        start_color();
        use_default_colors();
        init_pair(1, COLOR_RED, -1);
        init_pair(2, COLOR_GREEN, -1);
        init_pair(3, COLOR_YELLOW, -1);
        init_pair(4, COLOR_CYAN, -1);
        init_pair(5, COLOR_WHITE, -1);
        init_pair(6, COLOR_WHITE, COLOR_BLACK);
    }

    query_adapter();
    if (!adapter_powered) {
        char out[RESP_BUF];
        bt_cmd("power on", out, sizeof(out), 3000);
        query_adapter();
    }
    refresh_devices();
    set_status("Ready. Press 's' to scan, 'q' to quit.");

    time_t last_refresh = time(NULL);

    int running = 1;
    while (running) {
        if (need_resize) {
            need_resize = 0;
            endwin();
            refresh();
        }

        if (scanning) {
            time_t now = time(NULL);
            if (now - last_refresh >= 5) {
                refresh_devices();
                last_refresh = now;
            }
        }

        draw_ui();

        int ch = read_key();
        if (ch == ERR) continue;

        if (show_info) {
            if (ch == 27 || ch == 'i' || ch == 'q' || ch == '\n') {
                show_info = 0;
            }
            continue;
        }

        switch (ch) {
        case 'q':
            running = 0;
            break;

        case 'j':
        case KEY_DOWN:
            select_delta(1);
            break;

        case 'k':
        case KEY_UP:
            select_delta(-1);
            break;

        case KEY_NPAGE:
            select_page(1);
            break;

        case KEY_PPAGE:
            select_page(-1);
            break;

        case KEY_HOME:
        case 'g':
            selected = 0;
            break;

        case KEY_END:
        case 'G':
            if (device_count > 0) selected = device_count - 1;
            break;

        case 's':
            toggle_scan();
            break;

        case 'c':
            set_status("Connecting to %s...",
                       device_count > 0 ? devices[selected].name : "?");
            draw_ui();
            device_action("connect");
            refresh_devices();
            break;

        case 'd':
            set_status("Disconnecting %s...",
                       device_count > 0 ? devices[selected].name : "?");
            draw_ui();
            device_action("disconnect");
            refresh_devices();
            break;

        case 'p':
            if (device_count > 0) {
                pair_device(&devices[selected]);
                refresh_devices();
            } else {
                set_status("No device selected.");
            }
            break;

        case 'u':
            device_action("remove");
            refresh_devices();
            break;

        case 't':
            if (device_count > 0) {
                if (devices[selected].trusted)
                    device_action("untrust");
                else
                    device_action("trust");
                refresh_devices();
            }
            break;

        case 'i':
            show_device_info();
            break;

        case 'P':
            toggle_power();
            refresh_devices();
            break;

        case 'r':
            set_status("Refreshing...");
            draw_ui();
            query_adapter();
            refresh_devices();
            set_status("Refreshed.");
            break;

        default:
            break;
        }
    }

    if (scanning) {
        char out[RESP_BUF];
        bt_cmd("scan off", out, sizeof(out), 1000);
    }
    bt_session_stop();
    ui_active = 0;
    endwin();
    return 0;
}
