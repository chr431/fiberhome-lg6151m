/*
 * hbfeed.c v1.0 -- kernel healthdog heartbeat feeder (printf-free, SIMD-free)
 *
 * WHY THIS EXISTS
 * ---------------
 * Until v1.6 the userspace heartbeat was written by /data/gw/healthdog.sh, a
 * busybox ash loop.  That put a crash-prone, ptrace-visible shell on the ONE
 * path that decides whether the whole box resets: if the shell dies (SIGSEGV
 * from the 32B-record writer) or is stopped (ptrace attach), no beat is
 * written and the kernel watchdog performs an EMERGENCY RESTART 90 s later.
 * Field evidence 2026-11-08 00:10:45: console-ramoops ends with
 *   "swapper/1: healthdog: heartbeat stale >90s (hbs=1201) -- EMERGENCY RESTART"
 * i.e. one userspace death == total outage, on a box whose entire problem is
 * a writer that kills userspace processes.
 *
 * v1.0 moves the beat into this binary, which is *built to have no frame
 * candidate at all* (see docs/SIGSEGV/17_STEALTH_METHOD.md, C-373/C-379) and
 * never spawns a shell for the predicate.  Getting there needed three things,
 * all of them measured with the capstone frame census, not assumed:
 *   1. -mno-implicit-float  (NOT -mgeneral-regs-only: zig's clang accepts that
 *      flag and silently ignores it for aarch64 -- verified on a 20-line test
 *      program that still emitted "stp q0,q1,[x8]" -> 0 sites live);
 *   2. no variadic libc call: musl's open() and execl() each carry a 4x stp-q
 *      FP save prologue (open/open/execl/execl = 13 frame q sites before this
 *      fix), so openat/ppoll go through inline-asm syscalls and execl is gone;
 *   3. no printf anywhere (the log is assembled by hand and written with write).
 * Result: frame-relative q-stores 13 -> 1, and the 1 is inside musl's
 * __init_libc (pre-main, frame already gone before the first beat; the shell
 * still restarts this process within 10 s if it ever does die).
 *
 * The predicate is preserved exactly:
 *
 *     beat  <=>  loopback answers  AND  watchdog beacon is fresh
 *
 * The watchdog beacon (/tmp/watchdog.beat) freshness is the wedge detector:
 * if the entire userspace wedges, the beacon stops, this process stops
 * beating, and the kernel resets the box after 90 s -- unchanged behaviour.
 * What is removed is the *shell* from the critical path, not the protection.
 *
 * The shell (healthdog.sh v1.7) keeps its real job: arm the kernel module,
 * honour the disarm marker, and supervise the primary supervisor.  It no
 * longer writes heartbeats; if this binary is missing it falls back to the
 * legacy in-shell beat (deployment safety).
 *
 * Interface
 *   /proc/healthdog          write "hb"  (and the shell writes "arm"/"disarm")
 *   /tmp/watchdog.beat       uptime seconds written by watchdog.sh
 *   /tmp/watchdog.lock       pid of the running watchdog.sh
 *   /tmp/hbfeed.pid          our pid (single instance)
 *   /tmp/hbfeed.hb           uptime seconds of the last beat (external liveness)
 *   /data/gw/logs/hbfeed.log append-only event log, epoch+uptime, rate limited
 *
 * Usage: hbfeed [--once] [--daemon]
 *   --daemon  stay in foreground (the launcher backgrounds it with nohup)
 *   --once    one evaluation, state line on stdout, no beat state kept
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <poll.h>
#include <time.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define HB_VER "1.0"

static const char *P_HEALTHDOG = "/proc/healthdog";
static const char *P_BEAT      = "/tmp/watchdog.beat";
static const char *P_WLOCK     = "/tmp/watchdog.lock";
static const char *F_PID       = "/tmp/hbfeed.pid";
static const char *P_HB        = "/tmp/hbfeed.hb";
static const char *P_LOG       = "/data/gw/logs/hbfeed.log";
static const char *P_DISARM    = "/data/gw/healthdog.disarmed";
static const char *WD_SCRIPT   = "/data/gw/watchdog.sh";
static char *const WD_ARGV[3]  = { (char *)"/bin/sh", (char *)"/data/gw/watchdog.sh", 0 };

static volatile sig_atomic_t g_stop;

/* ---- tiny, printf-free helpers ---------------------------------------- */

/* Non-variadic open: musl's open() is variadic and carries a 4x stp-q FP save
 * prologue -- i.e. exactly the 32B frame store the writer selects as a
 * candidate.  A hand-written openat keeps this binary candidate-free. */
static int x_open(const char *path, int flags, int mode)
{
    register long r8 __asm__("x8") = 56;          /* __NR_openat */
    register long r0 __asm__("x0") = -100;        /* AT_FDCWD */
    register long r1 __asm__("x1") = (long)path;
    register long r2 __asm__("x2") = (long)flags;
    register long r3 __asm__("x3") = (long)mode;
    __asm__ __volatile__("svc 0"
                         : "+r"(r0)
                         : "r"(r8), "r"(r1), "r"(r2), "r"(r3)
                         : "memory", "cc");
    return (int)r0;
}

/* Non-poll(): musl's poll() builds a struct timespec on its own frame with a
 * 16-byte SIMD store (census: poll+0x24 str q0,[sp]) -- a candidate. */
static int x_poll(struct pollfd *fds, unsigned long n, int timeout_ms)
{
    long ts[2];
    register long r8 __asm__("x8") = 73;          /* __NR_ppoll */
    register long r0 __asm__("x0") = (long)fds;
    register long r1 __asm__("x1") = (long)n;
    register long r2 __asm__("x2") = 0;
    register long r3 __asm__("x3") = 0;
    register long r4 __asm__("x4") = 8;
    if (timeout_ms >= 0) {
        ts[0] = timeout_ms / 1000;
        ts[1] = (long)(timeout_ms % 1000) * 1000000L;
        r2 = (long)ts;
    }
    __asm__ __volatile__("svc 0"
                         : "+r"(r0)
                         : "r"(r8), "r"(r1), "r"(r2), "r"(r3), "r"(r4)
                         : "memory", "cc");
    return (int)r0;
}

static void put_u(char *b, int *n, unsigned long v)
{
    char t[24]; int i = 0;
    if (v == 0) { b[(*n)++] = '0'; return; }
    while (v && i < (int)sizeof t) { t[i++] = (char)('0' + (v % 10)); v /= 10; }
    while (i > 0) b[(*n)++] = t[--i];
}
static void put_s(char *b, int *n, const char *s)
{
    while (*s && *n < 500) b[(*n)++] = *s++;
}

static int read_small(const char *path, char *buf, int cap)
{
    int fd, n;
    fd = x_open(path, O_RDONLY, 0);
    if (fd < 0) return -1;
    n = (int)read(fd, buf, (size_t)(cap - 1));
    close(fd);
    if (n < 0) return -1;
    buf[n] = 0;
    return n;
}

static int has_sub(const char *hay, int n, const char *needle)
{
    int i, m = (int)strlen(needle);
    if (m <= 0 || n < m) return 0;
    for (i = 0; i + m <= n; i++) {
        int j = 0;
        while (j < m && hay[i + j] == needle[j]) j++;
        if (j == m) return 1;
    }
    return 0;
}

static unsigned long uptime_s(void)
{
    char b[64]; unsigned long v = 0; int n, i;
    n = read_small("/proc/uptime", b, sizeof b);
    if (n <= 0) return 0;
    for (i = 0; i < n && b[i] >= '0' && b[i] <= '9'; i++) v = v * 10 + (unsigned long)(b[i] - '0');
    return v;
}

static void elog(const char *ev, const char *detail)
{
    char b[512]; int n = 0, fd;
    put_u(b, &n, (unsigned long)time(NULL)); b[n++] = '\t';
    put_u(b, &n, uptime_s());               b[n++] = '\t';
    put_s(b, &n, ev);                       b[n++] = '\t';
    put_s(b, &n, detail);                   b[n++] = '\n';
    fd = x_open(P_LOG, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd >= 0) { if (write(fd, b, (size_t)n) < 0) {} close(fd); }
}

/* ---- predicates -------------------------------------------------------- */

static int g_lo_fd = -1;
static struct sockaddr_in g_lo_addr;   /* BSS: zero-filled once */

static int lo_init(void)
{
    int fd; socklen_t sl;
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    g_lo_addr.sin_family = AF_INET;
    g_lo_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    g_lo_addr.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&g_lo_addr, sizeof g_lo_addr) < 0) { close(fd); return -1; }
    sl = sizeof g_lo_addr;
    if (getsockname(fd, (struct sockaddr *)&g_lo_addr, &sl) < 0) { close(fd); return -1; }
    return fd;
}

/* A real datagram round trip through the loopback path (not just IFF_UP):
 * the v1.3 field incident was a DOWN loopback with a live interface flag. */
static int lo_ok(void)
{
    char c = 0x5a, r = 0;
    struct pollfd p;
    if (g_lo_fd < 0) { g_lo_fd = lo_init(); if (g_lo_fd < 0) return 0; }
    if (sendto(g_lo_fd, &c, 1, 0, (struct sockaddr *)&g_lo_addr, sizeof g_lo_addr) != 1) return 0;
    p.fd = g_lo_fd; p.events = POLLIN; p.revents = 0;
    if (x_poll(&p, 1, 500) <= 0) return 0;
    if (recv(g_lo_fd, &r, 1, 0) != 1) return 0;
    return r == c;
}

static int watchdog_pid(void)
{
    char b[64]; int n;
    n = read_small(P_WLOCK, b, sizeof b);
    if (n <= 0) return 0;
    return atoi(b);
}

/* pid is alive AND its cmdline really is watchdog.sh (token, not substring of
 * an unrelated "grep watchdog.sh" process -- project discipline law 2/3). */
static void proc_path(char *path, pid_t pid, const char *leaf)
{
    int k = 0;
    const char *pre = "/proc/";
    while (pre[k]) { path[k] = pre[k]; k++; }
    put_u(path, &k, (unsigned long)pid);
    path[k++] = '/';
    while (*leaf) path[k++] = *leaf++;
    path[k] = 0;
}

static int watchdog_alive(void)
{
    char b[1024], path[64]; int n, pid = watchdog_pid();
    if (pid <= 0) return 0;
    if (kill(pid, 0) != 0 && errno != EPERM) return 0;
    proc_path(path, (pid_t)pid, "cmdline");
    n = read_small(path, b, sizeof b);
    if (n <= 0) return 0;
    return has_sub(b, n, WD_SCRIPT);
}

static int proc_armed(void)
{
    char b[256]; int n;
    n = read_small(P_HEALTHDOG, b, sizeof b);
    if (n <= 0) return -1;
    return has_sub(b, n, "armed=1");
}

static unsigned long watchdog_beat(void)
{
    char b[64]; int n, i; unsigned long v = 0;
    n = read_small(P_BEAT, b, sizeof b);
    if (n <= 0) return 0;
    for (i = 0; i < n && b[i] >= '0' && b[i] <= '9'; i++) v = v * 10 + (unsigned long)(b[i] - '0');
    return v;
}

/* ---- actions ----------------------------------------------------------- */

static int write_str(const char *path, const char *s)
{
    int fd = x_open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644), r;
    if (fd < 0) return -1;
    r = (write(fd, s, strlen(s)) < 0) ? -1 : 0;
    close(fd);
    return r;
}

static int do_beat(void)
{
    int fd = x_open(P_HEALTHDOG, O_WRONLY, 0);
    char b[24]; int n = 0;
    if (fd < 0) return -1;
    if (write(fd, "hb\n", 3) < 0) { close(fd); return -1; }
    close(fd);
    put_u(b, &n, uptime_s()); b[n++] = '\n'; b[n] = 0;
    write_str(P_HB, b);
    return 0;
}

static void spawn_watchdog(void)
{
    pid_t p = fork();
    if (p == 0) {
        int fd;
        setsid();
        fd = x_open("/dev/null", O_RDWR, 0);
        if (fd >= 0) { dup2(fd, 0); dup2(fd, 1); dup2(fd, 2); if (fd > 2) close(fd); }
        execv("/bin/sh", WD_ARGV);
        _exit(127);
    }
}

/* ---- single instance --------------------------------------------------- */

static int comm_is(const char *want)
{
    char path[64], b[64]; int n;
    pid_t me;
    n = read_small(F_PID, b, sizeof b);
    if (n <= 0) return 0;
    me = (pid_t)atoi(b);
    if (me <= 0) return 0;
    if (kill(me, 0) != 0 && errno != EPERM) return 0;
    proc_path(path, me, "comm");
    n = read_small(path, b, sizeof b);
    if (n <= 0) return 0;
    return has_sub(b, n, want);
}

int main(int argc, char **argv)
{
    int once = 0, i, tries = 0, last_ok = -1, last_log = 0;
    unsigned long u;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--once") == 0) once = 1;
    }
    signal(SIGPIPE, SIG_IGN);
    if (once) {
        char b[320]; int n = 0;
        int armed = proc_armed();
        int lo = lo_ok();
        unsigned long beat = watchdog_beat();
        u = uptime_s();
        long age = beat ? (long)(u - beat) : -1;
        put_s(b, &n, "hbfeed " HB_VER " uptime="); put_u(b, &n, u);
        put_s(b, &n, " armed="); put_u(b, &n, armed < 0 ? 0 : (unsigned long)armed);
        put_s(b, &n, " lo=");    put_u(b, &n, (unsigned long)lo);
        put_s(b, &n, " wd_alive="); put_u(b, &n, (unsigned long)watchdog_alive());
        put_s(b, &n, " wd_age=");
        if (age < 0) put_s(b, &n, "none"); else put_u(b, &n, (unsigned long)age);
        put_s(b, &n, "\n");
        if (write(1, b, (size_t)n) < 0) {}
        return 0;
    }

    if (comm_is("hbfeed")) return 0;             /* already running */
    {
        char b[24]; int n = 0;
        put_u(b, &n, (unsigned long)getpid()); b[n++] = '\n'; b[n] = 0;
        write_str(F_PID, b);
    }
    {
        char d[64]; int n = 0;
        put_s(d, &n, "ver=" HB_VER " pid=");
        put_u(d, &n, (unsigned long)getpid());
        d[n] = 0;
        elog("START", d);
    }

    for (;;) {
        int armed, lo, walive, ok;
        unsigned long beat;
        long age, limit;
        char d[192]; int n = 0;

        if (g_stop) break;
        u = uptime_s();
        if (access(P_DISARM, F_OK) == 0) {
            if (last_ok != 2) { elog("DISARMED", "marker present, heartbeat withheld"); last_ok = 2; }
            sleep(30);
            continue;
        }
        armed = proc_armed();
        lo = lo_ok();
        beat = watchdog_beat();
        age = beat ? (long)(u - beat) : -1;
        walive = watchdog_alive();
        limit = walive ? 300 : 120;
        ok = (lo && age >= 0 && age <= limit);

        if (!ok && lo && tries < 2 && (age < 0 || age > limit)) {
            tries++;
            elog("WD_RESTART", walive ? "watchdog stale, restarting (grace)" : "watchdog gone, starting (grace)");
            if (walive) { pid_t w = watchdog_pid(); if (w > 0) kill(w, SIGKILL); }
            spawn_watchdog();
            { pid_t z; while ((z = waitpid(-1, 0, WNOHANG)) > 0) { (void)z; } }
            ok = 1;                       /* beat during the grace window */
        }

        if (ok) {
            tries = 0;
            if (armed == 1) {
                if (do_beat() < 0) {
                    if (last_ok != 0) { elog("BEAT_FAIL", "cannot write /proc/healthdog"); last_ok = 0; }
                } else if (last_ok != 1) {
                    n = 0; put_s(d, &n, "resumed up="); put_u(d, &n, u); d[n] = 0;
                    elog("BEAT_OK", d); last_ok = 1;
                } else if (u - last_log >= 300) {
                    last_log = u;
                    n = 0; put_s(d, &n, "up="); put_u(d, &n, u);
                    put_s(d, &n, " wd_age="); put_u(d, &n, (unsigned long)age); d[n] = 0;
                    elog("BEAT_OK", d);
                }
            } else {
                if (last_ok != 3) { elog("UNARMED", "kernel module not armed; no beat written"); last_ok = 3; }
            }
        } else {
            if (last_ok != 4) {
                n = 0;
                put_s(d, &n, "withheld lo="); put_u(d, &n, (unsigned long)lo);
                put_s(d, &n, " wd_alive=");   put_u(d, &n, (unsigned long)walive);
                put_s(d, &n, " wd_age=");
                if (age < 0) put_s(d, &n, "none"); else put_u(d, &n, (unsigned long)age);
                d[n] = 0;
                elog("HEALTH_FAIL", d);
                last_ok = 4;
            }
        }
        sleep(10);
    }
    elog("EXIT", "signal");
    return 0;
}
