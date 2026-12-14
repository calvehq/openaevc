/* Scenario K memory investigation probe (diagnostics only; not part of any build).
 *
 * Build:  cc -O2 -shared -fPIC -o malloc_probe.so tooling/kmem/malloc_probe.c -lpthread
 * Use:    LD_PRELOAD=/abs/malloc_probe.so OPENAEVC_MALLOC_TRACE=/abs/trace.txt <command>
 *
 * Only a process whose executable is named `openaevcd` is sampled, so the variable can be set
 * for a whole `cargo test` run. Every 10 ms it appends
 *
 *   unix_ms rss_kib arena_kib mmap_kib in_use_kib free_kib
 *
 * from /proc/self/status and glibc mallinfo2(): arena = bytes glibc holds in all arenas
 * (main heap and thread arenas, reserved), mmap = its direct mmaps for large blocks, in_use =
 * bytes handed out and not freed (live, including the direct mmaps), free = reserved but free.
 * At each new RSS peak (+4 MiB), malloc_info() writes the per-arena XML to <trace>.peak.xml.
 * The daemon binary is unchanged.
 */
#define _GNU_SOURCE
#include <malloc.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

static char path[4096];

static long rss_kib(void) {
    FILE *f = fopen("/proc/self/status", "r");
    char line[256];
    long v = 0;
    if (!f) return 0;
    while (fgets(line, sizeof line, f))
        if (!strncmp(line, "VmRSS:", 6)) { v = strtol(line + 6, NULL, 10); break; }
    fclose(f);
    return v;
}

static void *sample(void *arg) {
    (void)arg;
    long peak = 0;
    char xml[4200];
    snprintf(xml, sizeof xml, "%s.peak.xml", path);
    for (;;) {
        struct mallinfo2 m = mallinfo2();
        long rss = rss_kib();
        struct timeval tv;
        gettimeofday(&tv, NULL);
        FILE *f = fopen(path, "a");
        if (f) {
            fprintf(f, "%lld %ld %zu %zu %zu %zu\n",
                    (long long)tv.tv_sec * 1000 + tv.tv_usec / 1000, rss, m.arena / 1024,
                    m.hblkhd / 1024, (m.uordblks + m.hblkhd) / 1024, m.fordblks / 1024);
            fclose(f);
        }
        if (rss > peak + 4096) {
            peak = rss;
            FILE *x = fopen(xml, "w");
            if (x) { malloc_info(0, x); fclose(x); }
        }
        usleep(10000);
    }
    return NULL;
}

__attribute__((constructor)) static void start(void) {
    const char *p = getenv("OPENAEVC_MALLOC_TRACE");
    char exe[4096];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
    if (!p || n <= 0) return;
    exe[n] = 0;
    const char *base = strrchr(exe, '/');
    if (strcmp(base ? base + 1 : exe, "openaevcd")) return;
    snprintf(path, sizeof path, "%s", p);
    pthread_t t;
    if (!pthread_create(&t, NULL, sample, NULL)) pthread_detach(t);
}
