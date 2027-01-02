// API 35 AOSP only. The generator and loopback upstream share this process,
// so neither is included in the VPN's process CPU counter.
#include <android/multinetwork.h>
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <linux/tcp.h>
#include <stddef.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x)) {                                                                                \
            fprintf(stderr, "line %d: %s (errno %d)\n", __LINE__, #x, errno);                      \
            exit(2);                                                                               \
        }                                                                                          \
    } while (0)
#define MAX_QUERIES 1000
#define MS 1000000LL
typedef unsigned char byte;
typedef long long nanos;

static nanos clock_ns(clockid_t clock) {
    struct timespec t;
    CHECK(!clock_gettime(clock, &t));
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}

static nanos now(void) { return clock_ns(CLOCK_MONOTONIC); }

static void until(nanos t) {
    struct timespec ts = {t / 1000000000, t % 1000000000};
    int rc;
    do {
        rc = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL);
    } while (rc == EINTR);
    CHECK(!rc);
}

static long cpu_ms(int pid) {
    char path[64], buf[2048];
    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    FILE *f = fopen(path, "r");
    CHECK(f && fgets(buf, sizeof(buf), f));
    fclose(f);
    // utime and stime are fields 14 and 15. The command may contain spaces.
    char *p = strrchr(buf, ')');
    CHECK(p && p[1] == ' ');
    p += 2;
    for (int i = 3; i < 14; i++) {
        p = strchr(p, ' ');
        CHECK(p);
        p++;
    }
    long u, s;
    CHECK(sscanf(p, "%ld %ld", &u, &s) == 2);
    return (u + s) * 1000 / sysconf(_SC_CLK_TCK);
}

static long packets(const char *counter) {
    char path[96];
    snprintf(path, sizeof(path), "/sys/class/net/tun0/statistics/%s_packets", counter);
    FILE *f = fopen(path, "r");
    long value;
    CHECK(f && fscanf(f, "%ld", &value) == 1);
    fclose(f);
    return value;
}

static void measure_idle(int pid, int duration_ms) {
    CHECK(duration_ms > 0 && duration_ms % 10000 == 0);
    // Idle CPU often falls below a single /proc tick. Read the VPN's process clock.
    clockid_t vpn_clock;
    CHECK(!clock_getcpuclockid(pid, &vpn_clock));
    nanos cpu = clock_ns(vpn_clock);
    long tx = packets("tx"), rx = packets("rx");
    nanos begin = now(), last = begin;
    for (int i = 0; i < duration_ms / 10000; i++) {
        until(begin + (i + 1) * 10000 * MS);
        nanos end = now();
        nanos next_cpu = clock_ns(vpn_clock);
        long next_tx = packets("tx"), next_rx = packets("rx");
        printf("I_NS,%d,%lld,%lld,%ld,%ld\n", i, end - last, next_cpu - cpu, next_tx - tx, next_rx - rx);
        cpu = next_cpu;
        tx = next_tx;
        rx = next_rx;
        last = end;
    }
}

static struct sockaddr_in addr(const char *ip) {
    return (struct sockaddr_in){
        .sin_family = AF_INET, .sin_addr.s_addr = inet_addr(ip), .sin_port = htons(53)};
}

static void bound_io(int fd) {
    struct timeval timeout = {4, 0};
    CHECK(!setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)));
    CHECK(!setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)));
}

// The reused client socket excludes unrelated TUN traffic. Sample outside the timed loop.
static struct tcp_info tcp_counters(int fd) {
    struct tcp_info info = {0};
    if (fd >= 0) {
        socklen_t size = sizeof(info);
        CHECK(!getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &size));
        CHECK(size >= offsetof(struct tcp_info, tcpi_data_segs_in) + sizeof(info.tcpi_data_segs_in));
    }
    return info;
}

static void send_frame(int fd, const byte *message, int size, int split) {
    byte frame[2050];
    CHECK(size > 0 && size <= 2048);
    frame[0] = size >> 8;
    frame[1] = size;
    memcpy(frame + 2, message, size);
    for (int offset = 0; offset < size + 2;) {
        int end = split && offset < 2 ? 2 : size + 2;
        int n = send(fd, frame + offset, end - offset, 0);
        CHECK(n > 0);
        offset += n;
    }
}

static int read_frame(int fd, byte *message) {
    byte prefix[2];
    CHECK(recv(fd, prefix, 2, MSG_WAITALL) == 2);
    int size = prefix[0] * 256 + prefix[1];
    CHECK(size >= 12 && size <= 2048 && recv(fd, message, size, MSG_WAITALL) == size);
    return size;
}

// Only answer synthetic A questions under example.test. A large UDP answer
// returns TC first, so the app must retrieve the complete answer over TCP.
static const byte suffix[] = "\007example\004test\000\000\001\000\001";
static const byte answer[] = {192, 12, 0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 192, 0, 2, 1};
static atomic_int upstream_udp, upstream_tcp;
static int system_mode;
static atomic_llong upstream_wait_ns;
// Only direct, serial workloads have exactly one outstanding upstream miss.
static int serial_direct, split_prefix;
static atomic_llong reply_ready;

static int respond(byte *wire, int size, int tcp) {
    if (size < 14 || wire[12] == 0 || wire[12] > 63 || wire[4] || wire[5] != 1 || wire[2] & 128)
        return 0;
    int end = 13 + wire[12] + sizeof(suffix) - 1;
    if (size < end || memcmp(wire + 13 + wire[12], suffix, sizeof(suffix) - 1))
        return 0;
    int large = wire[13] == 'b';
    CHECK(!tcp || large);
    int count = large ? (tcp ? 40 : 0) : 1;
    memset(wire + 6, 0, 6);
    wire[2] = count ? 129 : 131;
    wire[3] = 128;
    wire[7] = count;
    for (int i = 1; i <= count; i++) {
        memcpy(wire + end, answer, sizeof(answer));
        end += sizeof(answer);
        wire[end - 1] = i;
    }
    if (system_mode) {
        nanos start = now();
        CHECK(!usleep(20000));
        atomic_fetch_add(&upstream_wait_ns, now() - start);
    }
    return end;
}

static void *server(void *arg) {
    int tcp = arg != NULL;
    int fd = socket(AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
    int on = 1;
    if (tcp)
        CHECK(!setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)));
    struct sockaddr_in lo = addr("127.0.0.1");
    CHECK(!bind(fd, (void *)&lo, sizeof(lo)));
    if (tcp)
        CHECK(!listen(fd, 5));
    atomic_store(tcp ? &upstream_tcp : &upstream_udp, 0);
    for (;;) {
        byte wire[2048];
        if (tcp) {
            int client = accept(fd, NULL, NULL);
            CHECK(client >= 0);
            bound_io(client);
            int n = respond(wire, read_frame(client, wire), 1);
            CHECK(n);
            atomic_fetch_add(&upstream_tcp, 1);
            send_frame(client, wire, n, 0);
            close(client);
        } else {
            struct sockaddr_in src;
            socklen_t sl = sizeof(src);
            int n = recvfrom(fd, wire, sizeof(wire), 0, (void *)&src, &sl);
            CHECK(n >= 0);
            n = respond(wire, n, 0);
            if (!n)
                continue;
            if (serial_direct)
                atomic_store(&reply_ready, now());
            atomic_fetch_add(&upstream_udp, 1);
            CHECK(sendto(fd, wire, n, 0, (void *)&src, sl) == n);
        }
    }
}

static int connect_vpn(int tcp) {
    int fd = socket(AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
    bound_io(fd);
    struct sockaddr_in dst = addr("198.19.0.1");
    CHECK(!connect(fd, (void *)&dst, sizeof(dst)));
    socklen_t sl = sizeof(dst);
    CHECK(!getsockname(fd, (void *)&dst, &sl) && dst.sin_addr.s_addr == inet_addr("198.19.0.2"));
    return fd;
}

enum traffic { BLOCK, HIT, MISS, SMALL, LARGE };
enum transport { UDP, NEW_TCP, REUSED_TCP, ANDROID };
typedef struct {
    int id;
    enum traffic kind;
    enum transport mode;
    nanos duration, late, start, to_reply;
} Query;
static int batch;

static void direct(Query *q, int fd) {
    byte b[128] = {0}, a[2048];
    b[0] = q->id >> 8;
    b[1] = q->id;
    b[2] = 1;
    b[5] = 1;
    int n = 12;
    if (q->kind == BLOCK) {
        static const byte blocked[] = "\013doubleclick\003net\000\000\001\000\001";
        memcpy(b + n, blocked, sizeof(blocked) - 1);
        n += sizeof(blocked) - 1;
    } else {
        char name[40];
        snprintf(name, sizeof(name), "q%d-%d", batch, q->kind == MISS ? q->id : 0);
        int l = strlen(name);
        b[n++] = l;
        memcpy(b + n, name, l);
        n += l;
        memcpy(b + n, suffix, sizeof(suffix) - 1);
        n += sizeof(suffix) - 1;
    }
    nanos start = now();
    q->late = start - q->start;
    if (q->mode == NEW_TCP)
        fd = connect_vpn(1);
    int size;
    if (q->mode == UDP) {
        CHECK(send(fd, b, n, 0) == n);
        size = recv(fd, a, sizeof(a), 0);
    } else {
        send_frame(fd, b, n, split_prefix);
        size = read_frame(fd, a);
    }
    q->duration = now() - start;
    if (serial_direct && q->kind == MISS) {
        q->to_reply = atomic_load(&reply_ready) - start;
        CHECK(q->to_reply > 0 && q->to_reply < q->duration);
    }
    if (q->mode == NEW_TCP)
        close(fd);
    CHECK(size >= n && !memcmp(a, b, 2) && (a[2] & 130) == 128 && !memcmp(a + 4, b + 4, 2) &&
          !memcmp(a + 12, b + 12, n - 12));
    CHECK(!a[6]);
    if (q->kind == BLOCK)
        CHECK((a[3] & 15) == 3 && !a[7]);
    else
        CHECK(!(a[3] & 15) && a[7] == 1 && size == n + 16 && !memcmp(a + n, answer, 6) &&
              !memcmp(a + n + 10, answer + 10, 6));
}

static void *first_reply(void *q) {
    direct(q, -1);
    return NULL;
}

static void android_query(Query *q, net_handle_t network) {
    char domain[90];
    int large = q->kind == LARGE;
    snprintf(domain, sizeof(domain), "%c%d-%d.example.test.", large ? 'b' : 's', batch, q->id);
    struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_STREAM}, *out = NULL;
    nanos start = now();
    int rc = android_getaddrinfofornetwork(network, domain, NULL, &hints, &out);
    q->duration = now() - start;
    CHECK(!rc);
    int count = 0;
    int seen[41] = {0};
    for (struct addrinfo *a = out; a; a = a->ai_next) {
        unsigned v = ntohl(((struct sockaddr_in *)a->ai_addr)->sin_addr.s_addr) - 0xc0000200;
        CHECK(v >= 1 && v <= (large ? 40 : 1) && !seen[v]);
        seen[v] = 1;
        count++;
    }
    freeaddrinfo(out);
    CHECK(count == (large ? 40 : 1));
}

static Query queries[MAX_QUERIES];
static pthread_t threads[MAX_QUERIES];

int main(int argc, char **argv) {
    CHECK(argc == 8);
    int pid = atoi(argv[1]);
    batch = atoi(argv[2]);
    int count = atoi(argv[3]), step = atoi(argv[4]), every = atoi(argv[5]), idle = atoi(argv[6]);
    net_handle_t network = strtoull(argv[7], NULL, 10);
    CHECK(pid > 0 && batch > 0 && count >= 0 && count <= MAX_QUERIES && step >= 0 && step <= 1000 &&
          idle >= 0 && idle <= 60000);
    system_mode = network != 0;
    serial_direct = !system_mode && every <= 0;
    split_prefix = every == -2;
    signal(SIGPIPE, SIG_IGN);
    alarm(80);
    if (!count) {
        measure_idle(pid, idle);
        return 0;
    }
    int udp = -1, tcp = -1;
    {
        pthread_t udp_worker, tcp_worker;
        atomic_store(&upstream_udp, -1);
        atomic_store(&upstream_tcp, -1);
        CHECK(!pthread_create(&udp_worker, NULL, server, NULL));
        CHECK(!pthread_create(&tcp_worker, NULL, server, &tcp_worker));
        while (upstream_udp < 0 || upstream_tcp < 0)
            usleep(1000);
        if (!system_mode) {
            udp = connect_vpn(0);
            Query block = {.id = 1, .kind = BLOCK};
            direct(&block, udp);
            CHECK(!upstream_udp);
            Query cache = {.id = 2, .kind = HIT};
            direct(&cache, udp);
            cache.id++;
            direct(&cache, udp);
            CHECK(upstream_udp == 1);
            if (every < 0) {
                tcp = connect_vpn(1);
                Query first = {.id = 4, .mode = REUSED_TCP, .kind = BLOCK};
                direct(&first, tcp);
            }
        }
    }
    usleep(200000);
    int initial = upstream_udp;
    struct tcp_info before = tcp_counters(tcp);
    long tx = packets("tx"), rx = packets("rx");
    long cpu = cpu_ms(pid);
    nanos probe_cpu = clock_ns(CLOCK_PROCESS_CPUTIME_ID);
    nanos begin = now();
    for (int i = 0; i < count; i++) {
        Query *q = &queries[i];
        q->id = 100 + i;
        int fresh = every > 0 && i % every == 0;
        if (system_mode) {
            q->kind = fresh ? LARGE : SMALL;
            q->mode = ANDROID;
            android_query(q, network);
        } else {
            // Rotate the pattern so TCP also samples all three policy paths.
            int k = (i % 10 + i / 100 + (i % 100) / 20) % 10;
            q->kind = k < 3 ? BLOCK : k == 9 ? MISS : HIT;
            q->mode = every < 0 ? REUSED_TCP : fresh ? NEW_TCP : UDP;
            q->start = begin + MS * i * step;
            until(q->start);
            if (fresh)
                CHECK(!pthread_create(&threads[i], NULL, first_reply, q));
            else
                direct(q, every < 0 ? tcp : udp);
        }
    }
    for (int i = 0; i < count; i++)
        if (queries[i].mode == NEW_TCP)
            CHECK(!pthread_join(threads[i], NULL));
    until(begin + MS * (step * count + idle));
    nanos elapsed = now() - begin;
    nanos probe_used = clock_ns(CLOCK_PROCESS_CPUTIME_ID) - probe_cpu;
    long used = cpu_ms(pid) - cpu;
    struct tcp_info after = tcp_counters(tcp);
    printf("S,%lld,%ld,%d,%d,%lld,%lld,%ld,%ld,%u,%u\n", elapsed, used, upstream_udp - initial, upstream_tcp,
           probe_used, atomic_load(&upstream_wait_ns), packets("tx") - tx, packets("rx") - rx,
           after.tcpi_segs_in - before.tcpi_segs_in, after.tcpi_data_segs_in - before.tcpi_data_segs_in);
    for (int i = 0; i < count; i++) {
        Query q = queries[i];
        printf("Q,%d,%d,%d,%lld,%lld,%lld\n", i, q.kind, q.mode, q.duration, q.late, q.to_reply);
    }
    return 0;
}
