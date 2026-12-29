// AOSP lab router only. Designed for the unfragmented TCP and DNS probes in this suite.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define DNS_ADDRESS "2001:db8:73:1::53"
#define HTTP_ADDRESS "192.0.2.80"
#define CHECK(operation)                                                                           \
    do {                                                                                           \
        if ((operation) < 0) {                                                                     \
            perror(#operation);                                                                    \
            exit(EXIT_FAILURE);                                                                    \
        }                                                                                          \
    } while (0)

static const uint8_t prefix[12] = {0x00, 0x64, 0xff, 0x9b}; // 64:ff9b::/96
static const uint8_t pool[3] = {192, 0, 2};
enum { FIRST_HOST = 112, HOST_COUNT = 15, MTU = 1500 };

static uint16_t read16(const uint8_t *p) { return (p[0] << 8) | p[1]; }
static void write16(uint8_t *p, uint16_t n) {
    p[0] = n >> 8;
    p[1] = n;
}

static unsigned sum(const uint8_t *p, int size, unsigned total) {
    for (; size >= 2; size -= 2, p += 2)
        total += read16(p);
    if (size)
        total += p[0] << 8;
    return total;
}

static uint16_t checksum(unsigned total) {
    while (total >> 16)
        total = (total >> 16) + (total & 65535);
    return (uint16_t)~total;
}

// The test HTTP server and Android's public HTTP(S) network validation are
// the only IPv4 services needed in addition to the Google DoH bootstrap.
static bool allowed_destination(const uint8_t *ip, int port) {
    if (port == 18080)
        return !memcmp(ip, pool, 3) && ip[3] == 80;
    if (port != 443 && port != 80)
        return false;
    return ip[0] != 0 && ip[0] != 10 && ip[0] != 127 && ip[0] < 224 &&
           !(ip[0] == 100 && (ip[1] & 192) == 64) && !(ip[0] == 169 && ip[1] == 254) &&
           !(ip[0] == 172 && (ip[1] & 240) == 16) &&
           !(ip[0] == 192 && (ip[1] == 168 || ip[1] == 0)) &&
           !(ip[0] == 198 && (ip[1] == 18 || ip[1] == 19));
}

// Give each guest IPv6 source a stable address from the lab's routed 192.0.2.112/28.
static uint8_t clients[HOST_COUNT][16];
static int used;

static int mapped_host(const uint8_t *ipv6) {
    for (int i = 0; i < used; i++)
        if (!memcmp(clients[i], ipv6, 16))
            return FIRST_HOST + i;
    if (used == HOST_COUNT)
        return -1;
    memcpy(clients[used], ipv6, 16);
    return FIRST_HOST + used++;
}

static int translate(const uint8_t *in, int size, uint8_t *out) {
    if (size < 40 || size > MTU)
        return 0;
    bool outbound = in[0] >> 4 == 6;
    int header = outbound ? 20 : 40;
    int length = size - (outbound ? 40 : 20);
    if (length < 20 || header + length > MTU)
        return 0;
    const uint8_t *source_tcp = in + (outbound ? 40 : 20);
    int tcp_header = (source_tcp[12] >> 4) * 4;
    if (tcp_header < 20 || tcp_header > length)
        return 0;
    memset(out, 0, header);
    if (outbound) {
        if (in[6] != IPPROTO_TCP || read16(in + 4) != length || memcmp(in + 24, prefix, 12))
            return 0;
        if (!allowed_destination(in + 36, read16(source_tcp + 2)))
            return 0;
        int host = mapped_host(in + 8);
        if (host < 0)
            return 0;
        out[0] = 0x45;
        write16(out + 2, length + 20);
        write16(out + 6, 0x4000);
        out[8] = in[7];
        out[9] = IPPROTO_TCP;
        memcpy(out + 12, pool, 3);
        out[15] = host;
        memcpy(out + 16, in + 36, 4);
        write16(out + 10, checksum(sum(out, 20, 0)));
    } else {
        if (in[0] != 0x45 || in[9] != IPPROTO_TCP || read16(in + 2) != size ||
            (read16(in + 6) & 0x3fff))
            return 0;
        int index = in[19] - FIRST_HOST;
        if (memcmp(in + 16, pool, 3) || index < 0 || index >= used)
            return 0;
        out[0] = 0x60;
        write16(out + 4, length);
        out[6] = IPPROTO_TCP;
        out[7] = in[8];
        memcpy(out + 8, prefix, 12);
        memcpy(out + 20, in + 12, 4);
        memcpy(out + 24, clients[index], 16);
    }

    uint8_t *tcp = out + header;
    memcpy(tcp, source_tcp, length);
    write16(tcp + 16, 0);
    unsigned pseudo = sum(out + (outbound ? 12 : 8), outbound ? 8 : 32, length + IPPROTO_TCP);
    write16(tcp + 16, checksum(sum(tcp, length, pseudo)));
    if ((tcp[13] & 0x12) == (outbound ? 0x02 : 0x12)) {
        char ipv6[INET6_ADDRSTRLEN], ipv4[INET_ADDRSTRLEN];
        inet_ntop(AF_INET6, outbound ? in + 24 : out + 8, ipv6, sizeof(ipv6));
        inet_ntop(AF_INET, outbound ? out + 16 : in + 12, ipv4, sizeof(ipv4));
        printf("%s %s <> %s port=%d\n", outbound ? "SYN" : "SYN-ACK", ipv6, ipv4,
               read16(tcp + (outbound ? 2 : 0)));
    }
    return header + length;
}

static void nat(void) {
    struct ifreq tun = {.ifr_name = "nat196", .ifr_flags = IFF_TUN | IFF_NO_PI};
    int fd = open("/dev/tun", O_RDWR);
    CHECK(fd);
    CHECK(ioctl(fd, TUNSETIFF, &tun));
    puts("NAT64 up");
    uint8_t input[MTU + 1], output[MTU];
    for (;;) {
        int n = read(fd, input, sizeof(input));
        CHECK(n);
        if (!n)
            break;
        int size = translate(input, n, output);
        if (size && write(fd, output, size) != size) {
            perror("tun");
            exit(EXIT_FAILURE);
        }
    }
    close(fd);
}

static int endpoint(int type, const char *addr, int port) {
    int family = strchr(addr, ':') ? AF_INET6 : AF_INET;
    int fd = socket(family, type, 0);
    CHECK(fd);
    int yes = 1;
    CHECK(setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes)));
    if (family == AF_INET6) {
        struct sockaddr_in6 local = {.sin6_family = AF_INET6, .sin6_port = htons(port)};
        if (inet_pton(family, addr, &local.sin6_addr) != 1)
            exit(EXIT_FAILURE);
        CHECK(setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, "lan0", sizeof("lan0")));
        CHECK(bind(fd, (void *)&local, sizeof(local)));
    } else {
        struct sockaddr_in local = {.sin_family = AF_INET, .sin_port = htons(port)};
        if (inet_pton(family, addr, &local.sin_addr) != 1)
            exit(EXIT_FAILURE);
        CHECK(bind(fd, (void *)&local, sizeof(local)));
    }
    if (type == SOCK_STREAM)
        CHECK(listen(fd, 10));
    return fd;
}

static void serve_http(int fd, bool ipv6) {
    struct sockaddr_storage peer;
    socklen_t len = sizeof(peer);
    int client = accept(fd, (void *)&peer, &len);
    if (client < 0)
        return;
    struct timeval timeout = {1, 0};
    CHECK(setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)));
    char request[2048], ip[INET6_ADDRSTRLEN];
    const void *address = ipv6 ? (void *)&((struct sockaddr_in6 *)&peer)->sin6_addr
                               : (void *)&((struct sockaddr_in *)&peer)->sin_addr;
    inet_ntop(peer.ss_family, address, ip, sizeof(ip));
    const char *body = ipv6 ? "DNS_SHIELD_NATIVE_IPV6_OK" : "DNS_SHIELD_NAT64_IPV4_OK";
    if (read(client, request, sizeof(request)) > 0) {
        printf("GET %s from %s\n", body, ip);
        dprintf(client, "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                strlen(body), body);
    }
    close(client);
}

// The emulator also needs synthesized AAAA records for Android's connectivity probes.
// Accept only A answers using the compressed owner layout returned by the lab upstream.
static int lookup_ipv4(const uint8_t *query, int end, uint8_t *ip) {
    uint8_t wire[4096];
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return 0;
    struct sockaddr_in server = {.sin_family = AF_INET, .sin_port = htons(53)};
    inet_pton(AF_INET, "8.8.8.8", &server.sin_addr);
    struct timeval timeout = {2, 0};
    CHECK(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)));
    memcpy(wire, query, end);
    write16(wire + end - 4, 1);
    write16(wire + 10, 0);
    int n = -1;
    if (!connect(fd, (void *)&server, sizeof(server)) && send(fd, wire, end, 0) == end)
        n = recv(fd, wire, sizeof(wire), 0);
    close(fd);
    if (n < end || read16(wire) != read16(query) || (read16(wire + 2) & 0x820f) != 0x8000 ||
        read16(wire + 4) != 1 || memcmp(wire + 12, query + 12, end - 16) ||
        read16(wire + end - 4) != 1)
        return 0;
    int pos = end;
    for (int left = read16(wire + 6); left > 0 && pos + 12 <= n; left--) {
        if ((wire[pos] & 192) != 192)
            break;
        int size = read16(wire + pos + 10);
        if (pos + 12 + size > n)
            break;
        if (read16(wire + pos + 2) == 1 && read16(wire + pos + 4) == 1 && size == 4) {
            memcpy(ip, wire + pos + 12, 4);
            return 1;
        }
        pos += 12 + size;
    }
    return 0;
}

static void serve_dns(int fd, bool clat) {
    uint8_t wire[4096], ip[4];
    struct sockaddr_in6 peer;
    socklen_t len = sizeof(peer);
    int n = recvfrom(fd, wire, sizeof(wire), 0, (void *)&peer, &len);
    if (n < 17 || n == sizeof(wire) || read16(wire + 4) != 1 || (read16(wire + 2) & 0xf800))
        return;
    int pos = 12, used_chars = 0;
    char name[254] = {0};
    while (pos < n && wire[pos]) {
        int size = wire[pos++];
        if (size > 63 || pos + size >= n || used_chars + size + (used_chars != 0) > 253)
            return;
        if (used_chars)
            name[used_chars++] = '.';
        memcpy(name + used_chars, wire + pos, size);
        used_chars += size;
        pos += size;
    }
    if (++pos > n - 4 || read16(wire + pos + 2) != 1)
        return;
    int type = read16(wire + pos), answers = 0;
    pos += 4;
    if (type == 1 || type == 28) {
        if (!strcasecmp(name, "ipv4-only.dns-shield.test")) {
            inet_pton(AF_INET, HTTP_ADDRESS, ip);
            answers = 1;
            printf("backup DNS64 %s type=%d\n", name, type);
        } else if (!strcasecmp(name, "ipv4only.arpa")) {
            // Suppress NAT64 prefix discovery until the CLAT phase.
            if (clat || type == 1) {
                inet_pton(AF_INET, "192.0.0.170", ip);
                answers = 2;
            }
        } else if (type == 28 || clat)
            answers = lookup_ipv4(wire, pos, ip);
    }
    write16(wire + 2, 0x8180);
    write16(wire + 6, answers);
    memset(wire + 8, 0, 4);
    for (int i = 0; i < answers; i++) {
        write16(wire + pos, 0xc00c);
        write16(wire + pos + 2, type);
        write16(wire + pos + 4, 1);
        memset(wire + pos + 6, 0, 4);
        wire[pos + 9] = 30;
        write16(wire + pos + 10, type == 1 ? 4 : 16);
        pos += 12;
        if (type == 28) {
            memcpy(wire + pos, prefix, 12);
            pos += 12;
        }
        memcpy(wire + pos, ip, 4);
        wire[pos + 3] += i;
        pos += 4;
    }
    sendto(fd, wire, pos, 0, (void *)&peer, len);
}

int main(int argc, char **argv) {
    setbuf(stdout, NULL);
    signal(SIGPIPE, SIG_IGN);
    if (argc != 2 || !if_nametoindex("lan0") || if_nametoindex("wlan0")) {
        fprintf(stderr, "Usage in lab router namespace: fixture nat|plain|clat\n");
        return 1;
    }
    if (!strcmp(argv[1], "nat")) {
        nat();
        return 0;
    }
    bool clat = !strcmp(argv[1], "clat");
    if (!clat && strcmp(argv[1], "plain"))
        return 1;
    struct pollfd services[] = {{endpoint(SOCK_DGRAM, DNS_ADDRESS, 53), POLLIN, 0},
                                {endpoint(SOCK_STREAM, DNS_ADDRESS, 18081), POLLIN, 0},
                                {endpoint(SOCK_STREAM, HTTP_ADDRESS, 18080), POLLIN, 0}};
    puts("DNS64 + HTTP ready");
    for (;;) {
        CHECK(poll(services, 3, -1));
        if (services[0].revents & POLLIN)
            serve_dns(services[0].fd, clat);
        if (services[1].revents & POLLIN)
            serve_http(services[1].fd, true);
        if (services[2].revents & POLLIN)
            serve_http(services[2].fd, false);
    }
}
