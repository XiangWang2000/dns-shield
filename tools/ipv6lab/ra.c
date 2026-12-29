// Advertise only on the throwaway LAN inside the emulator's router namespace.
#include <arpa/inet.h>
#include <net/if.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#define CHECK(operation)                                                                           \
    do {                                                                                           \
        if ((operation) < 0) {                                                                     \
            perror(#operation);                                                                    \
            exit(EXIT_FAILURE);                                                                    \
        }                                                                                          \
    } while (0)

int main(int argc, char **argv) {
    unsigned index = if_nametoindex("lan0");
    bool clat = argc == 2 && !strcmp(argv[1], "clat");
    if (!index || if_nametoindex("wlan0") || !(argc == 1 || clat)) {
        fprintf(stderr, "Usage in lab router namespace: ra [clat]\n");
        return 1;
    }
    int fd = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6), hops = 255;
    CHECK(fd);
    struct sockaddr_in6 from = {.sin6_family = AF_INET6, .sin6_scope_id = index}, to = from;
    inet_pton(AF_INET6, "fe80::73", &from.sin6_addr);
    inet_pton(AF_INET6, "ff02::1", &to.sin6_addr);
    CHECK(bind(fd, (void *)&from, sizeof(from)));
    CHECK(setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof(hops)));

    // ICMPv6 RA, high preference, 1800 s. Kernel supplies the checksum.
    uint8_t packet[96] = {
        134, 0, 0, 0, 64, 8, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0,
        // Source link-layer address matches the router's lan0.
        1, 1, 2, 0xca, 0xfe, 0, 0, 0x73,
        // On-link prefix with SLAAC enabled.
        3, 4, 64, 0xc0, 0, 0, 14, 16, 0, 0, 7, 8, 0, 0, 0, 0,
        // Recursive DNS server, 1800 s.
        [56] = 25, 3, 0, 0, 0, 0, 7, 8,
        // PREF64 for the CLAT phase, 64:ff9b::/96.
        [80] = 38, 2, 7, 8, 0, 0x64, 0xff, 0x9b
    };
    inet_pton(AF_INET6, "2001:db8:73:1::", packet + 40);
    inet_pton(AF_INET6, "2001:db8:73:1::53", packet + 64);
    size_t length = clat ? sizeof(packet) : 80;
    for (int t = 0; t < 3; t++) {
        CHECK(sendto(fd, packet, length, 0, (void *)&to, sizeof(to)));
        sleep(1);
    }
    close(fd);
    return 0;
}
