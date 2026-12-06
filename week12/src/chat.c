// Peer-to-peer terminal chat: UDP broadcast discovery + direct TCP chat (poll).
//
// Build:  gcc -std=c17 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -o chat chat.c
// Run:    ./chat <username> <tcp_port>
//
//   Terminal 1:  ./chat Kesiya 5000
//   Terminal 2:  ./chat Anete 5001
//   Each program announces itself by UDP broadcast and prints who it finds:
//       * discovered Anete at 192.168.1.23:5001  (type /connect Anete)
//   Then:  /connect Anete    -> direct TCP connection, then just type to chat.
//
// Commands:  <text> send to everyone connected     /who   list discovered users
//            /connect <name>  or  /connect <host> <port>
//            /sendfile <path>  send a file to everyone connected
//            /peers  list TCP connections          /quit  (sends BYE)
//   Set CHAT_KEY=<passphrase> (same on all programs) to encrypt messages and files.
//
// DISCOVERY: every 2 s each program sends one UDP datagram to the broadcast
//   address, port 45454: "CHAT1 <name> <tcp_port> <id>". Every program listens
//   on that port, ignores its own id, and remembers the others.
//
// CHAT: messages go over a direct TCP connection between the two programs
//   (no server). Frame format (big endian):
//   0 4 magic "RBSC" | 4 1 version=1 | 5 1 type | 6 2 reserved=0 |
//   8 4 payload_len (<=65536) | 12 payload
//   types: 0x10 HELLO (username), 0x11 MESSAGE (text), 0x12 BYE.
//   Unknown types are ignored.

#ifdef __APPLE__
#define _DARWIN_C_SOURCE   /* macOS hides SO_REUSEPORT under strict POSIX; needed so several copies can share the discovery port */
#endif
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0   /* macOS has none; SIGPIPE is ignored in main */
#endif

#define MAX_PEERS 16
#define MAX_FOUND 32
#define HEADER_LEN 12
#define MAX_PAYLOAD 65536u
#define NAME_SIZE 32
#define DISC_PORT 45454
#define ANNOUNCE_EVERY 2   /* seconds */

#define T_HELLO 0x10
#define T_MESSAGE 0x11
#define T_BYE 0x12
/* twist types (0x40+): other programs ignore them */
#define T_KEYX 0x40        /* payload = 12-byte random nonce; later payloads are encrypted */
#define T_FILE_BEGIN 0x41  /* payload = file name */
#define T_FILE_DATA 0x42   /* payload = chunk of file bytes */
#define T_FILE_END 0x43    /* no payload */

// ---------- ChaCha20 stream cipher (RFC 8439 block function) ----------
typedef struct { uint32_t st[16]; unsigned char ks[64]; int pos; } Cipher;

#define ROTL32(v, n) (((v) << (n)) | ((v) >> (32 - (n))))
#define QR(a, b, c, d) \
    a += b; d ^= a; d = ROTL32(d, 16); c += d; b ^= c; b = ROTL32(b, 12); \
    a += b; d ^= a; d = ROTL32(d, 8);  c += d; b ^= c; b = ROTL32(b, 7);

static uint32_t le32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void chacha_block(Cipher *c) {
    uint32_t x[16];
    memcpy(x, c->st, sizeof x);
    for (int r = 0; r < 10; r++) {
        QR(x[0], x[4], x[8],  x[12]) QR(x[1], x[5], x[9],  x[13])
        QR(x[2], x[6], x[10], x[14]) QR(x[3], x[7], x[11], x[15])
        QR(x[0], x[5], x[10], x[15]) QR(x[1], x[6], x[11], x[12])
        QR(x[2], x[7], x[8],  x[13]) QR(x[3], x[4], x[9],  x[14])
    }
    for (int i = 0; i < 16; i++) {
        uint32_t v = x[i] + c->st[i];
        c->ks[4 * i]     = (unsigned char)v;
        c->ks[4 * i + 1] = (unsigned char)(v >> 8);
        c->ks[4 * i + 2] = (unsigned char)(v >> 16);
        c->ks[4 * i + 3] = (unsigned char)(v >> 24);
    }
    c->st[12]++;
    c->pos = 0;
}

static void cipher_init(Cipher *c, const unsigned char key[32], const unsigned char nonce[12]) {
    static const unsigned char k[16] = "expand 32-byte k";
    for (int i = 0; i < 4; i++) c->st[i] = le32(k + 4 * i);
    for (int i = 0; i < 8; i++) c->st[4 + i] = le32(key + 4 * i);
    c->st[12] = 0;
    for (int i = 0; i < 3; i++) c->st[13 + i] = le32(nonce + 4 * i);
    c->pos = 64;
}

// XOR the keystream into buf. Encrypting and decrypting are the same operation.
static void cipher_xor(Cipher *c, unsigned char *buf, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (c->pos == 64) chacha_block(c);
        buf[i] ^= c->ks[c->pos++];
    }
}

static unsigned char enckey[32];
static int have_key = 0;

static void derive_key(const char *pass) {
    unsigned char k0[32], zero[12] = {0}, out[32] = {0};
    size_t n = strlen(pass);
    for (int i = 0; i < 32; i++) k0[i] = (unsigned char)(pass[i % n] + i);
    Cipher c;
    cipher_init(&c, k0, zero);
    cipher_xor(&c, out, 32);
    memcpy(enckey, out, 32);
    have_key = 1;
}

static void random_bytes(unsigned char *b, size_t n) {
    FILE *f = fopen("/dev/urandom", "rb");
    if (f && fread(b, 1, n, f) == n) { fclose(f); return; }
    if (f) fclose(f);
    for (size_t i = 0; i < n; i++) b[i] = (unsigned char)rand();
}

typedef struct {
    int fd;
    char name[NAME_SIZE + 1];
    char addr[64];
    size_t len;
    Cipher tx, rx;            /* one keystream per direction */
    int tx_on, rx_on;
    FILE *rx_file;            /* file currently being received, or NULL */
    char rx_name[80];
    unsigned long rx_bytes;
    unsigned char buf[HEADER_LEN + MAX_PAYLOAD];
} Peer;

typedef struct {
    char name[NAME_SIZE + 1];
    char ip[INET_ADDRSTRLEN];
    int port;
    unsigned id;
} Found;

static Peer *peers[MAX_PEERS];
static int npeers = 0;
static Found found[MAX_FOUND];
static int nfound = 0;
static char myname[NAME_SIZE + 1];
static int mytcpport;
static unsigned myid;
static int udpfd = -1;
static struct sockaddr_in bcast_addr;

// ---------- frame encoding ----------

static int write_all(int fd, const unsigned char *p, size_t n) {
    while (n > 0) {
        ssize_t r = send(fd, p, n, MSG_NOSIGNAL);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

static int send_frame(int fd, uint8_t type, const void *payload, uint32_t len) {
    if (len > MAX_PAYLOAD) return -1;
    unsigned char h[HEADER_LEN];
    h[0] = 0x52; h[1] = 0x42; h[2] = 0x53; h[3] = 0x43;   // "RBSC"
    h[4] = 1;
    h[5] = type;
    h[6] = 0; h[7] = 0;
    h[8] = (unsigned char)(len >> 24);
    h[9] = (unsigned char)(len >> 16);
    h[10] = (unsigned char)(len >> 8);
    h[11] = (unsigned char)len;
    if (write_all(fd, h, HEADER_LEN) < 0) return -1;
    if (len > 0 && write_all(fd, payload, len) < 0) return -1;
    return 0;
}

// Send a frame to a peer, encrypting the payload if encryption is on for it.
static int send_peer(Peer *p, uint8_t type, const void *payload, uint32_t len) {
    if (len > MAX_PAYLOAD) return -1;
    if (!p->tx_on || len == 0) return send_frame(p->fd, type, payload, len);
    unsigned char tmp[MAX_PAYLOAD];
    memcpy(tmp, payload, len);
    cipher_xor(&p->tx, tmp, len);
    return send_frame(p->fd, type, tmp, len);
}

static void send_file(Peer *p, const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) { printf("* cannot open %s: %s\n", path, strerror(errno)); return; }
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    send_peer(p, T_FILE_BEGIN, base, (uint32_t)strlen(base));
    unsigned char chunk[8192];
    size_t n;
    unsigned long total = 0;
    while ((n = fread(chunk, 1, sizeof chunk, f)) > 0) {
        if (send_peer(p, T_FILE_DATA, chunk, (uint32_t)n) < 0) break;
        total += n;
    }
    send_peer(p, T_FILE_END, NULL, 0);
    fclose(f);
    printf("* sent %s (%lu bytes) to %s\n", base, total, p->name);
}

// ---------- TCP peers ----------

static void add_peer(int fd, const char *addr) {
    if (npeers >= MAX_PEERS) {
        printf("* too many peers, rejecting %s\n", addr);
        close(fd);
        return;
    }
    Peer *p = calloc(1, sizeof *p);
    if (!p) { close(fd); return; }
    p->fd = fd;
    snprintf(p->addr, sizeof p->addr, "%s", addr);
    snprintf(p->name, sizeof p->name, "?");
    peers[npeers++] = p;
    if (have_key) {                       /* announce our nonce, then encrypt everything after */
        unsigned char nonce[12];
        random_bytes(nonce, sizeof nonce);
        send_frame(fd, T_KEYX, nonce, sizeof nonce);
        cipher_init(&p->tx, enckey, nonce);
        p->tx_on = 1;
    }
    send_peer(p, T_HELLO, myname, (uint32_t)strlen(myname));
}

static void remove_peer(int i, const char *why) {
    printf("* %s (%s) disconnected%s%s\n", peers[i]->name, peers[i]->addr,
           why ? ": " : "", why ? why : "");
    close(peers[i]->fd);
    if (peers[i]->rx_file) fclose(peers[i]->rx_file);
    free(peers[i]);
    peers[i] = peers[--npeers];
}

static void print_safe(const unsigned char *s, size_t n) {
    for (size_t i = 0; i < n; i++)
        putchar((s[i] >= 32 && s[i] != 127) || s[i] >= 128 ? s[i] : '?');
}

// Incremental frame decoder. Returns 0 = keep connection, -1 = refuse + close.
static int process_buffer(Peer *p) {
    for (;;) {
        if (p->len < HEADER_LEN) return 0;
        const unsigned char *b = p->buf;
        if (memcmp(b, "RBSC", 4) != 0) return -1;
        if (b[4] != 1) return -1;
        uint32_t plen = ((uint32_t)b[8] << 24) | ((uint32_t)b[9] << 16)
                      | ((uint32_t)b[10] << 8) | (uint32_t)b[11];
        if (plen > MAX_PAYLOAD) return -1;
        size_t total = HEADER_LEN + (size_t)plen;
        if (p->len < total) return 0;

        uint8_t type = b[5];
        unsigned char *payload = p->buf + HEADER_LEN;
        if (have_key && !p->rx_on && type != T_KEYX) {
            printf("* refusing unencrypted data from %s\n", p->addr);
            return -1;                                   /* we need encryption, peer has none */
        }
        if (p->rx_on && type != T_KEYX) cipher_xor(&p->rx, payload, plen);   /* decrypt in place */
        if (type == T_KEYX) {
            if (!have_key) {
                printf("* %s wants encryption, but no CHAT_KEY is set here\n", p->addr);
                return -1;
            }
            if (plen == 12 && !p->rx_on) {
                cipher_init(&p->rx, enckey, payload);
                p->rx_on = 1;
            }
        } else if (type == T_HELLO) {
            size_t n = plen < NAME_SIZE ? plen : NAME_SIZE;
            memcpy(p->name, payload, n);
            p->name[n] = 0;
            for (size_t i = 0; i < n; i++)
                if (p->name[i] < 32 || p->name[i] == 127) p->name[i] = '?';
            printf("* %s connected (%s)\n", p->name, p->addr);
        } else if (type == T_MESSAGE) {
            printf("[%s] ", p->name);
            print_safe(payload, plen);
            putchar('\n');
        } else if (type == T_BYE) {
            return -1;
        } else if (type == T_FILE_BEGIN) {
            if (p->rx_file) fclose(p->rx_file);
            char safe[64];
            size_t n = plen < 48 ? plen : 48;
            for (size_t i = 0; i < n; i++) {
                unsigned char ch = payload[i];
                safe[i] = (isalnum(ch) || ch == '.' || ch == '_' || ch == '-') ? (char)ch : '_';
            }
            safe[n] = 0;
            snprintf(p->rx_name, sizeof p->rx_name, "received_%s", safe);   /* never a path */
            p->rx_file = fopen(p->rx_name, "wb");
            p->rx_bytes = 0;
            if (p->rx_file) printf("* receiving %s from %s ...\n", p->rx_name, p->name);
            else printf("* cannot create %s\n", p->rx_name);
        } else if (type == T_FILE_DATA) {
            if (p->rx_file) { fwrite(payload, 1, plen, p->rx_file); p->rx_bytes += plen; }
        } else if (type == T_FILE_END) {
            if (p->rx_file) {
                fclose(p->rx_file);
                p->rx_file = NULL;
                printf("* received %s (%lu bytes) from %s\n", p->rx_name, p->rx_bytes, p->name);
            }
        }
        memmove(p->buf, p->buf + total, p->len - total);
        p->len -= total;
    }
}

static void read_peer(int i) {
    Peer *p = peers[i];
    ssize_t r = recv(p->fd, p->buf + p->len, sizeof p->buf - p->len, 0);
    if (r == 0) { remove_peer(i, p->len ? "connection cut mid-frame" : NULL); return; }
    if (r < 0) {
        if (errno == EINTR || errno == EAGAIN) return;
        remove_peer(i, strerror(errno));
        return;
    }
    p->len += (size_t)r;
    if (process_buffer(p) < 0) remove_peer(i, NULL);
}

// ---------- TCP sockets ----------

static int listen_on(const char *port) {
    struct addrinfo hints, *res;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    if (getaddrinfo(NULL, port, &hints, &res) != 0) return -1;
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) { freeaddrinfo(res); return -1; }
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    if (bind(fd, res->ai_addr, res->ai_addrlen) < 0 || listen(fd, 8) < 0) {
        close(fd);
        freeaddrinfo(res);
        return -1;
    }
    freeaddrinfo(res);
    return fd;
}

static void connect_to(const char *host, const char *port) {
    struct addrinfo hints, *res;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    int rc = getaddrinfo(host, port, &hints, &res);
    if (rc != 0) {
        printf("* cannot resolve %s: %s\n", host, gai_strerror(rc));
        return;
    }
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0 || connect(fd, res->ai_addr, res->ai_addrlen) < 0) {
        printf("* cannot connect to %s:%s: %s\n", host, port, strerror(errno));
        if (fd >= 0) close(fd);
        freeaddrinfo(res);
        return;
    }
    freeaddrinfo(res);
    char addr[64];
    snprintf(addr, sizeof addr, "%s:%s", host, port);
    add_peer(fd, addr);
    printf("* connected to %s\n", addr);
}

// ---------- UDP discovery ----------

static int udp_setup(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
#ifdef SO_REUSEPORT
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &yes, sizeof yes);
#endif
    setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &yes, sizeof yes);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    a.sin_port = htons(DISC_PORT);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) { close(fd); return -1; }

    memset(&bcast_addr, 0, sizeof bcast_addr);
    bcast_addr.sin_family = AF_INET;
    bcast_addr.sin_port = htons(DISC_PORT);
    const char *b = getenv("CHAT_BCAST");   // optional override, e.g. a subnet broadcast
    if (!b || inet_pton(AF_INET, b, &bcast_addr.sin_addr) != 1)
        bcast_addr.sin_addr.s_addr = htonl(INADDR_BROADCAST);
    return fd;
}

static void announce(void) {
    char msg[128];
    int n = snprintf(msg, sizeof msg, "CHAT1 %s %d %u", myname, mytcpport, myid);
    sendto(udpfd, msg, (size_t)n, 0, (struct sockaddr *)&bcast_addr, sizeof bcast_addr);
}

static void read_udp(void) {
    char buf[256];
    struct sockaddr_in from;
    socklen_t fl = sizeof from;
    ssize_t n = recvfrom(udpfd, buf, sizeof buf - 1, 0, (struct sockaddr *)&from, &fl);
    if (n <= 0) return;
    buf[n] = 0;
    char name[NAME_SIZE + 1];
    int port;
    unsigned id;
    if (sscanf(buf, "CHAT1 %32s %d %u", name, &port, &id) != 3) return;
    if (id == myid || port < 1 || port > 65535) return;   // own packet or garbage

    char ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &from.sin_addr, ip, sizeof ip);
    for (int i = 0; i < nfound; i++) {
        if (found[i].id == id) {            // already known: refresh address
            snprintf(found[i].ip, sizeof found[i].ip, "%s", ip);
            found[i].port = port;
            return;
        }
    }
    if (nfound >= MAX_FOUND) return;
    Found *f = &found[nfound++];
    snprintf(f->name, sizeof f->name, "%s", name);
    snprintf(f->ip, sizeof f->ip, "%s", ip);
    f->port = port;
    f->id = id;
    printf("* discovered %s at %s:%d  (type /connect %s)\n", f->name, f->ip, f->port, f->name);
}

// ---------- keyboard ----------

static void handle_stdin(int *running) {
    char line[4096];
    if (!fgets(line, sizeof line, stdin)) { *running = 0; return; }
    size_t n = strlen(line);
    while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = 0;
    if (n == 0) return;
    if (strcmp(line, "/quit") == 0) {
        *running = 0;
    } else if (strcmp(line, "/who") == 0) {
        if (nfound == 0) printf("* nobody discovered yet\n");
        for (int i = 0; i < nfound; i++)
            printf("* %s at %s:%d\n", found[i].name, found[i].ip, found[i].port);
    } else if (strncmp(line, "/sendfile ", 10) == 0) {
        if (npeers == 0) printf("* not connected to anyone\n");
        for (int i = 0; i < npeers; i++) send_file(peers[i], line + 10);
    } else if (strcmp(line, "/peers") == 0) {
        if (npeers == 0) printf("* no connections\n");
        for (int i = 0; i < npeers; i++)
            printf("* %s (%s)\n", peers[i]->name, peers[i]->addr);
    } else if (strncmp(line, "/connect ", 9) == 0) {
        char a[128], b[16];
        int k = sscanf(line + 9, "%127s %15s", a, b);
        if (k == 2) {
            connect_to(a, b);
        } else if (k == 1) {
            int hit = -1;
            for (int i = 0; i < nfound; i++)
                if (strcmp(found[i].name, a) == 0) { hit = i; break; }
            if (hit < 0) printf("* %s not discovered (try /who)\n", a);
            else {
                char port[16];
                snprintf(port, sizeof port, "%d", found[hit].port);
                connect_to(found[hit].ip, port);
            }
        } else {
            printf("* usage: /connect <name>  or  /connect <host> <port>\n");
        }
    } else if (line[0] == '/') {
        printf("* unknown command\n");
    } else {
        if (npeers == 0) printf("* not connected to anyone (use /connect <name>)\n");
        for (int i = 0; i < npeers; i++)
            send_peer(peers[i], T_MESSAGE, line, (uint32_t)n);
        printf("[%s (me)] %s\n", myname, line);
    }
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s <username> <tcp_port>\n", argv[0]);
        return 1;
    }
    signal(SIGPIPE, SIG_IGN);
    snprintf(myname, sizeof myname, "%s", argv[1]);
    for (char *c = myname; *c; c++) if (*c == ' ') *c = '_';
    mytcpport = atoi(argv[2]);
    const char *pass = getenv("CHAT_KEY");     /* shared passphrase turns encryption on */
    if (pass && *pass) derive_key(pass);
    srand((unsigned)(time(NULL) ^ (unsigned)getpid()));
    myid = ((unsigned)rand() << 8) ^ (unsigned)getpid();

    int lfd = listen_on(argv[2]);
    if (lfd < 0) { perror("listen"); return 1; }
    udpfd = udp_setup();
    if (udpfd < 0) printf("* discovery is off (UDP port busy). Use /connect <host> <port>.\n");
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (have_key) printf("* encryption ON (ChaCha20, shared passphrase from CHAT_KEY)\n");
    printf("* %s listening on TCP %d. Discovery is on. /who, /connect <name>, /quit.\n",
           myname, mytcpport);

    int running = 1;
    time_t last_announce = 0;
    while (running) {
        time_t now = time(NULL);
        if (now - last_announce >= ANNOUNCE_EVERY) { announce(); last_announce = now; }

        struct pollfd fds[MAX_PEERS + 3];
        int n = npeers;
        fds[0].fd = STDIN_FILENO; fds[0].events = POLLIN; fds[0].revents = 0;
        fds[1].fd = lfd;          fds[1].events = POLLIN; fds[1].revents = 0;
        fds[2].fd = udpfd;        fds[2].events = POLLIN; fds[2].revents = 0;
        for (int i = 0; i < n; i++) {
            fds[3 + i].fd = peers[i]->fd;
            fds[3 + i].events = POLLIN;
            fds[3 + i].revents = 0;
        }
        if (poll(fds, (nfds_t)(n + 3), 1000) < 0) {
            if (errno == EINTR) continue;
            perror("poll");
            break;
        }
        for (int i = n - 1; i >= 0; i--)
            if (fds[3 + i].revents & (POLLIN | POLLHUP | POLLERR)) read_peer(i);

        if (fds[2].revents & POLLIN) read_udp();
        if (fds[1].revents & POLLIN) {
            struct sockaddr_in sa;
            socklen_t sl = sizeof sa;
            int cfd = accept(lfd, (struct sockaddr *)&sa, &sl);
            if (cfd >= 0) {
                char addr[64];
                snprintf(addr, sizeof addr, "%s:%d", inet_ntoa(sa.sin_addr), ntohs(sa.sin_port));
                add_peer(cfd, addr);
            }
        }
        if (fds[0].revents & (POLLIN | POLLHUP)) handle_stdin(&running);
    }
    for (int i = 0; i < npeers; i++) {
        send_peer(peers[i], T_BYE, NULL, 0);
        close(peers[i]->fd);
        if (peers[i]->rx_file) fclose(peers[i]->rx_file);
        free(peers[i]);
    }
    close(lfd);
    close(udpfd);
    return 0;
}
