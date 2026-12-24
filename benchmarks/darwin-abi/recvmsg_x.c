#include <sys/socket.h>
#include <sys/uio.h>
#include <netinet/in.h>
#include <dlfcn.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>
#include <time.h>

/* XNU extended message layout; use the SDK declaration when exposed. */
struct probe_message {
    struct msghdr header;
    size_t data_len;
};
typedef ssize_t (*receive_fn)(int, struct probe_message *, unsigned int, int);

static void require(int ok, const char *what) {
    if (!ok) { perror(what); exit(1); }
}

static double monotonic_seconds(void) {
    struct timespec ts;
    require(clock_gettime(CLOCK_MONOTONIC, &ts) == 0, "clock_gettime");
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void wait_readable(int fd, double deadline) {
    struct pollfd p = { .fd = fd, .events = POLLIN };
    int n;
    do {
        double remaining = deadline - monotonic_seconds();
        if (remaining <= 0) { errno = ETIMEDOUT; require(0, "receive deadline"); }
        n = poll(&p, 1, (int)(remaining * 1000) + 1);
    } while (n < 0 && errno == EINTR);
    if (n == 0) errno = ETIMEDOUT;
    require(n > 0 && (p.revents & POLLIN), "poll readable");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    receive_fn receive = (receive_fn)dlsym(RTLD_DEFAULT, "recvmsg_x");
    require(receive != NULL, "dlsym");
    printf("C layout: size=%zu align=%zu data_len=%zu flags=%zu iov=%zu MSG_TRUNC=%#x MSG_DONTWAIT=%#x\n",
           sizeof(struct probe_message), _Alignof(struct probe_message),
           offsetof(struct probe_message, data_len), offsetof(struct msghdr, msg_flags),
           offsetof(struct msghdr, msg_iov), MSG_TRUNC, MSG_DONTWAIT);
    int rx = socket(AF_INET, SOCK_DGRAM, 0), tx = socket(AF_INET, SOCK_DGRAM, 0);
    require(rx >= 0 && tx >= 0, "socket");
    struct sockaddr_in addr = { .sin_len = sizeof(addr), .sin_family = AF_INET,
                                .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    require(bind(rx, (struct sockaddr *)&addr, sizeof(addr)) == 0, "bind");
    socklen_t len = sizeof(addr);
    require(getsockname(rx, (struct sockaddr *)&addr, &len) == 0, "getsockname");
    require(connect(tx, (struct sockaddr *)&addr, len) == 0, "connect");
    const char *payloads[] = {"abc", "oversized", "tail", ""};
    for (int mode = 0; mode < 2; ++mode) {
        for (size_t i = 0; i < 4; ++i) {
            require(send(tx, payloads[i], strlen(payloads[i]), 0) == (ssize_t)strlen(payloads[i]), "send");
        }
        for (size_t i = 0; i < 4; ++i) {
            char buffer[4] = {0};
            struct iovec vec = { .iov_base = buffer, .iov_len = sizeof(buffer) };
            struct probe_message msg = { .header = { .msg_iov = &vec, .msg_iovlen = 1 } };
            ssize_t n;
            double deadline = monotonic_seconds() + 2.0;
            printf("C attempting mode=%s index=%zu\n", mode ? "extended" : "ordinary", i);
            do {
                wait_readable(rx, deadline);
                n = mode ? receive(rx, &msg, 1, MSG_DONTWAIT) : recvmsg(rx, &msg.header, MSG_DONTWAIT);
            } while (n < 0 && (errno == EAGAIN || errno == EINTR));
            require(n >= 0, "receive");
            require(!mode || n == 1, "batch count");
            printf("C mode=%s input=%zu copied=%zu flags=%#x trunc=%d\n",
                   mode ? "extended" : "ordinary", strlen(payloads[i]),
                   mode ? msg.data_len : (size_t)n, msg.header.msg_flags,
                   !!(msg.header.msg_flags & MSG_TRUNC));
        }
    }
    /* Repeat with a real array, including a zero-length datagram. */
    char buffers[4][4] = {{0}};
    struct iovec vectors[4] = {0};
    struct probe_message messages[4] = {0};
    for (size_t i = 0; i < 4; ++i) {
        vectors[i].iov_base = buffers[i];
        vectors[i].iov_len = sizeof(buffers[i]);
        messages[i].header.msg_iov = &vectors[i];
        messages[i].header.msg_iovlen = 1;
        require(send(tx, payloads[i], strlen(payloads[i]), 0) == (ssize_t)strlen(payloads[i]), "send array");
    }
    size_t offset = 0;
    double deadline = monotonic_seconds() + 2.0;
    while (offset < 4) {
        wait_readable(rx, deadline);
        ssize_t n = receive(rx, messages + offset, (unsigned int)(4 - offset), MSG_DONTWAIT);
        if (n < 0 && (errno == EAGAIN || errno == EINTR)) continue;
        require(n > 0 && (size_t)n <= 4 - offset, "receive array");
        offset += (size_t)n;
    }
    for (size_t i = 0; i < 4; ++i) {
        size_t expected = strlen(payloads[i]);
        size_t copied = expected < sizeof(buffers[i]) ? expected : sizeof(buffers[i]);
        printf("C mode=array input=%zu copied=%zu flags=%#x trunc=%d payload_ok=%d\n",
               expected, messages[i].data_len, messages[i].header.msg_flags,
               !!(messages[i].header.msg_flags & MSG_TRUNC),
               memcmp(buffers[i], payloads[i], copied) == 0);
    }
    close(rx); close(tx);
    return 0;
}
