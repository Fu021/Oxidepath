/* 在 Android 设备上放一个短连接客户端。adb 只能转发 TCP 端口，不能代替
 * 设备本机发出的 UDP 包和经过 TUN 的连接。请求和响应均走 adb shell -T 的二进制管道。
 * 本程序只用于 compat/android_smoke.sh，不随安装包分发。 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <arpa/inet.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static unsigned char buffer[65536];

static int fail(const char *action) {
    perror(action);
    return 1;
}

static int send_all(int fd, const void *data, size_t length) {
    const unsigned char *p = data;
    while (length) {
        ssize_t sent = send(fd, p, length, 0);
        if (sent <= 0)
            return -1;
        length -= sent;
        p += sent;
    }
    return 0;
}

/* /hold 在设备上发起，控制器才会看到探针本身的进程名，而不是 adbd。 */
static int socks_connect(int fd, int port) {
    unsigned char response[18];
    const unsigned char connect_request[] = {5, 1, 0, 1, 127, 0, 0, 1, port >> 8, port & 255};
    if (send_all(fd, "\x05\x01\x00", 3) ||
        recv(fd, response, 2, MSG_WAITALL) != 2 || response[0] != 5 || response[1] != 0 ||
        send_all(fd, connect_request, sizeof(connect_request)) ||
        recv(fd, response, 4, MSG_WAITALL) != 4 ||
        response[0] != 5 || response[1] != 0 || response[2] != 0)
        return -1;
    int n = response[3] == 1 ? 6 : response[3] == 4 ? 18 : 0;
    return n && recv(fd, response, n, MSG_WAITALL) == n ? 0 : -1;
}

static int request(int argc, char **argv) {
    if (argc < 6)
        return 2;
    int socks = !strcmp(argv[1], "socks");
    if (argc != 6 + socks)
        return 2;
    int udp = !strcmp(argv[1], "udp");
    int dns = !strcmp(argv[1], "dns-tcp");
    int target = socks ? atoi(argv[6]) : 0;
    int port = atoi(argv[3]), timeout = atoi(argv[4]), length = atoi(argv[5]);
    struct sockaddr_in peer = {.sin_family = AF_INET};
    if ((!udp && !dns && !socks && strcmp(argv[1], "http")) ||
        (socks && (target < 1 || target > 65535)) ||
        inet_pton(AF_INET, argv[2], &peer.sin_addr) != 1 ||
        port < 1 || port > 65535 || timeout < 1 || timeout > 60 ||
        length < 1 || length > 65535)
        return 2;
    peer.sin_port = htons(port);
    alarm(timeout);
    if (fread(buffer, 1, length, stdin) != (size_t)length)
        return fail("read request");
    int fd = socket(AF_INET, udp ? SOCK_DGRAM : SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, (const struct sockaddr *)&peer, sizeof(peer)) < 0)
        return fail("connect");
    if (socks) {
        if (socks_connect(fd, target)) {
            fputs("SOCKS5 handshake failed\n", stderr);
            return 1;
        }
        /* 响应前附上本地端口、实际 UID 和 argv[0]，供运行器与控制器记录交叉核对。 */
        struct sockaddr_in local;
        socklen_t size = sizeof(local);
        uint32_t uid = htonl(getuid());
        size_t name_length = strlen(argv[0]) + 1;
        if (getsockname(fd, (struct sockaddr *)&local, &size) < 0 ||
            fwrite(&local.sin_port, 1, 2, stdout) != 2 ||
            fwrite(&uid, 1, 4, stdout) != 4 ||
            fwrite(argv[0], 1, name_length, stdout) != name_length)
            return fail("record process identity");
    }
    if (udp ? send(fd, buffer, length, 0) != length : send_all(fd, buffer, length))
        return fail("send");
    if (dns) {
        /* TCP DNS 服务允许复用连接，只读取一个完整的应答。 */
        uint16_t size;
        if (recv(fd, &size, sizeof(size), MSG_WAITALL) != sizeof(size))
            return fail("read DNS length");
        size = ntohs(size);
        if (!size || recv(fd, buffer, size, MSG_WAITALL) != size)
            return fail("read DNS response");
        if (fwrite(buffer, 1, size, stdout) != size)
            return fail("write response");
    } else {
        /* UDP 只接收一个包。HTTP 请求要求服务器在响应结束后关闭连接。 */
        do {
            ssize_t size = recv(fd, buffer, sizeof(buffer), 0);
            if (size < 0)
                return fail("recv");
            if (!size)
                break;
            if (fwrite(buffer, 1, size, stdout) != (size_t)size)
                return fail("write response");
        } while (!udp);
    }
    close(fd);
    return fflush(stdout) ? fail("flush") : 0;
}

struct shell_probe {
    char **argv;
    int result;
};

static void *shell_worker(void *opaque) {
    struct shell_probe *probe = opaque;
    if (!pthread_setname_np(pthread_self(), "oxprobe-io"))
        probe->result = request(7, probe->argv);
    return NULL;
}

static int become_shell(void) {
    if (getuid() == 0 && (setgid(2000) || setuid(2000)))
        return fail("drop to Android shell UID");
    if (getuid() != 2000 || geteuid() != 2000 || getgid() != 2000 || getegid() != 2000)
        return 2;
    return 0;
}

int main(int argc, char **argv) {
    /* 按包名选路使用真实 UID。保留原有的进程名，降权后才创建套接字。 */
    if (argc == 6 && !strcmp(argv[1], "http-shell")) {
        if (become_shell())
            return 1;
        argv[1] = "http";
    }
    if (argc != 7 || (strcmp(argv[1], "socks") && strcmp(argv[1], "socks-shell")))
        return request(argc, argv);
    /* 让 argv[0] 与 /proc/<pid>/exe 不同，模拟应用进程和它的可执行文件。 */
    char name[] = "org.oxidepath.probe:worker";
    if (strcmp(argv[0], name)) {
        char *path = argv[0];
        argv[0] = name;
        execv(path, argv);
        return fail("execv");
    }
    if (!strcmp(argv[1], "socks"))
        return request(argc, argv);
    /* 只让这次连接的客户端降权。另起一个名称不同的线程，验证返回的是进程的启动名。 */
    if (become_shell())
        return 1;
    argv[1] = "socks";
    pthread_t thread;
    struct shell_probe probe = {argv, 2};
    if (pthread_create(&thread, NULL, shell_worker, &probe) || pthread_join(thread, NULL))
        return 2;
    return probe.result;
}
