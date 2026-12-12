#include "ClamSocket.h"
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <sys/time.h>

// Only the Swift process opens user files. No user-controlled path is serialized
// into clamd commands. The receiving process inherits the app sandbox.
int fw_request(const char *path, int fd, char *response, size_t capacity) {
    struct sockaddr_un addr = {.sun_family=AF_UNIX};
    if (strlcpy(addr.sun_path, path, sizeof addr.sun_path) >= sizeof addr.sun_path)
        return ENAMETOOLONG;
    int sock = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sock < 0) return errno;
    int one = 1, status = 0;
    struct timeval timeout = {.tv_sec=fd < 0 ? 1 : 155};
    const char *request = (fd < 0) ? "zPING" : "zFILDES";
    size_t count = strlen(request) + 1;
    if (setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one) ||
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) ||
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout) ||
        connect(sock, (struct sockaddr *)&addr, sizeof addr) ||
        send(sock, request, count, 0) != (ssize_t)count) {
        status = errno ? errno : EIO;
        goto end;
    }
    if (fd >= 0) {
        char byte = 0;
        struct iovec vec = {&byte, 1};
        union { struct cmsghdr align; char data[CMSG_SPACE(sizeof(int))]; } buffer = {0};
        struct msghdr m = {.msg_iov=&vec, .msg_iovlen=1,
                           .msg_control=buffer.data, .msg_controllen=sizeof buffer.data};
        struct cmsghdr *c = CMSG_FIRSTHDR(&m);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof fd);
        memcpy(CMSG_DATA(c), &fd, sizeof fd);
        if (sendmsg(sock, &m, 0) != 1) { status = errno ? errno : EIO; goto end; }
    }
    for (size_t offset = 0; offset < capacity;) {
        ssize_t n = recv(sock, response + offset, capacity - offset, 0);
        if (n <= 0) { status = n < 0 ? errno : EIO; goto end; }
        offset += n;
        if (response[offset-1] == 0) goto end;
    }
    status = EMSGSIZE;
end:
    close(sock);
    return status;
}
