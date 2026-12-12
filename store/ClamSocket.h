#include <stddef.h>
// One request over a private Unix socket. A negative descriptor sends PING.
int fw_request(const char *path, int fd, char *response, size_t capacity);
