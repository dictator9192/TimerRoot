#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Run from the already patched helper credentials. Loads a RAM-only module
 * image; the image path is a temporary copy in /data/local/tmp. */
int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "/data/local/tmp/timerroot-wacom/ksu-patched.ko";
    const char *args = argc > 2 ? argv[2] : "allow_shell=1";
    printf("uid=%d euid=%d path=%s\n", getuid(), geteuid(), path);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { printf("open failed errno=%d %s\n", errno, strerror(errno)); return 2; }
    errno = 0;
    long rc = syscall(__NR_finit_module, fd, args, 0);
    printf("finit_module rc=%ld errno=%d %s\n", rc, errno, strerror(errno));
    close(fd);
    return rc == 0 ? 0 : 3;
}
