// Small io_uring probe for the container runtime compatibility report.
//
// The benchmark runs this inside one container per runtime. On the host
// runtime the syscall succeeds; under gVisor it is expected to fail with
// ENOSYS, which is the failure mode the report records. The binary is built
// statically so the scratch image needs no shell or libc.

#define _GNU_SOURCE

#include <errno.h>
#include <linux/io_uring.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(void) {
  struct io_uring_params params;
  memset(&params, 0, sizeof(params));

  long fd = syscall(__NR_io_uring_setup, 8, &params);
  if (fd < 0) {
    fprintf(stderr, "io_uring_setup: %s (errno=%d)\n", strerror(errno), errno);
    return 1;
  }

  printf("io_uring_setup: ok (fd=%ld)\n", fd);
  close((int)fd);
  return 0;
}
