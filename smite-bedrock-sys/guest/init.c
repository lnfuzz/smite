// PID 1 of a bedrock guest booted from a smite workload image (see
// scripts/setup-bedrock.sh). Does what scripts/setup-nyx.sh's fuzz_no_pt.sh
// does for Nyx, then runs the image's /init.sh with SMITE_BEDROCK set. If
// /init.sh exits, the VM shuts down, so a setup failure ends the boot at once
// instead of panicking the kernel.

#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "libvmcall.h"

static void die(const char *what) {
  fprintf(stderr, "bedrock-init: %s failed: %s\n", what, strerror(errno));
  vmcall_shutdown();
  _exit(1);
}

static void mount_fs(const char *source, const char *target, const char *type) {
  mkdir(target, 0755);
  if (mount(source, target, type, 0, NULL) != 0) {
    die(target);
  }
}

static void write_file(const char *path, const char *content) {
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0) {
    die(path);
  }
  size_t len = strlen(content);
  if (write(fd, content, len) != (ssize_t)len) {
    die(path);
  }
  close(fd);
}

// The image's /dev/console is a placeholder file from `docker export`, so the
// kernel may have given us that instead of the serial console.
static void open_console(void) {
  int fd = open("/dev/console", O_RDWR);
  if (fd < 0) {
    die("open /dev/console");
  }
  for (int i = 0; i < 3; i++) {
    dup2(fd, i);
  }
  if (fd > 2) {
    close(fd);
  }
}

// Bedrock delivers timer interrupts and stops at deadlines precisely only once
// the guest registers a PEBS scratch page; without one they wait for the next
// deterministic exit, which a thread spinning in userspace never makes. PID 1
// outlives the guest, so its page stays pinned (bedrock's guest/pebs-register.c).
static void register_pebs_page(void) {
  void *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (page == MAP_FAILED) {
    die("mmap PEBS page");
  }
  memset(page, 0, 4096);
  if (mlock(page, 4096) != 0) {
    die("mlock PEBS page");
  }
  vmcall_u64 ret = vmcall_register_pebs_page(page);
  if (ret == VMCALL_OK) {
    return;
  }
  const char *reason = "not running under bedrock?";
  switch (ret) {
  case VMCALL_PEBS_ERR_UNSUPPORTED:
    reason = "host supports neither EPT-friendly PEBS nor PDIR";
    break;
  case VMCALL_PEBS_ERR_UNALIGNED:
    reason = "page not 4 KiB aligned";
    break;
  case VMCALL_PEBS_ERR_WALK_FAILED:
    reason = "guest page-table walk failed";
    break;
  case VMCALL_PEBS_ERR_NO_EPT:
    reason = "page not mapped in EPT";
    break;
  case VMCALL_PEBS_ERR_ALREADY:
    reason = "a PEBS page is already registered";
    break;
  }
  fprintf(stderr, "bedrock-init: PEBS page registration failed: %s\n", reason);
  vmcall_shutdown();
  _exit(1);
}

static void loopback_up(void) {
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) {
    die("socket");
  }
  struct ifreq ifr;
  memset(&ifr, 0, sizeof(ifr));
  strncpy(ifr.ifr_name, "lo", IFNAMSIZ - 1);
  if (ioctl(fd, SIOCGIFFLAGS, &ifr) != 0) {
    die("SIOCGIFFLAGS lo");
  }
  ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
  if (ioctl(fd, SIOCSIFFLAGS, &ifr) != 0) {
    die("SIOCSIFFLAGS lo");
  }
  close(fd);
}

int main(void) {
  mount_fs("devtmpfs", "/dev", "devtmpfs");
  open_console();
  register_pebs_page();
  mount_fs("proc", "/proc", "proc");
  mount_fs("sysfs", "/sys", "sysfs");
  mount_fs("tmpfs", "/dev/shm", "tmpfs");

  write_file("/proc/sys/kernel/randomize_va_space", "0\n");
  write_file("/etc/hosts", "127.0.0.1 localhost\n::1 localhost\n");
  write_file("/etc/resolv.conf", "# No nameserver configured\n");
  loopback_up();

  // `docker export` drops the image's ENV, so start from Docker's defaults.
  // Kernel command line parameters such as SMITE_BEDROCK_LOG=1 arrive in our
  // environment and pass through.
  setenv("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
         1);
  setenv("HOME", "/root", 1);
  setenv("SMITE_BEDROCK", "1", 1);
  setenv("SMITE_LOG", "/dev/console", 1);

  pid_t child = fork();
  if (child < 0) {
    die("fork");
  }
  if (child == 0) {
    execl("/init.sh", "/init.sh", (char *)NULL);
    die("exec /init.sh");
  }

  // Reap orphans too: they are reparented to us.
  int status;
  for (;;) {
    pid_t pid = wait(&status);
    if (pid == child) {
      break;
    }
    if (pid < 0 && errno != EINTR) {
      die("wait");
    }
  }
  if (WIFEXITED(status)) {
    fprintf(stderr, "bedrock-init: /init.sh exited with status %d\n",
            WEXITSTATUS(status));
  } else {
    fprintf(stderr, "bedrock-init: /init.sh killed by signal %d\n",
            WTERMSIG(status));
  }
  vmcall_shutdown();
  return 1;
}
