#include "types.h"
#include "stat.h"
#include "user.h"
#include "fcntl.h"

int
main(void)
{
  int fd;

  // Create directories
  mkdir("patient");
  mkdir("dosage");
  mkdir("device");
  mkdir("audit");

  // Create /patient/records → uid=1 (read-only)
  fd = open("patient/records", O_CREATE | O_RDWR);
  if(fd >= 0){
    write(fd, "Patient medical records\n", 24);
    close(fd);
    chown("patient/records", 1, 1);
    chmod("patient/records", 0444); // read-only for all
  }

  // Create /dosage/insulin.log → uid=2 write, uid=1 read
  fd = open("dosage/insulin.log", O_CREATE | O_RDWR);
  if(fd >= 0){
    write(fd, "Insulin dosage log\n", 19);
    close(fd);
    chown("dosage/insulin.log", 2, 2);
    chmod("dosage/insulin.log", 0644); // owner write, others read
  }

  // Create /device/config → uid=0 admin only
  fd = open("device/config", O_CREATE | O_RDWR);
  if(fd >= 0){
    write(fd, "Device configuration\n", 21);
    close(fd);
    chown("device/config", 0, 0);
    chmod("device/config", 0600); // admin only
  }

  // Create /audit/syscall.log → uid=0 admin only
  fd = open("audit/syscall.log", O_CREATE | O_RDWR);
  if(fd >= 0){
    write(fd, "Syscall audit log\n", 18);
    close(fd);
    chown("audit/syscall.log", 0, 0);
    chmod("audit/syscall.log", 0600); // admin only
  }

  printf(1, "Medical files setup complete!\n");
  printf(1, "  /patient/records  → uid=1 (read-only)\n");
  printf(1, "  /dosage/insulin.log → uid=2 (write) uid=1 (read)\n");
  printf(1, "  /device/config    → uid=0 (admin only)\n");
  printf(1, "  /audit/syscall.log → uid=0 (admin only)\n");
  exit();
}
