#include "types.h"
#include "stat.h"
#include "user.h"

int
main(void)
{
  char buf[512];
  int n;

  n = audit_read(buf, 512);
  if(n < 0){
    printf(1, "audit_read: Permission denied (not admin)\n");
  } else {
    printf(1, "=== Syscall Audit Log ===\n");
    write(1, buf, n);
    printf(1, "=== End of Log ===\n");
  }
  exit();
}
