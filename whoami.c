#include "types.h"
#include "stat.h"
#include "user.h"

int
main(void)
{
  char buf[16];
  int uid = whoami(buf, 16);
  if(uid < 0){
    printf(1, "whoami: not logged in\n");
  } else {
    printf(1, "%s (uid=%d)\n", buf, uid);
  }
  exit();
}
