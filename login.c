#include "types.h"
#include "stat.h"
#include "user.h"

#define MAX_INPUT 32

void
gets_simple(char *buf, int max)
{
  int i = 0;
  char c;
  while(i < max - 1){
    if(read(0, &c, 1) <= 0)
      break;
    if(c == '\n')
      break;
    buf[i++] = c;
  }
  buf[i] = '\0';
}

int
main(void)
{
  char username[MAX_INPUT];
  char password[MAX_INPUT];
  int uid;

  while(1){
    // Print login prompt
    printf(1, "\n=== Medical Device Login ===\n");
    printf(1, "Username: ");
    gets_simple(username, MAX_INPUT);

    printf(1, "Password: ");
    gets_simple(password, MAX_INPUT);

    // Try to login
    uid = login(username, password);

    if(uid >= 0){
      printf(1, "Login successful! Welcome %s (uid=%d)\n", username, uid);
      // Launch shell
      char *argv[] = { "sh", 0 };
      exec("sh", argv);
      printf(1, "exec sh failed\n");
    } else {
      printf(1, "Login failed! Invalid username or password.\n");
    }
  }

  exit();
}
