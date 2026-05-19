#include "types.h"
#include "defs.h"
#include "param.h"
#include "memlayout.h"
#include "mmu.h"
#include "proc.h"
#include "spinlock.h"

// Simple hash function for passwords
static uint
hashpassword(char *password)
{
  uint hash = 5381;
  int c;
  while((c = *password++) != 0)
    hash = ((hash << 5) + hash) + c;
  return hash;
}

// User database entry
struct userentry {
  char username[16];
  uint passwordhash;
  int uid;
  int gid;
  int active;
};

// User database (max 10 users)
static struct userentry usertable[10];
static int numusers = 0;

// Initialize default users
void
authinit(void)
{
  // admin user
  safestrcpy(usertable[0].username, "admin", 16);
  usertable[0].passwordhash = hashpassword("admin123");
  usertable[0].uid = 0;
  usertable[0].gid = 0;
  usertable[0].active = 1;

  // patient user
  safestrcpy(usertable[1].username, "patient", 16);
  usertable[1].passwordhash = hashpassword("patient123");
  usertable[1].uid = 1;
  usertable[1].gid = 1;
  usertable[1].active = 1;

  // doctor user
  safestrcpy(usertable[2].username, "doctor", 16);
  usertable[2].passwordhash = hashpassword("doctor123");
  usertable[2].uid = 2;
  usertable[2].gid = 2;
  usertable[2].active = 1;

  numusers = 3;
}

// sys_login - authenticate user and set uid/gid
int
sys_login(void)
{
  char *username, *password;
  int i;

  if(argstr(0, &username) < 0 || argstr(1, &password) < 0)
    return -1;

  uint hash = hashpassword(password);

  for(i = 0; i < numusers; i++){
    if(usertable[i].active &&
       strncmp(usertable[i].username, username, 16) == 0 &&
       usertable[i].passwordhash == hash){
      myproc()->uid = usertable[i].uid;
      myproc()->gid = usertable[i].gid;
      return usertable[i].uid;
    }
  }
  return -1; // Login failed
}

// sys_whoami - return current uid
int
sys_whoami(void)
{
  char *buf;
  int size;

  if(argptr(0, &buf, 16) < 0 || argint(1, &size) < 0)
    return -1;

  struct proc *p = myproc();
  int i;
  for(i = 0; i < numusers; i++){
    if(usertable[i].active && usertable[i].uid == p->uid){
      safestrcpy(buf, usertable[i].username, size);
      return p->uid;
    }
  }
  return -1;
}

// sys_useradd - add new user (admin only)
int
sys_useradd(void)
{
  char *username, *password;
  int uid;

  if(myproc()->uid != 0)
    return -1; // Only admin can add users

  if(argstr(0, &username) < 0 || argstr(1, &password) < 0 || argint(2, &uid) < 0)
    return -1;

  if(numusers >= 10)
    return -1; // User table full

  safestrcpy(usertable[numusers].username, username, 16);
  usertable[numusers].passwordhash = hashpassword(password);
  usertable[numusers].uid = uid;
  usertable[numusers].gid = uid;
  usertable[numusers].active = 1;
  numusers++;

  return 0;
}

// sys_userdel - delete user (admin only)
int
sys_userdel(void)
{
  char *username;
  int i;

  if(myproc()->uid != 0)
    return -1; // Only admin can delete users

  if(argstr(0, &username) < 0)
    return -1;

  for(i = 0; i < numusers; i++){
    if(usertable[i].active &&
       strncmp(usertable[i].username, username, 16) == 0){
      usertable[i].active = 0;
      return 0;
    }
  }
  return -1; // User not found
}

// sys_passwd - change password
int
sys_passwd(void)
{
  char *username, *password;
  int i;

  if(argstr(0, &username) < 0 || argstr(1, &password) < 0)
    return -1;

  struct proc *p = myproc();

  for(i = 0; i < numusers; i++){
    if(usertable[i].active &&
       strncmp(usertable[i].username, username, 16) == 0){
      // Only admin or the user themselves can change password
      if(p->uid != 0 && p->uid != usertable[i].uid)
        return -1;
      usertable[i].passwordhash = hashpassword(password);
      return 0;
    }
  }
  return -1;
}
