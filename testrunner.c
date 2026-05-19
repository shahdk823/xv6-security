#include "types.h"
#include "stat.h"
#include "user.h"
#include "fcntl.h"

int passed = 0;
int failed = 0;

void
test(char *name, int result, int expected)
{
  if(result == expected){
    printf(1, "[PASS] %s\n", name);
    passed++;
  } else {
    printf(1, "[FAIL] %s (got %d, expected %d)\n", name, result, expected);
    failed++;
  }
}

void
test_phase1(void)
{
  printf(1, "\n=== Phase 1: Authentication Tests ===\n");

  // Test 1: Valid admin login
  int r = login("admin", "admin123");
  test("Admin login with correct password", r, 0);

  // Test 2: Invalid login
  r = login("admin", "wrongpassword");
  test("Login with wrong password blocked", r, -1);

  // Test 3: Invalid username
  r = login("hacker", "hacker123");
  test("Login with invalid username blocked", r, -1);

  // Test 4: whoami after login
  char buf[16];
  login("admin", "admin123");
  r = whoami(buf, 16);
  test("whoami returns correct uid", r, 0);

  // Test 5: Doctor login
  r = login("doctor", "doctor123");
  test("Doctor login with correct password", r, 2);

  // Test 6: Patient login
  r = login("patient", "patient123");
  test("Patient login with correct password", r, 1);

  // Test 7: useradd as admin
  login("admin", "admin123");
  r = useradd("testuser", "test123", 3);
  test("Admin can add new user", r, 0);

  // Test 8: login as new user
  r = login("testuser", "test123");
  test("New user can login", r, 3);

  // Test 9: userdel as admin
  login("admin", "admin123");
  r = userdel("testuser");
  test("Admin can delete user", r, 0);

  // Test 10: deleted user cannot login
  r = login("testuser", "test123");
  test("Deleted user cannot login", r, -1);
}

void
test_phase2(void)
{
  printf(1, "\n=== Phase 2: File Permission Tests ===\n");

  // Setup files first
  login("admin", "admin123");

  // Test 11: Admin reads device/config
  int fd = open("device/config", 0);
  test("Admin can read device/config", fd >= 0 ? 0 : -1, 0);
  if(fd >= 0) close(fd);

  // Test 12: Admin reads patient/records
  fd = open("patient/records", 0);
  test("Admin can read patient/records", fd >= 0 ? 0 : -1, 0);
  if(fd >= 0) close(fd);

  // Test 13: Patient reads own records
  login("patient", "patient123");
  fd = open("patient/records", 0);
  test("Patient can read patient/records", fd >= 0 ? 0 : -1, 0);
  if(fd >= 0) close(fd);

  // Test 14: Patient blocked from device/config
  fd = open("device/config", 0);
  test("Patient blocked from device/config", fd >= 0 ? 0 : -1, -1);
  if(fd >= 0) close(fd);

  // Test 15: Patient blocked from audit/syscall.log
  fd = open("audit/syscall.log", 0);
  test("Patient blocked from audit/syscall.log", fd >= 0 ? 0 : -1, -1);
  if(fd >= 0) close(fd);

  // Test 16: Doctor reads dosage log
  login("doctor", "doctor123");
  fd = open("dosage/insulin.log", 0);
  test("Doctor can read dosage/insulin.log", fd >= 0 ? 0 : -1, 0);
  if(fd >= 0) close(fd);

  // Test 17: Doctor blocked from device/config
  fd = open("device/config", 0);
  test("Doctor blocked from device/config", fd >= 0 ? 0 : -1, -1);
  if(fd >= 0) close(fd);

  // Test 18: Doctor writes to dosage log
  login("doctor", "doctor123");
  fd = open("dosage/insulin.log", O_RDWR);
  test("Doctor can write dosage/insulin.log", fd >= 0 ? 0 : -1, 0);
  if(fd >= 0){
    write(fd, "10 units\n", 9);
    close(fd);
  }
}

void
test_phase3(void)
{
  printf(1, "\n=== Phase 3: Audit Log Tests ===\n");

  // Test 19: Admin can read audit log
  login("admin", "admin123");
  char buf[512];
  int r = audit_read(buf, 512);
  test("Admin can read audit log", r >= 0 ? 0 : -1, 0);

  // Test 20: Patient cannot read audit log
  login("patient", "patient123");
  r = audit_read(buf, 512);
  test("Patient blocked from audit log", r, -1);

  // Test 21: Doctor cannot read audit log
  login("doctor", "doctor123");
  r = audit_read(buf, 512);
  test("Doctor blocked from audit log", r, -1);

  // Test 22: Audit log is not empty
  login("admin", "admin123");
  r = audit_read(buf, 512);
  test("Audit log contains entries", r > 0 ? 0 : -1, 0);
}

void
print_report(void)
{
  printf(1, "\n================================\n");
  printf(1, "  MEDICAL DEVICE COMPLIANCE REPORT\n");
  printf(1, "  FDA / IEC 62443 Security Audit\n");
  printf(1, "================================\n");
  printf(1, "  Total Tests : %d\n", passed + failed);
  printf(1, "  Passed      : %d\n", passed);
  printf(1, "  Failed      : %d\n", failed);
  printf(1, "================================\n");
  if(failed == 0){
    printf(1, "  STATUS: COMPLIANT\n");
  } else {
    printf(1, "  STATUS: NON-COMPLIANT\n");
  }
  printf(1, "================================\n");
}

int
main(void)
{
  printf(1, "\n");
  printf(1, "================================\n");
  printf(1, "  xv6 SECURITY TEST SUITE\n");
  printf(1, "  CCY4304 - OS Security\n");
  printf(1, "================================\n");

  test_phase1();
  test_phase2();
  test_phase3();
  print_report();

  exit();
}
