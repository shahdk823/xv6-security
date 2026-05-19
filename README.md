# xv6 Security Extensions
**University:** Arab Academy for Science, Technology and Maritime Transport
**Course:** CCY4304 - Operating Systems Security
**Lecturer:** Prof. Dr. Ayman Adel
**TA:** Abdelrahman Solyman
## Overview
Extends xv6 with three kernel-level security layers simulating 
FDA and IEC 62443 requirements for medical device operating systems.
## Security Features
- **Phase 1:** Role-based authentication (Admin/Doctor/Patient)
- **Phase 2:** UNIX-style file permissions on medical files
- **Phase 3:** Syscall audit log (admin-only access)
- **Bonus:** Automated test suite (22/22 tests passing)
## How to Run
make clean
make
make qemu-nox
Login credentials: admin/admin123, doctor/doctor123, patient/patient123
Run tests:
$ medsetup
$ testrunner
Exit: `Ctrl+A then X`
