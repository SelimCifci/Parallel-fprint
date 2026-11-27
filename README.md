# Parallel-Fprint
#### A Linux-PAM module that allows for fingerprint (fprintd) and password authorization in parallel

---
### Usage
#### Installation
- Compile: `cmake -B build/ && cmake --build build/`
- Install: `sudo cmake --install build/`

#### Configuration
- Add this to the top of the PAM files located in `/etc/pam.d/`
```
auth    [success=done default=ignore]   parallel_fprint.so
auth    required    pam_unix.so try_first_pass
```
