# Integer overflow in size calculation
# CWE-190 | Severity: HIGH
# File: deps/unzipfx/win32/win32.c line 2342

**Risk:** Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
