# Use-after-free pattern
# CWE-416 | Severity: HIGH
# File: deps/unzipfx/win32/win32.c line 3008

**Risk:** Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
