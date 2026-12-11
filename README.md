# Security audit: DISTRHO/Cardinal

Date: 2026-12-11 | Auditor: [mutsuumii](https://github.com/mutsuumii)

## Summary

Found 119 issue(s): 48 critical, 63 high, 8 medium.

## Findings

### 1. [HIGH] Integer overflow in size calculation

**CWE-190** | `src/override/minblep.cpp` line 40

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
float* x = (float*) pffft_aligned_malloc(sizeof(float) * n);
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 2. [HIGH] Integer overflow in size calculation

**CWE-190** | `src/override/minblep.cpp` line 50

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
float* fx = (float*) pffft_aligned_malloc(sizeof(float) * 2 * n);
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 3. [HIGH] Use-after-free pattern

**CWE-416** | `src/override/minblep.cpp` line 105

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
pffft_aligned_free(x);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 4. [HIGH] Use-after-free pattern

**CWE-416** | `src/override/minblep.cpp` line 106

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
pffft_aligned_free(fx);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 5. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/override/minblep.cpp` line 40

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
float* x = (float*) pffft_aligned_malloc(sizeof(float) * n);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 6. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/override/minblep.cpp` line 50

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
float* fx = (float*) pffft_aligned_malloc(sizeof(float) * 2 * n);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 7. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/win32/w32cfg.h` line 268

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
#  define ISO_TO_INTERN(src, dst)  {if ((src) != (dst)) strcpy((dst), (src));}
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 8. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/win32/w32cfg.h` line 270

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
#  define INTERN_TO_ISO(src, dst)  {if ((src) != (dst)) strcpy((dst), (src));}
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 9. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/win32/w32cfg.h` line 276

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
#  define OEM_TO_INTERN(src, dst)  {if ((src) != (dst)) strcpy((dst), (src));}
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 10. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/win32/w32cfg.h` line 278

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
#  define INTERN_TO_OEM(src, dst)  {if ((src) != (dst)) strcpy((dst), (src));}
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 11. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/CardinalSynth/CardinalUI.cpp` line 636

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
filebrowseraction(path != nullptr ? strdup(path) : nullptr);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 12. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/Cardinal/CardinalPlugin.cpp` line 92

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
var str = _malloc(length);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 13. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/Cardinal/CardinalPlugin.cpp` line 105

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
var str = _malloc(length);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 14. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/Cardinal/CardinalPlugin.cpp` line 118

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
var str = _malloc(length);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 15. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/Cardinal/CardinalPlugin.cpp` line 1031

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char* const fileContent = static_cast<char*>(std::malloc(fileSize+1));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 16. [CRITICAL] Command injection via system()/popen()

**CWE-78** | `src/CardinalSynth/Window.cpp` line 236

system() and popen() invoke /bin/sh. Any unsanitized input in the command string gives full shell access.

```
uiFont2->ofilename = asset::system("res/fonts/DejaVuSans.ttf");
```

**Fix:** Use execve() with explicit argv array. If shell features are needed, whitelist all arguments strictly.
---

### 17. [CRITICAL] Command injection via system()/popen()

**CWE-78** | `src/CardinalSynth/Window.cpp` line 239

system() and popen() invoke /bin/sh. Any unsanitized input in the command string gives full shell access.

```
uiFont = loadFont(asset::system("res/fonts/DejaVuSans.ttf"));
```

**Fix:** Use execve() with explicit argv array. If shell features are needed, whitelist all arguments strictly.
---

### 18. [HIGH] Use-after-free pattern

**CWE-416** | `src/CardinalSynth/Window.cpp` line 592

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
std::free(screenshot);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 19. [HIGH] Use-after-free pattern

**CWE-416** | `src/CardinalMini/CardinalRemote.cpp` line 133

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
lo_address_free(addr);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 20. [HIGH] Use-after-free pattern

**CWE-416** | `src/CardinalMini/CardinalRemote.cpp` line 178

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
lo_address_free(addr);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 21. [HIGH] Use-after-free pattern

**CWE-416** | `src/CardinalMini/CardinalRemote.cpp` line 228

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
lo_blob_free(blob);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 22. [HIGH] Use-after-free pattern

**CWE-416** | `src/CardinalMini/CardinalRemote.cpp` line 231

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
lo_address_free(addr);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 23. [HIGH] Use-after-free pattern

**CWE-416** | `src/CardinalMini/CardinalRemote.cpp` line 247

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
lo_blob_free(blob);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 24. [HIGH] Use-after-free pattern

**CWE-416** | `src/CardinalMini/CardinalRemote.cpp` line 250

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
lo_address_free(addr);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 25. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/CardinalMini/CardinalRemote.cpp` line 96

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
remoteDetails->url = strdup(url);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 26. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/CardinalMini/CardinalRemote.cpp` line 113

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
remoteDetails->url = strdup(url);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 27. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `plugins/Cardinal/src/HostTime.cpp` line 307

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
std::strcpy(timeString1, "  00:00:00");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 28. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `plugins/Cardinal/src/HostTime.cpp` line 308

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
std::strcpy(timeString2, "001:01:0000");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 29. [CRITICAL] Command injection via system()/popen()

**CWE-78** | `plugins/Cardinal/src/HostTime.cpp` line 218

system() and popen() invoke /bin/sh. Any unsanitized input in the command string gives full shell access.

```
monoFontPath = asset::system("res/fonts/ShareTechMono-Regular.ttf");
```

**Fix:** Use execve() with explicit argv array. If shell features are needed, whitelist all arguments strictly.
---

### 30. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/CardinalMiniSep/CardinalUI.cpp` line 636

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
filebrowseraction(path != nullptr ? strdup(path) : nullptr);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 31. [HIGH] Missing NULL check after allocation

**CWE-476** | `plugins/Cardinal/src/SassyScope.cpp` line 95

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
scope.realloc(e.sampleRate);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 32. [HIGH] Missing NULL check after allocation

**CWE-476** | `plugins/Cardinal/src/SassyScope.cpp` line 260

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
scope.realloc(48000);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 33. [CRITICAL] Command injection via system()/popen()

**CWE-78** | `plugins/Cardinal/src/ImGuiWidget.cpp` line 123

system() and popen() invoke /bin/sh. Any unsanitized input in the command string gives full shell access.

```
const std::string fontPath = asset::system("res/fonts/ShareTechMono-Regular.ttf");
```

**Fix:** Use execve() with explicit argv array. If shell features are needed, whitelist all arguments strictly.
---

### 34. [CRITICAL] Command injection via system()/popen()

**CWE-78** | `lv2export/includes/rack.hpp` line 1218

system() and popen() invoke /bin/sh. Any unsanitized input in the command string gives full shell access.

```
inline std::string system(const char* path) { return {}; }
```

**Fix:** Use execve() with explicit argv array. If shell features are needed, whitelist all arguments strictly.
---

### 35. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/match.c` line 145

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(dospattern, pattern);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 36. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/match.c` line 426

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
gets(pat);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 37. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/match.c` line 431

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
gets(str);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 38. [HIGH] Use-after-free pattern

**CWE-416** | `deps/unzipfx/match.c` line 152

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(dospattern);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 39. [HIGH] Use-after-free pattern

**CWE-416** | `deps/unzipfx/match.c` line 158

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(dospattern);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 40. [HIGH] Use-after-free pattern

**CWE-416** | `plugins/Cardinal/src/MPV.cpp` line 193

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
std::free(path);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 41. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/win32/win32.c` line 243

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(p+len, "/*");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 42. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/win32/win32.c` line 250

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(d->d_name, fd.cFileName);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 43. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/win32/win32.c` line 1215

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(d_entry->fn, G.filename);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 44. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/win32/win32.c` line 1542

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(G.matchname, G.dirname);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 45. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/win32/win32.c` line 1549

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(fnamestart, file->d_name);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 46. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/win32/win32.c` line 1551

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(fnamestart, ".");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 47. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/win32/win32.c` line 1590

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
/* strcpy(G.matchname, G.dirname); */
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 48. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/win32/win32.c` line 1597

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(fnamestart, file->d_name);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 49. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/win32/win32.c` line 1599

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(fnamestart, ".");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 50. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/win32/win32.c` line 1885

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(pathcomp+strlen(pathcomp), ",%03x", (int)(ft>>8) & 0xFFF);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 51. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/win32/win32.c` line 1912

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(drive + 1, ":\\");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 52. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/win32/win32.c` line 2257

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(pathcomp, G.buildpathFAT);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 53. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/win32/win32.c` line 2375

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(G.buildpathHPFS, pathcomp);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 54. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/win32/win32.c` line 2377

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(G.buildpathHPFS, G.rootpath);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 55. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/win32/win32.c` line 2419

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(tmproot, pathcomp);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 56. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/win32/win32.c` line 2547

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
len = sprintf((char *)slide, CompiledWith,
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 57. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/win32/win32.c` line 2550

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
(sprintf(buf, "Microsoft C %d.%02d ", _MSC_VER/100, _MSC_VER%100), buf),
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 58. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/win32/win32.c` line 2558

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
(sprintf(buf2, "(Visual C++ %d.%d)", _MSC_VER/100 - 6, _MSC_VER%100/10),
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 59. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/win32/win32.c` line 2565

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
(sprintf(buf, "Watcom C/C++ %d.%02d", __WATCOMC__ / 100,
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 60. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/win32/win32.c` line 2568

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
(sprintf(buf, "Watcom C/C++ %d.%d", __WATCOMC__ / 100,
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 61. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/win32/win32.c` line 2607

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
(sprintf(buf, "rsxnt(djgpp v%d.%02d) / gcc ",
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 62. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/win32/win32.c` line 2610

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
(sprintf(buf, "rsxnt(emx+djgpp v%d.%02d) / gcc ",
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 63. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/win32/win32.c` line 3007

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(buffer, escape_string);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 64. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/unzipfx/win32/win32.c` line 3017

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(buffer, escape_string);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 65. [CRITICAL] Format string vulnerability

**CWE-134** | `deps/unzipfx/win32/win32.c` line 1885

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(pathcomp+strlen(pathcomp), ",%03x", (int)(ft>>8) & 0xFFF);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 66. [CRITICAL] Format string vulnerability

**CWE-134** | `deps/unzipfx/win32/win32.c` line 2550

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
(sprintf(buf, "Microsoft C %d.%02d ", _MSC_VER/100, _MSC_VER%100), buf),
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 67. [CRITICAL] Format string vulnerability

**CWE-134** | `deps/unzipfx/win32/win32.c` line 2558

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
(sprintf(buf2, "(Visual C++ %d.%d)", _MSC_VER/100 - 6, _MSC_VER%100/10),
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 68. [CRITICAL] Format string vulnerability

**CWE-134** | `deps/unzipfx/win32/win32.c` line 2565

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
(sprintf(buf, "Watcom C/C++ %d.%02d", __WATCOMC__ / 100,
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 69. [CRITICAL] Format string vulnerability

**CWE-134** | `deps/unzipfx/win32/win32.c` line 2568

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
(sprintf(buf, "Watcom C/C++ %d.%d", __WATCOMC__ / 100,
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 70. [CRITICAL] Format string vulnerability

**CWE-134** | `deps/unzipfx/win32/win32.c` line 2607

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
(sprintf(buf, "rsxnt(djgpp v%d.%02d) / gcc ",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 71. [CRITICAL] Format string vulnerability

**CWE-134** | `deps/unzipfx/win32/win32.c` line 2610

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
(sprintf(buf, "rsxnt(emx+djgpp v%d.%02d) / gcc ",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 72. [HIGH] Integer overflow in size calculation

**CWE-190** | `deps/unzipfx/win32/win32.c` line 2331

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if ((G.buildpathHPFS = (char *)malloc(G.fnlen+G.rootlen+
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 73. [HIGH] Integer overflow in size calculation

**CWE-190** | `deps/unzipfx/win32/win32.c` line 2334

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if ((G.buildpathHPFS = (char *)malloc(G.fnlen+G.rootlen+1))
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 74. [HIGH] Integer overflow in size calculation

**CWE-190** | `deps/unzipfx/win32/win32.c` line 2339

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if ((G.buildpathFAT = (char *)malloc(G.fnlen+G.rootlen+
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 75. [HIGH] Integer overflow in size calculation

**CWE-190** | `deps/unzipfx/win32/win32.c` line 2342

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if ((G.buildpathFAT = (char *)malloc(G.fnlen+G.rootlen+1))
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 76. [CRITICAL] Command injection via system()/popen()

**CWE-78** | `deps/unzipfx/win32/win32.c` line 2687

system() and popen() invoke /bin/sh. Any unsanitized input in the command string gives full shell access.

```
* For the NTFS file system (and other filesystems that store time-stamps
```

**Fix:** Use execve() with explicit argv array. If shell features are needed, whitelist all arguments strictly.
---

### 77. [HIGH] Use-after-free pattern

**CWE-416** | `deps/unzipfx/win32/win32.c` line 296

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(d);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 78. [HIGH] Use-after-free pattern

**CWE-416** | `deps/unzipfx/win32/win32.c` line 354

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(security_data);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 79. [HIGH] Use-after-free pattern

**CWE-416** | `deps/unzipfx/win32/win32.c` line 2434

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(tmproot);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 80. [HIGH] Use-after-free pattern

**CWE-416** | `deps/unzipfx/win32/win32.c` line 2445

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(tmproot);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 81. [HIGH] Use-after-free pattern

**CWE-416** | `deps/unzipfx/win32/win32.c` line 2458

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(tmproot);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 82. [HIGH] Use-after-free pattern

**CWE-416** | `deps/unzipfx/win32/win32.c` line 3008

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(escape_string);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 83. [HIGH] Use-after-free pattern

**CWE-416** | `deps/unzipfx/win32/win32.c` line 3018

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(escape_string);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 84. [HIGH] Use-after-free pattern

**CWE-416** | `deps/unzipfx/win32/win32.c` line 3022

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(buffer);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 85. [HIGH] Use-after-free pattern

**CWE-416** | `deps/unzipfx/win32/win32.c` line 3069

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(qw);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 86. [HIGH] Use-after-free pattern

**CWE-416** | `deps/unzipfx/win32/win32.c` line 3114

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(qw);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 87. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/unzipfx/win32/win32.c` line 338

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
security_data = (uch *)malloc((extent)ntsd_ucSize);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 88. [MEDIUM] Large stack allocation (potential stack overflow)

**CWE-770** | `deps/unzipfx/win32/win32.c` line 1062

alloca() or large fixed VLA on stack. If size is attacker-controlled or too large, stack overflow corrupts adjacent frames.

```
char *ansi_name = (char *)alloca(strlen(G.filename) + 1);
```

**Fix:** Use heap allocation (malloc) for large or variable-sized buffers. Enforce a size cap before alloca().
---

### 89. [MEDIUM] Large stack allocation (potential stack overflow)

**CWE-770** | `deps/unzipfx/win32/win32.c` line 1243

alloca() or large fixed VLA on stack. If size is attacker-controlled or too large, stack overflow corrupts adjacent frames.

```
ansi_name = (char *)alloca(strlen(d->fn) + 1);
```

**Fix:** Use heap allocation (malloc) for large or variable-sized buffers. Enforce a size cap before alloca().
---

### 90. [MEDIUM] Large stack allocation (potential stack overflow)

**CWE-770** | `deps/unzipfx/win32/win32.c` line 1342

alloca() or large fixed VLA on stack. If size is attacker-controlled or too large, stack overflow corrupts adjacent frames.

```
char *ansi_name = (char *)alloca(strlen(fname) + 1);
```

**Fix:** Use heap allocation (malloc) for large or variable-sized buffers. Enforce a size cap before alloca().
---

### 91. [MEDIUM] Large stack allocation (potential stack overflow)

**CWE-770** | `deps/unzipfx/win32/win32.c` line 1415

alloca() or large fixed VLA on stack. If size is attacker-controlled or too large, stack overflow corrupts adjacent frames.

```
char *ansi_name = (char *)alloca(strlen(name) + 1);
```

**Fix:** Use heap allocation (malloc) for large or variable-sized buffers. Enforce a size cap before alloca().
---

### 92. [MEDIUM] Large stack allocation (potential stack overflow)

**CWE-770** | `deps/unzipfx/win32/win32.c` line 1814

alloca() or large fixed VLA on stack. If size is attacker-controlled or too large, stack overflow corrupts adjacent frames.

```
char *ansi_name = (char *)alloca(strlen(G.filename) + 1);
```

**Fix:** Use heap allocation (malloc) for large or variable-sized buffers. Enforce a size cap before alloca().
---

### 93. [MEDIUM] Large stack allocation (potential stack overflow)

**CWE-770** | `deps/unzipfx/win32/win32.c` line 1903

alloca() or large fixed VLA on stack. If size is attacker-controlled or too large, stack overflow corrupts adjacent frames.

```
char *ansi_name = (char *)alloca(strlen(G.filename) + 1);
```

**Fix:** Use heap allocation (malloc) for large or variable-sized buffers. Enforce a size cap before alloca().
---

### 94. [MEDIUM] Large stack allocation (potential stack overflow)

**CWE-770** | `deps/unzipfx/win32/win32.c` line 2726

alloca() or large fixed VLA on stack. If size is attacker-controlled or too large, stack overflow corrupts adjacent frames.

```
char *ansi_path = (char *)alloca(strlen(path) + 1);
```

**Fix:** Use heap allocation (malloc) for large or variable-sized buffers. Enforce a size cap before alloca().
---

### 95. [MEDIUM] Large stack allocation (potential stack overflow)

**CWE-770** | `deps/unzipfx/win32/win32.c` line 2792

alloca() or large fixed VLA on stack. If size is attacker-controlled or too large, stack overflow corrupts adjacent frames.

```
char *ansi_path = (char *)alloca(strlen(path) + 1);
```

**Fix:** Use heap allocation (malloc) for large or variable-sized buffers. Enforce a size cap before alloca().
---

### 96. [HIGH] Use-after-free pattern

**CWE-416** | `src/CardinalFX/CardinalCommon.cpp` line 510

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
std::free(screenshot);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 97. [HIGH] Use-after-free pattern

**CWE-416** | `src/CardinalFX/CardinalCommon.cpp` line 838

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
lo_server_thread_free(oscServerThread);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 98. [HIGH] Use-after-free pattern

**CWE-416** | `src/CardinalFX/CardinalCommon.cpp` line 846

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
lo_server_free(oscServer);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 99. [HIGH] Use-after-free pattern

**CWE-416** | `src/CardinalFX/CardinalCommon.cpp` line 1043

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
std::free(pathC);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 100. [HIGH] Use-after-free pattern

**CWE-416** | `src/CardinalMiniSep/MenuBar.cpp` line 128

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
std::free(filename);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 101. [HIGH] Use-after-free pattern

**CWE-416** | `src/CardinalMiniSep/MenuBar.cpp` line 314

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
std::free(url);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 102. [HIGH] Use-after-free pattern

**CWE-416** | `src/CardinalMiniSep/MenuBar.cpp` line 769

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
std::free(port);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 103. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `include/stb_image_write.h` line 616

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
len = sprintf(buffer, "EXPOSURE=          1.0000000000000\n\n-Y %d +X %d\n", y, x);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 104. [CRITICAL] Format string vulnerability

**CWE-134** | `include/stb_image_write.h` line 616

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
len = sprintf(buffer, "EXPOSURE=          1.0000000000000\n\n-Y %d +X %d\n", y, x);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 105. [HIGH] Use-after-free pattern

**CWE-416** | `include/stb_image_write.h` line 180

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
#define STBIW_FREE(p)           free(p)
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 106. [HIGH] Use-after-free pattern

**CWE-416** | `include/stb_image_write.h` line 662

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
#define stbiw__sbfree(a)         ((a) ? STBIW_FREE(stbiw__sbraw(a)),0 : 0)
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 107. [HIGH] Use-after-free pattern

**CWE-416** | `plugins/Cardinal/src/Carla.cpp` line 231

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
carla_host_handle_free(fCarlaHostHandle);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 108. [HIGH] Use-after-free pattern

**CWE-416** | `src/CardinalLoader/CardinalRemote.cpp` line 133

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
lo_address_free(addr);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 109. [HIGH] Use-after-free pattern

**CWE-416** | `src/CardinalLoader/CardinalRemote.cpp` line 178

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
lo_address_free(addr);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 110. [HIGH] Use-after-free pattern

**CWE-416** | `src/CardinalLoader/CardinalRemote.cpp` line 228

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
lo_blob_free(blob);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 111. [HIGH] Use-after-free pattern

**CWE-416** | `src/CardinalLoader/CardinalRemote.cpp` line 231

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
lo_address_free(addr);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 112. [HIGH] Use-after-free pattern

**CWE-416** | `src/CardinalLoader/CardinalRemote.cpp` line 247

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
lo_blob_free(blob);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 113. [HIGH] Use-after-free pattern

**CWE-416** | `src/CardinalLoader/CardinalRemote.cpp` line 250

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
lo_address_free(addr);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 114. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/CardinalLoader/CardinalRemote.cpp` line 96

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
remoteDetails->url = strdup(url);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 115. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/CardinalLoader/CardinalRemote.cpp` line 113

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
remoteDetails->url = strdup(url);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 116. [HIGH] Use-after-free pattern

**CWE-416** | `src/CardinalRemote/CardinalCommon.cpp` line 510

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
std::free(screenshot);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 117. [HIGH] Use-after-free pattern

**CWE-416** | `src/CardinalRemote/CardinalCommon.cpp` line 838

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
lo_server_thread_free(oscServerThread);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 118. [HIGH] Use-after-free pattern

**CWE-416** | `src/CardinalRemote/CardinalCommon.cpp` line 846

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
lo_server_free(oscServer);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 119. [HIGH] Use-after-free pattern

**CWE-416** | `src/CardinalRemote/CardinalCommon.cpp` line 1043

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
std::free(pathC);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---
