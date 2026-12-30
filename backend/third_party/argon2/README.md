# Argon2 reference implementation (third-party, vendored)

Source: https://github.com/P-H-C/phc-winner-argon2, commit f57e61e19229e23c4445b85494dbf7c07de721cb
(the winner of the Password Hashing Competition; Argon2id is the variant recommended by RFC 9106
and OWASP). License: CC0 1.0 or Apache 2.0, at your option (see LICENSE).

Why it is here: AuthShield must store passwords with a real password-hashing algorithm. Writing
cryptography by hand is risky, so the official reference code is compiled together with the
project. Nothing has to be installed: `build.bat` / `make` compile these files like every other
`.c` file. All data structures and detection code in `backend/` remain hand-written.

Files copied unchanged except for three marked "AuthShield patch" lines:
* `thread.h`: defines `ARGON2_NO_THREADS` (we hash with one lane, so no threads are needed).
* `blake2/blake2.h`: `#include <argon2.h>` became `#include "../argon2.h"` (no -I flag needed).
* `core.c`: silences GCC's `-Wtype-limits` warning for upstream range checks against 0.

`thread.c` was not copied (with `ARGON2_NO_THREADS` it is empty).
