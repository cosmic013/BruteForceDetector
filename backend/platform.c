/*
 * platform.c - operating-system helpers (see platform.h):
 *   steady clock, local wall-clock time, secure random bytes, atomic file
 *   replace, and memory wiping.
 */
#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>        /* BCryptGenRandom - link with -lbcrypt */
#else
/* clock_gettime is POSIX, not plain C11, so we ask for POSIX definitions
 * before including <time.h>. */
#define _POSIX_C_SOURCE 199309L
#endif

#include <stdio.h>
#include <time.h>
#include "platform.h"
#include "parser.h"        /* days_from_civil */

#ifdef _WIN32

double platform_seconds(void) {
    /* QueryPerformanceFrequency: how many "ticks" the high-resolution
     * counter makes per second (fixed at boot).
     * QueryPerformanceCounter: the current tick count.
     * ticks / ticks_per_second = seconds. */
    LARGE_INTEGER frequency, counter;
    QueryPerformanceFrequency(&frequency);
    QueryPerformanceCounter(&counter);
    return (double)counter.QuadPart / (double)frequency.QuadPart;
}

int platform_random_bytes(void *buffer, size_t length) {
    /* BCRYPT_USE_SYSTEM_PREFERRED_RNG: use Windows' own CSPRNG, no handle needed.
     * A negative NTSTATUS means failure. */
    if (length > 0xFFFFFFFFu) return 0;
    NTSTATUS status = BCryptGenRandom(NULL, (PUCHAR)buffer, (ULONG)length, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return status >= 0;
}

int platform_replace_file(const char *source, const char *destination) {
    /* plain rename() fails on Windows when the destination exists */
    return MoveFileExA(source, destination, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
}

#else

double platform_seconds(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (double)now.tv_sec + (double)now.tv_nsec / 1e9;
}

int platform_random_bytes(void *buffer, size_t length) {
    FILE *f = fopen("/dev/urandom", "rb");
    if (f == NULL) return 0;
    size_t got = fread(buffer, 1, length, f);
    fclose(f);
    return got == length;
}

int platform_replace_file(const char *source, const char *destination) {
    return rename(source, destination) == 0;   /* atomic on POSIX file systems */
}

#endif

long long platform_local_epoch(void) {
    /* time() gives UTC seconds; localtime() splits them into the local date
     * and time (time zone and daylight saving applied). We count those back
     * into seconds with the same calendar code the CSV parser uses.
     * localtime() is not thread-safe, but the server has one thread. */
    time_t now = time(NULL);
    struct tm *local = localtime(&now);
    if (local == NULL) return (long long)now;
    return days_from_civil(local->tm_year + 1900, local->tm_mon + 1, local->tm_mday) * 86400LL +
           local->tm_hour * 3600LL + local->tm_min * 60LL + local->tm_sec;
}

void platform_secure_zero(void *buffer, size_t length) {
    /* writing through a volatile pointer: the compiler must do every write,
     * even though the memory is not read again afterwards */
    volatile unsigned char *p = (volatile unsigned char *)buffer;
    while (length-- > 0) *p++ = 0;
}
