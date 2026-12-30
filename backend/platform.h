/*
 * platform.h - the ONLY place (besides server.c) with operating-system code.
 * Everything here has a Windows version and a POSIX (Linux/macOS) version,
 * chosen at compile time with #ifdef _WIN32.
 */
#ifndef PLATFORM_H
#define PLATFORM_H

#include <stddef.h>

/* Seconds since some fixed moment, from a steady clock that never jumps
 * backwards. Only differences between two calls are meaningful.
 * Windows: QueryPerformanceCounter / QueryPerformanceFrequency.
 * POSIX:   clock_gettime(CLOCK_MONOTONIC). */
double platform_seconds(void);

/* The computer's LOCAL wall-clock time written as "seconds since
 * 1970-01-01 00:00:00" (so format_datetime() shows the time the user sees
 * on their clock). Used by the live authentication mode. */
long long platform_local_epoch(void);

/* Fills buffer with cryptographically secure random bytes (salts, session
 * tokens). Windows: BCryptGenRandom (system RNG). POSIX: /dev/urandom.
 * Returns 1 ok, 0 failed (callers must then refuse to continue). */
int platform_random_bytes(void *buffer, size_t length);

/* Replaces destination with source in one step (write a temp file, then
 * swap it in), so a crash never leaves a half-written file. 1 ok, 0 failed.
 * Windows: MoveFileExA(MOVEFILE_REPLACE_EXISTING). POSIX: rename(). */
int platform_replace_file(const char *source, const char *destination);

/* Overwrites memory with zeros in a way the compiler may not remove
 * (used for passwords). */
void platform_secure_zero(void *buffer, size_t length);

#endif
