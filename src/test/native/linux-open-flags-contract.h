/* Include after fcntl.h with _GNU_SOURCE so the assertions use libc's flags. */
#if defined(__linux__) && defined(__x86_64__) && defined(__LP64__)
_Static_assert(O_DIRECTORY == 0x10000 && O_NOFOLLOW == 0x20000, "x86-64 open flags");
#elif defined(__linux__) && defined(__aarch64__) && defined(__AARCH64EL__) && defined(__LP64__)
_Static_assert(O_DIRECTORY == 0x4000 && O_NOFOLLOW == 0x8000, "AArch64 open flags");
#else
#error Unsupported Linux open-flags ABI
#endif
