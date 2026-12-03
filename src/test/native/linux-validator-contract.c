#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <spawn.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/wait.h>

/* LinuxValidatorChildren owns the spawn actions, resource limits and wait status. */
_Static_assert(sizeof(long) == 8 && sizeof(void *) == 8 && sizeof(pid_t) == 4, "LP64 pid ABI");
_Static_assert(sizeof(posix_spawn_file_actions_t) == 80 &&
    _Alignof(posix_spawn_file_actions_t) == 8, "glibc spawn actions");
_Static_assert(sizeof(struct rlimit) == 16 && offsetof(struct rlimit, rlim_max) == 8,
    "resource limits layout");
_Static_assert(SIGCHLD == 17 && SIGKILL == 9 && PR_SET_CHILD_SUBREAPER == 36 &&
    RLIMIT_CORE == 4 && WNOHANG == 1, "process supervision constants");
_Static_assert(EINTR == 4 && ECHILD == 10 && ESRCH == 3, "child and signal errors");

int main(void) {
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) return 1;
    if (posix_spawn_file_actions_destroy(&actions) != 0) return 1;
    puts("linux-validator-contract=PASS LP64 spawn actions and process constants");
    return 0;
}
