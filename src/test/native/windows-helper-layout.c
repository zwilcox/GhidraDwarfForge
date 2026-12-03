#include <windows.h>
#include <stddef.h>

/* Compile with the Windows x64 toolchain; no process or token is modified. */
_Static_assert(sizeof(HANDLE) == 8, "Windows x64 handles required");
_Static_assert(sizeof(BOOL) == 4 && sizeof(DWORD) == 4, "fixed-width Win32 scalars");
_Static_assert(sizeof(LUID) == 8, "LUID layout");
_Static_assert(sizeof(LUID_AND_ATTRIBUTES) == 12, "LUID_AND_ATTRIBUTES layout");
_Static_assert(offsetof(LUID_AND_ATTRIBUTES, Attributes) == 8, "attribute offset");
_Static_assert(sizeof(TOKEN_PRIVILEGES) == 16, "single-entry token privilege size");
_Static_assert(offsetof(TOKEN_PRIVILEGES, Privileges) == 4, "privilege array offset");
_Static_assert(TOKEN_QUERY == 8 && TOKEN_ADJUST_PRIVILEGES == 32, "token access mask");
_Static_assert(TokenPrivileges == 3, "token information class");
_Static_assert(SE_PRIVILEGE_ENABLED == 2, "enable mask");
_Static_assert(ERROR_INSUFFICIENT_BUFFER == 122 && ERROR_NOT_ALL_ASSIGNED == 1300, "Win32 errors");
_Static_assert(__builtin_types_compatible_p(__typeof__(&AdjustTokenPrivileges),
    BOOL (WINAPI *)(HANDLE, BOOL, PTOKEN_PRIVILEGES, DWORD, PTOKEN_PRIVILEGES, PDWORD)), "adjust signature");
_Static_assert(__builtin_types_compatible_p(__typeof__(&GetTokenInformation),
    BOOL (WINAPI *)(HANDLE, TOKEN_INFORMATION_CLASS, LPVOID, DWORD, PDWORD)), "query signature");
_Static_assert(__builtin_types_compatible_p(__typeof__(&OpenProcessToken),
    BOOL (WINAPI *)(HANDLE, DWORD, PHANDLE)), "open signature");
_Static_assert(__builtin_types_compatible_p(__typeof__(&LookupPrivilegeValueW),
    BOOL (WINAPI *)(LPCWSTR, LPCWSTR, PLUID)), "lookup signature");

/* Structures addressed by WindowsValidatorProcess on the supported Windows x64 host. */
_Static_assert(sizeof(SECURITY_ATTRIBUTES) == 24 && offsetof(SECURITY_ATTRIBUTES, bInheritHandle) == 16, "handle inheritance");
_Static_assert(sizeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION) == 144 &&
    offsetof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION, BasicLimitInformation.LimitFlags) == 16, "job kill-on-close");
_Static_assert(sizeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION) == 48 &&
    offsetof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, ActiveProcesses) == 40, "job process count");
_Static_assert(sizeof(STARTUPINFOEXW) == 112 && offsetof(STARTUPINFOW, dwFlags) == 60 &&
    offsetof(STARTUPINFOW, hStdInput) == 80 && offsetof(STARTUPINFOW, hStdOutput) == 88 &&
    offsetof(STARTUPINFOW, hStdError) == 96 && offsetof(STARTUPINFOEXW, lpAttributeList) == 104, "startup layout");
_Static_assert(sizeof(PROCESS_INFORMATION) == 24 && offsetof(PROCESS_INFORMATION, hThread) == 8, "process handles");
