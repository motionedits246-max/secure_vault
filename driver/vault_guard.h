/*
 * VaultGuard Phase 2 Kernel Driver Shared Header (C / WDK)
 *
 * IMPORTANT:
 *  - Uses ONLY documented, PatchGuard-safe Windows kernel APIs:
 *      * FltRegisterFilter / FltCreateCommunicationPort
 *      * ObRegisterCallbacks (requires /INTEGRITYCHECK linker flag + EV/WHQL signing)
 *      * CmRegisterCallbackEx
 *  - Never install unsigned/test-signed builds on a primary host Windows system.
 *  - Development altitude 149999 is a PLACEHOLDER; production releases MUST obtain
 *    an official minifilter altitude from Microsoft before signing and shipping.
 */

#ifndef VAULT_GUARD_H
#define VAULT_GUARD_H

#define VAULT_GUARD_PORT_NAME        L"\\VaultGuardFilterPort"
#define VAULT_GUARD_ALTITUDE         L"149999"
#define VAULT_GUARD_MAX_PREFIXES     32
#define VAULT_GUARD_MAX_PATH_CHARS   260

/* Process rights stripped from unauthorized callers (even elevated Admins) */
#ifndef PROCESS_TERMINATE
#define PROCESS_TERMINATE            (0x0001)
#endif
#ifndef PROCESS_VM_OPERATION
#define PROCESS_VM_OPERATION         (0x0008)
#endif
#ifndef PROCESS_VM_READ
#define PROCESS_VM_READ              (0x0010)
#endif
#ifndef PROCESS_VM_WRITE
#define PROCESS_VM_WRITE             (0x0020)
#endif
#ifndef PROCESS_DUP_HANDLE
#define PROCESS_DUP_HANDLE           (0x0040)
#endif
#ifndef PROCESS_SET_INFORMATION
#define PROCESS_SET_INFORMATION      (0x0200)
#endif
#ifndef PROCESS_SUSPEND_RESUME
#define PROCESS_SUSPEND_RESUME       (0x0800)
#endif

#ifndef THREAD_TERMINATE
#define THREAD_TERMINATE             (0x0001)
#endif
#ifndef THREAD_SUSPEND_RESUME
#define THREAD_SUSPEND_RESUME        (0x0002)
#endif
#ifndef THREAD_SET_CONTEXT
#define THREAD_SET_CONTEXT           (0x0010)
#endif

typedef enum _VG_COMMAND_CODE {
    VgCmdPing = 1,
    VgCmdSetServicePid = 2,
    VgCmdAddProtectedPath = 3,
    VgCmdRemoveProtectedPath = 4,
    VgCmdClearProtectedPaths = 5,
    VgCmdAuthorizeTeardown = 6
} VG_COMMAND_CODE;

typedef struct _VG_COMMAND_MSG {
    ULONG Command;
    ULONG TargetPid;
    WCHAR PathPrefix[VAULT_GUARD_MAX_PATH_CHARS];
} VG_COMMAND_MSG, *PVG_COMMAND_MSG;

typedef struct _VG_REPLY_MSG {
    LONG Status;
    ULONG TeardownAuthorized;
    ULONG ProtectedCount;
} VG_REPLY_MSG, *PVG_REPLY_MSG;

#endif /* VAULT_GUARD_H */
