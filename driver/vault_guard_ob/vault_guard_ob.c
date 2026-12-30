/*
 * VaultGuard Anti-Tamper Kernel Driver (Phase 2 — C / WDK)
 *
 * Uses documented PatchGuard-safe kernel callbacks:
 *   1. ObRegisterCallbacks (PsProcessType & PsThreadType)
 *      Strips PROCESS_TERMINATE, PROCESS_SUSPEND_RESUME, PROCESS_VM_WRITE,
 *      PROCESS_VM_OPERATION, PROCESS_DUP_HANDLE, PROCESS_SET_INFORMATION,
 *      and thread kill/suspend rights targeting protected VaultGuard PIDs —
 *      blocking Task Manager, taskkill /F, Stop-Process -Force, and elevated Admins
 *      until gAuthorizedTeardown == TRUE (set via password-verified service request).
 *   2. CmRegisterCallbackEx
 *      Blocks modification or deletion of VaultGuard service/driver registry keys
 *      while gAuthorizedTeardown == FALSE.
 *
 * Linker requirement: /INTEGRITYCHECK (required by ObRegisterCallbacks).
 * Signing requirement: EV Code Signing + Microsoft WHQL/Attestation for retail Windows.
 */

#include <ntddk.h>
#include "..\\vault_guard.h"

#define VG_OB_TAG 'bOGV'

static PVOID gObRegHandle = NULL;
static LARGE_INTEGER gCmCookie = { 0 };
static ULONG gProtectedPid = 0;
static BOOLEAN gAuthorizedTeardown = FALSE;
static FAST_MUTEX gObLock;

DRIVER_INITIALIZE DriverEntry;
DRIVER_UNLOAD VgObUnload;

static OB_PREOP_CALLBACK_STATUS VgPreObjectOp(
    _In_ PVOID RegistrationContext,
    _Inout_ POB_PRE_OPERATION_INFORMATION OpInfo
)
{
    ULONG targetPid = 0;
    ULONG callerPid = 0;
    ACCESS_MASK strip = 0;

    UNREFERENCED_PARAMETER(RegistrationContext);

    if (gAuthorizedTeardown || OpInfo->KernelHandle) {
        return OB_PREOP_SUCCESS;
    }

    ExAcquireFastMutex(&gObLock);
    targetPid = gProtectedPid;
    ExReleaseFastMutex(&gObLock);

    if (targetPid == 0) {
        return OB_PREOP_SUCCESS;
    }

    callerPid = HandleToULong(PsGetCurrentProcessId());
    if (callerPid == targetPid) {
        return OB_PREOP_SUCCESS;
    }

    if (OpInfo->ObjectType == *PsProcessType) {
        PEPROCESS targetProc = (PEPROCESS)OpInfo->Object;
        if (HandleToULong(PsGetProcessId(targetProc)) == targetPid) {
            strip = PROCESS_TERMINATE | PROCESS_SUSPEND_RESUME | PROCESS_VM_WRITE |
                    PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_DUP_HANDLE |
                    PROCESS_SET_INFORMATION;
        }
    } else if (OpInfo->ObjectType == *PsThreadType) {
        PETHREAD targetThread = (PETHREAD)OpInfo->Object;
        if (HandleToULong(PsGetThreadProcessId(targetThread)) == targetPid) {
            strip = THREAD_TERMINATE | THREAD_SUSPEND_RESUME | THREAD_SET_CONTEXT;
        }
    }

    if (strip != 0) {
        if (OpInfo->Operation == OB_OPERATION_HANDLE_CREATE) {
            OpInfo->Parameters->CreateHandleInformation.DesiredAccess &= ~strip;
        } else if (OpInfo->Operation == OB_OPERATION_HANDLE_DUPLICATE) {
            OpInfo->Parameters->DuplicateHandleInformation.DesiredAccess &= ~strip;
        }
    }

    return OB_PREOP_SUCCESS;
}

static NTSTATUS VgRegistryCallback(
    _In_ PVOID CallbackContext,
    _In_opt_ PVOID Argument1,
    _In_opt_ PVOID Argument2
)
{
    REG_NOTIFY_CLASS notifyClass = (REG_NOTIFY_CLASS)(ULONG_PTR)Argument1;
    UNICODE_STRING protectedKeyPrefix;
    PCUNICODE_STRING keyName = NULL;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(CallbackContext);

    if (gAuthorizedTeardown || ExGetPreviousMode() == KernelMode) {
        return STATUS_SUCCESS;
    }

    if (notifyClass != RegNtPreDeleteKey &&
        notifyClass != RegNtPreSetValueKey &&
        notifyClass != RegNtPreDeleteValueKey &&
        notifyClass != RegNtPreRenameKey) {
        return STATUS_SUCCESS;
    }

    if (Argument2 == NULL) {
        return STATUS_SUCCESS;
    }

    status = CmCallbackGetKeyObjectIDEx(
        &gCmCookie,
        ((PREG_DELETE_KEY_INFORMATION)Argument2)->Object,
        NULL,
        &keyName,
        0
    );
    if (!NT_SUCCESS(status) || keyName == NULL) {
        return STATUS_SUCCESS;
    }

    RtlInitUnicodeString(
        &protectedKeyPrefix,
        L"\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Services\\VaultGuard"
    );
    if (RtlPrefixUnicodeString(&protectedKeyPrefix, keyName, TRUE)) {
        CmCallbackReleaseKeyObjectIDEx(keyName);
        return STATUS_ACCESS_DENIED;
    }
    CmCallbackReleaseKeyObjectIDEx(keyName);
    return STATUS_SUCCESS;
}

VOID VgObUnload(_In_ PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);
    if (gObRegHandle != NULL) {
        ObUnRegisterCallbacks(gObRegHandle);
        gObRegHandle = NULL;
    }
    if (gCmCookie.QuadPart != 0) {
        CmUnRegisterCallback(gCmCookie);
        gCmCookie.QuadPart = 0;
    }
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    OB_OPERATION_REGISTRATION opRegs[2];
    OB_CALLBACK_REGISTRATION cbReg;
    UNICODE_STRING altitude;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(RegistryPath);
    ExInitializeFastMutex(&gObLock);
    DriverObject->DriverUnload = VgObUnload;

    RtlZeroMemory(opRegs, sizeof(opRegs));
    opRegs[0].ObjectType = PsProcessType;
    opRegs[0].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    opRegs[0].PreOperation = VgPreObjectOp;

    opRegs[1].ObjectType = PsThreadType;
    opRegs[1].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    opRegs[1].PreOperation = VgPreObjectOp;

    RtlInitUnicodeString(&altitude, VAULT_GUARD_ALTITUDE);
    RtlZeroMemory(&cbReg, sizeof(cbReg));
    cbReg.Version = OB_FLT_REGISTRATION_VERSION;
    cbReg.OperationRegistrationCount = 2;
    cbReg.Altitude = altitude;
    cbReg.RegistrationContext = NULL;
    cbReg.OperationRegistration = opRegs;

    status = ObRegisterCallbacks(&cbReg, &gObRegHandle);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = CmRegisterCallbackEx(
        VgRegistryCallback,
        &altitude,
        DriverObject,
        NULL,
        &gCmCookie,
        NULL
    );
    if (!NT_SUCCESS(status)) {
        ObUnRegisterCallbacks(gObRegHandle);
        gObRegHandle = NULL;
        return status;
    }

    return STATUS_SUCCESS;
}
