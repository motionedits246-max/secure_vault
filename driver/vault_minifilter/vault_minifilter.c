/*
 * VaultGuard Mode B Filesystem Minifilter Driver (Phase 2 — C / WDK)
 *
 * Enforces Mode B (concealed & locked) at kernel filesystem layer:
 *   - IRP_MJ_CREATE: blocks direct opens (including Admin, PowerShell, CMD,
 *     8.3 short names, symlinks, UNC loopback, and Alternate Data Streams).
 *   - IRP_MJ_DIRECTORY_CONTROL: conceals entries inside locked paths.
 *   - IRP_MJ_SET_INFORMATION: blocks delete-on-close, rename/move (incl. parents),
 *     and hardlink creation targeting locked paths.
 *   - IRP_MJ_SET_SECURITY: blocks takeown / icacls / Set-Acl even from Admins.
 *   - IRP_MJ_FILE_SYSTEM_CONTROL: blocks FSCTL_SET_REPARSE_POINT / DELETE_REPARSE_POINT.
 *
 * NOTE: Strictly dev/VM-test source until EV/WHQL-signed with an official MS altitude.
 */

#include <fltKernel.h>
#include <ntstrsafe.h>
#include "..\\vault_guard.h"

#define VG_TAG 'tlGV'

typedef struct _VG_GLOBALS {
    PFLT_FILTER Filter;
    PFLT_PORT ServerPort;
    PFLT_PORT ClientPort;
    FAST_MUTEX Lock;
    ULONG AuthorizedServicePid;
    BOOLEAN TeardownAuthorized;
    ULONG PrefixCount;
    WCHAR Prefixes[VAULT_GUARD_MAX_PREFIXES][VAULT_GUARD_MAX_PATH_CHARS];
} VG_GLOBALS;

static VG_GLOBALS gVg = { 0 };

DRIVER_INITIALIZE DriverEntry;
NTSTATUS VgUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags);
NTSTATUS VgInstanceSetup(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
    _In_ DEVICE_TYPE VolumeDeviceType,
    _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType
);
NTSTATUS VgInstanceQueryTeardown(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_QUERY_TEARDOWN_FLAGS Flags
);

FLT_PREOP_CALLBACK_STATUS VgPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
);
FLT_PREOP_CALLBACK_STATUS VgPreDirControl(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
);
FLT_PREOP_CALLBACK_STATUS VgPreSetInfo(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
);
FLT_PREOP_CALLBACK_STATUS VgPreSetSecurity(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
);
FLT_PREOP_CALLBACK_STATUS VgPreFsControl(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
);

static BOOLEAN VgIsAuthorizedCaller(_In_ PFLT_CALLBACK_DATA Data)
{
    ULONG callerPid = FltGetRequestorProcessId(Data);
    if (gVg.AuthorizedServicePid != 0 && callerPid == gVg.AuthorizedServicePid) {
        return TRUE;
    }
    return FALSE;
}

static BOOLEAN VgPathMatchesProtected(_In_ PCUNICODE_STRING NormalizedName, _In_ BOOLEAN MatchAncestors)
{
    BOOLEAN matched = FALSE;
    ULONG i;

    if (NormalizedName == NULL || NormalizedName->Buffer == NULL || NormalizedName->Length == 0) {
        return FALSE;
    }

    ExAcquireFastMutex(&gVg.Lock);
    for (i = 0; i < gVg.PrefixCount; i++) {
        UNICODE_STRING prefix;
        RtlInitUnicodeString(&prefix, gVg.Prefixes[i]);
        if (prefix.Length == 0) {
            continue;
        }
        /* Path is equal to or inside protected folder */
        if (RtlPrefixUnicodeString(&prefix, NormalizedName, TRUE)) {
            if (NormalizedName->Length == prefix.Length) {
                matched = TRUE;
                break;
            }
            if (NormalizedName->Length > prefix.Length) {
                WCHAR sep = NormalizedName->Buffer[prefix.Length / sizeof(WCHAR)];
                if (sep == L'\\' || sep == L':') {
                    matched = TRUE;
                    break;
                }
            }
        }
        /* Optional ancestor check (prevents renaming/deleting parent of locked vault) */
        if (MatchAncestors && RtlPrefixUnicodeString(NormalizedName, &prefix, TRUE)) {
            if (prefix.Length > NormalizedName->Length &&
                prefix.Buffer[NormalizedName->Length / sizeof(WCHAR)] == L'\\') {
                matched = TRUE;
                break;
            }
        }
    }
    ExReleaseFastMutex(&gVg.Lock);
    return matched;
}

static BOOLEAN VgIsCallbackOnProtectedPath(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ BOOLEAN MatchAncestors
)
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    BOOLEAN isProtected = FALSE;
    NTSTATUS status;

    status = FltGetFileNameInformation(
        Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &nameInfo
    );
    if (NT_SUCCESS(status) && nameInfo != NULL) {
        if (NT_SUCCESS(FltParseFileNameInformation(nameInfo))) {
            isProtected = VgPathMatchesProtected(&nameInfo->Name, MatchAncestors);
        }
        FltReleaseFileNameInformation(nameInfo);
    }
    return isProtected;
}

static NTSTATUS VgPortConnect(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID* ConnectionCookie
)
{
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    *ConnectionCookie = NULL;

    ExAcquireFastMutex(&gVg.Lock);
    if (gVg.ClientPort != NULL) {
        ExReleaseFastMutex(&gVg.Lock);
        return STATUS_CONNECTION_REFUSED;
    }
    gVg.ClientPort = ClientPort;
    gVg.AuthorizedServicePid = HandleToULong(PsGetCurrentProcessId());
    ExReleaseFastMutex(&gVg.Lock);
    return STATUS_SUCCESS;
}

static VOID VgPortDisconnect(_In_opt_ PVOID ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);
    ExAcquireFastMutex(&gVg.Lock);
    if (gVg.ClientPort != NULL) {
        FltCloseClientPort(gVg.Filter, &gVg.ClientPort);
        gVg.ClientPort = NULL;
    }
    /* Keep AuthorizedServicePid reset when disconnected only if teardown armed */
    if (gVg.TeardownAuthorized) {
        gVg.AuthorizedServicePid = 0;
    }
    ExReleaseFastMutex(&gVg.Lock);
}

static NTSTATUS VgPortMessage(
    _In_opt_ PVOID PortCookie,
    _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer,
    _In_ ULONG InputBufferLength,
    _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
    _In_ ULONG OutputBufferLength,
    _Out_ PULONG ReturnOutputBufferLength
)
{
    PVG_COMMAND_MSG cmd;
    VG_REPLY_MSG reply = { 0 };
    NTSTATUS status = STATUS_SUCCESS;

    UNREFERENCED_PARAMETER(PortCookie);
    *ReturnOutputBufferLength = 0;

    if (InputBuffer == NULL || InputBufferLength < sizeof(VG_COMMAND_MSG)) {
        return STATUS_INVALID_PARAMETER;
    }
    cmd = (PVG_COMMAND_MSG)InputBuffer;
    cmd->PathPrefix[VAULT_GUARD_MAX_PATH_CHARS - 1] = L'\0';

    ExAcquireFastMutex(&gVg.Lock);
    switch (cmd->Command) {
    case VgCmdPing:
        break;
    case VgCmdSetServicePid:
        if (gVg.AuthorizedServicePid == 0 || gVg.TeardownAuthorized) {
            gVg.AuthorizedServicePid = cmd->TargetPid;
        } else {
            status = STATUS_ACCESS_DENIED;
        }
        break;
    case VgCmdAddProtectedPath:
        if (gVg.PrefixCount >= VAULT_GUARD_MAX_PREFIXES) {
            status = STATUS_INSUFFICIENT_RESOURCES;
        } else {
            status = RtlStringCchCopyW(
                gVg.Prefixes[gVg.PrefixCount],
                VAULT_GUARD_MAX_PATH_CHARS,
                cmd->PathPrefix
            );
            if (NT_SUCCESS(status)) {
                gVg.PrefixCount++;
            }
        }
        break;
    case VgCmdClearProtectedPaths:
        if (!gVg.TeardownAuthorized) {
            status = STATUS_ACCESS_DENIED;
        } else {
            RtlZeroMemory(gVg.Prefixes, sizeof(gVg.Prefixes));
            gVg.PrefixCount = 0;
        }
        break;
    case VgCmdAuthorizeTeardown:
        gVg.TeardownAuthorized = TRUE;
        break;
    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }
    reply.Status = status;
    reply.TeardownAuthorized = gVg.TeardownAuthorized ? 1UL : 0UL;
    reply.ProtectedCount = gVg.PrefixCount;
    ExReleaseFastMutex(&gVg.Lock);

    if (OutputBuffer != NULL && OutputBufferLength >= sizeof(VG_REPLY_MSG)) {
        RtlCopyMemory(OutputBuffer, &reply, sizeof(VG_REPLY_MSG));
        *ReturnOutputBufferLength = sizeof(VG_REPLY_MSG);
    }
    return status;
}

FLT_PREOP_CALLBACK_STATUS VgPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (Data->RequestorMode == KernelMode || VgIsAuthorizedCaller(Data) || gVg.TeardownAuthorized) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (VgIsCallbackOnProtectedPath(Data, FALSE)) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS VgPreDirControl(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (Data->RequestorMode == KernelMode || VgIsAuthorizedCaller(Data) || gVg.TeardownAuthorized) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (Data->Iopb->MinorFunction == IRP_MN_QUERY_DIRECTORY &&
        VgIsCallbackOnProtectedPath(Data, FALSE)) {
        /* Mode B: conceal directory contents completely */
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS VgPreSetInfo(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
)
{
    FILE_INFORMATION_CLASS infoClass;
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (Data->RequestorMode == KernelMode || VgIsAuthorizedCaller(Data) || gVg.TeardownAuthorized) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    infoClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    if (infoClass == FileDispositionInformation ||
        infoClass == FileDispositionInformationEx ||
        infoClass == FileRenameInformation ||
        infoClass == FileRenameInformationEx ||
        infoClass == FileLinkInformation ||
        infoClass == FileLinkInformationEx) {
        if (VgIsCallbackOnProtectedPath(Data, TRUE)) {
            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;
            return FLT_PREOP_COMPLETE;
        }
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS VgPreSetSecurity(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (Data->RequestorMode == KernelMode || VgIsAuthorizedCaller(Data) || gVg.TeardownAuthorized) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (VgIsCallbackOnProtectedPath(Data, TRUE)) {
        /* Blocks takeown / icacls / Set-Acl even from elevated Administrators */
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS VgPreFsControl(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
)
{
    ULONG code;
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (Data->RequestorMode == KernelMode || VgIsAuthorizedCaller(Data) || gVg.TeardownAuthorized) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    code = Data->Iopb->Parameters.FileSystemControl.Common.FsControlCode;
    if (code == FSCTL_SET_REPARSE_POINT || code == FSCTL_DELETE_REPARSE_POINT) {
        if (VgIsCallbackOnProtectedPath(Data, TRUE)) {
            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;
            return FLT_PREOP_COMPLETE;
        }
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static const FLT_OPERATION_REGISTRATION gCallbacks[] = {
    { IRP_MJ_CREATE,              0, VgPreCreate,      NULL },
    { IRP_MJ_DIRECTORY_CONTROL,   0, VgPreDirControl,  NULL },
    { IRP_MJ_SET_INFORMATION,     0, VgPreSetInfo,     NULL },
    { IRP_MJ_SET_SECURITY,        0, VgPreSetSecurity, NULL },
    { IRP_MJ_FILE_SYSTEM_CONTROL, 0, VgPreFsControl,   NULL },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION gFilterRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    gCallbacks,
    VgUnload,
    VgInstanceSetup,
    VgInstanceQueryTeardown,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL
};

NTSTATUS VgInstanceSetup(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
    _In_ DEVICE_TYPE VolumeDeviceType,
    _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType
)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    UNREFERENCED_PARAMETER(VolumeDeviceType);
    if (VolumeFilesystemType != FLT_FSTYPE_NTFS && VolumeFilesystemType != FLT_FSTYPE_REFS) {
        return STATUS_FLT_DO_NOT_ATTACH;
    }
    return STATUS_SUCCESS;
}

NTSTATUS VgInstanceQueryTeardown(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_QUERY_TEARDOWN_FLAGS Flags
)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    return gVg.TeardownAuthorized ? STATUS_SUCCESS : STATUS_FLT_DO_NOT_DETACH;
}

NTSTATUS VgUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    if (!gVg.TeardownAuthorized) {
        return STATUS_FLT_DO_NOT_DETACH;
    }
    if (gVg.ServerPort != NULL) {
        FltCloseCommunicationPort(gVg.ServerPort);
        gVg.ServerPort = NULL;
    }
    if (gVg.Filter != NULL) {
        FltUnregisterFilter(gVg.Filter);
        gVg.Filter = NULL;
    }
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    PSECURITY_DESCRIPTOR sd = NULL;
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING portName;

    UNREFERENCED_PARAMETER(RegistryPath);
    ExInitializeFastMutex(&gVg.Lock);
    gVg.TeardownAuthorized = FALSE;

    status = FltRegisterFilter(DriverObject, &gFilterRegistration, &gVg.Filter);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(gVg.Filter);
        return status;
    }

    RtlInitUnicodeString(&portName, VAULT_GUARD_PORT_NAME);
    InitializeObjectAttributes(&oa, &portName, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, sd);

    status = FltCreateCommunicationPort(
        gVg.Filter,
        &gVg.ServerPort,
        &oa,
        NULL,
        VgPortConnect,
        VgPortDisconnect,
        VgPortMessage,
        1
    );
    FltFreeSecurityDescriptor(sd);

    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(gVg.Filter);
        return status;
    }

    status = FltStartFiltering(gVg.Filter);
    if (!NT_SUCCESS(status)) {
        FltCloseCommunicationPort(gVg.ServerPort);
        FltUnregisterFilter(gVg.Filter);
    }
    return status;
}
