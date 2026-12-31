/*
 * PROJECT:     Authentication Package DLL
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     NTLM functions returned from SpLsaModeInitialize (PSECPKG_FUNCTION_TABLE)
 * COPYRIGHT:   Copyright 2019-2020 Andreas Maier <staubim@quantentunnel.de>
 */

#include "precomp.h"

#include "wine/debug.h"
WINE_DEFAULT_DEBUG_CHANNEL(msv1_0);


/* Samuel Serapión's 2011 package kept live credentials on a protected list.
 * Keep opaque IDs here. The SDK's LSA_SEC_HANDLE need not hold a pointer. */
typedef struct _NTLM_HANDLE
{
    LIST_ENTRY Entry;
    LSA_SEC_HANDLE Id;
    LUID LogonId;
    ULONG ProcessId;
    BOOLEAN IsContext;
} NTLM_HANDLE, *PNTLM_HANDLE;

static RTL_CRITICAL_SECTION HandleLock;
static LIST_ENTRY Handles;
static LSA_SEC_HANDLE LastId;
static CHAR DomainBuffer[2 * MAX_COMPUTERNAME_LENGTH + 1];
static CHAR StationBuffer[2 * MAX_COMPUTERNAME_LENGTH + 1];
static OEM_STRING Domain = {0, sizeof(DomainBuffer), DomainBuffer};
static OEM_STRING Station = {0, sizeof(StationBuffer), StationBuffer};

static NTSTATUS
InitializeNames(PCUNICODE_STRING DomainName)
{
    WCHAR Name[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD Size = ARRAYSIZE(Name);
    UNICODE_STRING ComputerName;
    NTSTATUS Status;

    /* Keep a bounded OEM copy. The LSA parameters need not outlive Initialize. */
    Domain.Length = Station.Length = 0;
    if (!DomainName->Length)
        return STATUS_SUCCESS;
    if (!DomainName->Buffer || DomainName->Length > DomainName->MaximumLength ||
        DomainName->Length % sizeof(WCHAR) ||
        DomainName->Length > MAX_COMPUTERNAME_LENGTH * sizeof(WCHAR))
        return STATUS_INVALID_PARAMETER;

    Status = RtlUpcaseUnicodeStringToOemString(&Domain, DomainName, FALSE);
    if (!NT_SUCCESS(Status))
        return Status;
    if (!GetComputerNameW(Name, &Size))
        return STATUS_UNSUCCESSFUL;
    RtlInitUnicodeString(&ComputerName, Name);
    return RtlUpcaseUnicodeStringToOemString(&Station, &ComputerName, FALSE);
}

NTSTATUS
NTAPI
SpInitialize(
    _In_ ULONG_PTR PackageId,
    _In_ PSECPKG_PARAMETERS Parameters,
    _In_ PLSA_SECPKG_FUNCTION_TABLE FunctionTable)
{
    NTSTATUS Status;

    if (!Parameters || !FunctionTable || !FunctionTable->AllocateLsaHeap ||
        !FunctionTable->FreeLsaHeap || !FunctionTable->GetClientInfo)
        return STATUS_INVALID_PARAMETER;
    if (LsaFunctions)
        return STATUS_ALREADY_REGISTERED;

    /* LSA calls Initialize once before dispatch. Leave LsaAp's DispatchTable intact. */
    Status = InitializeNames(&Parameters->DomainName);
    if (!NT_SUCCESS(Status))
        return Status;
    Status = RtlInitializeCriticalSection(&HandleLock);
    if (!NT_SUCCESS(Status))
        return Status;
    InitializeListHead(&Handles);
    LsaFunctions = FunctionTable;
    return STATUS_SUCCESS;
}

NTSTATUS
NTAPI
LsaSpShutDown(VOID)
{
    /* LSA has stopped dispatching calls. Drain before discarding its allocator. */
    if (LsaFunctions)
    {
        while (!IsListEmpty(&Handles))
        {
            PLIST_ENTRY Entry = RemoveHeadList(&Handles);
            LsaFunctions->FreeLsaHeap(CONTAINING_RECORD(Entry, NTLM_HANDLE, Entry));
        }
        LsaFunctions = NULL;
        RtlDeleteCriticalSection(&HandleLock);
    }
    return STATUS_SUCCESS;
}

/* The caller holds HandleLock. Only match handles belonging to this LSA caller. */
static PNTLM_HANDLE
FindHandle(LSA_SEC_HANDLE Id, BOOLEAN IsContext, const SECPKG_CLIENT_INFO *Client)
{
    PLIST_ENTRY Entry;

    for (Entry = Handles.Flink; Entry != &Handles; Entry = Entry->Flink)
    {
        PNTLM_HANDLE Item = CONTAINING_RECORD(Entry, NTLM_HANDLE, Entry);
        if (Item->Id == Id && Item->IsContext == IsContext &&
            Item->ProcessId == Client->ProcessID &&
            RtlEqualLuid(&Item->LogonId, &Client->LogonId))
            return Item;
    }
    return NULL;
}

static NTSTATUS
CreateHandle(const SECPKG_CLIENT_INFO *Client, BOOLEAN IsContext,
             PLSA_SEC_HANDLE Handle, PTimeStamp ExpirationTime)
{
    PNTLM_HANDLE Item = LsaFunctions->AllocateLsaHeap(sizeof(*Item));

    if (!Item)
        return SEC_E_INSUFFICIENT_MEMORY;

    Item->LogonId = Client->LogonId;
    Item->ProcessId = Client->ProcessID;
    Item->IsContext = IsContext;
    RtlEnterCriticalSection(&HandleLock);
    /* Never recycle a stale ID, including across package reinitialization. */
    if (LastId == (LSA_SEC_HANDLE)-2)
    {
        RtlLeaveCriticalSection(&HandleLock);
        LsaFunctions->FreeLsaHeap(Item);
        return SEC_E_INSUFFICIENT_MEMORY;
    }
    Item->Id = ++LastId;
    InsertTailList(&Handles, &Item->Entry);
    *Handle = Item->Id;
    RtlLeaveCriticalSection(&HandleLock);

    ExpirationTime->HighPart = MAXLONG;
    ExpirationTime->LowPart = 0xffffffff;
    return STATUS_SUCCESS;
}

static NTSTATUS
CloseHandleById(LSA_SEC_HANDLE Id, BOOLEAN IsContext)
{
    SECPKG_CLIENT_INFO Client;
    PNTLM_HANDLE Item;
    NTSTATUS Status;

    if (!LsaFunctions)
        return SEC_E_INVALID_HANDLE;
    Status = LsaFunctions->GetClientInfo(&Client);
    if (!NT_SUCCESS(Status))
        return Status;

    RtlEnterCriticalSection(&HandleLock);
    Item = FindHandle(Id, IsContext, &Client);
    if (Item)
        RemoveEntryList(&Item->Entry);
    RtlLeaveCriticalSection(&HandleLock);
    if (!Item)
        return SEC_E_INVALID_HANDLE;

    LsaFunctions->FreeLsaHeap(Item);
    return STATUS_SUCCESS;
}

/* MS doc says name must be SpAcceptCredentials! */
NTSTATUS
NTAPI
SpAcceptCredentials(
    _In_ SECURITY_LOGON_TYPE LogonType,
    _In_ PUNICODE_STRING AccountName,
    _In_ PSECPKG_PRIMARY_CRED PrimaryCredentials,
    _In_ PSECPKG_SUPPLEMENTAL_CRED SupplementalCredentials)
{
    TRACE("LsaSpAcceptCredentials(%li %wZ 0x%p 0x%p)\n",
          LogonType, AccountName, PrimaryCredentials, SupplementalCredentials);
    return STATUS_NOT_IMPLEMENTED;
}

NTSTATUS
NTAPI
LsaSpAcquireCredentialsHandle(
    _In_opt_ PUNICODE_STRING PrincipalName,
    _In_ ULONG CredentialUseFlags,
    _In_opt_ PLUID LogonId,
    _In_opt_ PVOID AuthorizationData,
    _In_opt_ PVOID GetKeyFunction,
    _In_opt_ PVOID GetKeyArgument,
    _Out_ PLSA_SEC_HANDLE CredentialHandle,
    _Out_ PTimeStamp ExpirationTime)
{
    SECPKG_CLIENT_INFO Client;
    NTSTATUS Status;

    if (!CredentialHandle || !ExpirationTime)
        return STATUS_INVALID_PARAMETER;
    if (!LsaFunctions)
        return SEC_E_INVALID_HANDLE;

    /* Only the current caller's default outbound identity is representable so far.
     * Never silently substitute that identity for explicit credentials. */
    if (CredentialUseFlags != SECPKG_CRED_OUTBOUND || PrincipalName ||
        AuthorizationData || GetKeyFunction || GetKeyArgument)
        return SEC_E_UNSUPPORTED_FUNCTION;

    Status = LsaFunctions->GetClientInfo(&Client);
    if (!NT_SUCCESS(Status))
        return Status;
    if (LogonId && !RtlEqualLuid(LogonId, &Client.LogonId))
        return SEC_E_NO_CREDENTIALS;
    return CreateHandle(&Client, FALSE, CredentialHandle, ExpirationTime);
}

NTSTATUS
NTAPI
LsaSpQueryCredentialsAttributes(
    _In_ LSA_SEC_HANDLE CredentialHandle,
    _In_ ULONG CredentialAttribute,
    _Inout_ PVOID Buffer)
{
    TRACE("LsaSpQueryCredentialsAttributes(0x%p 0x%lx 0x%p)\n",
          CredentialHandle, CredentialAttribute, Buffer);
    return STATUS_NOT_IMPLEMENTED;
}

NTSTATUS
NTAPI
LsaSpFreeCredentialsHandle(
    _In_ LSA_SEC_HANDLE CredentialHandle)
{
    return CloseHandleById(CredentialHandle, FALSE);
}

NTSTATUS
NTAPI
LsaSpSaveCredentials(
    _In_ LSA_SEC_HANDLE CredentialHandle,
    _In_ PSecBuffer Credentials)
{
    TRACE("LsaSpSaveCredentials(0x%p 0x%p)\n", CredentialHandle, Credentials);
    return STATUS_NOT_IMPLEMENTED;
}

NTSTATUS
NTAPI
LsaSpGetCredentials(
    _In_ LSA_SEC_HANDLE CredentialHandle,
    _Inout_ PSecBuffer Credentials)
{
    TRACE("LsaSpGetCredentials(0x%p 0x%p)\n", CredentialHandle, Credentials);
    return STATUS_NOT_IMPLEMENTED;
}

NTSTATUS
NTAPI
LsaSpDeleteCredentials(
    _In_ LSA_SEC_HANDLE CredentialHandle,
    _In_ PSecBuffer Key)
{
    TRACE("LsaSpDeleteCredentials(0x%p 0x%p)\n", CredentialHandle, Key);
    return STATUS_NOT_IMPLEMENTED;
}

NTSTATUS
NTAPI
LsaSpGetInfoW(
    _Out_ PSecPkgInfoW PackageInfo)
{
    /* NTLM package metadata from Samuel Serapión's 2011 MSV1_0 SpGetInfo.
     * The strings belong to the package and must outlive this call. */
    static WCHAR Name[] = L"NTLM";
    static WCHAR Comment[] = L"NTLM Security Package";
    static const SecPkgInfoW Info =
    {
        SECPKG_FLAG_INTEGRITY | SECPKG_FLAG_PRIVACY | SECPKG_FLAG_TOKEN_ONLY |
        SECPKG_FLAG_CONNECTION | SECPKG_FLAG_MULTI_REQUIRED | SECPKG_FLAG_IMPERSONATION |
        SECPKG_FLAG_ACCEPT_WIN32_NAME | SECPKG_FLAG_NEGOTIABLE | SECPKG_FLAG_LOGON,
        SECURITY_SUPPORT_PROVIDER_INTERFACE_VERSION,
        RPC_C_AUTHN_WINNT,
        1904, /* Maximum NTLM token size reported by Server 2003. */
        Name,
        Comment
    };

    *PackageInfo = Info;
    return STATUS_SUCCESS;
}

/* [MS-NLMP] 2.2.1.1. The wire format uses byte offsets, even on 64-bit systems. */
typedef struct _NTLM_FIELD
{
    USHORT Length;
    USHORT MaximumLength;
    ULONG Offset;
} NTLM_FIELD;

typedef struct _NTLM_NEGOTIATE_MESSAGE
{
    CHAR Signature[8];
    ULONG Type;
    ULONG Flags;
    NTLM_FIELD Domain;
    NTLM_FIELD Workstation;
    UCHAR Major;
    UCHAR Minor;
    USHORT Build;
    UCHAR Reserved[3];
    UCHAR Revision;
} NTLM_NEGOTIATE_MESSAGE;

C_ASSERT(sizeof(NTLM_NEGOTIATE_MESSAGE) == 40);

/* [MS-NLMP] 2.2.2.5 */
#define NTLM_NEGOTIATE_UNICODE     0x00000001
#define NTLM_NEGOTIATE_OEM         0x00000002
#define NTLM_REQUEST_TARGET        0x00000004
#define NTLM_NEGOTIATE_NTLM        0x00000200
#define NTLM_DOMAIN_SUPPLIED       0x00001000
#define NTLM_WORKSTATION_SUPPLIED  0x00002000
#define NTLM_NEGOTIATE_ALWAYS_SIGN 0x00008000
#define NTLM_NEGOTIATE_EXTENDED    0x00080000
#define NTLM_NEGOTIATE_VERSION     0x02000000
#define NTLM_NEGOTIATE_128         0x20000000
#define NTLM_NEGOTIATE_56          0x80000000

NTSTATUS
NTAPI
LsaSpInitLsaModeContext(
    _In_ LSA_SEC_HANDLE CredentialHandle,
    _In_ LSA_SEC_HANDLE ContextHandle,
    _In_opt_ PUNICODE_STRING TargetName,
    _In_ ULONG ContextRequirements,
    _In_ ULONG TargetDataRep,
    _In_opt_ PSecBufferDesc InputBuffers,
    _Out_ PLSA_SEC_HANDLE NewContextHandle,
    _Inout_ PSecBufferDesc OutputBuffers,
    _Out_ PULONG ContextAttributes,
    _Out_ PTimeStamp ExpirationTime,
    _Out_ PBOOLEAN MappedContext,
    _Out_ PSecBuffer ContextData)
{
    NTLM_NEGOTIATE_MESSAGE Message = { "NTLMSSP", 1 };
    RTL_OSVERSIONINFOW Version = { sizeof(Version) };
    SECPKG_CLIENT_INFO Client;
    PSecBuffer Token = NULL;
    ULONG Size;
    BOOLEAN Valid;
    ULONG Index;
    NTSTATUS Status;

    if (!LsaFunctions)
        return SEC_E_INVALID_HANDLE;
    if (!NewContextHandle || !ContextAttributes || !ExpirationTime ||
        !MappedContext || !ContextData)
        return STATUS_INVALID_PARAMETER;

    Status = LsaFunctions->GetClientInfo(&Client);
    if (!NT_SUCCESS(Status))
        return Status;
    RtlEnterCriticalSection(&HandleLock);
    if (ContextHandle)
        Valid = FindHandle(ContextHandle, TRUE, &Client) != NULL;
    else
        Valid = FindHandle(CredentialHandle, FALSE, &Client) != NULL;
    RtlLeaveCriticalSection(&HandleLock);
    if (!Valid)
        return SEC_E_INVALID_HANDLE;

    /* Do not downgrade requests for services we cannot supply. */
    if (ContextHandle || TargetName || (ContextRequirements & ~ISC_REQ_CONNECTION))
        return SEC_E_UNSUPPORTED_FUNCTION;
    /* An empty descriptor or token is equivalent to no initial input. Never
     * ignore nonempty input, including channel bindings, on an unsupported path. */
    if (InputBuffers)
    {
        if (InputBuffers->ulVersion != SECBUFFER_VERSION ||
            (InputBuffers->cBuffers && !InputBuffers->pBuffers))
            return SEC_E_INVALID_TOKEN;
        for (Index = 0; Index < InputBuffers->cBuffers; ++Index)
        {
            PSecBuffer Input = &InputBuffers->pBuffers[Index];
            if (Input->cbBuffer ||
                (Input->BufferType != SECBUFFER_EMPTY && Input->BufferType != SECBUFFER_TOKEN))
                return SEC_E_UNSUPPORTED_FUNCTION;
        }
    }
    if (!OutputBuffers || OutputBuffers->ulVersion != SECBUFFER_VERSION ||
        !OutputBuffers->pBuffers)
        return SEC_E_INVALID_TOKEN;
    for (Index = 0; Index < OutputBuffers->cBuffers; ++Index)
    {
        if (OutputBuffers->pBuffers[Index].BufferType == SECBUFFER_TOKEN)
        {
            Token = &OutputBuffers->pBuffers[Index];
            break;
        }
    }
    if (!Token)
        return SEC_E_INVALID_TOKEN;
    Size = sizeof(Message) + Station.Length + Domain.Length;
    if (!Token->pvBuffer || Token->cbBuffer < Size)
        return SEC_E_BUFFER_TOO_SMALL;

    Status = RtlGetVersion(&Version);
    if (!NT_SUCCESS(Status))
        return Status;
    Message.Flags = NTLM_NEGOTIATE_UNICODE | NTLM_NEGOTIATE_OEM | NTLM_REQUEST_TARGET |
                    NTLM_NEGOTIATE_NTLM | NTLM_NEGOTIATE_ALWAYS_SIGN | NTLM_NEGOTIATE_EXTENDED |
                    NTLM_NEGOTIATE_VERSION | NTLM_NEGOTIATE_128 | NTLM_NEGOTIATE_56;
    Message.Major = (UCHAR)Version.dwMajorVersion;
    Message.Minor = (UCHAR)Version.dwMinorVersion;
    Message.Build = (USHORT)Version.dwBuildNumber;
    Message.Revision = 15;

    /* NT 5.2 includes OEM names alongside the version. Follow Samuel Serapión's
     * NtlmGenerateNegotiateMessage layout, with the workstation payload first. */
    if (Domain.Length)
    {
        Message.Flags |= NTLM_DOMAIN_SUPPLIED | NTLM_WORKSTATION_SUPPLIED;
        Message.Workstation.Length = Message.Workstation.MaximumLength = Station.Length;
        Message.Workstation.Offset = sizeof(Message);
        Message.Domain.Length = Message.Domain.MaximumLength = Domain.Length;
        Message.Domain.Offset = sizeof(Message) + Station.Length;
    }

    Status = CreateHandle(&Client, TRUE, NewContextHandle, ExpirationTime);
    if (!NT_SUCCESS(Status))
        return Status;

    /* Commit the token only after all fallible operations have succeeded. */
    RtlCopyMemory(Token->pvBuffer, &Message, sizeof(Message));
    if (Domain.Length)
    {
        PBYTE Buffer = Token->pvBuffer;
        RtlCopyMemory(Buffer + Message.Workstation.Offset, Station.Buffer, Station.Length);
        RtlCopyMemory(Buffer + Message.Domain.Offset, Domain.Buffer, Domain.Length);
    }
    Token->cbBuffer = Size;
    *ContextAttributes = (ContextRequirements & ISC_REQ_CONNECTION) ? ISC_RET_CONNECTION : 0;
    *MappedContext = FALSE;
    RtlZeroMemory(ContextData, sizeof(*ContextData));
    return SEC_I_CONTINUE_NEEDED;
}

NTSTATUS
NTAPI
LsaSpAcceptLsaModeContext(
    _In_ LSA_SEC_HANDLE CredentialHandle,
    _In_ LSA_SEC_HANDLE ContextHandle,
    _In_ PSecBufferDesc InputBuffer,
    _In_ ULONG ContextRequirements,
    _In_ ULONG TargetDataRep,
    _Out_ PLSA_SEC_HANDLE NewContextHandle,
    _Inout_ PSecBufferDesc OutputBuffer,
    _Out_ PULONG ContextAttributes,
    _Out_ PTimeStamp ExpirationTime,
    _Out_ PBOOLEAN MappedContext,
    _Out_ PSecBuffer ContextData)
{
    TRACE("LsaSpAcceptLsaModeContext(0x%p 0x%p 0x%p %i %i 0x%p 0x%p 0x%p "
          "0x%p 0x%p 0x%p)\n",
          CredentialHandle, ContextHandle, InputBuffer, ContextRequirements,
          TargetDataRep, NewContextHandle, OutputBuffer,
          ContextAttributes, ExpirationTime, MappedContext, ContextData);
    return STATUS_NOT_IMPLEMENTED;
}

NTSTATUS
NTAPI
LsaSpDeleteContext(
    _In_ LSA_SEC_HANDLE ContextHandle)
{
    return CloseHandleById(ContextHandle, TRUE);
}

NTSTATUS
NTAPI
LsaSpApplyControlToken(
    _In_ LSA_SEC_HANDLE ContextHandle,
    _In_ PSecBufferDesc ControlToken)
{
    TRACE("LsaSpApplyControlToken(0x%p 0x%p)\n", ContextHandle, ControlToken);
    return STATUS_NOT_IMPLEMENTED;
}

NTSTATUS
NTAPI
LsaSpGetUserInfo(
    _In_ PLUID LogonId,
    _In_ ULONG Flags,
    _Out_ PSecurityUserData *UserData)
{
    TRACE("LsaSpGetUserInfo(0x%p 0x%lx 0x%p)\n", LogonId, Flags, UserData);
    return STATUS_NOT_IMPLEMENTED;
}

NTSTATUS
NTAPI
LsaSpGetExtendedInformation(
    _In_ SECPKG_EXTENDED_INFORMATION_CLASS Class,
    _Out_ PSECPKG_EXTENDED_INFORMATION *ppInfo)
{
    TRACE("LsaSpGetExtendedInformation(0x%lx 0x%p)\n",
          Class, ppInfo);
    return STATUS_NOT_IMPLEMENTED;
}

NTSTATUS
NTAPI
LsaSpSetExtendedInformation(
    _In_ SECPKG_EXTENDED_INFORMATION_CLASS Class,
    _In_ PSECPKG_EXTENDED_INFORMATION Info)
{
    TRACE("LsaSpSetExtendedInformation(0x%lx 0x%p)\n",
          Class, Info);
    return STATUS_NOT_IMPLEMENTED;
}
