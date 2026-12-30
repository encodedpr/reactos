/*
 * PROJECT:     Authentication Package DLL
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     NTLM functions returned from SpLsaModeInitialize (PSECPKG_FUNCTION_TABLE)
 * COPYRIGHT:   Copyright 2019-2020 Andreas Maier <staubim@quantentunnel.de>
 */

#include "precomp.h"
#include "ntlm/exchange.h"
#include "ntlm/protect.h"
#include "ntlm/context.h"
#include <subsys/lsass/ntlmlocal.h>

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
    BOOLEAN Established;
    BOOLEAN Default;
    BOOLEAN Local;
    HANDLE Port;
    HANDLE Token;
    ULONG Use;
    ULONG Requirements;
    LSA_SEC_HANDLE Credential;
    NTLM_IDENTITY Identity;
    NTLM_EXCHANGE Exchange;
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

static NTSTATUS
LocalPort(PHANDLE Port)
{
    LSA_STRING Name;
    ULONG Id;
    NTSTATUS Status;

    *Port = NULL;
    Status = LsaConnectUntrusted(Port);
    if (!NT_SUCCESS(Status))
        return Status;
    RtlInitAnsiString(&Name, LSAP_LOCAL_NAME);
    Status = LsaLookupAuthenticationPackage(*Port, &Name, &Id);
    if (!NT_SUCCESS(Status) || Id != LSAP_LOCAL_ID)
    {
        LsaDeregisterLogonProcess(*Port);
        *Port = NULL;
        return NT_SUCCESS(Status) ? STATUS_INVALID_PARAMETER : Status;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS
LocalCall(HANDLE Port, ULONG Operation, PNTLM_EXCHANGE Exchange, PSecBuffer Auth, PHANDLE Token)
{
    LSAP_LOCAL_REQUEST Request = {0};
    LSAP_LOCAL_REPLY *Reply = NULL;
    ULONG Length = 0;
    NTSTATUS Status, Protocol = STATUS_UNSUCCESSFUL;

    if (Exchange->NegotiateLength > sizeof(Request.Negotiate) ||
        Exchange->ChallengeLength > sizeof(Request.Challenge))
        return SEC_E_INVALID_TOKEN;
    Request.Operation = Operation;
    Request.NegotiateLength = Exchange->NegotiateLength;
    Request.ChallengeLength = Exchange->ChallengeLength;
    RtlCopyMemory(Request.Negotiate, Exchange->Negotiate, Request.NegotiateLength);
    RtlCopyMemory(Request.Challenge, Exchange->Challenge, Request.ChallengeLength);
    if (Auth)
    {
        if (Auth->cbBuffer != sizeof(Request.Authenticate))
            return SEC_E_INVALID_TOKEN;
        RtlCopyMemory(Request.Authenticate, Auth->pvBuffer, sizeof(Request.Authenticate));
    }
    if (Operation == LocalJoin)
        RtlCopyMemory(Request.ContextKey, Exchange->Key, sizeof(Request.ContextKey));
    Status = LsaCallAuthenticationPackage(Port, LSAP_LOCAL_ID, &Request, sizeof(Request),
                                           (PVOID *)&Reply, &Length, &Protocol);
    RtlSecureZeroMemory(&Request, sizeof(Request));
    if (NT_SUCCESS(Status))
        Status = Protocol;
    if (NT_SUCCESS(Status) && Operation == LocalFinish)
    {
        if (Reply && Length == sizeof(*Reply) && Reply->ClientToken)
        {
            RtlCopyMemory(Exchange->Key, Reply->ContextKey, sizeof(Exchange->Key));
            *Token = Reply->ClientToken;
        }
        else
            Status = SEC_E_INVALID_TOKEN;
    }
    if (Reply)
    {
        RtlSecureZeroMemory(Reply, Length);
        LsaFreeReturnBuffer(Reply);
    }
    return Status;
}

static VOID
CloseOffer(PNTLM_HANDLE Item)
{
    if (Item->Port)
    {
        LocalCall(Item->Port, LocalCancel, &Item->Exchange, NULL, NULL);
        LsaDeregisterLogonProcess(Item->Port);
        Item->Port = NULL;
    }
}

static VOID
StartOffer(PNTLM_HANDLE Item)
{
    if (NT_SUCCESS(LocalPort(&Item->Port)) &&
        !NT_SUCCESS(LocalCall(Item->Port, LocalOffer, &Item->Exchange, NULL, NULL)))
    {
        LsaDeregisterLogonProcess(Item->Port);
        Item->Port = NULL;
    }
}

static NTSTATUS
JoinOffer(HANDLE Port, PNTLM_HANDLE Item, PSecBuffer In, PSecBuffer Out)
{
    NTLM_EXCHANGE Peer = {0};
    NTSTATUS Status;
    const ULONG Services = NTLMSSP_NEGOTIATE_SIGN | NTLMSSP_NEGOTIATE_SEAL;

    if (In->cbBuffer < 56 || In->cbBuffer > sizeof(Peer.Challenge))
        return SEC_E_INVALID_TOKEN;
    RtlCopyMemory(&Peer.Flags, (BYTE *)In->pvBuffer + 20, sizeof(Peer.Flags));
    if ((Peer.Flags ^ Item->Exchange.Flags) & Services)
        return SEC_E_LOGON_DENIED;
    Peer.NegotiateLength = Item->Exchange.NegotiateLength;
    RtlCopyMemory(Peer.Negotiate, Item->Exchange.Negotiate, Peer.NegotiateLength);
    Peer.ChallengeLength = In->cbBuffer;
    RtlCopyMemory(Peer.Challenge, In->pvBuffer, In->cbBuffer);

    Status = NtlmLocalAuthenticate(&Item->Exchange, &Peer, Out);
    if (NT_SUCCESS(Status) && !NT_SUCCESS(LocalCall(Port, LocalJoin, &Peer, Out, NULL)))
    {
        RtlSecureZeroMemory(Out->pvBuffer, Out->cbBuffer);
        RtlSecureZeroMemory(Item->Exchange.Key, sizeof(Item->Exchange.Key));
        Status = SEC_E_NO_CREDENTIALS;
    }
    RtlSecureZeroMemory(&Peer, sizeof(Peer));
    return Status;
}

static NTSTATUS
FinishOffer(PNTLM_HANDLE Item, PSecBuffer In)
{
    NTSTATUS Status;

    Status = LocalCall(Item->Port, LocalFinish, &Item->Exchange, In, &Item->Token);
    LsaDeregisterLogonProcess(Item->Port);
    Item->Port = NULL;
    if (!NT_SUCCESS(Status))
        return SEC_E_LOGON_DENIED;
    Status = NtlmLocalAccept(&Item->Exchange, In);
    if (!NT_SUCCESS(Status))
    {
        NtClose(Item->Token);
        Item->Token = NULL;
        RtlSecureZeroMemory(Item->Exchange.Key, sizeof(Item->Exchange.Key));
    }
    return Status;
}

static VOID
DestroyHandle(PNTLM_HANDLE Item)
{
    CloseOffer(Item);
    if (Item->Token)
        NtClose(Item->Token);
    RtlSecureZeroMemory(Item, sizeof(*Item));
    LsaFunctions->FreeLsaHeap(Item);
}

NTSTATUS
NTAPI
LsaSpShutDown(VOID)
{
    /* LSA has stopped dispatching calls. Drain before discarding its allocator. */
    if (LsaFunctions)
    {
        NtlmShutdownUserContexts();
        while (!IsListEmpty(&Handles))
        {
            PLIST_ENTRY Entry = RemoveHeadList(&Handles);
            DestroyHandle(CONTAINING_RECORD(Entry, NTLM_HANDLE, Entry));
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

/* Publish only completely initialized handles. The caller holds HandleLock. */
static NTSTATUS
PublishHandle(PNTLM_HANDLE Item, const SECPKG_CLIENT_INFO *Client, PLSA_SEC_HANDLE Id)
{
    if (LastId == (LSA_SEC_HANDLE)-2)
        return SEC_E_INSUFFICIENT_MEMORY;

    Item->LogonId = Client->LogonId;
    Item->ProcessId = Client->ProcessID;
    Item->Id = ++LastId;
    InsertTailList(&Handles, &Item->Entry);
    *Id = Item->Id;
    return STATUS_SUCCESS;
}

static VOID
SetExpiry(PTimeStamp Expiry)
{
    Expiry->HighPart = MAXLONG;
    Expiry->LowPart = 0xffffffff;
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
    /* Windows permits closing an anonymous default credential after
     * RevertToSelf. This exception grants neither credential nor context use. */
    if (!Item && !IsContext)
    {
        static const LUID Anonymous = ANONYMOUS_LOGON_LUID;
        Client.LogonId = Anonymous;
        Item = FindHandle(Id, FALSE, &Client);
        if (Item && (!Item->Default || Item->Use != SECPKG_CRED_OUTBOUND))
            Item = NULL;
    }
    if (Item)
        RemoveEntryList(&Item->Entry);
    RtlLeaveCriticalSection(&HandleLock);
    if (!Item)
        return SEC_E_INVALID_HANDLE;

    DestroyHandle(Item);
    return STATUS_SUCCESS;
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

    PNTLM_HANDLE Item;

    if (!CredentialHandle || !ExpirationTime)
        return STATUS_INVALID_PARAMETER;
    if (!LsaFunctions)
        return SEC_E_INVALID_HANDLE;

    if (!CredentialUseFlags || (CredentialUseFlags & ~SECPKG_CRED_BOTH) ||
        PrincipalName || GetKeyFunction || GetKeyArgument)
        return SEC_E_UNSUPPORTED_FUNCTION;

    Status = LsaFunctions->GetClientInfo(&Client);
    if (!NT_SUCCESS(Status))
        return Status;
    if (LogonId && !RtlEqualLuid(LogonId, &Client.LogonId))
        return SEC_E_NO_CREDENTIALS;

    Item = LsaFunctions->AllocateLsaHeap(sizeof(*Item));
    if (!Item)
        return SEC_E_INSUFFICIENT_MEMORY;
    RtlZeroMemory(Item, sizeof(*Item));
    Item->Use = CredentialUseFlags;
    Item->Default = AuthorizationData == NULL;
    if (AuthorizationData)
    {
        SEC_WINNT_AUTH_IDENTITY_W *Identity = AuthorizationData;

        /* A partial outbound identity can open a context. It must never
         * complete with credentials inherited from the process. */
        if (CredentialUseFlags == SECPKG_CRED_OUTBOUND &&
            Identity->Flags == SEC_WINNT_AUTH_IDENTITY_UNICODE &&
            (!Identity->UserLength || !Identity->PasswordLength))
            Status = STATUS_SUCCESS;
        else
            Status = NtlmSetIdentity(&Item->Identity, Identity);
        if (!NT_SUCCESS(Status))
        {
            DestroyHandle(Item);
            return Status;
        }
    }
    RtlEnterCriticalSection(&HandleLock);
    Status = PublishHandle(Item, &Client, CredentialHandle);
    RtlLeaveCriticalSection(&HandleLock);
    if (NT_SUCCESS(Status))
        SetExpiry(ExpirationTime);
    else
        DestroyHandle(Item);
    return Status;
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

static NTSTATUS
WriteNegotiate(PNTLM_EXCHANGE State, ULONG Flags, PSecBuffer Token)
{
    NTLM_NEGOTIATE_MESSAGE Message = { "NTLMSSP", 1 };
    RTL_OSVERSIONINFOW Version = { sizeof(Version) };
    ULONG Size;
    NTSTATUS Status;

    C_ASSERT(sizeof(Message) + sizeof(StationBuffer) + sizeof(DomainBuffer) <=
             sizeof(State->Negotiate));
    Size = sizeof(Message) + Station.Length + Domain.Length;
    if (!Token->pvBuffer || Token->cbBuffer < Size)
        return SEC_E_BUFFER_TOO_SMALL;

    Status = RtlGetVersion(&Version);
    if (!NT_SUCCESS(Status))
        return Status;
    Message.Flags = NTLM_NEGOTIATE_UNICODE | NTLM_NEGOTIATE_OEM | NTLM_REQUEST_TARGET |
                    NTLM_NEGOTIATE_NTLM | NTLM_NEGOTIATE_ALWAYS_SIGN | NTLM_NEGOTIATE_EXTENDED |
                    NTLM_NEGOTIATE_VERSION | NTLM_NEGOTIATE_128 | NTLM_NEGOTIATE_56;
    Message.Flags |= Flags;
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

    /* Commit the token only after all fallible operations have succeeded. */
    RtlCopyMemory(Token->pvBuffer, &Message, sizeof(Message));
    if (Domain.Length)
    {
        PBYTE Buffer = Token->pvBuffer;
        RtlCopyMemory(Buffer + Message.Workstation.Offset, Station.Buffer, Station.Length);
        RtlCopyMemory(Buffer + Message.Domain.Offset, Domain.Buffer, Domain.Length);
    }
    Token->cbBuffer = Size;
    State->Flags = Message.Flags;
    State->NegotiateLength = Size;
    RtlCopyMemory(State->Negotiate, Token->pvBuffer, Size);
    return STATUS_SUCCESS;
}

/* Never silently discard channel bindings or other unsupported input. */
static NTSTATUS
GetToken(PSecBufferDesc Buffers, BOOLEAN Input, PSecBuffer *Token)
{
    ULONG i;

    *Token = NULL;
    if (!Buffers)
        return STATUS_SUCCESS;
    if (Buffers->ulVersion != SECBUFFER_VERSION || (Buffers->cBuffers && !Buffers->pBuffers))
        return SEC_E_INVALID_TOKEN;
    for (i = 0; i < Buffers->cBuffers; ++i)
    {
        PSecBuffer Buffer = Buffers->pBuffers + i;
        if (Buffer->BufferType == SECBUFFER_TOKEN)
        {
            if (*Token)
                return SEC_E_INVALID_TOKEN;
            if (Buffer->cbBuffer && !Buffer->pvBuffer)
                return Input ? SEC_E_INVALID_TOKEN : SEC_E_INTERNAL_ERROR;
            *Token = Buffer;
        }
        else if (!Input && (Buffer->BufferType & ~SECBUFFER_ATTRMASK) == SECBUFFER_TOKEN)
            return SEC_E_INVALID_TOKEN;
        else if (Input && (Buffer->BufferType != SECBUFFER_EMPTY || Buffer->cbBuffer))
            return SEC_E_UNSUPPORTED_FUNCTION;
    }
    return STATUS_SUCCESS;
}

/* Wine also matches a pending local challenge. The caller's effective LUID
 * must own both endpoints and have an active LSA session. No wire message
 * alone can authorize a local call. */
static NTSTATUS
LocalAuthenticate(PNTLM_HANDLE Item, PSecBuffer In, PSecBuffer Out)
{
    static const LUID Anonymous = ANONYMOUS_LOGON_LUID;
    PSECURITY_LOGON_SESSION_DATA Session = NULL;
    PLIST_ENTRY Entry;
    NTSTATUS Status;

    HANDLE Port;
    Status = LocalPort(&Port);
    if (NT_SUCCESS(Status))
    {
        Status = JoinOffer(Port, Item, In, Out);
        LsaDeregisterLogonProcess(Port);
        return Status;
    }
    /* Private pairs hosted on Windows do not have the ReactOS port extension. */
    if (Status != STATUS_NO_SUCH_PACKAGE || RtlEqualLuid(&Item->LogonId, &Anonymous))
        return SEC_E_NO_CREDENTIALS;
    for (Entry = Handles.Flink; Entry != &Handles; Entry = Entry->Flink)
    {
        PNTLM_HANDLE Peer = CONTAINING_RECORD(Entry, NTLM_HANDLE, Entry);

        if (!Peer->IsContext || !Peer->Default || Peer->Established || Peer->Local ||
            Peer->Use != SECPKG_CRED_INBOUND || Peer->ProcessId != Item->ProcessId ||
            !RtlEqualLuid(&Peer->LogonId, &Item->LogonId) ||
            Peer->Exchange.ChallengeLength != In->cbBuffer ||
            !RtlEqualMemory(Peer->Exchange.Challenge, In->pvBuffer, In->cbBuffer) ||
            Peer->Exchange.NegotiateLength != Item->Exchange.NegotiateLength ||
            !RtlEqualMemory(Peer->Exchange.Negotiate, Item->Exchange.Negotiate,
                            Item->Exchange.NegotiateLength))
            continue;

        Status = LsaGetLogonSessionData(&Item->LogonId, &Session);
        if (!NT_SUCCESS(Status) || !Session)
            return SEC_E_NO_CREDENTIALS;
        Status = RtlEqualLuid(&Session->LogonId, &Item->LogonId) && Session->Sid ?
                 STATUS_SUCCESS : SEC_E_NO_CREDENTIALS;
        LsaFreeReturnBuffer(Session);
        if (!NT_SUCCESS(Status))
            return Status;
        Status = NtlmLocalAuthenticate(&Item->Exchange, &Peer->Exchange, Out);
        if (NT_SUCCESS(Status))
            Peer->Local = TRUE;
        return Status;
    }
    return SEC_E_NO_CREDENTIALS;
}

static NTSTATUS
AdvanceContext(BOOLEAN Server, LSA_SEC_HANDLE Cred, LSA_SEC_HANDLE Context,
               ULONG Requirements, PSecBufferDesc Input, PLSA_SEC_HANDLE NewContext,
               PSecBufferDesc Output, PULONG Attributes, PTimeStamp Expiry,
               PBOOLEAN Mapped, PSecBuffer Data)
{
    SECPKG_CLIENT_INFO Client;
    ULONG Use = Server ? SECPKG_CRED_INBOUND : SECPKG_CRED_OUTBOUND;
    ULONG Integrity = Server ? ASC_REQ_INTEGRITY : ISC_REQ_INTEGRITY;
    ULONG Flags = 0;
    PSecBuffer In, Out;
    PNTLM_HANDLE Item, Source;
    PNTLM_PROTECTION Packed = NULL;
    NTSTATUS Status;

    if (!LsaFunctions)
        return SEC_E_INVALID_HANDLE;
    if (!NewContext || !Attributes || !Expiry || !Mapped || !Data)
        return STATUS_INVALID_PARAMETER;
    /* Optional features not granted by NTLM must not be echoed as granted. */
    if (!Server)
        Requirements &= ~(ISC_REQ_EXTENDED_ERROR | ISC_REQ_USE_DCE_STYLE |
                          ISC_REQ_DELEGATE | ISC_REQ_MUTUAL_AUTH);
    if (Requirements & ~(Integrity | ISC_REQ_CONNECTION | ISC_REQ_CONFIDENTIALITY |
                         ISC_REQ_REPLAY_DETECT | ISC_REQ_SEQUENCE_DETECT))
        return SEC_E_UNSUPPORTED_FUNCTION;

    Status = GetToken(Input, TRUE, &In);
    if (!NT_SUCCESS(Status))
        return Status;
    Status = GetToken(Output, FALSE, &Out);
    if (!NT_SUCCESS(Status))
        return Status;
    if ((!Server || !Context) && !Out)
        return SEC_E_BUFFER_TOO_SMALL;
    if (Server || Context)
    {
        if (!In || !In->cbBuffer)
            return SEC_E_INVALID_TOKEN;
    }
    else if (In && In->cbBuffer)
        return SEC_E_INVALID_TOKEN;

    Status = LsaFunctions->GetClientInfo(&Client);
    if (!NT_SUCCESS(Status))
        return Status;
    RtlEnterCriticalSection(&HandleLock);
    if (!Context)
    {
        Source = FindHandle(Cred, FALSE, &Client);
        if (!Source || !(Source->Use & Use))
        {
            Status = SEC_E_INVALID_HANDLE;
            goto Done;
        }
        if (Requirements & (Integrity | ISC_REQ_REPLAY_DETECT | ISC_REQ_SEQUENCE_DETECT))
            Flags |= NTLMSSP_NEGOTIATE_SIGN;
        if (Requirements & ISC_REQ_CONFIDENTIALITY)
            Flags |= NTLMSSP_NEGOTIATE_SIGN | NTLMSSP_NEGOTIATE_SEAL;

        Item = LsaFunctions->AllocateLsaHeap(sizeof(*Item));
        if (!Item)
        {
            Status = SEC_E_INSUFFICIENT_MEMORY;
            goto Done;
        }
        RtlZeroMemory(Item, sizeof(*Item));
        Item->IsContext = TRUE;
        Item->Use = Use;
        Item->Requirements = Requirements;
        Item->Credential = Cred;
        Item->Default = Source->Default;
        Item->Identity = Source->Identity;
        if (Server)
            Status = NtlmChallenge(&Item->Exchange, In, Out, Flags);
        else
            Status = WriteNegotiate(&Item->Exchange, Flags, Out);
        if (NT_SUCCESS(Status))
            Status = PublishHandle(Item, &Client, NewContext);
        if (!NT_SUCCESS(Status))
        {
            DestroyHandle(Item);
            goto Done;
        }
        if (Server && Item->Default)
            StartOffer(Item);
        Status = SEC_I_CONTINUE_NEEDED;
    }
    else
    {
        Item = FindHandle(Context, TRUE, &Client);
        if (!Item || Item->Use != Use || (Cred && Cred != Item->Credential))
        {
            Status = SEC_E_INVALID_HANDLE;
            goto Done;
        }
        if (Item->Established || (Requirements & ~Item->Requirements))
        {
            Status = SEC_E_OUT_OF_SEQUENCE;
            goto Done;
        }

        Packed = LsaFunctions->AllocateLsaHeap(sizeof(*Packed));
        if (!Packed)
        {
            Status = SEC_E_INSUFFICIENT_MEMORY;
            goto Done;
        }
        if (Server && Item->Local)
            Status = NtlmLocalAccept(&Item->Exchange, In);
        else if (Server && Item->Port && In->cbBuffer == sizeof(((LSAP_LOCAL_REQUEST *)0)->Authenticate))
            Status = FinishOffer(Item, In);
        else if (Server)
        {
            CloseOffer(Item);
            Status = NtlmAccept(&Item->Exchange, Item->Default ? NULL : &Item->Identity,
                                In, &Item->Token);
        }
        else if (Item->Default)
            Status = LocalAuthenticate(Item, In, Out);
        else
            Status = NtlmAuthenticate(&Item->Exchange, &Item->Identity, In, Out);
        if (!NT_SUCCESS(Status))
        {
            /* A rejected challenge produced no response token. */
            if (!Server && Status != SEC_E_BUFFER_TOO_SMALL)
                Out->cbBuffer = 0;
            goto Done;
        }

        Flags = Item->Exchange.Flags;
        Status = NtlmInitializeProtection(Packed, Item->Exchange.Key, Server, Flags);
        RtlSecureZeroMemory(&Item->Exchange, sizeof(Item->Exchange));
        RtlSecureZeroMemory(&Item->Identity, sizeof(Item->Identity));
        if (!NT_SUCCESS(Status))
            goto Done;
        Item->Established = TRUE;
        *NewContext = Context;
        if (Server && Out)
            Out->cbBuffer = 0;
    }

    /* Only per-connection message protection state crosses to user mode. */
    *Mapped = Item->Established;
    RtlZeroMemory(Data, sizeof(*Data));
    if (Item->Established)
    {
        Data->BufferType = SECBUFFER_DATA;
        Data->cbBuffer = sizeof(*Packed);
        Data->pvBuffer = Packed;
        Packed = NULL;
    }
    else
        Flags = Item->Exchange.Flags;
    /* Report the negotiated services, including those requested by the peer. */
    if (Item->Established || Server)
    {
        *Attributes = 0;
        if (Flags & NTLMSSP_NEGOTIATE_SIGN)
        {
            *Attributes |= ISC_RET_SEQUENCE_DETECT | ISC_RET_REPLAY_DETECT;
            if (Item->Established)
                *Attributes |= Integrity;
        }
        if (Flags & NTLMSSP_NEGOTIATE_SEAL)
            *Attributes |= ISC_RET_CONFIDENTIALITY;
    }
    else
    {
        *Attributes = Item->Requirements;
        if (Flags & NTLMSSP_NEGOTIATE_SEAL)
            *Attributes |= ISC_RET_INTEGRITY;
    }
    SetExpiry(Expiry);
Done:
    if (Packed)
    {
        RtlSecureZeroMemory(Packed, sizeof(*Packed));
        LsaFunctions->FreeLsaHeap(Packed);
    }
    RtlLeaveCriticalSection(&HandleLock);
    return Status;
}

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
    if (TargetName && TargetName->Length)
        return SEC_E_UNSUPPORTED_FUNCTION;
    return AdvanceContext(FALSE, CredentialHandle, ContextHandle, ContextRequirements,
                          InputBuffers, NewContextHandle, OutputBuffers, ContextAttributes,
                          ExpirationTime, MappedContext, ContextData);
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
    return AdvanceContext(TRUE, CredentialHandle, ContextHandle, ContextRequirements,
                          InputBuffer, NewContextHandle, OutputBuffer, ContextAttributes,
                          ExpirationTime, MappedContext, ContextData);
}

NTSTATUS
NtlmValidateMappedContext(LSA_SEC_HANDLE Context)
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
    Item = FindHandle(Context, TRUE, &Client);
    if (!Item)
        Status = SEC_E_INVALID_HANDLE;
    else if (!Item->Established)
        Status = SEC_E_OUT_OF_SEQUENCE;
    RtlLeaveCriticalSection(&HandleLock);
    return Status;
}

NTSTATUS
NtlmQueryToken(LSA_SEC_HANDLE Context, PHANDLE Token)
{
    PNTLM_HANDLE Item;
    SECPKG_CLIENT_INFO Client;
    NTSTATUS Status;

    if (!LsaFunctions || !Token)
        return SEC_E_INVALID_HANDLE;
    *Token = NULL;
    Status = LsaFunctions->GetClientInfo(&Client);
    if (!NT_SUCCESS(Status))
        return Status;
    RtlEnterCriticalSection(&HandleLock);
    Item = FindHandle(Context, TRUE, &Client);
    if (!Item)
        Status = SEC_E_INVALID_HANDLE;
    else if (!Item->Established || Item->Use != SECPKG_CRED_INBOUND || !Item->Token)
        Status = SEC_E_NO_IMPERSONATION;
    else if (!NT_SUCCESS(NtDuplicateObject(NtCurrentProcess(), Item->Token,
                                           NtCurrentProcess(), Token,
                                           TOKEN_QUERY | TOKEN_IMPERSONATE, 0, 0)))
        Status = SEC_E_INTERNAL_ERROR;
    RtlLeaveCriticalSection(&HandleLock);
    return Status;
}

NTSTATUS
NtlmContextSizes(LSA_SEC_HANDLE Context, PSecPkgContext_Sizes Sizes)
{
    SECPKG_CLIENT_INFO Client;
    PNTLM_HANDLE Item;
    NTSTATUS Status;

    if (!LsaFunctions || !Sizes)
        return SEC_E_INVALID_HANDLE;
    Status = LsaFunctions->GetClientInfo(&Client);
    if (!NT_SUCCESS(Status))
        return Status;
    RtlEnterCriticalSection(&HandleLock);
    Item = FindHandle(Context, TRUE, &Client);
    if (Item)
    {
        Sizes->cbMaxToken = 1904;
        Sizes->cbMaxSignature = 16;
        Sizes->cbBlockSize = 0;
        Sizes->cbSecurityTrailer = 16;
    }
    else
        Status = SEC_E_INVALID_HANDLE;
    RtlLeaveCriticalSection(&HandleLock);
    return Status;
}

NTSTATUS
NTAPI
LsaSpDeleteContext(
    _In_ LSA_SEC_HANDLE ContextHandle)
{
    NTSTATUS Status = CloseHandleById(ContextHandle, TRUE);

    if (NT_SUCCESS(Status) && UsrFunctions)
        UsrSpDeleteUserModeContext(ContextHandle);
    return Status;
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
