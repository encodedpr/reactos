/*
 * PROJECT:     ReactOS Security Support Provider Interface
 * LICENSE:     LGPL-2.1-or-later
 * PURPOSE:     Dispatch NTLM to LSASS and map message protection locally
 * COPYRIGHT:   Copyright 2005, 2006 Kai Blin (Wine NTLM provider registration)
 *              See project history for subsequent changes
 *
 * Based on Samuel Serapión's SSPI package split. Use the package's own
 * metadata and opaque IDs. No helper program or separate credential cache.
 */
#include "precomp.h"
#include <ntsecapi.h>
#include <ntsecpkg.h>
#include <rpc.h>
#include <lsass/ntlmssp.h>

static HANDLE SspPort;
static PSECPKG_USER_FUNCTION_TABLE User;
static SecPkgInfoW InfoW;
static SecPkgInfoA InfoA;
SecPkgInfoW *ntlm_package_infoW = &InfoW;
SecPkgInfoA *ntlm_package_infoA = &InfoA;

typedef struct _NTLM_IMPERSONATION
{
    LIST_ENTRY Entry;
    LSA_SEC_HANDLE Id;
    HANDLE Previous;
} NTLM_IMPERSONATION, *PNTLM_IMPERSONATION;

static DWORD ImpersonationSlot = TLS_OUT_OF_INDEXES;
static RTL_CRITICAL_SECTION ImpersonationLock;
static LIST_ENTRY Impersonations;

static PVOID NTAPI
Allocate(ULONG Size)
{
    return HeapAlloc(GetProcessHeap(), 0, Size);
}

static VOID NTAPI
Release(PVOID Buffer)
{
    HeapFree(GetProcessHeap(), 0, Buffer);
}

static BOOL
OpenCaller(PHANDLE Token)
{
    return OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, Token) ||
           (GetLastError() == ERROR_NO_TOKEN &&
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, Token));
}

/* Keep one untrusted connection for the lifetime of the package handles.
 * A competing first call may open a port but only the winner issues requests. */
static HANDLE
ConnectSsp(VOID)
{
    LSA_STRING Name;
    HANDLE Port = NULL, Previous;
    ULONG Id;

    Previous = InterlockedCompareExchangePointer(&SspPort, NULL, NULL);
    if (Previous)
        return Previous;
    if (!NT_SUCCESS(LsaConnectUntrusted(&Port)))
    {
        if (Port)
            CloseHandle(Port);
        return NULL;
    }
    RtlInitAnsiString(&Name, LSAP_SSPI_NAME);
    if (!NT_SUCCESS(LsaLookupAuthenticationPackage(Port, &Name, &Id)) || Id != LSAP_SSPI_ID)
    {
        LsaDeregisterLogonProcess(Port);
        return NULL;
    }
    Previous = InterlockedCompareExchangePointer(&SspPort, Port, NULL);
    if (!Previous)
        return Port;
    LsaDeregisterLogonProcess(Port);
    return Previous;
}

static VOID
FreeReply(LSAP_SSP_REPLY *Reply)
{
    RtlSecureZeroMemory(Reply, sizeof(*Reply));
    LsaFreeReturnBuffer(Reply);
}

static SECURITY_STATUS
CallSsp(LSAP_SSP_REQUEST *Request, LSAP_SSP_REPLY **Result)
{
    HANDLE Port = ConnectSsp();
    ULONG Size = sizeof(*Request) + Request->PasswordLength * sizeof(WCHAR);
    ULONG Length = 0, Operation = Request->Operation;
    LSAP_SSP_REPLY *Reply = NULL;
    NTSTATUS Status, Protocol = SEC_E_INTERNAL_ERROR;

    if (Result)
        *Result = NULL;
    Status = Port ? LsaCallAuthenticationPackage(Port, LSAP_SSPI_ID, Request, Size,
                                                  (PVOID *)&Reply, &Length, &Protocol)
                  : SEC_E_NO_AUTHENTICATING_AUTHORITY;
    RtlSecureZeroMemory(Request, Size);
    if (!NT_SUCCESS(Status))
        return SEC_E_NO_AUTHENTICATING_AUTHORITY;

    if (Protocol == SEC_E_OK || (Protocol == SEC_I_CONTINUE_NEEDED &&
        (Operation == SspInitialize || Operation == SspAccept)))
    {
        if (!Reply || Length != sizeof(*Reply) || (LSA_SEC_HANDLE)Reply->Id != Reply->Id)
            Protocol = SEC_E_INTERNAL_ERROR;
        else if (Result)
        {
            *Result = Reply;
            return Protocol;
        }
    }
    else if (NT_SUCCESS(Protocol))
        Protocol = SEC_E_INTERNAL_ERROR;

    if (Reply)
    {
        RtlSecureZeroMemory(Reply, Length < sizeof(*Reply) ? Length : sizeof(*Reply));
        LsaFreeReturnBuffer(Reply);
    }
    return Protocol;
}

static SECURITY_STATUS
HandleCall(ULONG Operation, ULONG_PTR Id, LSAP_SSP_REPLY **Reply)
{
    LSAP_SSP_REQUEST Request = {0};

    if (!User || !Id)
        return SEC_E_INVALID_HANDLE;
    Request.Operation = Operation;
    if (Operation == SspFree)
        Request.Credential = Id;
    else
        Request.Context = Id;
    return CallSsp(&Request, Reply);
}

/* Capture the display name before a caller reverts impersonation. It never
 * participates in authentication. */
static PWSTR
CredentialName(const SEC_WINNT_AUTH_IDENTITY_W *Id)
{
    struct { TOKEN_USER Owner; BYTE Sid[SECURITY_MAX_SID_SIZE]; } User;
    WCHAR Name[257] = {0}, Domain[256] = {0};
    DWORD Names = ARRAYSIZE(Name), Domains = ARRAYSIZE(Domain), Size;
    HANDLE Token;
    SID_NAME_USE Use;
    PWSTR Result;
    BOOL Success;

    if (Id)
    {
        if (!Id->UserLength || !Id->User || Id->UserLength >= ARRAYSIZE(Name) ||
            Id->DomainLength >= ARRAYSIZE(Domain) || (Id->DomainLength && !Id->Domain))
            return NULL;
        memcpy(Name, Id->User, Id->UserLength * sizeof(WCHAR));
        if (Id->DomainLength)
            memcpy(Domain, Id->Domain, Id->DomainLength * sizeof(WCHAR));
    }
    else
    {
        if (!OpenCaller(&Token))
            return NULL;
        Success = GetTokenInformation(Token, TokenUser, &User, sizeof(User), &Size);
        CloseHandle(Token);
        if (!Success || !LookupAccountSidW(NULL, User.Owner.User.Sid, Name, &Names,
                                          Domain, &Domains, &Use))
            return NULL;
    }
    Result = Allocate((lstrlenW(Name) + lstrlenW(Domain) + 2) * sizeof(WCHAR));
    if (Result)
    {
        lstrcpyW(Result, Domain);
        if (*Domain)
            lstrcatW(Result, L"\\");
        lstrcatW(Result, Name);
    }
    return Result;
}

static SECURITY_STATUS
ConvertField(PUCHAR Input, ULONG Length, PWSTR *Output, PULONG Count)
{
    if (!Length)
        return SEC_E_OK;
    if (!Input || Length > 32767)
        return SEC_E_INVALID_TOKEN;
    *Output = HeapAlloc(GetProcessHeap(), 0, Length * sizeof(WCHAR));
    if (!*Output)
        return SEC_E_INSUFFICIENT_MEMORY;
    *Count = MultiByteToWideChar(CP_ACP, 0, (PCSTR)Input, Length, *Output, Length);
    return *Count ? SEC_E_OK : SEC_E_INVALID_TOKEN;
}

SECURITY_STATUS SEC_ENTRY
ntlm_AcquireCredentialsHandleW(SEC_WCHAR *Principal, SEC_WCHAR *Package, ULONG Use,
                               PLUID Logon, PVOID Data, SEC_GET_KEY_FN KeyFn, PVOID Arg,
                               PCredHandle Handle, PTimeStamp Expiry)
{
    const SEC_WINNT_AUTH_IDENTITY_EXA *Extended = Data;
    const SEC_WINNT_AUTH_IDENTITY_W *Identity;
    SEC_WINNT_AUTH_IDENTITY_A *Ansi;
    SEC_WINNT_AUTH_IDENTITY_W Wide = {0};
    LSAP_SSP_REQUEST *Request;
    LSAP_SSP_REPLY *Reply;
    ULONG Size = sizeof(*Request);
    SECURITY_STATUS Status;

    if (!User)
        return SEC_E_SECPKG_NOT_FOUND;
    if (!Handle)
        return SEC_E_INVALID_HANDLE;
    if (Principal || KeyFn || Arg)
        return SEC_E_UNSUPPORTED_FUNCTION;
    /* Wine's NTLM acquisition tests cover Length == 0 and sizeof(the base
     * identity). Version selects the layout. PackageList is for Negotiate. */
    if (Extended && Extended->Version == SEC_WINNT_AUTH_IDENTITY_VERSION)
    {
        C_ASSERT(FIELD_OFFSET(SEC_WINNT_AUTH_IDENTITY_EXA, Flags) ==
                 FIELD_OFFSET(SEC_WINNT_AUTH_IDENTITY_EXA, User) +
                 FIELD_OFFSET(SEC_WINNT_AUTH_IDENTITY_A, Flags));
        C_ASSERT(FIELD_OFFSET(SEC_WINNT_AUTH_IDENTITY_EXW, Flags) ==
                 FIELD_OFFSET(SEC_WINNT_AUTH_IDENTITY_EXW, User) +
                 FIELD_OFFSET(SEC_WINNT_AUTH_IDENTITY_W, Flags));
        Data = (PVOID)&Extended->User;
    }
    Ansi = Data;
    if (Ansi && Ansi->Flags == SEC_WINNT_AUTH_IDENTITY_ANSI)
    {
        Wide.Flags = SEC_WINNT_AUTH_IDENTITY_UNICODE;
        Status = ConvertField(Ansi->User, Ansi->UserLength, &Wide.User, &Wide.UserLength);
        if (Status == SEC_E_OK)
            Status = ConvertField(Ansi->Domain, Ansi->DomainLength, &Wide.Domain,
                                  &Wide.DomainLength);
        if (Status == SEC_E_OK)
            Status = ConvertField(Ansi->Password, Ansi->PasswordLength, &Wide.Password,
                                  &Wide.PasswordLength);
        if (Status != SEC_E_OK)
            goto Done;
        Data = &Wide;
    }
    Identity = Data;
    if (Identity)
    {
        if (Identity->Flags != SEC_WINNT_AUTH_IDENTITY_UNICODE ||
            Identity->UserLength >= ARRAYSIZE(Request->User) ||
            Identity->DomainLength >= ARRAYSIZE(Request->Domain) ||
            Identity->PasswordLength > 0x7fff ||
            (Identity->UserLength && !Identity->User) ||
            (Identity->DomainLength && !Identity->Domain) ||
            (Identity->PasswordLength && !Identity->Password))
        {
            Status = SEC_E_NO_CREDENTIALS;
            goto Done;
        }
        Size += Identity->PasswordLength * sizeof(WCHAR);
    }
    Request = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, Size);
    if (!Request)
    {
        Status = SEC_E_INSUFFICIENT_MEMORY;
        goto Done;
    }
    Request->Operation = SspAcquire;
    Request->Flags = Use;
    if (Logon)
    {
        Request->HasLogon = TRUE;
        Request->LogonId = *Logon;
    }
    if (Identity)
    {
        /* An incomplete explicit identity must never select default credentials. */
        Request->Explicit = TRUE;
        Request->UserLength = Identity->UserLength;
        Request->DomainLength = Identity->DomainLength;
        Request->PasswordLength = Identity->PasswordLength;
        if (Request->UserLength)
            RtlCopyMemory(Request->User, Identity->User, Request->UserLength * sizeof(WCHAR));
        if (Request->DomainLength)
            RtlCopyMemory(Request->Domain, Identity->Domain, Request->DomainLength * sizeof(WCHAR));
        if (Request->PasswordLength)
            RtlCopyMemory(Request + 1, Identity->Password, Request->PasswordLength * sizeof(WCHAR));
    }
    Status = CallSsp(Request, &Reply);
    Release(Request);
    if (Status == SEC_E_OK)
    {
        if (!Reply->Id)
            Status = SEC_E_INTERNAL_ERROR;
        else
        {
            Handle->dwLower = Reply->Id;
            Handle->dwUpper = (ULONG_PTR)CredentialName(Identity);
            if (Expiry)
                RtlCopyMemory(Expiry, &Reply->Expiry, sizeof(*Expiry));
        }
        FreeReply(Reply);
    }
Done:
    if (Wide.Password)
    {
        RtlSecureZeroMemory(Wide.Password, Ansi->PasswordLength * sizeof(WCHAR));
        Release(Wide.Password);
    }
    if (Wide.User)
        Release(Wide.User);
    if (Wide.Domain)
        Release(Wide.Domain);
    return Status;
}

SECURITY_STATUS SEC_ENTRY
ntlm_FreeCredentialsHandle(PCredHandle Handle)
{
    SECURITY_STATUS Status;

    if (!Handle)
        return SEC_E_INVALID_HANDLE;
    Status = HandleCall(SspFree, Handle->dwLower, NULL);
    if (Status == SEC_E_OK && Handle->dwUpper)
        Release((PVOID)Handle->dwUpper);
    return Status;
}

static SECURITY_STATUS SEC_ENTRY
QueryCredentialW(PCredHandle Handle, ULONG Attribute, PVOID Buffer)
{
    PSecPkgCredentials_NamesW Names = Buffer;
    PCWSTR Name;
    ULONG Size;

    if (!Handle || !Buffer)
        return SEC_E_INVALID_HANDLE;
    if (Attribute != SECPKG_CRED_ATTR_NAMES)
        return SEC_E_UNSUPPORTED_FUNCTION;
    Name = (PCWSTR)Handle->dwUpper;
    if (!Name)
        return SEC_E_NO_CREDENTIALS;
    Size = (lstrlenW(Name) + 1) * sizeof(WCHAR);
    Names->sUserName = Allocate(Size);
    if (!Names->sUserName)
        return SEC_E_INSUFFICIENT_MEMORY;
    memcpy(Names->sUserName, Name, Size);
    return SEC_E_OK;
}

static SECURITY_STATUS SEC_ENTRY
QueryCredentialA(PCredHandle Handle, ULONG Attribute, PVOID Buffer)
{
    PSecPkgCredentials_NamesA Names = Buffer;

    if (!Handle || !Buffer)
        return SEC_E_INVALID_HANDLE;
    if (Attribute != SECPKG_CRED_ATTR_NAMES)
        return SEC_E_UNSUPPORTED_FUNCTION;
    if (!Handle->dwUpper)
        return SEC_E_NO_CREDENTIALS;
    Names->sUserName = SECUR32_AllocMultiByteFromWide((PCWSTR)Handle->dwUpper);
    return Names->sUserName ? SEC_E_OK : SEC_E_INSUFFICIENT_MEMORY;
}

SECURITY_STATUS SEC_ENTRY
ntlm_QuerySecurityContextToken(PCtxtHandle Context, PHANDLE Token)
{
    LSAP_SSP_REPLY *Reply;
    SECURITY_STATUS Status;

    if (!Token)
        return SEC_E_INVALID_HANDLE;
    *Token = NULL;
    if (!User || !Context || !Context->dwLower)
        return SEC_E_INVALID_HANDLE;
    Status = HandleCall(SspQueryToken, Context->dwLower, &Reply);
    if (Status == SEC_E_OK)
    {
        if (!Reply->Token || Reply->Token == INVALID_HANDLE_VALUE)
            Status = SEC_E_NO_IMPERSONATION;
        else
            *Token = Reply->Token;
        FreeReply(Reply);
    }
    return Status;
}

static VOID
ReleaseImpersonation(PNTLM_IMPERSONATION State)
{
    if (State->Previous)
        CloseHandle(State->Previous);
    Release(State);
}

VOID
SECUR32_ntlmThreadDetach(VOID)
{
    PNTLM_IMPERSONATION State;

    if (ImpersonationSlot == TLS_OUT_OF_INDEXES)
        return;
    State = TlsGetValue(ImpersonationSlot);
    if (!State)
        return;
    TlsSetValue(ImpersonationSlot, NULL);
    RtlEnterCriticalSection(&ImpersonationLock);
    RemoveEntryList(&State->Entry);
    RtlLeaveCriticalSection(&ImpersonationLock);
    ReleaseImpersonation(State);
}

SECURITY_STATUS SEC_ENTRY
ntlm_ImpersonateSecurityContext(PCtxtHandle Context)
{
    PNTLM_IMPERSONATION State;
    SECURITY_STATUS Status;
    HANDLE Token;

    if (!User || !Context || !Context->dwLower)
        return SEC_E_INVALID_HANDLE;
    if (ImpersonationSlot == TLS_OUT_OF_INDEXES)
        return SEC_E_INSUFFICIENT_MEMORY;
    if (TlsGetValue(ImpersonationSlot))
        return SEC_E_OUT_OF_SEQUENCE;

    State = Allocate(sizeof(*State));
    if (!State)
        return SEC_E_INSUFFICIENT_MEMORY;
    State->Id = Context->dwLower;
    State->Previous = NULL;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_IMPERSONATE, TRUE, &State->Previous) &&
        GetLastError() != ERROR_NO_TOKEN)
    {
        Release(State);
        return SEC_E_NO_IMPERSONATION;
    }
    /* Allocate TLS and reserve the context before changing the effective caller. */
    if (!TlsSetValue(ImpersonationSlot, State))
    {
        ReleaseImpersonation(State);
        return SEC_E_INSUFFICIENT_MEMORY;
    }
    RtlEnterCriticalSection(&ImpersonationLock);
    InsertTailList(&Impersonations, &State->Entry);
    RtlLeaveCriticalSection(&ImpersonationLock);

    Status = ntlm_QuerySecurityContextToken(Context, &Token);
    if (Status == SEC_E_OK)
    {
        if (!Token || !SetThreadToken(NULL, Token))
            Status = SEC_E_NO_IMPERSONATION;
        if (Token)
            CloseHandle(Token);
    }
    if (Status != SEC_E_OK)
        SECUR32_ntlmThreadDetach();
    return Status;
}

SECURITY_STATUS SEC_ENTRY
ntlm_RevertSecurityContext(PCtxtHandle Context)
{
    PNTLM_IMPERSONATION State;

    if (!Context || ImpersonationSlot == TLS_OUT_OF_INDEXES)
        return SEC_E_INVALID_HANDLE;
    State = TlsGetValue(ImpersonationSlot);
    if (!State || State->Id != Context->dwLower)
        return SEC_E_INVALID_HANDLE;
    /* A failed restoration must leave the saved handle available for retry. */
    if (!SetThreadToken(NULL, State->Previous))
        return SEC_E_NO_IMPERSONATION;
    SECUR32_ntlmThreadDetach();
    return SEC_E_OK;
}

SECURITY_STATUS SEC_ENTRY
ntlm_DeleteSecurityContext(PCtxtHandle Handle)
{
    PLIST_ENTRY Entry;
    SECURITY_STATUS Status;

    if (!User || !Handle)
        return SEC_E_INVALID_HANDLE;
    /* Another thread may still need this handle to restore its caller. */
    RtlEnterCriticalSection(&ImpersonationLock);
    for (Entry = Impersonations.Flink; Entry != &Impersonations; Entry = Entry->Flink)
    {
        if (CONTAINING_RECORD(Entry, NTLM_IMPERSONATION, Entry)->Id == Handle->dwLower)
        {
            RtlLeaveCriticalSection(&ImpersonationLock);
            return SEC_E_OUT_OF_SEQUENCE;
        }
    }
    Status = HandleCall(SspDelete, Handle->dwLower, NULL);
    if (Status == SEC_E_OK)
    {
        /* An opening context may be deleted before it is mapped. */
        Status = User->DeleteUserModeContext(Handle->dwLower);
        if (Status == SEC_E_INVALID_HANDLE)
            Status = SEC_E_OK;
    }
    RtlLeaveCriticalSection(&ImpersonationLock);
    return Status;
}

/* Mirror MSV1_0's descriptor rules before flattening a single token for LPC.
 * In particular, do not silently discard channel bindings. */
static SECURITY_STATUS
GetToken(PSecBufferDesc Buffers, BOOLEAN Input, PSecBuffer *Token)
{
    ULONG i;

    *Token = NULL;
    if (!Buffers)
        return SEC_E_OK;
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
    return SEC_E_OK;
}

static SECURITY_STATUS
Dispatch(BOOLEAN Server, PCWSTR Target, PCredHandle Cred, PCtxtHandle Old, ULONG Req, ULONG Rep,
         PSecBufferDesc Input, PCtxtHandle New, PSecBufferDesc Output,
         PULONG Attr, PTimeStamp Expiry)
{
    LSAP_SSP_REQUEST Request = {0};
    LSAP_SSP_REPLY *Reply;
    ULONG_PTR Context = Old ? Old->dwLower : 0;
    PSecBuffer In, Out;
    SECURITY_STATUS Status;

    if (!User || !New || !Attr)
        return SEC_E_INVALID_HANDLE;
    Status = GetToken(Input, TRUE, &In);
    if (Status != SEC_E_OK)
        return Status;
    Status = GetToken(Output, FALSE, &Out);
    if (Status != SEC_E_OK)
        return Status;
    if ((!Server || !Context) && !Out)
        return SEC_E_BUFFER_TOO_SMALL;
    Request.Operation = Server ? SspAccept : SspInitialize;
    Request.Credential = Cred ? Cred->dwLower : 0;
    Request.Context = Context;
    Request.Flags = Req;
    Request.Representation = Rep;
    if (Target)
    {
        Request.TargetLength = lstrlenW(Target);
        if (Request.TargetLength >= ARRAYSIZE(Request.Target))
            return SEC_E_INVALID_TOKEN;
        RtlCopyMemory(Request.Target, Target, Request.TargetLength * sizeof(WCHAR));
    }
    if (Out)
    {
        Request.HasOutput = TRUE;
        Request.OutputCapacity = Out->cbBuffer;
        if (Request.OutputCapacity > sizeof(Reply->Output))
            Request.OutputCapacity = sizeof(Reply->Output);
    }
    if (In && In->cbBuffer)
    {
        if (In->cbBuffer > sizeof(Request.Input))
            return SEC_E_INVALID_TOKEN;
        Request.InputLength = In->cbBuffer;
        RtlCopyMemory(Request.Input, In->pvBuffer, In->cbBuffer);
    }

    Status = CallSsp(&Request, &Reply);
    if (Status != SEC_E_OK && Status != SEC_I_CONTINUE_NEEDED)
    {
        if (Context && !Server && Status != SEC_E_BUFFER_TOO_SMALL)
            Out->cbBuffer = 0;
        return Status;
    }
    if (!Reply->Id || (Context && Reply->Id != Context) ||
        Reply->OutputLength > sizeof(Reply->Output) ||
        Reply->OutputLength > (Out ? Out->cbBuffer : 0) ||
        Reply->MappedLength > sizeof(Reply->Mapped) ||
        (Status == SEC_E_OK) != (Reply->MappedLength != 0))
        Status = SEC_E_INTERNAL_ERROR;
    else if (Status == SEC_E_OK)
    {
        SecBuffer Data = {Reply->MappedLength, SECBUFFER_DATA, Reply->Mapped};
        Status = User->InitUserModeContext((LSA_SEC_HANDLE)Reply->Id, &Data);
    }

    if (Status == SEC_E_OK || Status == SEC_I_CONTINUE_NEEDED)
    {
        if (Reply->OutputLength)
            RtlCopyMemory(Out->pvBuffer, Reply->Output, Reply->OutputLength);
        if (Out)
            Out->cbBuffer = Reply->OutputLength;
        New->dwLower = Reply->Id;
        New->dwUpper = 0;
        *Attr = Reply->Attributes;
        if (Expiry)
            RtlCopyMemory(Expiry, &Reply->Expiry, sizeof(*Expiry));
    }
    else
    {
        /* On a failed continuation the caller still owns the original handle. */
        if (!Context && Reply->Id)
            HandleCall(SspDelete, Reply->Id, NULL);
        if (!Server)
            Out->cbBuffer = 0;
    }
    FreeReply(Reply);
    return Status;
}

SECURITY_STATUS SEC_ENTRY
ntlm_InitializeSecurityContextW(PCredHandle Cred, PCtxtHandle Old, SEC_WCHAR *Target,
                                ULONG Req, ULONG Reserved, ULONG Rep, PSecBufferDesc Input,
                                ULONG Reserved2, PCtxtHandle New, PSecBufferDesc Output,
                                PULONG Attr, PTimeStamp Expiry)
{
    return Dispatch(FALSE, Target, Cred, Old, Req, Rep, Input, New,
                    Output, Attr, Expiry);
}

SECURITY_STATUS SEC_ENTRY
ntlm_AcceptSecurityContext(PCredHandle Cred, PCtxtHandle Old, PSecBufferDesc Input,
                           ULONG Req, ULONG Rep, PCtxtHandle New, PSecBufferDesc Output,
                           PULONG Attr, PTimeStamp Expiry)
{
    return Dispatch(TRUE, NULL, Cred, Old, Req, Rep, Input, New, Output, Attr, Expiry);
}

SECURITY_STATUS SEC_ENTRY
ntlm_QueryContextAttributesW(PCtxtHandle Context, ULONG Attribute, PVOID Buffer)
{
    if (Attribute == SECPKG_ATTR_SIZES)
    {
        PSecPkgContext_Sizes Sizes = Buffer;
        SECURITY_STATUS Status;

        if (!Context || !Sizes)
            return SEC_E_INVALID_HANDLE;
        Status = HandleCall(SspSizes, Context->dwLower, NULL);
        if (Status == SEC_E_OK)
        {
            Sizes->cbMaxToken = InfoW.cbMaxToken;
            Sizes->cbMaxSignature = 16;
            Sizes->cbBlockSize = 0;
            Sizes->cbSecurityTrailer = 16;
        }
        return Status;
    }
    if ((Attribute == SECPKG_ATTR_NEGOTIATION_INFO || Attribute == SECPKG_ATTR_PACKAGE_INFO) && Buffer)
    {
        SecPkgContext_NegotiationInfoW *Info = Buffer;
        SecPkgContext_Sizes Sizes;
        SECURITY_STATUS Status = ntlm_QueryContextAttributesW(Context, SECPKG_ATTR_SIZES, &Sizes);

        if (Status != SEC_E_OK)
            return Status;
        if (Attribute == SECPKG_ATTR_PACKAGE_INFO)
            return QuerySecurityPackageInfoW(InfoW.Name, &((PSecPkgContext_PackageInfoW)Buffer)->PackageInfo);
        Info->NegotiationState = SECPKG_NEGOTIATION_COMPLETE;
        return QuerySecurityPackageInfoW(InfoW.Name, &Info->PackageInfo);
    }
    return User && Context ?
        User->SpQueryContextAttributes(Context->dwLower, Attribute, Buffer) : SEC_E_INVALID_HANDLE;
}

static PSTR
NtlmAsciiName(PWSTR Name)
{
    PSTR Result = (PSTR)Name;
    ULONG i = 0;

    do
    {
        Result[i] = (CHAR)Name[i];
    } while (Result[i++]);
    return Result;
}

SECURITY_STATUS SEC_ENTRY
ntlm_QueryContextAttributesA(PCtxtHandle Context, ULONG Attribute, PVOID Buffer)
{
    if (Attribute == SECPKG_ATTR_KEY_INFO && Buffer)
    {
        SecPkgContext_KeyInfoW Wide;
        PSecPkgContext_KeyInfoA Info = Buffer;
        SECURITY_STATUS Status = ntlm_QueryContextAttributesW(Context, Attribute, &Wide);
        if (Status != SEC_E_OK)
            return Status;

        /* Both names are ASCII. Reuse the two caller-owned allocations. */
        Info->sSignatureAlgorithmName = NtlmAsciiName(Wide.sSignatureAlgorithmName);
        Info->sEncryptAlgorithmName = NtlmAsciiName(Wide.sEncryptAlgorithmName);
        Info->KeySize = Wide.KeySize;
        Info->SignatureAlgorithm = Wide.SignatureAlgorithm;
        Info->EncryptAlgorithm = Wide.EncryptAlgorithm;
        return SEC_E_OK;
    }
    if ((Attribute == SECPKG_ATTR_NEGOTIATION_INFO || Attribute == SECPKG_ATTR_PACKAGE_INFO) && Buffer)
    {
        SecPkgContext_NegotiationInfoA *Info = Buffer;
        SecPkgContext_Sizes Sizes;
        SECURITY_STATUS Status = ntlm_QueryContextAttributesW(Context, SECPKG_ATTR_SIZES, &Sizes);

        if (Status != SEC_E_OK)
            return Status;
        if (Attribute == SECPKG_ATTR_PACKAGE_INFO)
            return QuerySecurityPackageInfoA(InfoA.Name, &((PSecPkgContext_PackageInfoA)Buffer)->PackageInfo);
        Info->NegotiationState = SECPKG_NEGOTIATION_COMPLETE;
        return QuerySecurityPackageInfoA(InfoA.Name, &Info->PackageInfo);
    }
    return ntlm_QueryContextAttributesW(Context, Attribute, Buffer);
}

SECURITY_STATUS SEC_ENTRY
ntlm_MakeSignature(PCtxtHandle Context, ULONG Qop, PSecBufferDesc Message, ULONG Seq)
{
    if (!User || !Context)
        return SEC_E_INVALID_HANDLE;
    return User->MakeSignature(Context->dwLower, Qop, Message, Seq);
}

SECURITY_STATUS SEC_ENTRY
ntlm_VerifySignature(PCtxtHandle Context, PSecBufferDesc Message, ULONG Seq, PULONG Qop)
{
    if (!User || !Context)
        return SEC_E_INVALID_HANDLE;
    return User->VerifySignature(Context->dwLower, Message, Seq, Qop);
}

SECURITY_STATUS SEC_ENTRY
ntlm_EncryptMessage(PCtxtHandle Context, ULONG Qop, PSecBufferDesc Message, ULONG Seq)
{
    if (!User || !Context)
        return SEC_E_INVALID_HANDLE;
    return User->SealMessage(Context->dwLower, Qop, Message, Seq);
}

SECURITY_STATUS SEC_ENTRY
ntlm_DecryptMessage(PCtxtHandle Context, PSecBufferDesc Message, ULONG Seq, PULONG Qop)
{
    if (!User || !Context)
        return SEC_E_INVALID_HANDLE;
    return User->UnsealMessage(Context->dwLower, Message, Seq, Qop);
}

static SECURITY_STATUS SEC_ENTRY
AcquireA(SEC_CHAR *Principal, SEC_CHAR *Package, ULONG Use, PLUID Logon, PVOID Auth,
         SEC_GET_KEY_FN KeyFn, PVOID Arg, PCredHandle Cred, PTimeStamp Expiry)
{
    if (Principal)
        return SEC_E_UNSUPPORTED_FUNCTION;
    return ntlm_AcquireCredentialsHandleW(NULL, NULL, Use, Logon, Auth, KeyFn, Arg, Cred, Expiry);
}

static SECURITY_STATUS SEC_ENTRY
InitializeA(PCredHandle Cred, PCtxtHandle Old, SEC_CHAR *Target, ULONG Req, ULONG Reserved,
            ULONG Rep, PSecBufferDesc Input, ULONG Reserved2, PCtxtHandle New,
            PSecBufferDesc Output, PULONG Attr, PTimeStamp Expiry)
{
    PWSTR Wide = SECUR32_AllocWideFromMultiByte(Target);
    SECURITY_STATUS Status;

    if (Target && !Wide)
        return SEC_E_INSUFFICIENT_MEMORY;
    Status = Dispatch(FALSE, Wide, Cred, Old, Req, Rep, Input, New, Output, Attr, Expiry);
    if (Wide)
        Release(Wide);
    return Status;
}

static const SecurityFunctionTableA TableA =
{
    .dwVersion = SECURITY_SUPPORT_PROVIDER_INTERFACE_VERSION_2,
    .QueryCredentialsAttributesA = QueryCredentialA,
    .AcquireCredentialsHandleA = AcquireA,
    .FreeCredentialsHandle = ntlm_FreeCredentialsHandle,
    .InitializeSecurityContextA = InitializeA,
    .AcceptSecurityContext = ntlm_AcceptSecurityContext,
    .DeleteSecurityContext = ntlm_DeleteSecurityContext,
    .QueryContextAttributesA = ntlm_QueryContextAttributesA,
    .ImpersonateSecurityContext = ntlm_ImpersonateSecurityContext,
    .RevertSecurityContext = ntlm_RevertSecurityContext,
    .QuerySecurityContextToken = ntlm_QuerySecurityContextToken,
    .MakeSignature = ntlm_MakeSignature,
    .VerifySignature = ntlm_VerifySignature,
    .EncryptMessage = ntlm_EncryptMessage,
    .DecryptMessage = ntlm_DecryptMessage
};

static const SecurityFunctionTableW TableW =
{
    .dwVersion = SECURITY_SUPPORT_PROVIDER_INTERFACE_VERSION_2,
    .QueryCredentialsAttributesW = QueryCredentialW,
    .AcquireCredentialsHandleW = ntlm_AcquireCredentialsHandleW,
    .FreeCredentialsHandle = ntlm_FreeCredentialsHandle,
    .InitializeSecurityContextW = ntlm_InitializeSecurityContextW,
    .AcceptSecurityContext = ntlm_AcceptSecurityContext,
    .DeleteSecurityContext = ntlm_DeleteSecurityContext,
    .QueryContextAttributesW = ntlm_QueryContextAttributesW,
    .ImpersonateSecurityContext = ntlm_ImpersonateSecurityContext,
    .RevertSecurityContext = ntlm_RevertSecurityContext,
    .QuerySecurityContextToken = ntlm_QuerySecurityContextToken,
    .MakeSignature = ntlm_MakeSignature,
    .VerifySignature = ntlm_VerifySignature,
    .EncryptMessage = ntlm_EncryptMessage,
    .DecryptMessage = ntlm_DecryptMessage
};

VOID
SECUR32_shutdownNTLM(VOID)
{
    if (User)
    {
        /* Provider dispatch has stopped. Release any abandoned thread records. */
        if (ImpersonationSlot != TLS_OUT_OF_INDEXES)
        {
            PNTLM_IMPERSONATION State = TlsGetValue(ImpersonationSlot);
            if (State)
                SetThreadToken(NULL, State->Previous);
            TlsFree(ImpersonationSlot);
            ImpersonationSlot = TLS_OUT_OF_INDEXES;
        }
        while (!IsListEmpty(&Impersonations))
        {
            PLIST_ENTRY Entry = RemoveHeadList(&Impersonations);
            ReleaseImpersonation(CONTAINING_RECORD(Entry, NTLM_IMPERSONATION, Entry));
        }
        RtlDeleteCriticalSection(&ImpersonationLock);
        /* DLL detach must not issue a synchronous LPC request under the loader lock. */
        if (SspPort)
            CloseHandle(SspPort);
    }
    SspPort = NULL;
    User = NULL;
}

VOID
SECUR32_initNTLMSP(VOID)
{
    static SECPKG_DLL_FUNCTIONS DllFunctions = { Allocate, Release };
    PSECPKG_FUNCTION_TABLE LsaTable;
    PSECPKG_USER_FUNCTION_TABLE UserTable;
    SpLsaModeInitializeFn InitLsa;
    SpUserModeInitializeFn InitUser;
    SecureProvider *Provider;
    HMODULE Library;
    WCHAR Path[MAX_PATH];
    ULONG Count, Version, Length;

    Length = GetSystemDirectoryW(Path, ARRAYSIZE(Path));
    if (!Length || Length > ARRAYSIZE(Path) - ARRAYSIZE(L"\\msv1_0.dll"))
        return;
    lstrcatW(Path, L"\\msv1_0.dll");
    Library = LoadLibraryW(Path);
    if (!Library)
        return;

    /* Only the package metadata is read from this table in the caller. */
    InitLsa = (SpLsaModeInitializeFn)GetProcAddress(Library, "SpLsaModeInitialize");
    InitUser = (SpUserModeInitializeFn)GetProcAddress(Library, "SpUserModeInitialize");
    if (!InitLsa || !InitUser ||
        InitLsa(SECPKG_INTERFACE_VERSION, &Version, &LsaTable, &Count) ||
        !Count || Version != SECPKG_INTERFACE_VERSION || !LsaTable ||
        InitUser(SECPKG_INTERFACE_VERSION, &Version, &UserTable, &Count) ||
        !Count || Version != SECPKG_INTERFACE_VERSION || !UserTable ||
        !LsaTable->GetInfo || !UserTable->InstanceInit ||
        !UserTable->InitUserModeContext || !UserTable->DeleteUserModeContext ||
        !UserTable->MakeSignature || !UserTable->VerifySignature || !UserTable->SealMessage ||
        !UserTable->UnsealMessage || !UserTable->SpQueryContextAttributes ||
        LsaTable->GetInfo(&InfoW))
        goto Failed;

    if (UserTable->InstanceInit(SECPKG_INTERFACE_VERSION, &DllFunctions, NULL))
        goto Failed;

    if (!NT_SUCCESS(RtlInitializeCriticalSection(&ImpersonationLock)))
        goto Failed;
    InitializeListHead(&Impersonations);
    Provider = SECUR32_addProvider(&TableA, &TableW, NULL);
    if (!Provider)
    {
        RtlDeleteCriticalSection(&ImpersonationLock);
        goto Failed;
    }
    ImpersonationSlot = TlsAlloc();
    Provider->lib = Library;
    User = UserTable;
    InfoA.fCapabilities = InfoW.fCapabilities;
    InfoA.wVersion = InfoW.wVersion;
    InfoA.wRPCID = InfoW.wRPCID;
    InfoA.cbMaxToken = InfoW.cbMaxToken;
    InfoA.Name = "NTLM";
    InfoA.Comment = "NTLM Security Package";
    SECUR32_addPackages(Provider, 1, &InfoA, &InfoW);
    return;

Failed:
    FreeLibrary(Library);
}
