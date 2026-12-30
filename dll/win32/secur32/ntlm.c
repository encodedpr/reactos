/*
 * PROJECT:     ReactOS Security Support Provider Interface
 * LICENSE:     LGPL-2.1-or-later
 * PURPOSE:     Dispatch NTLM through the MSV1_0 package tables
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

static PSECPKG_FUNCTION_TABLE Lsa;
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

/* This provider is local to the caller. Capture the effective logon identity
 * only for handle ownership. It supplies no authority to authenticate a peer. */
static NTSTATUS NTAPI
GetClient(PSECPKG_CLIENT_INFO Client)
{
    TOKEN_STATISTICS Stats;
    HANDLE Token;
    DWORD Size;
    BOOL Success;

    RtlZeroMemory(Client, sizeof(*Client));
    if (!OpenCaller(&Token))
        return SEC_E_NO_CREDENTIALS;
    Success = GetTokenInformation(Token, TokenStatistics, &Stats, sizeof(Stats), &Size);
    CloseHandle(Token);
    if (!Success)
        return SEC_E_NO_CREDENTIALS;

    Client->LogonId = Stats.AuthenticationId;
    Client->ProcessID = GetCurrentProcessId();
    Client->ThreadID = GetCurrentThreadId();
    return SEC_E_OK;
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
    SEC_WINNT_AUTH_IDENTITY_A *Ansi;
    SEC_WINNT_AUTH_IDENTITY_W Wide = {0};
    TimeStamp Temp;
    LSA_SEC_HANDLE Id;
    SECURITY_STATUS Status;

    if (!Lsa)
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
    Status = Lsa->SpAcquireCredentialsHandle(NULL, Use, Logon, Data, NULL, NULL,
                                              &Id, Expiry ? Expiry : &Temp);
    if (Status == SEC_E_OK)
    {
        Handle->dwLower = Id;
        Handle->dwUpper = (ULONG_PTR)CredentialName(Data);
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

    if (!Lsa || !Handle)
        return SEC_E_INVALID_HANDLE;
    Status = Lsa->FreeCredentialsHandle(Handle->dwLower);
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
    if (!Token)
        return SEC_E_INVALID_HANDLE;
    *Token = NULL;
    if (!User || !Context || !Context->dwLower)
        return SEC_E_INVALID_HANDLE;
    /* The user package validates the owner and returns a caller-owned handle. */
    return User->GetContextToken(Context->dwLower, Token);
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

    if (!Lsa || !User || !Handle)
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
    /* An opening context may be deleted before it is mapped. */
    Status = User->DeleteUserModeContext(Handle->dwLower);
    if (Status == SEC_E_OK || Status == SEC_E_INVALID_HANDLE)
        Status = Lsa->DeleteContext(Handle->dwLower);
    RtlLeaveCriticalSection(&ImpersonationLock);
    return Status;
}

static SECURITY_STATUS
Dispatch(BOOLEAN Server, BOOLEAN Named, PCredHandle Cred, PCtxtHandle Old, ULONG Req, ULONG Rep,
         PSecBufferDesc Input, PCtxtHandle New, PSecBufferDesc Output,
         PULONG Attr, PTimeStamp Expiry)
{
    LSA_SEC_HANDLE Credential = Cred ? Cred->dwLower : 0;
    LSA_SEC_HANDLE Context = Old ? Old->dwLower : 0, Id;
    SecBuffer Data = {0};
    TimeStamp Temp;
    BOOLEAN Mapped = FALSE;
    SECURITY_STATUS Status;

    if (!Lsa || !User || !New || !Attr)
        return SEC_E_INVALID_HANDLE;
    /* The opening token is target-independent. Keep a marker even if the caller
     * omits the target on continuation, until MSV1_0 implements target binding. */
    if (Old && (Old->dwUpper || Named))
        return SEC_E_UNSUPPORTED_FUNCTION;
    if (Server)
        Status = Lsa->AcceptLsaModeContext(Credential, Context, Input, Req, Rep,
                                           &Id, Output, Attr, Expiry ? Expiry : &Temp,
                                           &Mapped, &Data);
    else
        Status = Lsa->InitLsaModeContext(Credential, Context, NULL, Req, Rep, Input,
                                         &Id, Output, Attr, Expiry ? Expiry : &Temp,
                                         &Mapped, &Data);
    if (Status == SEC_E_OK)
    {
        Status = Mapped ? User->InitUserModeContext(Id, &Data) : SEC_E_INTERNAL_ERROR;
        /* An existing handle remains owned by the caller on a failed continuation. */
        if (Status != SEC_E_OK && Id != Context)
            Lsa->DeleteContext(Id);
    }
    if (Data.pvBuffer)
    {
        /* AllocateLsaHeap uses the process heap. Only the user copy survives. */
        RtlSecureZeroMemory(Data.pvBuffer, Data.cbBuffer);
        Release(Data.pvBuffer);
    }
    if (Status == SEC_E_OK || Status == SEC_I_CONTINUE_NEEDED)
    {
        New->dwLower = Id;
        New->dwUpper = Named;
    }
    return Status;
}

SECURITY_STATUS SEC_ENTRY
ntlm_InitializeSecurityContextW(PCredHandle Cred, PCtxtHandle Old, SEC_WCHAR *Target,
                                ULONG Req, ULONG Reserved, ULONG Rep, PSecBufferDesc Input,
                                ULONG Reserved2, PCtxtHandle New, PSecBufferDesc Output,
                                PULONG Attr, PTimeStamp Expiry)
{
    return Dispatch(FALSE, Target && *Target, Cred, Old, Req, Rep, Input, New,
                    Output, Attr, Expiry);
}

SECURITY_STATUS SEC_ENTRY
ntlm_AcceptSecurityContext(PCredHandle Cred, PCtxtHandle Old, PSecBufferDesc Input,
                           ULONG Req, ULONG Rep, PCtxtHandle New, PSecBufferDesc Output,
                           PULONG Attr, PTimeStamp Expiry)
{
    return Dispatch(TRUE, FALSE, Cred, Old, Req, Rep, Input, New, Output, Attr, Expiry);
}

SECURITY_STATUS SEC_ENTRY
ntlm_QueryContextAttributesW(PCtxtHandle Context, ULONG Attribute, PVOID Buffer)
{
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
    return Dispatch(FALSE, Target && *Target, Cred, Old, Req, Rep, Input, New,
                    Output, Attr, Expiry);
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
    if (Lsa)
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
        Lsa->Shutdown();
    }
    Lsa = NULL;
    User = NULL;
}

VOID
SECUR32_initNTLMSP(VOID)
{
    static LSA_SECPKG_FUNCTION_TABLE Functions =
    {
        .AllocateLsaHeap = Allocate,
        .FreeLsaHeap = Release,
        .GetClientInfo = GetClient
    };
    static SECPKG_DLL_FUNCTIONS DllFunctions = { Allocate, Release };
    SECPKG_PARAMETERS Params = {0};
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

    InitLsa = (SpLsaModeInitializeFn)GetProcAddress(Library, "SpLsaModeInitialize");
    InitUser = (SpUserModeInitializeFn)GetProcAddress(Library, "SpUserModeInitialize");
    if (!InitLsa || !InitUser ||
        InitLsa(SECPKG_INTERFACE_VERSION, &Version, &LsaTable, &Count) ||
        !Count || Version != SECPKG_INTERFACE_VERSION || !LsaTable ||
        InitUser(SECPKG_INTERFACE_VERSION, &Version, &UserTable, &Count) ||
        !Count || Version != SECPKG_INTERFACE_VERSION || !UserTable ||
        !LsaTable->Initialize || !LsaTable->Shutdown || !LsaTable->GetInfo ||
        !LsaTable->SpAcquireCredentialsHandle || !LsaTable->FreeCredentialsHandle ||
        !LsaTable->InitLsaModeContext || !LsaTable->AcceptLsaModeContext ||
        !LsaTable->DeleteContext || !UserTable->InstanceInit ||
        !UserTable->InitUserModeContext || !UserTable->DeleteUserModeContext ||
        !UserTable->GetContextToken ||
        !UserTable->MakeSignature || !UserTable->VerifySignature || !UserTable->SealMessage ||
        !UserTable->UnsealMessage || !UserTable->SpQueryContextAttributes ||
        LsaTable->GetInfo(&InfoW) || LsaTable->Initialize(0, &Params, &Functions))
        goto Failed;

    if (UserTable->InstanceInit(SECPKG_INTERFACE_VERSION, &DllFunctions, NULL))
        goto Shutdown;

    if (!NT_SUCCESS(RtlInitializeCriticalSection(&ImpersonationLock)))
        goto Shutdown;
    InitializeListHead(&Impersonations);
    Provider = SECUR32_addProvider(&TableA, &TableW, NULL);
    if (!Provider)
    {
        RtlDeleteCriticalSection(&ImpersonationLock);
        goto Shutdown;
    }
    ImpersonationSlot = TlsAlloc();
    Provider->lib = Library;
    Lsa = LsaTable;
    User = UserTable;
    InfoA.fCapabilities = InfoW.fCapabilities;
    InfoA.wVersion = InfoW.wVersion;
    InfoA.wRPCID = InfoW.wRPCID;
    InfoA.cbMaxToken = InfoW.cbMaxToken;
    InfoA.Name = "NTLM";
    InfoA.Comment = "NTLM Security Package";
    SECUR32_addPackages(Provider, 1, &InfoA, &InfoW);
    return;

Shutdown:
    LsaTable->Shutdown();
Failed:
    FreeLibrary(Library);
}
