/*
 * PROJECT:     ReactOS MSV1_0 API Tests
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Exercise package callbacks with an isolated, process-local LSA table
 * COPYRIGHT:   See project history for authorship
 */

#include <apitest.h>
#include <ntstatus.h>
#define WIN32_NO_STATUS
#define SECURITY_WIN32
#include <security.h>
#include <ntsecapi.h>
#include <ntsecpkg.h>

static LONG Allocations;
static BOOLEAN FailAllocation;
static ULONG Caller = 1;
static ULONG ProcessId = 100;

static NTSTATUS NTAPI
GetClientInfo(PSECPKG_CLIENT_INFO Info)
{
    if (!Caller)
        return STATUS_NO_SUCH_LOGON_SESSION;
    ZeroMemory(Info, sizeof(*Info));
    Info->LogonId.LowPart = Caller;
    Info->ProcessID = ProcessId;
    return STATUS_SUCCESS;
}

static PVOID NTAPI
Allocate(ULONG Size)
{
    PVOID Buffer;

    if (FailAllocation)
        return NULL;
    Buffer = HeapAlloc(GetProcessHeap(), 0, Size);
    if (Buffer)
        ++Allocations;
    return Buffer;
}

static VOID NTAPI
Release(PVOID Buffer)
{
    ok(HeapFree(GetProcessHeap(), 0, Buffer), "Unexpected allocation owner\n");
    --Allocations;
}

static VOID
TestUser(PSECPKG_USER_FUNCTION_TABLE User)
{
    static SECPKG_DLL_FUNCTIONS Functions;
    SecBuffer Data = {0};
    SecBufferDesc Message = {SECBUFFER_VERSION, 1, &Data};
    ULONG Size = 0, Quality = 0;
    PVOID Output = NULL;
    LSA_SEC_HANDLE Context = 0;
    HANDLE Token = NULL;

    Functions.AllocateHeap = Allocate;
    Functions.FreeHeap = Release;
    ok_ntstatus(User->InstanceInit(SECPKG_INTERFACE_VERSION, &Functions, NULL), STATUS_SUCCESS);

    /* A positive Win32 error would let an unverified message pass NT_SUCCESS. */
    ok_ntstatus(User->VerifySignature(0, &Message, 0, &Quality), SEC_E_INVALID_HANDLE);
    ok_ntstatus(User->FormatCredentials(&Data, &Data), SEC_E_UNSUPPORTED_FUNCTION);
    ok_ntstatus(User->MarshallSupplementalCreds(0, NULL, &Size, &Output),
                SEC_E_UNSUPPORTED_FUNCTION);
    ok_ntstatus(User->ExportContext(0, 0, &Data, &Token), SEC_E_UNSUPPORTED_FUNCTION);
    ok_ntstatus(User->ImportContext(&Data, NULL, &Context), SEC_E_UNSUPPORTED_FUNCTION);
}

static VOID
TestClient(PSECPKG_FUNCTION_TABLE Lsa, LSA_SEC_HANDLE Cred)
{
    BYTE Bytes[41];
    BYTE Original[sizeof(Bytes)];
    SecBuffer Buffers[] = {{0, SECBUFFER_EMPTY, NULL}, {31, SECBUFFER_TOKEN, Bytes}};
    SecBufferDesc Output = {SECBUFFER_VERSION, 2, Buffers};
    SecBuffer Empty = {0, SECBUFFER_TOKEN, NULL};
    SecBufferDesc Input = {SECBUFFER_VERSION, 1, &Empty};
    SecBuffer Data = {0};
    LSA_SEC_HANDLE Context = 0, Second = 0;
    TimeStamp Expiry;
    ULONG Attributes = 0xffffffff;
    BOOLEAN Mapped = TRUE;
    NTSTATUS Status;

    memset(Bytes, 0xcc, sizeof(Bytes));
    memcpy(Original, Bytes, sizeof(Bytes));
    Caller = 2;
    Status = Lsa->InitLsaModeContext(Cred, 0, NULL, 0, SECURITY_NATIVE_DREP, NULL,
                                     &Context, &Output, &Attributes, &Expiry, &Mapped, &Data);
    Caller = 1;
    ok_ntstatus(Status, SEC_E_INVALID_HANDLE);
    ok(Context == 0 && !memcmp(Bytes, Original, sizeof(Bytes)), "Accepted a foreign handle\n");
    Status = Lsa->InitLsaModeContext(Cred, 0, NULL, ISC_REQ_DATAGRAM,
                                     SECURITY_NATIVE_DREP, NULL, &Context, &Output,
                                     &Attributes, &Expiry, &Mapped, &Data);
    ok_ntstatus(Status, SEC_E_UNSUPPORTED_FUNCTION);
    ok(Context == 0 && !memcmp(Bytes, Original, sizeof(Bytes)), "Accepted datagram mode\n");
    Buffers[1].BufferType = SECBUFFER_TOKEN | SECBUFFER_READONLY;
    Status = Lsa->InitLsaModeContext(Cred, 0, NULL, 0, SECURITY_NATIVE_DREP, NULL,
                                     &Context, &Output, &Attributes, &Expiry, &Mapped, &Data);
    ok_ntstatus(Status, SEC_E_INVALID_TOKEN);
    ok(Context == 0 && !memcmp(Bytes, Original, sizeof(Bytes)), "Read-only output changed state\n");
    Buffers[1].BufferType = SECBUFFER_TOKEN;
    Status = Lsa->InitLsaModeContext(Cred, 0, NULL, 0, SECURITY_NATIVE_DREP, NULL,
                                     &Context, &Output, &Attributes, &Expiry, &Mapped, &Data);
    ok_ntstatus(Status, SEC_E_BUFFER_TOO_SMALL);
    ok(Context == 0 && !memcmp(Bytes, Original, sizeof(Bytes)), "Short output changed state\n");
    Buffers[1].cbBuffer = sizeof(Bytes);
    FailAllocation = TRUE;
    Status = Lsa->InitLsaModeContext(Cred, 0, NULL, 0, SECURITY_NATIVE_DREP, NULL,
                                     &Context, &Output, &Attributes, &Expiry, &Mapped, &Data);
    FailAllocation = FALSE;
    ok_ntstatus(Status, SEC_E_INSUFFICIENT_MEMORY);
    ok(Context == 0 && !memcmp(Bytes, Original, sizeof(Bytes)), "Failed allocation changed state\n");

    Status = Lsa->InitLsaModeContext(Cred, 0, NULL, 0, SECURITY_NATIVE_DREP, NULL,
                                     &Context, &Output, &Attributes, &Expiry, &Mapped, &Data);
    ok_ntstatus(Status, SEC_I_CONTINUE_NEEDED);
    if (Status != SEC_I_CONTINUE_NEEDED)
        return;
    ok(Context && Context != Cred, "Expected a distinct pending context\n");
    ok(!Mapped && !Attributes && !Data.cbBuffer && !Data.pvBuffer, "Premature mapping\n");
    /* [MS-NLMP] 2.2.1.1 and 3.1.5.1.1. Check the wire bytes independently of C layout. */
    ok(Buffers[1].cbBuffer == 40 && Bytes[40] == 0xcc, "Wrong token extent\n");
    ok(!memcmp(Bytes, "NTLMSSP\0\1\0\0\0", 12), "Invalid NEGOTIATE_MESSAGE\n");
    ok((Bytes[12] & 5) == 5 && (Bytes[13] & 0xB2) == 0x82 && (Bytes[14] & 8),
       "Expected Unicode, target, NTLM, always sign, extended session security and no names\n");
    ok(!Bytes[16] && !Bytes[17] && !Bytes[24] && !Bytes[25], "Unexpected identity\n");
    ok((Bytes[15] & 2) && Bytes[32] && Bytes[39] == 15, "Invalid version field\n");
    ok_ntstatus(Lsa->FreeCredentialsHandle(Context), SEC_E_INVALID_HANDLE);
    ok_ntstatus(Lsa->DeleteContext(Cred), SEC_E_INVALID_HANDLE);
    /* Same cases as Wine's public NTLM tests, exercised at the package boundary. */
    Status = Lsa->InitLsaModeContext(Cred, 0, NULL, ISC_REQ_CONNECTION, SECURITY_NETWORK_DREP,
                                    &Input, &Second, &Output, &Attributes, &Expiry, &Mapped, &Data);
    ok_ntstatus(Status, SEC_I_CONTINUE_NEEDED);
    if (Status == SEC_I_CONTINUE_NEEDED)
    {
        ok(Attributes == ISC_RET_CONNECTION, "Unexpected attributes %#lx\n", Attributes);
        ok(Second && Second != Context, "Aliased two live contexts\n");
        ok_ntstatus(Lsa->DeleteContext(Second), STATUS_SUCCESS);
    }
    Input.cBuffers = 0;
    Status = Lsa->InitLsaModeContext(Cred, 0, NULL, ISC_REQ_CONNECTION, SECURITY_NETWORK_DREP,
                                    &Input, &Second, &Output, &Attributes, &Expiry, &Mapped, &Data);
    ok_ntstatus(Status, SEC_I_CONTINUE_NEEDED);
    if (Status == SEC_I_CONTINUE_NEEDED)
        ok_ntstatus(Lsa->DeleteContext(Second), STATUS_SUCCESS);
    Status = Lsa->InitLsaModeContext(Cred, Context, NULL, 0, SECURITY_NATIVE_DREP, NULL,
                                     &Context, &Output, &Attributes, &Expiry, &Mapped, &Data);
    ok_ntstatus(Status, SEC_E_INVALID_TOKEN);
    ok_ntstatus(Lsa->DeleteContext(Context), STATUS_SUCCESS);
    ok_ntstatus(Lsa->DeleteContext(Context), SEC_E_INVALID_HANDLE);
}

static VOID
TestTokenSizes(PSECPKG_FUNCTION_TABLE Lsa, LSA_SEC_HANDLE Cred, ULONG Required)
{
    BYTE Bytes[128], Original[sizeof(Bytes)];
    SecBuffer Token = {0, SECBUFFER_TOKEN, Bytes}, Data = {0};
    SecBufferDesc Output = {SECBUFFER_VERSION, 1, &Token};
    LSA_SEC_HANDLE Context;
    TimeStamp Expiry;
    ULONG Capacity, Attributes;
    BOOLEAN Mapped;
    NTSTATUS Status;

    ok(Required >= 40 && Required < sizeof(Bytes), "Invalid token length %lu\n", Required);
    if (Required < 40 || Required >= sizeof(Bytes))
        return;

    memset(Original, 0xcc, sizeof(Original));
    for (Capacity = Required - 1; Capacity <= Required + 1; ++Capacity)
    {
        Context = 0;
        memcpy(Bytes, Original, sizeof(Bytes));
        Token.cbBuffer = Capacity;
        Status = Lsa->InitLsaModeContext(Cred, 0, NULL, 0, SECURITY_NATIVE_DREP, NULL,
                                        &Context, &Output, &Attributes, &Expiry, &Mapped, &Data);
        if (Capacity < Required)
        {
            ok_ntstatus(Status, SEC_E_BUFFER_TOO_SMALL);
            ok(!Context && !memcmp(Bytes, Original, sizeof(Bytes)),
               "Short buffer changed state at %lu bytes\n", Capacity);
        }
        else
        {
            ok_ntstatus(Status, SEC_I_CONTINUE_NEEDED);
            ok(Context && Token.cbBuffer == Required && Bytes[Required] == 0xcc,
               "Expected %lu bytes with capacity %lu, got %lu\n", Required, Capacity, Token.cbBuffer);
        }
        if (Context)
            ok_ntstatus(Lsa->DeleteContext(Context), STATUS_SUCCESS);
    }
}

static VOID
TestNames(PSECPKG_FUNCTION_TABLE Lsa, LSA_SEC_HANDLE Cred)
{
    BYTE Bytes[128];
    SecBuffer Token = {sizeof(Bytes), SECBUFFER_TOKEN, Bytes}, Data = {0};
    SecBufferDesc Output = {SECBUFFER_VERSION, 1, &Token};
    LSA_SEC_HANDLE Context = 0;
    TimeStamp Expiry;
    ULONG Attributes, Flags, Domain, Station;
    USHORT DomainLength, DomainMaximum, StationLength, StationMaximum;
    BOOLEAN Mapped;
    NTSTATUS Status;

    memset(Bytes, 0xcc, sizeof(Bytes));
    Status = Lsa->InitLsaModeContext(Cred, 0, NULL, 0, SECURITY_NATIVE_DREP, NULL,
                                     &Context, &Output, &Attributes, &Expiry, &Mapped, &Data);
    ok_ntstatus(Status, SEC_I_CONTINUE_NEEDED);
    if (Status != SEC_I_CONTINUE_NEEDED)
        return;
    memcpy(&Flags, Bytes + 12, sizeof(Flags));
    memcpy(&DomainLength, Bytes + 16, sizeof(DomainLength));
    memcpy(&DomainMaximum, Bytes + 18, sizeof(DomainMaximum));
    memcpy(&Domain, Bytes + 20, sizeof(Domain));
    memcpy(&StationLength, Bytes + 24, sizeof(StationLength));
    memcpy(&StationMaximum, Bytes + 26, sizeof(StationMaximum));
    memcpy(&Station, Bytes + 28, sizeof(Station));
    trace("Named token length %lu, flags %#lx, version %u.%u.%u.%u\n",
          Token.cbBuffer, Flags, Bytes[32], Bytes[33], Bytes[34] | (Bytes[35] << 8), Bytes[39]);
    ok(Flags == 0xa208b207, "Expected Server 2003 default flags, got %#lx\n", Flags);
    ok(Station == 40 && StationLength && StationLength == StationMaximum, "Invalid workstation\n");
    ok(Domain == 40u + StationLength && DomainLength == 12 && DomainMaximum == 12, "Invalid domain\n");
    ok(Domain < sizeof(Bytes) - 12 && Domain + 12 == Token.cbBuffer &&
       !memcmp(Bytes + Domain, "EXAMPLE-TEST", 12) && Bytes[Token.cbBuffer] == 0xcc,
       "Invalid domain payload or token length\n");
    ok_ntstatus(Lsa->DeleteContext(Context), STATUS_SUCCESS);
    /* The workstation name determines the size of the named token. */
    TestTokenSizes(Lsa, Cred, Token.cbBuffer);
}

static VOID
TestLogonId(PSECPKG_FUNCTION_TABLE Lsa)
{
    LUID Id = {Caller, 0};
    LSA_SEC_HANDLE Cred = 0;
    TimeStamp Expiry;
    NTSTATUS Status;

    Status = Lsa->SpAcquireCredentialsHandle(NULL, SECPKG_CRED_OUTBOUND, &Id, NULL,
                                             NULL, NULL, &Cred, &Expiry);
    ok_ntstatus(Status, STATUS_SUCCESS);
    ok(Cred != 0, "Missing credential for the caller's logon ID\n");
    if (Status == STATUS_SUCCESS)
        ok_ntstatus(Lsa->FreeCredentialsHandle(Cred), STATUS_SUCCESS);

    Cred = 0;
    Id.LowPart = Caller + 1;
    Status = Lsa->SpAcquireCredentialsHandle(NULL, SECPKG_CRED_OUTBOUND, &Id, NULL,
                                             NULL, NULL, &Cred, &Expiry);
    ok_ntstatus(Status, SEC_E_NO_CREDENTIALS);
    ok(!Cred, "Accepted a different logon ID\n");

    Id.LowPart = Caller;
    Id.HighPart = 1;
    Status = Lsa->SpAcquireCredentialsHandle(NULL, SECPKG_CRED_OUTBOUND, &Id, NULL,
                                             NULL, NULL, &Cred, &Expiry);
    ok_ntstatus(Status, SEC_E_NO_CREDENTIALS);
    ok(!Cred, "Ignored the high part of the logon ID\n");
}

static VOID
TestLsa(PSECPKG_FUNCTION_TABLE Lsa, PSECPKG_USER_FUNCTION_TABLE User)
{
    static LSA_SECPKG_FUNCTION_TABLE Functions;
    SECPKG_PARAMETERS Parameters = {0};
    SEC_WINNT_AUTH_IDENTITY_W Identity = {0};
    LSA_SEC_HANDLE Cred = 0, Other = 0;
    TimeStamp Expiry;
    NTSTATUS Status;

    /* This test can run independently of the initialize case. */
    if (!Lsa->Initialize || !Lsa->Shutdown || !Lsa->SpAcquireCredentialsHandle ||
        !Lsa->FreeCredentialsHandle || !Lsa->InitLsaModeContext || !Lsa->DeleteContext)
    {
        ok(0, "Missing LSA lifecycle callback\n");
        return;
    }
    if (!User->InstanceInit || !User->VerifySignature || !User->FormatCredentials ||
        !User->MarshallSupplementalCreds || !User->ExportContext || !User->ImportContext)
    {
        ok(0, "Missing user-mode lifecycle callback\n");
        return;
    }

    Functions.AllocateLsaHeap = Allocate;
    Functions.FreeLsaHeap = Release;
    Functions.GetClientInfo = GetClientInfo;
    Status = Lsa->Initialize(1, &Parameters, &Functions);
    ok_ntstatus(Status, STATUS_SUCCESS);
    /* The standalone SSP table is not a logon authority. */
    if (Lsa->AcceptCredentials)
    {
        SECPKG_PRIMARY_CRED Primary = {0};
        WCHAR Text[] = L"SspiTest";
        UNICODE_STRING Name = {sizeof(Text) - sizeof(WCHAR), sizeof(Text), Text};

        ok_ntstatus(Lsa->AcceptCredentials(Interactive, &Name, NULL, NULL),
                    STATUS_INVALID_PARAMETER);
        ok_ntstatus(Lsa->AcceptCredentials(Interactive, &Name, &Primary, NULL),
                    STATUS_INVALID_PARAMETER);
        Primary.LogonId.LowPart = 1;
        Primary.DownlevelName = Name;
        ok_ntstatus(Lsa->AcceptCredentials(Interactive, &Name, &Primary, NULL),
                    STATUS_NO_SUCH_LOGON_SESSION);
    }
    else
        ok(0, "No credential callback\n");
    TestUser(User);
    if (Status != STATUS_SUCCESS)
        return;

    ok_ntstatus(Lsa->Initialize(1, &Parameters, &Functions), STATUS_ALREADY_REGISTERED);
    Status = Lsa->SpAcquireCredentialsHandle(NULL, SECPKG_CRED_OUTBOUND, NULL, &Identity,
                                              NULL, NULL, &Cred, &Expiry);
    ok_ntstatus(Status, SEC_E_NO_CREDENTIALS);
    ok(!Cred, "Substituted the default identity\n");
    Caller = 0;
    Status = Lsa->SpAcquireCredentialsHandle(NULL, SECPKG_CRED_OUTBOUND, NULL, NULL,
                                              NULL, NULL, &Cred, &Expiry);
    Caller = 1;
    ok_ntstatus(Status, STATUS_NO_SUCH_LOGON_SESSION);
    ok(Cred == 0, "Issued a credential without a caller\n");
    Status = Lsa->SpAcquireCredentialsHandle(NULL, SECPKG_CRED_INBOUND, NULL, NULL,
                                              NULL, NULL, &Cred, &Expiry);
    ok_ntstatus(Status, STATUS_SUCCESS);
    if (Status == STATUS_SUCCESS)
        ok_ntstatus(Lsa->FreeCredentialsHandle(Cred), STATUS_SUCCESS);
    Cred = 0;
    FailAllocation = TRUE;
    Status = Lsa->SpAcquireCredentialsHandle(NULL, SECPKG_CRED_OUTBOUND, NULL, NULL,
                                              NULL, NULL, &Cred, &Expiry);
    FailAllocation = FALSE;
    ok_ntstatus(Status, SEC_E_INSUFFICIENT_MEMORY);
    ok(Cred == 0, "Published an incomplete credential\n");
    TestLogonId(Lsa);
    Status = Lsa->SpAcquireCredentialsHandle(NULL, SECPKG_CRED_OUTBOUND, NULL, NULL,
                                              NULL, NULL, &Cred, &Expiry);
    ok_ntstatus(Status, STATUS_SUCCESS);
    if (Status == STATUS_SUCCESS)
    {
        ok(Cred != 0 && Expiry.HighPart > 0, "Invalid credential or expiry\n");
        TestClient(Lsa, Cred);
        TestTokenSizes(Lsa, Cred, 40);
        Caller = 2;
        ok_ntstatus(Lsa->FreeCredentialsHandle(Cred), SEC_E_INVALID_HANDLE);
        Caller = 1;
        ++ProcessId;
        ok_ntstatus(Lsa->FreeCredentialsHandle(Cred), SEC_E_INVALID_HANDLE);
        --ProcessId;
        ok_ntstatus(Lsa->FreeCredentialsHandle(Cred), STATUS_SUCCESS);
        ok_ntstatus(Lsa->FreeCredentialsHandle(Cred), SEC_E_INVALID_HANDLE);
    }
    ok_long(Allocations, 0);

    /* Shutdown must also release outstanding allocations through the original table. */
    Status = Lsa->SpAcquireCredentialsHandle(NULL, SECPKG_CRED_OUTBOUND, NULL, NULL,
                                              NULL, NULL, &Other, &Expiry);
    ok_ntstatus(Status, STATUS_SUCCESS);
    ok(Other != 0 && Other != Cred, "Reused a stale handle\n");
    ok_ntstatus(Lsa->Shutdown(), STATUS_SUCCESS);
    ok_long(Allocations, 0);
    Parameters.DomainName.Buffer = L"example-test";
    Parameters.DomainName.MaximumLength = sizeof(L"example-test");
    Parameters.DomainName.Length = sizeof(L"example-test") - sizeof(WCHAR);
    ok_ntstatus(Lsa->Initialize(1, &Parameters, &Functions), STATUS_SUCCESS);
    Status = Lsa->SpAcquireCredentialsHandle(NULL, SECPKG_CRED_OUTBOUND, NULL, NULL,
                                              NULL, NULL, &Cred, &Expiry);
    ok_ntstatus(Status, STATUS_SUCCESS);
    ok(Cred != Other, "Reissued a pre-shutdown ID\n");
    ok_ntstatus(Lsa->FreeCredentialsHandle(Other), SEC_E_INVALID_HANDLE);
    if (Status == STATUS_SUCCESS)
        TestNames(Lsa, Cred);
    ok_ntstatus(Lsa->FreeCredentialsHandle(Cred), STATUS_SUCCESS);
    ok_ntstatus(Lsa->Shutdown(), STATUS_SUCCESS);
    ok_long(Allocations, 0);
}

START_TEST(lifecycle)
{
    HMODULE Module;
    SpLsaModeInitializeFn InitLsa;
    SpUserModeInitializeFn InitUser;
    PSECPKG_FUNCTION_TABLE Lsa = NULL;
    PSECPKG_USER_FUNCTION_TABLE User = NULL;
    ULONG Version, Count;

    /* The mock implements only the callbacks used by the ReactOS package. */
    if (!is_reactos())
    {
        skip("This mock LSA table is specific to ReactOS\n");
        return;
    }
    Module = LoadLibraryW(L"msv1_0.dll");
    ok(Module != NULL, "Could not load MSV1_0\n");
    if (!Module)
        return;
    InitLsa = (SpLsaModeInitializeFn)GetProcAddress(Module, "SpLsaModeInitialize");
    InitUser = (SpUserModeInitializeFn)GetProcAddress(Module, "SpUserModeInitialize");
    if (InitLsa && InitUser &&
        InitLsa(SECPKG_INTERFACE_VERSION, &Version, &Lsa, &Count) == STATUS_SUCCESS &&
        Count && Lsa &&
        InitUser(SECPKG_INTERFACE_VERSION, &Version, &User, &Count) == STATUS_SUCCESS &&
        Count && User)
    {
        TestLsa(Lsa, User);
    }
    else
        ok(0, "Missing package tables\n");
    FreeLibrary(Module);
}
