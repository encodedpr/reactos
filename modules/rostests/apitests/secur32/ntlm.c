/*
 * PROJECT:     ReactOS Secur32 API Tests
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Exercise the NTLM package through the public SSPI tables
 * COPYRIGHT:   See project history for authorship
 */

#include <apitest.h>
#define SECURITY_WIN32
#include <security.h>
#include <rpc.h>

static VOID
TestExtended(HMODULE Module, PSecurityFunctionTableW Table, PSEC_WINNT_AUTH_IDENTITY_W Id)
{
    UCHAR User[] = "FixtureUser", Domain[] = "EXAMPLE", Password[] = "FixtureOnly";
    SEC_WINNT_AUTH_IDENTITY_EXA Ansi =
    {
        SEC_WINNT_AUTH_IDENTITY_VERSION, sizeof(Ansi),
        User, ARRAYSIZE(User) - 1, Domain, ARRAYSIZE(Domain) - 1,
        Password, ARRAYSIZE(Password) - 1, SEC_WINNT_AUTH_IDENTITY_ANSI, NULL, 0
    };
    SEC_WINNT_AUTH_IDENTITY_EXW Wide =
    {
        SEC_WINNT_AUTH_IDENTITY_VERSION, sizeof(Wide),
        Id->User, Id->UserLength, Id->Domain, Id->DomainLength,
        Id->Password, Id->PasswordLength, SEC_WINNT_AUTH_IDENTITY_UNICODE, NULL, 0
    };
    INIT_SECURITY_INTERFACE_A InitA;
    PSecurityFunctionTableA TableA;
    SECURITY_STATUS Status;
    CredHandle Cred;
    ULONG i;
    WCHAR *Lists[] = { L"!NTLM", L"nosuch" };

    InitA = (INIT_SECURITY_INTERFACE_A)GetProcAddress(Module, "InitSecurityInterfaceA");
    TableA = InitA ? InitA() : NULL;
    ok(TableA && TableA->AcquireCredentialsHandleA, "Missing ANSI credential entry\n");
    if (TableA && TableA->AcquireCredentialsHandleA)
    {
        Status = TableA->AcquireCredentialsHandleA(NULL, "NTLM", SECPKG_CRED_OUTBOUND,
                                                   NULL, &Ansi, NULL, NULL, &Cred, NULL);
        ok_hex(Status, SEC_E_OK);
        if (Status == SEC_E_OK)
            ok_hex(Table->FreeCredentialsHandle(&Cred), SEC_E_OK);
    }

    /* The version selects the extended layout even with a legacy length. */
    for (i = 0; i < 3; ++i)
    {
        Wide.Length = i == 0 ? sizeof(Wide) : (i == 1 ? sizeof(*Id) : 0);
        Status = Table->AcquireCredentialsHandleW(NULL, L"NTLM", SECPKG_CRED_OUTBOUND,
                                                  NULL, &Wide, NULL, NULL, &Cred, NULL);
        ok_hex(Status, SEC_E_OK);
        if (Status == SEC_E_OK)
            ok_hex(Table->FreeCredentialsHandle(&Cred), SEC_E_OK);
    }

    Wide.Length = sizeof(Wide);
    for (i = 0; i < ARRAYSIZE(Lists); ++i)
    {
        BYTE Token[4096] = {0};
        SecBuffer Part = {sizeof(Token), SECBUFFER_TOKEN, Token};
        SecBufferDesc Output = {SECBUFFER_VERSION, 1, &Part};
        CtxtHandle Context;
        ULONG Attr;
        TimeStamp Expiry;

        Wide.PackageList = Lists[i];
        Wide.PackageListLength = lstrlenW(Lists[i]);
        Status = Table->AcquireCredentialsHandleW(NULL, L"Negotiate", SECPKG_CRED_OUTBOUND,
                                                  NULL, &Wide, NULL, NULL, &Cred, NULL);
        ok_hex(Status, SEC_E_OK);
        if (Status != SEC_E_OK)
            continue;
        Status = Table->InitializeSecurityContextW(&Cred, NULL, NULL, 0, 0,
                                                    SECURITY_NATIVE_DREP, NULL, 0,
                                                    &Context, &Output, &Attr, &Expiry);
        ok_hex(Status, SEC_E_SECPKG_NOT_FOUND);
        ok(!Token[0], "Excluded provider emitted a token\n");
        if (Status >= 0)
            Table->DeleteSecurityContext(&Context);
        ok_hex(Table->FreeCredentialsHandle(&Cred), SEC_E_OK);
    }
}

static VOID
TestMessages(PSecurityFunctionTableW Table, PCtxtHandle Sender, PCtxtHandle Receiver,
             ULONG MaxToken)
{
    BYTE Signature[16];
    /* Leave a guard byte outside both data buffers to catch contiguous access. */
    enum { FirstSize = 8, SecondOffset = FirstSize + 1 };
    CHAR Text[] = "two data| buffers";
    CHAR Ciphertext[sizeof(Text)];
    SecBuffer Parts[] =
    {
        {sizeof(Signature), SECBUFFER_TOKEN, Signature},
        {FirstSize, SECBUFFER_DATA, Text},
        {sizeof(Text) - SecondOffset, SECBUFFER_DATA, Text + SecondOffset}
    };
    SecBufferDesc Message = {SECBUFFER_VERSION, ARRAYSIZE(Parts), Parts};
    SecPkgContext_Sizes Sizes;
    SECURITY_STATUS Status;
    ULONG Quality;

    memset(&Sizes, 0xcc, sizeof(Sizes));
    Status = Table->QueryContextAttributesW(Sender, SECPKG_ATTR_SIZES, &Sizes);
    ok_hex(Status, SEC_E_OK);
    if (Status == SEC_E_OK)
    {
        ok_int(Sizes.cbMaxToken, MaxToken);
        ok_int(Sizes.cbMaxSignature, sizeof(Signature));
        ok_int(Sizes.cbBlockSize, 0);
        ok_int(Sizes.cbSecurityTrailer, sizeof(Signature));
    }

    Status = Table->MakeSignature(Sender, 0, &Message, 0);
    ok_hex(Status, SEC_E_OK);
    if (Status != SEC_E_OK)
        return;
    ok_int(Parts[0].cbBuffer, sizeof(Signature));
    ok(!memcmp(Text, "two data| buffers", sizeof(Text)), "Signing changed the data\n");
    /* A failed check of the second buffer must not consume the receive sequence. */
    Text[SecondOffset] ^= 1;
    Quality = 0xdeadbeef;
    Status = Table->VerifySignature(Receiver, &Message, 0, &Quality);
    ok_hex(Status, SEC_E_MESSAGE_ALTERED);
    ok_hex(Quality, 0xdeadbeef);
    Text[SecondOffset] ^= 1;
    Quality = 0xdeadbeef;
    Status = Table->VerifySignature(Receiver, &Message, 0, &Quality);
    ok_hex(Status, SEC_E_OK);
    ok_hex(Quality, 0xdeadbeef);
    if (Status != SEC_E_OK)
        return;
    ok_int(Text[FirstSize], '|');

    /* Both operations advance the same directional sequence. */
    Parts[0].cbBuffer = sizeof(Signature);
    Status = Table->EncryptMessage(Sender, 0, &Message, 1);
    ok_hex(Status, SEC_E_OK);
    if (Status != SEC_E_OK)
        return;
    ok_int(Parts[0].cbBuffer, sizeof(Signature));
    ok_int(Text[FirstSize], '|');
    ok(memcmp(Text, "two data", FirstSize) != 0, "First data buffer still in cleartext\n");
    ok(memcmp(Text + SecondOffset, " buffers", sizeof(Text) - SecondOffset) != 0,
       "Second data buffer still in cleartext\n");
    /* Reject changed ciphertext without releasing plaintext or consuming the stream. */
    Text[SecondOffset] ^= 1;
    memcpy(Ciphertext, Text, sizeof(Text));
    Quality = 0xdeadbeef;
    Status = Table->DecryptMessage(Receiver, &Message, 1, &Quality);
    ok_hex(Status, SEC_E_MESSAGE_ALTERED);
    ok_hex(Quality, 0xdeadbeef);
    ok(!memcmp(Ciphertext, Text, sizeof(Text)), "Failed decryption changed the buffers\n");
    Text[SecondOffset] ^= 1;
    Quality = 0xdeadbeef;
    Status = Table->DecryptMessage(Receiver, &Message, 1, &Quality);
    ok_hex(Status, SEC_E_OK);
    ok_hex(Quality, 0xdeadbeef);
    if (Status == SEC_E_OK)
        ok(!memcmp(Text, "two data| buffers", sizeof(Text)), "Plaintext did not round trip\n");

    /* Only read-only ranges can be repeated. A rejected overlap must not
     * consume the sequence number for the following message. */
    Parts[2] = Parts[1];
    ok_hex(Table->EncryptMessage(Sender, 0, &Message, 2), SEC_E_INVALID_TOKEN);
    Parts[1].BufferType = Parts[2].BufferType = SECBUFFER_DATA | SECBUFFER_READONLY_WITH_CHECKSUM;
    Status = Table->EncryptMessage(Sender, 0, &Message, 2);
    ok_hex(Status, SEC_E_OK);
    if (Status == SEC_E_OK)
    {
        ok(!memcmp(Text, "two data| buffers", sizeof(Text)), "Changed read-only data\n");
        ok_hex(Table->DecryptMessage(Receiver, &Message, 2, &Quality), SEC_E_OK);
    }
}

typedef enum
{
    OpeningOnly,
    ExplicitPair,
    NamedTarget,
    LocalDefault,
    MissingAccount
} EXCHANGE_MODE;

static VOID
TestExchange(PSecurityFunctionTableW Table, PSEC_WINNT_AUTH_IDENTITY_W Identity,
             ULONG MaxToken, EXCHANGE_MODE Mode)
{
    const ULONG ClientFlags = ISC_REQ_CONNECTION | ISC_REQ_INTEGRITY | ISC_REQ_CONFIDENTIALITY;
    const ULONG ServerFlags = ASC_REQ_CONNECTION | ASC_REQ_INTEGRITY | ASC_REQ_CONFIDENTIALITY;
    CredHandle Outbound, Inbound;
    CtxtHandle Client, Server;
    SecBuffer ClientToken = {MaxToken, SECBUFFER_TOKEN, NULL};
    SecBuffer ServerToken = {MaxToken, SECBUFFER_TOKEN, NULL};
    SecBufferDesc ToServer = {SECBUFFER_VERSION, 1, &ClientToken};
    SecBufferDesc ToClient = {SECBUFFER_VERSION, 1, &ServerToken};
    ULONG Attributes;
    TimeStamp Expiry;
    SECURITY_STATUS Status;
    BYTE *Storage;

    Storage = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 2 * MaxToken);
    ok(Storage != NULL, "Could not allocate token buffers\n");
    if (!Storage)
        return;
    ClientToken.pvBuffer = Storage;
    ServerToken.pvBuffer = Storage + MaxToken;

    Status = Table->AcquireCredentialsHandleW(NULL, L"NTLM", SECPKG_CRED_OUTBOUND, NULL,
                                               Identity, NULL, NULL, &Outbound, &Expiry);
    ok_hex(Status, SEC_E_OK);
    if (Status != SEC_E_OK)
        goto Cleanup;
    if (Mode == ExplicitPair)
    {
        SecPkgCredentials_NamesW Names = {0};

        Status = Table->QueryCredentialsAttributesW(&Outbound, SECPKG_CRED_ATTR_NAMES, &Names);
        ok_hex(Status, SEC_E_OK);
        if (Status == SEC_E_OK)
        {
            ok(Names.sUserName && !lstrcmpW(Names.sUserName, L"EXAMPLE\\FixtureUser"),
               "Wrong explicit identity name\n");
            ok_hex(Table->FreeContextBuffer(Names.sUserName), SEC_E_OK);
        }
    }
    Status = Table->AcquireCredentialsHandleW(NULL, L"NTLM", SECPKG_CRED_INBOUND, NULL,
                                               Mode == MissingAccount ? NULL : Identity,
                                               NULL, NULL, &Inbound, &Expiry);
    ok_hex(Status, SEC_E_OK);
    if (Status != SEC_E_OK)
        goto FreeOutbound;
    Attributes = 0;
    Status = Table->InitializeSecurityContextW(&Outbound, NULL,
                                                Mode == NamedTarget ? L"service/localhost" : NULL,
                                                Mode == OpeningOnly ? 0 : ClientFlags, 0,
                                                SECURITY_NATIVE_DREP, NULL, 0, &Client,
                                                &ToServer, &Attributes, &Expiry);
    ok_hex(Status, SEC_I_CONTINUE_NEEDED);
    if (Status == SEC_E_OK)
        goto DeleteClient;
    if (Status != SEC_I_CONTINUE_NEEDED)
        goto FreeInbound;
    ok(ClientToken.cbBuffer > 0 && ClientToken.cbBuffer <= MaxToken, "Invalid first token\n");

    /* The installed Windows provider only exercises the opening call. */
    if (Mode == OpeningOnly || !ClientToken.cbBuffer || ClientToken.cbBuffer > MaxToken)
        goto DeleteClient;

    Attributes = 0;
    Status = Table->AcceptSecurityContext(&Inbound, NULL, &ToServer, ServerFlags,
                                          SECURITY_NATIVE_DREP, &Server, &ToClient,
                                          &Attributes, &Expiry);
    ok_hex(Status, SEC_I_CONTINUE_NEEDED);
    if (Status == SEC_E_OK)
        goto DeleteServer;
    if (Status != SEC_I_CONTINUE_NEEDED)
        goto DeleteClient;
    ok(ServerToken.cbBuffer > 0 && ServerToken.cbBuffer <= MaxToken, "Invalid second token\n");
    if (!ServerToken.cbBuffer || ServerToken.cbBuffer > MaxToken)
        goto DeleteServer;

    ClientToken.cbBuffer = MaxToken;
    Attributes = 0;
    Status = Table->InitializeSecurityContextW(&Outbound, &Client, NULL, ClientFlags, 0,
                                                SECURITY_NATIVE_DREP, &ToClient, 0, &Client,
                                                &ToServer, &Attributes, &Expiry);
    if (Mode == NamedTarget)
    {
        /* Omitting the original target must not discard a required binding. */
        ok_hex(Status, SEC_E_UNSUPPORTED_FUNCTION);
        goto DeleteServer;
    }
    ok_hex(Status, SEC_E_OK);
    if (Status != SEC_E_OK)
        goto DeleteServer;
    ok(Attributes & ISC_RET_INTEGRITY, "Client missing integrity\n");
    ok(Attributes & ISC_RET_CONFIDENTIALITY, "Client missing confidentiality\n");
    ok(Attributes & ISC_RET_SEQUENCE_DETECT, "Client missing sequence detection\n");
    ok(ClientToken.cbBuffer > 0 && ClientToken.cbBuffer <= MaxToken, "Invalid third token\n");
    if (!ClientToken.cbBuffer || ClientToken.cbBuffer > MaxToken)
        goto DeleteServer;

    if (Mode == ExplicitPair)
    {
        /* Reject a changed final message before establishing the server context. */
        ServerToken.cbBuffer = MaxToken;
        Storage[ClientToken.cbBuffer - 1] ^= 1;
        Attributes = 0;
        Status = Table->AcceptSecurityContext(&Inbound, &Server, &ToServer, ServerFlags,
                                              SECURITY_NATIVE_DREP, &Server, &ToClient,
                                              &Attributes, &Expiry);
        ok_hex(Status, SEC_E_LOGON_DENIED);
        Storage[ClientToken.cbBuffer - 1] ^= 1;
    }
    ServerToken.cbBuffer = MaxToken;
    Attributes = 0;
    Status = Table->AcceptSecurityContext(&Inbound, &Server, &ToServer, ServerFlags,
                                          SECURITY_NATIVE_DREP, &Server, &ToClient,
                                          &Attributes, &Expiry);
    if (Mode == MissingAccount)
    {
        ok_hex(Status, SEC_E_LOGON_DENIED);
        goto DeleteServer;
    }
    ok_hex(Status, SEC_E_OK);
    if (Status == SEC_E_OK)
    {
        SecPkgContext_NegotiationInfoW Info = {0};
        SecPkgContext_KeyInfoW Key = {0};
        SecPkgContext_SessionKey Session = {0};

        Status = Table->QueryContextAttributesW(&Server, SECPKG_ATTR_KEY_INFO, &Key);
        ok_hex(Status, SEC_E_OK);
        if (Status == SEC_E_OK)
        {
            ok(Key.KeySize == 128 && !lstrcmpW(Key.sSignatureAlgorithmName, L"HMAC-MD5") &&
               !lstrcmpW(Key.sEncryptAlgorithmName, L"RSADSI RC4"), "Wrong key info\n");
            ok_hex(Table->FreeContextBuffer(Key.sSignatureAlgorithmName), SEC_E_OK);
            ok_hex(Table->FreeContextBuffer(Key.sEncryptAlgorithmName), SEC_E_OK);
        }
        Status = Table->QueryContextAttributesW(&Server, SECPKG_ATTR_SESSION_KEY, &Session);
        ok_hex(Status, SEC_E_OK);
        if (Status == SEC_E_OK)
            ok(Session.SessionKey != NULL, "Missing session buffer\n");
        if (Status == SEC_E_OK && Session.SessionKey)
        {
            ok_int(Session.SessionKeyLength, 16);
            SecureZeroMemory(Session.SessionKey, Session.SessionKeyLength);
            ok_hex(Table->FreeContextBuffer(Session.SessionKey), SEC_E_OK);
        }

        Status = Table->QueryContextAttributesW(&Server, SECPKG_ATTR_NEGOTIATION_INFO, &Info);
        ok_hex(Status, SEC_E_OK);
        if (Status == SEC_E_OK)
        {
            ok(Info.PackageInfo && !lstrcmpW(Info.PackageInfo->Name, L"NTLM"),
               "Wrong negotiated provider\n");
            ok_hex(Table->FreeContextBuffer(Info.PackageInfo), SEC_E_OK);
        }
        ok(Attributes & ASC_RET_INTEGRITY, "Server missing integrity\n");
        ok(Attributes & ASC_RET_CONFIDENTIALITY, "Server missing confidentiality\n");
        ok(Attributes & ASC_RET_SEQUENCE_DETECT, "Server missing sequence detection\n");
        TestMessages(Table, &Client, &Server, MaxToken);
        TestMessages(Table, &Server, &Client, MaxToken);
    }

DeleteServer:
    ok_hex(Table->DeleteSecurityContext(&Server), SEC_E_OK);
    if (Mode == ExplicitPair)
    {
        Status = Table->AcceptSecurityContext(&Inbound, &Server, &ToServer, ServerFlags,
                                               SECURITY_NATIVE_DREP, &Server, &ToClient,
                                               &Attributes, &Expiry);
        ok_hex(Status, SEC_E_INVALID_HANDLE);
        ok_hex(Table->DeleteSecurityContext(&Server), SEC_E_INVALID_HANDLE);
    }
DeleteClient:
    ok_hex(Table->DeleteSecurityContext(&Client), SEC_E_OK);
    if (Mode == ExplicitPair)
    {
        Status = Table->InitializeSecurityContextW(&Outbound, &Client, NULL, ClientFlags, 0,
                                                   SECURITY_NATIVE_DREP, &ToClient, 0, &Client,
                                                   &ToServer, &Attributes, &Expiry);
        ok_hex(Status, SEC_E_INVALID_HANDLE);
    }
FreeInbound:
    ok_hex(Table->FreeCredentialsHandle(&Inbound), SEC_E_OK);
    if (Mode == ExplicitPair)
        ok_hex(Table->FreeCredentialsHandle(&Inbound), SEC_E_INVALID_HANDLE);
FreeOutbound:
    ok_hex(Table->FreeCredentialsHandle(&Outbound), SEC_E_OK);
Cleanup:
    SecureZeroMemory(Storage, 2 * MaxToken);
    HeapFree(GetProcessHeap(), 0, Storage);
}

/* A single complete frame fits in an empty pipe. One sender per direction. */
typedef struct
{
    ULONG Size;
    BYTE Data[4096];
} LOCAL_FRAME;

static BOOL
ReadFrame(HANDLE Pipe, LOCAL_FRAME *Frame)
{
    DWORD Start = GetTickCount(), Count;

    while (GetTickCount() - Start < 15000)
    {
        if (!PeekNamedPipe(Pipe, NULL, 0, NULL, &Count, NULL))
            return FALSE;
        if (Count >= sizeof(*Frame))
            return ReadFile(Pipe, Frame, sizeof(*Frame), &Count, NULL) &&
                   Count == sizeof(*Frame) && Frame->Size <= sizeof(Frame->Data);
        Sleep(10);
    }
    return FALSE;
}

static BOOL
IsLocalPeerToken(HANDLE Token, const LUID *LogonId)
{
    TOKEN_STATISTICS Peer;
    DWORD Size;

    return GetTokenInformation(Token, TokenStatistics, &Peer, sizeof(Peer), &Size) &&
           Peer.TokenType == TokenImpersonation &&
           Peer.ImpersonationLevel >= SecurityImpersonation &&
           !memcmp(&Peer.AuthenticationId, LogonId, sizeof(*LogonId));
}

static VOID
CheckImpersonation(PSecurityFunctionTableW Table, PCtxtHandle Server)
{
    TOKEN_STATISTICS Process;
    HANDLE Token = NULL;
    DWORD Size;
    SECURITY_STATUS Status;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &Token))
    {
        ok(0, "OpenProcessToken failed %lu\n", GetLastError());
        return;
    }
    if (!GetTokenInformation(Token, TokenStatistics, &Process, sizeof(Process), &Size))
    {
        ok(0, "Could not query process token\n");
        CloseHandle(Token);
        return;
    }
    CloseHandle(Token);
    Token = NULL;
    Status = Table->QuerySecurityContextToken(Server, &Token);
    ok_hex(Status, SEC_E_OK);
    if (Status == SEC_E_OK)
    {
        ok(IsLocalPeerToken(Token, &Process.AuthenticationId), "Wrong context token\n");
        ok(CloseHandle(Token), "Context token is not caller-owned\n");
    }

    /* The server starts without a thread token. Closing the query result must
     * leave the context usable and reverting must remove the thread token. */
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &Token))
    {
        CloseHandle(Token);
        ok(0, "Unexpected initial impersonation\n");
        return;
    }
    ok_int(GetLastError(), ERROR_NO_TOKEN);
    Status = Table->ImpersonateSecurityContext(Server);
    ok_hex(Status, SEC_E_OK);
    if (Status != SEC_E_OK)
        return;
    ok_hex(Table->ImpersonateSecurityContext(Server), SEC_E_OUT_OF_SEQUENCE);
    ok_hex(Table->DeleteSecurityContext(Server), SEC_E_OUT_OF_SEQUENCE);
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &Token))
    {
        ok(IsLocalPeerToken(Token, &Process.AuthenticationId), "Wrong thread identity\n");
        CloseHandle(Token);
    }
    else
        ok(0, "Missing thread token\n");
    Status = Table->RevertSecurityContext(Server);
    ok_hex(Status, SEC_E_OK);
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &Token))
    {
        CloseHandle(Token);
        ok(0, "Thread still impersonating\n");
        RevertToSelf();
    }
    else
        ok_int(GetLastError(), ERROR_NO_TOKEN);

    /* A server can already be servicing a caller. Revert must restore that
     * exact token, even when both tokens refer to the same logon. */
    if (ImpersonateSelf(SecurityImpersonation))
    {
        TOKEN_STATISTICS Saved, Restored;
        if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &Token))
        {
            BOOL HaveSaved = GetTokenInformation(Token, TokenStatistics, &Saved, sizeof(Saved), &Size);
            CloseHandle(Token);
            ok(HaveSaved, "Cannot query prior token\n");
            Status = Table->ImpersonateSecurityContext(Server);
            ok_hex(Status, SEC_E_OK);
            if (Status == SEC_E_OK)
                ok_hex(Table->RevertSecurityContext(Server), SEC_E_OK);
            if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &Token))
            {
                ok(HaveSaved && GetTokenInformation(Token, TokenStatistics, &Restored,
                   sizeof(Restored), &Size) && !memcmp(&Saved.TokenId, &Restored.TokenId, sizeof(LUID)),
                   "Reversion did not restore the original token\n");
                CloseHandle(Token);
            }
            else
                ok(0, "Reversion dropped the original token\n");
        }
        else
            ok(0, "Cannot open prior token\n");
        ok(RevertToSelf(), "Failed to end test impersonation\n");
    }
    else
        ok(0, "Cannot establish test thread identity\n");
}

static SECURITY_STATUS
RunLocalPeer(PSecurityFunctionTableW Table, BOOL Server, HANDLE Read, HANDLE Write)
{
    LOCAL_FRAME In = {0}, Out = {0};
    SecBuffer Input = {0, SECBUFFER_TOKEN, In.Data};
    SecBuffer Output = {0, SECBUFFER_TOKEN, Out.Data};
    SecBufferDesc Request = {SECBUFFER_VERSION, 1, &Input};
    SecBufferDesc Reply = {SECBUFFER_VERSION, 1, &Output};
    ULONG Attr, Leg;
    DWORD Count;
    CredHandle Cred;
    CtxtHandle Context;
    TimeStamp Expiry;
    SECURITY_STATUS Status;
    BOOL Created = FALSE;

    if (GetFileType(Read) != FILE_TYPE_PIPE || GetFileType(Write) != FILE_TYPE_PIPE)
        return SEC_E_INVALID_HANDLE;

    Status = Table->AcquireCredentialsHandleW(NULL, L"NTLM",
        Server ? SECPKG_CRED_INBOUND : SECPKG_CRED_OUTBOUND,
        NULL, NULL, NULL, NULL, &Cred, &Expiry);
    if (Status != SEC_E_OK)
        return Status;
    for (Leg = 0; Leg < 2; ++Leg)
    {
        if (Server || Leg)
        {
            if (!ReadFrame(Read, &In) || !In.Size)
            {
                Status = SEC_E_INVALID_TOKEN;
                break;
            }
            Input.cbBuffer = In.Size;
        }
        Output.cbBuffer = sizeof(Out.Data);
        if (Server)
            Status = Table->AcceptSecurityContext(&Cred, Leg ? &Context : NULL, &Request,
                ASC_REQ_CONNECTION | ASC_REQ_INTEGRITY, SECURITY_NATIVE_DREP, &Context,
                &Reply, &Attr, &Expiry);
        else
            Status = Table->InitializeSecurityContextW(&Cred, Leg ? &Context : NULL, NULL,
                ISC_REQ_CONNECTION | ISC_REQ_INTEGRITY, 0, SECURITY_NATIVE_DREP,
                Leg ? &Request : NULL, 0, &Context, &Reply, &Attr, &Expiry);
        if (Status != (Leg ? SEC_E_OK : SEC_I_CONTINUE_NEEDED))
        {
            if (!Leg && Status == SEC_E_OK)
            {
                Created = TRUE;
                Status = SEC_E_OUT_OF_SEQUENCE;
            }
            break;
        }
        Created = TRUE;
        if (Server && Leg)
            CheckImpersonation(Table, &Context);
        Out.Size = Output.cbBuffer;
        if (Out.Size > sizeof(Out.Data) || !WriteFile(Write, &Out, sizeof(Out), &Count, NULL) ||
            Count != sizeof(Out))
        {
            Status = SEC_E_INTERNAL_ERROR;
            break;
        }
    }
    /* Hold the client context until the server finishes accepting it. */
    if (!Server && Status == SEC_E_OK && !ReadFrame(Read, &In))
        Status = SEC_E_INTERNAL_ERROR;
    if (Created)
    {
        SECURITY_STATUS Deleted = Table->DeleteSecurityContext(&Context);
        if (Server && Deleted == SEC_E_OK)
        {
            HANDLE Token = NULL;
            ok_hex(Table->QuerySecurityContextToken(&Context, &Token), SEC_E_INVALID_HANDLE);
            ok_hex(Table->ImpersonateSecurityContext(&Context), SEC_E_INVALID_HANDLE);
        }
        if (Status == SEC_E_OK)
            Status = Deleted;
    }
    Table->FreeCredentialsHandle(&Cred);
    SecureZeroMemory(&In, sizeof(In));
    SecureZeroMemory(&Out, sizeof(Out));
    return Status;
}

static VOID
TestLocalProcesses(PSecurityFunctionTableW Table)
{
    SECURITY_ATTRIBUTES Attributes = {sizeof(Attributes), NULL, TRUE};
    STARTUPINFOW Startup = {sizeof(Startup)};
    PROCESS_INFORMATION Process;
    WCHAR Path[MAX_PATH], Command[] = L"secur32_apitest.exe ntlm --local-client";
    HANDLE Read = NULL, Write = NULL;
    DWORD Length = GetModuleFileNameW(NULL, Path, ARRAYSIZE(Path)), Code;
    SECURITY_STATUS Status;

    Startup.dwFlags = STARTF_USESTDHANDLES;
    if (!Length || Length >= ARRAYSIZE(Path) ||
        !CreatePipe(&Read, &Startup.hStdError, &Attributes, sizeof(LOCAL_FRAME)) ||
        !CreatePipe(&Startup.hStdInput, &Write, &Attributes, sizeof(LOCAL_FRAME)) ||
        !SetHandleInformation(Read, HANDLE_FLAG_INHERIT, 0) ||
        !SetHandleInformation(Write, HANDLE_FLAG_INHERIT, 0) ||
        !CreateProcessW(Path, Command, NULL, NULL, TRUE, 0, NULL, NULL, &Startup, &Process))
    {
        ok(0, "Could not start local peer, error %lu\n", GetLastError());
        if (Startup.hStdError) CloseHandle(Startup.hStdError);
        if (Startup.hStdInput) CloseHandle(Startup.hStdInput);
        if (Read) CloseHandle(Read);
        if (Write) CloseHandle(Write);
        return;
    }
    CloseHandle(Startup.hStdError);
    CloseHandle(Startup.hStdInput);
    CloseHandle(Process.hThread);
    Status = RunLocalPeer(Table, TRUE, Read, Write);
    ok_hex(Status, SEC_E_OK);
    CloseHandle(Read);
    CloseHandle(Write);
    if (WaitForSingleObject(Process.hProcess, 20000) == WAIT_OBJECT_0)
    {
        if (GetExitCodeProcess(Process.hProcess, &Code))
            ok_hex(Code, SEC_E_OK);
        else
            ok(0, "Missing child status\n");
    }
    else
    {
        ok(0, "Local peer timed out\n");
        TerminateProcess(Process.hProcess, 1);
    }
    CloseHandle(Process.hProcess);
}

static VOID
CheckNegotiation(PSecurityFunctionTableA A, PSecurityFunctionTableW W,
                 PCtxtHandle Context, PCSTR Package, PCSTR Side)
{
    SecPkgContext_NegotiationInfoA Ansi = {NULL, 0xdeadbeef}, OtherA = {0};
    SecPkgContext_NegotiationInfoW Wide = {NULL, 0xdeadbeef}, OtherW = {0};
    SECURITY_STATUS Status;

    Status = A->QueryContextAttributesA(Context, SECPKG_ATTR_NEGOTIATION_INFO, &Ansi);
    trace("SSPI_STATE %s %s A status=%08lx state=%lu\n", Package, Side, Status, Ansi.NegotiationState);
    ok_hex(Status, SEC_E_OK);
    if (Status == SEC_E_OK)
    {
        ok_int(Ansi.NegotiationState, SECPKG_NEGOTIATION_COMPLETE);
        /* Two outstanding results must be independently releasable. */
        Status = A->QueryContextAttributesA(Context, SECPKG_ATTR_NEGOTIATION_INFO, &OtherA);
        ok_hex(Status, SEC_E_OK);
        ok(Ansi.PackageInfo && OtherA.PackageInfo && Ansi.PackageInfo != OtherA.PackageInfo,
           "Expected distinct ANSI package information\n");
        if (Ansi.PackageInfo != OtherA.PackageInfo)
        {
            if (Ansi.PackageInfo)
                ok_hex(W->FreeContextBuffer(Ansi.PackageInfo), SEC_E_OK);
            if (OtherA.PackageInfo)
                ok_hex(W->FreeContextBuffer(OtherA.PackageInfo), SEC_E_OK);
        }
    }

    Status = W->QueryContextAttributesW(Context, SECPKG_ATTR_NEGOTIATION_INFO, &Wide);
    trace("SSPI_STATE %s %s W status=%08lx state=%lu\n", Package, Side, Status, Wide.NegotiationState);
    ok_hex(Status, SEC_E_OK);
    if (Status == SEC_E_OK)
    {
        ok_int(Wide.NegotiationState, SECPKG_NEGOTIATION_COMPLETE);
        Status = W->QueryContextAttributesW(Context, SECPKG_ATTR_NEGOTIATION_INFO, &OtherW);
        ok_hex(Status, SEC_E_OK);
        ok(Wide.PackageInfo && OtherW.PackageInfo && Wide.PackageInfo != OtherW.PackageInfo,
           "Expected distinct Unicode package information\n");
        if (Wide.PackageInfo != OtherW.PackageInfo)
        {
            if (Wide.PackageInfo)
                ok_hex(W->FreeContextBuffer(Wide.PackageInfo), SEC_E_OK);
            if (OtherW.PackageInfo)
                ok_hex(W->FreeContextBuffer(OtherW.PackageInfo), SEC_E_OK);
        }
    }
}

static VOID
TestContinuation(PSecurityFunctionTableA A, PSecurityFunctionTableW W,
                 PSEC_WINNT_AUTH_IDENTITY_W Identity, BOOL Negotiate)
{
    UCHAR User[] = "FixtureUser", Domain[] = "EXAMPLE", Password[] = "FixtureOnly";
    SEC_WINNT_AUTH_IDENTITY_A Ansi =
    {
        User, ARRAYSIZE(User) - 1, Domain, ARRAYSIZE(Domain) - 1,
        Password, ARRAYSIZE(Password) - 1, SEC_WINNT_AUTH_IDENTITY_ANSI
    };
    SEC_WCHAR *Package = Negotiate ? L"Negotiate" : L"NTLM";
    SEC_CHAR *Name = Negotiate ? "Negotiate" : "NTLM";
    PSEC_WINNT_AUTH_IDENTITY_W Copy;
    CredHandle Outbound, Inbound;
    CtxtHandle Client, Server, Next;
    BYTE Data[2][4096];
    SecBuffer Request = {sizeof(Data[0]), SECBUFFER_TOKEN, Data[0]};
    SecBuffer Reply = {sizeof(Data[1]), SECBUFFER_TOKEN, Data[1]};
    SecBufferDesc ToServer = {SECBUFFER_VERSION, 1, &Request};
    SecBufferDesc ToClient = {SECBUFFER_VERSION, 1, &Reply};
    TimeStamp Expiry;
    SECURITY_STATUS Status;
    ULONG Attributes;
    BOOL Owned, Same;

    /* The encoding flag belongs to the identity, independently of the API suffix. */
    Status = A->AcquireCredentialsHandleA(NULL, Name, SECPKG_CRED_OUTBOUND, NULL,
                                          &Ansi, NULL, NULL, &Outbound, &Expiry);
    ok_hex(Status, SEC_E_OK);
    if (Status == SEC_E_OK)
        ok_hex(W->FreeCredentialsHandle(&Outbound), SEC_E_OK);
    Status = W->AcquireCredentialsHandleW(NULL, Package, SECPKG_CRED_OUTBOUND, NULL,
                                          &Ansi, NULL, NULL, &Outbound, &Expiry);
    ok_hex(Status, SEC_E_OK);
    if (Status == SEC_E_OK)
        ok_hex(W->FreeCredentialsHandle(&Outbound), SEC_E_OK);
    Status = W->AcquireCredentialsHandleW(NULL, Package, SECPKG_CRED_OUTBOUND, NULL,
                                          Identity, NULL, NULL, &Outbound, &Expiry);
    ok_hex(Status, SEC_E_OK);
    if (Status == SEC_E_OK)
        ok_hex(W->FreeCredentialsHandle(&Outbound), SEC_E_OK);
    Copy = HeapAlloc(GetProcessHeap(), 0, sizeof(*Copy));
    ok(Copy != NULL, "Identity allocation failed\n");
    if (!Copy)
        return;
    *Copy = *Identity;
    Status = A->AcquireCredentialsHandleA(NULL, Name, SECPKG_CRED_OUTBOUND, NULL,
                                           Copy, NULL, NULL, &Outbound, &Expiry);
    Owned = HeapValidate(GetProcessHeap(), 0, Copy);
    ok(Owned, "Provider released the caller's identity\n");
    if (Owned)
        HeapFree(GetProcessHeap(), 0, Copy);
    ok_hex(Status, SEC_E_OK);
    if (Status != SEC_E_OK)
        return;

    Status = W->InitializeSecurityContextW(&Outbound, NULL, NULL, ISC_REQ_CONNECTION,
                                           0, SECURITY_NATIVE_DREP, NULL, 0, &Client,
                                           &ToServer, &Attributes, &Expiry);
    ok_hex(Status, SEC_I_CONTINUE_NEEDED);
    if (Status == SEC_E_OK)
        goto DeleteClient;
    if (Status != SEC_I_CONTINUE_NEEDED)
        goto FreeOutbound;
    /* Package selection can finish before the context exchange does. */
    CheckNegotiation(A, W, &Client, Name, "client");
    if (Negotiate)
        goto DeleteClient;

    Status = W->AcquireCredentialsHandleW(NULL, L"NTLM", SECPKG_CRED_INBOUND, NULL,
                                          is_reactos() ? Identity : NULL, NULL, NULL,
                                          &Inbound, &Expiry);
    ok_hex(Status, SEC_E_OK);
    if (Status != SEC_E_OK)
        goto DeleteClient;
    Status = W->AcceptSecurityContext(&Inbound, NULL, &ToServer, ASC_REQ_CONNECTION,
                                      SECURITY_NATIVE_DREP, &Server, &ToClient,
                                      &Attributes, &Expiry);
    ok_hex(Status, SEC_I_CONTINUE_NEEDED);
    if (Status == SEC_E_OK)
        goto DeleteServer;
    if (Status != SEC_I_CONTINUE_NEEDED)
        goto FreeInbound;
    CheckNegotiation(A, W, &Server, Name, "server");

    Request.cbBuffer = sizeof(Data[0]);
    Status = W->InitializeSecurityContextW(&Outbound, &Client, NULL, ISC_REQ_CONNECTION,
                                           0, SECURITY_NATIVE_DREP, &ToClient, 0, &Next,
                                           &ToServer, &Attributes, &Expiry);
    ok_hex(Status, SEC_E_OK);
    if (Status != SEC_E_OK)
        goto DeleteServer;
    Same = Next.dwLower == Client.dwLower && Next.dwUpper == Client.dwUpper;
    trace("SSPI_HANDLE client same=%d\n", Same);
    ok(Same, "Client context changed with separate output storage\n");
    Client = Next;

    /* Only the ReactOS pair shares a synthetic account. */
    if (is_reactos())
    {
        Reply.cbBuffer = sizeof(Data[1]);
        Status = W->AcceptSecurityContext(&Inbound, &Server, &ToServer, ASC_REQ_CONNECTION,
                                          SECURITY_NATIVE_DREP, &Next, &ToClient,
                                          &Attributes, &Expiry);
        ok_hex(Status, SEC_E_OK);
        if (Status == SEC_E_OK)
        {
            Same = Next.dwLower == Server.dwLower && Next.dwUpper == Server.dwUpper;
            trace("SSPI_HANDLE server same=%d\n", Same);
            ok(Same, "Server context changed with separate output storage\n");
            Server = Next;
        }
    }
DeleteServer:
    ok_hex(W->DeleteSecurityContext(&Server), SEC_E_OK);
FreeInbound:
    ok_hex(W->FreeCredentialsHandle(&Inbound), SEC_E_OK);
DeleteClient:
    ok_hex(W->DeleteSecurityContext(&Client), SEC_E_OK);
FreeOutbound:
    ok_hex(W->FreeCredentialsHandle(&Outbound), SEC_E_OK);
    SecureZeroMemory(Data, sizeof(Data));
}


START_TEST(ntlm)
{
    /* These synthetic values are used only inside this process. */
    WCHAR User[] = L"FixtureUser", Domain[] = L"EXAMPLE", Password[] = L"FixtureOnly123!";
    SEC_WINNT_AUTH_IDENTITY_W Identity =
    {
        User, ARRAYSIZE(User) - 1, Domain, ARRAYSIZE(Domain) - 1,
        Password, ARRAYSIZE(Password) - 1, SEC_WINNT_AUTH_IDENTITY_UNICODE
    };
    INIT_SECURITY_INTERFACE_A InitAnsi;
    PSecurityFunctionTableA Ansi;
    INIT_SECURITY_INTERFACE_W Init;
    PSecurityFunctionTableW Table;
    PSecPkgInfoW Info = NULL;
    HMODULE Module;
    SECURITY_STATUS Status;
    char **Argv;
    BOOL Child = winetest_get_mainargs(&Argv) == 3 && !strcmp(Argv[2], "--local-client");

    Module = LoadLibraryW(L"secur32.dll");
    ok(Module != NULL, "Could not load secur32.dll, error %lu\n", GetLastError());
    if (!Module)
        return;
    Init = (INIT_SECURITY_INTERFACE_W)GetProcAddress(Module, "InitSecurityInterfaceW");
    Table = Init ? Init() : NULL;
    ok(Table != NULL, "Missing Unicode SSPI table\n");
    if (!Table)
        goto Done;
    if (!Table->QuerySecurityPackageInfoW || !Table->FreeContextBuffer ||
        !Table->QueryCredentialsAttributesW || !Table->QueryContextAttributesW ||
        !Table->AcquireCredentialsHandleW || !Table->FreeCredentialsHandle ||
        !Table->InitializeSecurityContextW || !Table->AcceptSecurityContext ||
        !Table->DeleteSecurityContext || !Table->MakeSignature || !Table->VerifySignature ||
        !Table->EncryptMessage || !Table->DecryptMessage)
    {
        ok(0, "Incomplete Unicode SSPI table\n");
        goto Done;
    }
    Status = Table->QuerySecurityPackageInfoW(L"NTLM", &Info);
    ok_hex(Status, SEC_E_OK);
    if (Status != SEC_E_OK)
        goto Done;
    ok(Info != NULL, "Missing package metadata\n");
    if (!Info)
        goto Done;
    ok(Info->Name && !lstrcmpiW(Info->Name, L"NTLM"), "Unexpected package name\n");
    ok_int(Info->wRPCID, RPC_C_AUTHN_WINNT);
    ok(Info->cbMaxToken && Info->cbMaxToken <= 65536, "Bad token limit %lu\n", Info->cbMaxToken);
    if (Info->cbMaxToken && Info->cbMaxToken <= 65536)
    {
        if (!Child)
        {
            InitAnsi = (INIT_SECURITY_INTERFACE_A)GetProcAddress(Module, "InitSecurityInterfaceA");
        Ansi = InitAnsi ? InitAnsi() : NULL;
        ok(Ansi && Ansi->AcquireCredentialsHandleA && Ansi->QueryContextAttributesA,
           "Missing ANSI SSPI functions\n");
        if (Ansi && Ansi->AcquireCredentialsHandleA && Ansi->QueryContextAttributesA)
        {
            TestContinuation(Ansi, Table, &Identity, FALSE);
            TestContinuation(Ansi, Table, &Identity, TRUE);
        }
        trace("Default NTLM opening call\n");
            TestExchange(Table, NULL, Info->cbMaxToken, OpeningOnly);
        }
        if (is_reactos())
        {
            WCHAR Computer[MAX_COMPUTERNAME_LENGTH + 1];
            WCHAR Missing[] = L"RosAbsentFixture07";
            DWORD Size = ARRAYSIZE(Computer);

            if (is_reactos() && GetComputerNameW(Computer, &Size))
            {
                SEC_WINNT_AUTH_IDENTITY_W Original = Identity;
                if (Child)
                    ExitProcess(RunLocalPeer(Table, FALSE, GetStdHandle(STD_INPUT_HANDLE),
                                             GetStdHandle(STD_ERROR_HANDLE)));
                if (Table->QuerySecurityContextToken && Table->ImpersonateSecurityContext &&
                    Table->RevertSecurityContext)
                    TestLocalProcesses(Table);
                else
                    ok(0, "Missing SSPI impersonation functions\n");
                Identity.User = Missing;
                Identity.UserLength = ARRAYSIZE(Missing) - 1;
                Identity.Domain = Computer;
                Identity.DomainLength = Size;
                trace("Local NTLM absent account\n");
                TestExchange(Table, &Identity, Info->cbMaxToken, MissingAccount);
                Identity = Original;
            }
            trace("Paired synthetic NTLM exchange\n");
            TestExchange(Table, &Identity, Info->cbMaxToken, ExplicitPair);
            TestExtended(Module, Table, &Identity);
            TestExchange(Table, &Identity, Info->cbMaxToken, NamedTarget);
            trace("Local NTLM default pair\n");
            TestExchange(Table, NULL, Info->cbMaxToken, LocalDefault);
        }
        else
            skip("Synthetic pairing requires the ReactOS provider\n");
    }
    ok_hex(Table->FreeContextBuffer(Info), SEC_E_OK);
Done:
    FreeLibrary(Module);
}
