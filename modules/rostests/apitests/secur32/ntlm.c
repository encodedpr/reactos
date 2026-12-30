/*
 * PROJECT:     ReactOS Secur32 API Tests
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Exercise the NTLM package through the public Unicode SSPI table
 * COPYRIGHT:   See project history for authorship
 */

#include <apitest.h>
#define SECURITY_WIN32
#include <security.h>
#include <rpc.h>

static VOID
TestMessages(PSecurityFunctionTableW Table, PCtxtHandle Sender, PCtxtHandle Receiver)
{
    BYTE Signature[16];
    CHAR Text[] = "two data buffers";
    CHAR Ciphertext[sizeof(Text)];
    SecBuffer Parts[] =
    {
        {sizeof(Signature), SECBUFFER_TOKEN, Signature},
        {8, SECBUFFER_DATA, Text},
        {sizeof(Text) - 8, SECBUFFER_DATA, Text + 8}
    };
    SecBufferDesc Message = {SECBUFFER_VERSION, ARRAYSIZE(Parts), Parts};
    SECURITY_STATUS Status;
    ULONG Quality;

    Status = Table->MakeSignature(Sender, 0, &Message, 0);
    ok_hex(Status, SEC_E_OK);
    if (Status != SEC_E_OK)
        return;
    ok_int(Parts[0].cbBuffer, sizeof(Signature));
    ok(!memcmp(Text, "two data buffers", sizeof(Text)), "Signing changed the data\n");
    /* A failed check of the second buffer must not consume the receive sequence. */
    Text[8] ^= 1;
    Status = Table->VerifySignature(Receiver, &Message, 0, &Quality);
    ok_hex(Status, SEC_E_MESSAGE_ALTERED);
    Text[8] ^= 1;
    Status = Table->VerifySignature(Receiver, &Message, 0, &Quality);
    ok_hex(Status, SEC_E_OK);
    if (Status != SEC_E_OK)
        return;

    /* Both operations advance the same directional sequence. */
    Parts[0].cbBuffer = sizeof(Signature);
    Status = Table->EncryptMessage(Sender, 0, &Message, 1);
    ok_hex(Status, SEC_E_OK);
    if (Status != SEC_E_OK)
        return;
    ok_int(Parts[0].cbBuffer, sizeof(Signature));
    ok(memcmp(Text, "two data", 8) != 0, "First data buffer still in cleartext\n");
    ok(memcmp(Text + 8, " buffers", sizeof(Text) - 8) != 0,
       "Second data buffer still in cleartext\n");
    /* Reject changed ciphertext without releasing plaintext or consuming the stream. */
    Text[8] ^= 1;
    memcpy(Ciphertext, Text, sizeof(Text));
    Status = Table->DecryptMessage(Receiver, &Message, 1, &Quality);
    ok_hex(Status, SEC_E_MESSAGE_ALTERED);
    ok(!memcmp(Ciphertext, Text, sizeof(Text)), "Failed decryption changed the buffers\n");
    Text[8] ^= 1;
    Status = Table->DecryptMessage(Receiver, &Message, 1, &Quality);
    ok_hex(Status, SEC_E_OK);
    if (Status == SEC_E_OK)
        ok(!memcmp(Text, "two data buffers", sizeof(Text)), "Plaintext did not round trip\n");
}

static VOID
TestExchange(PSecurityFunctionTableW Table, PSEC_WINNT_AUTH_IDENTITY_W Identity,
             ULONG MaxToken)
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
    if (Identity)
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
                                               Identity, NULL, NULL, &Inbound, &Expiry);
    ok_hex(Status, SEC_E_OK);
    if (Status != SEC_E_OK)
        goto FreeOutbound;
    Status = Table->InitializeSecurityContextW(&Outbound, NULL, NULL,
                                                Identity ? ClientFlags : 0, 0,
                                                SECURITY_NATIVE_DREP, NULL, 0, &Client,
                                                &ToServer, &Attributes, &Expiry);
    ok_hex(Status, SEC_I_CONTINUE_NEEDED);
    if (Status != SEC_I_CONTINUE_NEEDED)
        goto FreeInbound;
    ok(ClientToken.cbBuffer > 0 && ClientToken.cbBuffer <= MaxToken, "Invalid first token\n");

    /* Never continue with the interactive user's default identity. */
    if (!Identity || !ClientToken.cbBuffer || ClientToken.cbBuffer > MaxToken)
        goto DeleteClient;

    Status = Table->AcceptSecurityContext(&Inbound, NULL, &ToServer, ServerFlags,
                                          SECURITY_NATIVE_DREP, &Server, &ToClient,
                                          &Attributes, &Expiry);
    ok_hex(Status, SEC_I_CONTINUE_NEEDED);
    if (Status != SEC_I_CONTINUE_NEEDED)
        goto DeleteClient;
    ok(ServerToken.cbBuffer > 0 && ServerToken.cbBuffer <= MaxToken, "Invalid second token\n");
    if (!ServerToken.cbBuffer || ServerToken.cbBuffer > MaxToken)
        goto DeleteServer;

    ClientToken.cbBuffer = MaxToken;
    Status = Table->InitializeSecurityContextW(&Outbound, &Client, NULL, ClientFlags, 0,
                                                SECURITY_NATIVE_DREP, &ToClient, 0, &Client,
                                                &ToServer, &Attributes, &Expiry);
    ok_hex(Status, SEC_E_OK);
    if (Status != SEC_E_OK)
        goto DeleteServer;
    ok(Attributes & ISC_RET_INTEGRITY, "Client missing integrity\n");
    ok(Attributes & ISC_RET_CONFIDENTIALITY, "Client missing confidentiality\n");
    ok(Attributes & ISC_RET_SEQUENCE_DETECT, "Client missing sequence detection\n");
    ok(ClientToken.cbBuffer > 0 && ClientToken.cbBuffer <= MaxToken, "Invalid third token\n");
    if (!ClientToken.cbBuffer || ClientToken.cbBuffer > MaxToken)
        goto DeleteServer;

    /* Reject a changed final message before establishing the server context. */
    ServerToken.cbBuffer = MaxToken;
    Storage[ClientToken.cbBuffer - 1] ^= 1;
    Status = Table->AcceptSecurityContext(&Inbound, &Server, &ToServer, ServerFlags,
                                          SECURITY_NATIVE_DREP, &Server, &ToClient,
                                          &Attributes, &Expiry);
    ok_hex(Status, SEC_E_LOGON_DENIED);
    Storage[ClientToken.cbBuffer - 1] ^= 1;
    ServerToken.cbBuffer = MaxToken;
    Status = Table->AcceptSecurityContext(&Inbound, &Server, &ToServer, ServerFlags,
                                          SECURITY_NATIVE_DREP, &Server, &ToClient,
                                          &Attributes, &Expiry);
    ok_hex(Status, SEC_E_OK);
    if (Status == SEC_E_OK)
    {
        SecPkgContext_NegotiationInfoW Info = {0};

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
        TestMessages(Table, &Client, &Server);
        TestMessages(Table, &Server, &Client);
    }

DeleteServer:
    ok_hex(Table->DeleteSecurityContext(&Server), SEC_E_OK);
    if (Identity)
    {
        Status = Table->AcceptSecurityContext(&Inbound, &Server, &ToServer, ServerFlags,
                                               SECURITY_NATIVE_DREP, &Server, &ToClient,
                                               &Attributes, &Expiry);
        ok_hex(Status, SEC_E_INVALID_HANDLE);
        ok_hex(Table->DeleteSecurityContext(&Server), SEC_E_INVALID_HANDLE);
    }
DeleteClient:
    ok_hex(Table->DeleteSecurityContext(&Client), SEC_E_OK);
    if (Identity)
    {
        Status = Table->InitializeSecurityContextW(&Outbound, &Client, NULL, ClientFlags, 0,
                                                   SECURITY_NATIVE_DREP, &ToClient, 0, &Client,
                                                   &ToServer, &Attributes, &Expiry);
        ok_hex(Status, SEC_E_INVALID_HANDLE);
    }
FreeInbound:
    ok_hex(Table->FreeCredentialsHandle(&Inbound), SEC_E_OK);
    if (Identity)
        ok_hex(Table->FreeCredentialsHandle(&Inbound), SEC_E_INVALID_HANDLE);
FreeOutbound:
    ok_hex(Table->FreeCredentialsHandle(&Outbound), SEC_E_OK);
Cleanup:
    SecureZeroMemory(Storage, 2 * MaxToken);
    HeapFree(GetProcessHeap(), 0, Storage);
}

START_TEST(ntlm)
{
    /* These synthetic values are used only by the paired ReactOS provider in this process. */
    WCHAR User[] = L"FixtureUser", Domain[] = L"EXAMPLE", Password[] = L"FixtureOnly123!";
    SEC_WINNT_AUTH_IDENTITY_W Identity =
    {
        User, ARRAYSIZE(User) - 1, Domain, ARRAYSIZE(Domain) - 1,
        Password, ARRAYSIZE(Password) - 1, SEC_WINNT_AUTH_IDENTITY_UNICODE
    };
    INIT_SECURITY_INTERFACE_W Init;
    PSecurityFunctionTableW Table;
    PSecPkgInfoW Info = NULL;
    HMODULE Module;
    SECURITY_STATUS Status;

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
        trace("Default NTLM opening call\n");
        TestExchange(Table, NULL, Info->cbMaxToken);
        if (is_reactos())
        {
            trace("Paired synthetic NTLM exchange\n");
            TestExchange(Table, &Identity, Info->cbMaxToken);
        }
        else
            skip("Synthetic pairing requires the ReactOS provider\n");
    }
    ok_hex(Table->FreeContextBuffer(Info), SEC_E_OK);
Done:
    FreeLibrary(Module);
}
