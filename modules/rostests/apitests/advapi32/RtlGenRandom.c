/*
 * PROJECT:     ReactOS Advapi32 API Tests
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Verify RtlGenRandom bounds and provider error propagation
 * COPYRIGHT:   See project history for authorship
 */

#include "precomp.h"
#include <ntsecapi.h>
#include <rpc.h>
#include <wincrypt.h>
#include <bcrypt.h>

static VOID
TestBCrypt(BOOL Available)
{
    HMODULE Module = LoadLibraryW(L"bcrypt.dll");
    NTSTATUS (WINAPI *Generate)(BCRYPT_ALG_HANDLE, PUCHAR, ULONG, ULONG);
    BYTE Buffer[32];
    NTSTATUS Status;

    if (!Module)
    {
        skip("BCrypt is unavailable\n");
        return;
    }
    Generate = (PVOID)GetProcAddress(Module, "BCryptGenRandom");
    ok(Generate != NULL, "Missing BCryptGenRandom\n");
    if (Generate)
    {
        Status = Generate(NULL, Buffer, sizeof(Buffer), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        ok((Status == STATUS_SUCCESS) == !!Available,
           "BCryptGenRandom returned %#lx\n", Status);
    }
    FreeLibrary(Module);
}

static VOID
TestUuid(BOOL Available)
{
    UUID First = {0}, Second = {0};
    RPC_STATUS CheckStatus;
    RPC_STATUS Status;

    /* RPC allocates zeroed context handles before assigning their UUIDs. */
    Status = UuidCreate(&First);
    ok(Status == RPC_S_OK || Status == RPC_S_UUID_LOCAL_ONLY, "UuidCreate failed\n");
    ok(!UuidIsNil(&First, &CheckStatus), "First UUID was nil\n");
    Status = UuidCreate(&Second);
    ok(Status == RPC_S_OK || Status == RPC_S_UUID_LOCAL_ONLY, "Second UUID failed\n");
    ok(!UuidIsNil(&Second, &CheckStatus), "Second UUID was nil\n");
    ok(memcmp(&First, &Second, sizeof(First)), "Duplicate RPC context IDs\n");
    ok_int(Second.Data4[0] & 0xc0, 0x80);
    if (is_reactos())
    {
        ok_int(Second.Data3 >> 12, Available ? 4 : 1);
        ok_int(Status, !Available && (Second.Data4[2] & 0x80) ? RPC_S_UUID_LOCAL_ONLY : RPC_S_OK);
    }
}

static VOID
TestKeyExchange(HCRYPTPROV Provider, BOOL Available)
{
    static const DWORD Flags[] = {0, CRYPT_OAEP};
    static const BYTE Plaintext[] = "RtlGenRandom";
    /* Synthetic public fixture lets the test reach encryption after key generation fails. */
    static const BYTE PublicKey[] =
    {
        0x06, 0x02, 0x00, 0x00, 0x00, 0xa4, 0x00, 0x00, 0x52, 0x53, 0x41, 0x31,
        0x00, 0x04, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0xc3, 0x6b, 0x28, 0xf2,
        0x18, 0x24, 0x00, 0x10, 0xcb, 0x89, 0xc3, 0x9f, 0x5c, 0x41, 0xf8, 0x5b,
        0x01, 0xda, 0xca, 0xfb, 0x63, 0xf0, 0xec, 0x3e, 0x63, 0x99, 0x0e, 0x5f,
        0xb3, 0x04, 0xe3, 0xad, 0xba, 0xed, 0x49, 0xac, 0x19, 0x22, 0x46, 0x57,
        0xf4, 0xbe, 0xef, 0xa6, 0x77, 0xe6, 0xaa, 0xd3, 0x36, 0x30, 0xc8, 0x11,
        0x77, 0xa8, 0xa0, 0x55, 0xd5, 0x92, 0x39, 0xf2, 0x0e, 0x07, 0x93, 0xc3,
        0x04, 0x29, 0xe3, 0x11, 0x1f, 0x3b, 0xd5, 0xc1, 0x3d, 0xab, 0x07, 0x35,
        0xa0, 0x9e, 0x32, 0x80, 0x94, 0xf0, 0x49, 0xde, 0x19, 0x4f, 0x6b, 0x8e,
        0x93, 0x3b, 0x9a, 0x5a, 0x2c, 0xdd, 0x4a, 0xbe, 0x34, 0x54, 0x67, 0x82,
        0x76, 0xf3, 0x94, 0xc3, 0x50, 0x19, 0x2d, 0x28, 0x26, 0x81, 0x51, 0x77,
        0xc0, 0xdf, 0xe4, 0x88, 0x2b, 0xf9, 0x05, 0x3a, 0x09, 0xaa, 0x7f, 0x50,
        0xf1, 0x4e, 0x71, 0xbe,
    };
    HCRYPTKEY Key = 0;
    BYTE Buffer[256];
    BOOL Success;
    DWORD i, Size;

    Success = CryptGenKey(Provider, AT_KEYEXCHANGE, 1024 << 16, &Key);
    ok(!!Success == !!Available, "Unexpected exchange key generation result\n");
    if (!Success)
    {
        if (Available)
            return;
        Success = CryptImportKey(Provider, PublicKey, sizeof(PublicKey), 0, 0, &Key);
        ok(Success, "Public key import failed, error %lu\n", GetLastError());
        if (!Success)
            return;
    }
    for (i = 0; i < ARRAYSIZE(Flags); ++i)
    {
        Size = sizeof(Plaintext);
        memcpy(Buffer, Plaintext, Size);
        Success = CryptEncrypt(Key, 0, TRUE, Flags[i], Buffer, &Size, sizeof(Buffer));
        if (!Available)
        {
            ok(!Success, "Encryption succeeded without random data\n");
            ok(Size == sizeof(Plaintext) && !memcmp(Buffer, Plaintext, sizeof(Plaintext)),
               "Failed encryption changed input, flags %lu\n", Flags[i]);
            continue;
        }
        ok(Success, "Encryption failed with flags %lu\n", Flags[i]);
        if (!Success)
            continue;
        Success = CryptDecrypt(Key, 0, TRUE, Flags[i], Buffer, &Size);
        ok(Success && Size == sizeof(Plaintext) && !memcmp(Buffer, Plaintext, Size),
           "Round trip failed with flags %lu\n", Flags[i]);
    }
    ok(CryptDestroyKey(Key), "Could not release exchange key\n");
}

START_TEST(RtlGenRandom)
{
    static const ULONG Sizes[] = {1, 2, 3, 4, 5, 15, 16, 17, 4097};
    BYTE Buffer[4099], Previous[32];
    BOOL Available, Success;
    HCRYPTPROV Provider;
    HCRYPTKEY Key = 0;
    ULONG i;

    Buffer[0] = 0xa5;
    ok(RtlGenRandom(NULL, 0), "NULL zero-length request failed\n");
    ok(RtlGenRandom(Buffer, 0), "Zero-length request failed\n");
    ok_int(Buffer[0], 0xa5);
    if (is_reactos())
        ok(!RtlGenRandom(NULL, 1), "Accepted a missing output buffer\n");
    Available = RtlGenRandom(Previous, sizeof(Previous));
    ok(Available, "RtlGenRandom failed, error %lu\n", GetLastError());
    for (i = 0; i < ARRAYSIZE(Sizes); ++i)
    {
        ULONG Size = Sizes[i];
        memset(Buffer, 0xa5, sizeof(Buffer));
        Success = RtlGenRandom(Buffer + 1, Size);
        ok(!!Success == !!Available, "Unexpected result for %lu bytes\n", Size);
        ok_int(Buffer[0], 0xa5);
        ok_int(Buffer[Size + 1], 0xa5);
    }
    if (Available)
    {
        memcpy(Previous, Buffer + 1, sizeof(Previous));
        ok(RtlGenRandom(Buffer + 1, sizeof(Previous)), "Second request failed\n");
        ok(memcmp(Previous, Buffer + 1, sizeof(Previous)), "Repeated output block\n");
    }
    if (Available && is_reactos())
    {
        /* Cross the fallback generator's one MiB renewal boundary. */
        const ULONG Size = 1024 * 1024 + 1;
        BYTE *Large = HeapAlloc(GetProcessHeap(), 0, Size + 2);
        ok(Large != NULL, "Could not allocate large request\n");
        if (Large)
        {
            Large[0] = Large[Size + 1] = 0xa5;
            ok(RtlGenRandom(Large + 1, Size), "Large request failed\n");
            ok_int(Large[0], 0xa5);
            ok_int(Large[Size + 1], 0xa5);
            HeapFree(GetProcessHeap(), 0, Large);
            ok(RtlGenRandom(Previous, sizeof(Previous)), "Request after renewal failed\n");
        }
    }
    TestUuid(Available);
    TestBCrypt(Available);
    if (!CryptAcquireContextW(&Provider, NULL, MS_ENHANCED_PROV_W, PROV_RSA_FULL,
                              CRYPT_VERIFYCONTEXT))
    {
        skip("Enhanced provider unavailable, error %lu\n", GetLastError());
        return;
    }
    Success = CryptGenRandom(Provider, sizeof(Buffer), Buffer);
    ok(!!Success == !!Available, "CryptGenRandom disagrees with RtlGenRandom\n");
    Success = CryptGenKey(Provider, CALG_RC4, 0, &Key);
    ok(!!Success == !!Available, "Unexpected session key generation result\n");
    if (Success)
        ok(CryptDestroyKey(Key), "Could not release session key\n");
    TestKeyExchange(Provider, Available);
    ok(CryptReleaseContext(Provider, 0), "Could not release provider\n");
}
