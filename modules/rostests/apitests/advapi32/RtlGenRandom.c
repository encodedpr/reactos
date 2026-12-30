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

static VOID
TestUuid(BOOL Available)
{
    UUID First = {0}, Second = {0};
    RPC_STATUS Status;

    /* RPC allocates zeroed context handles before assigning their UUIDs. */
    Status = UuidCreate(&First);
    ok(Status == RPC_S_OK || Status == RPC_S_UUID_LOCAL_ONLY, "UuidCreate failed\n");
    Status = UuidCreate(&Second);
    ok(Status == RPC_S_OK || Status == RPC_S_UUID_LOCAL_ONLY, "Second UUID failed\n");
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
    HCRYPTKEY Key = 0;
    BYTE Buffer[256];
    BOOL Success;
    DWORD i, Size;

    Success = CryptGenKey(Provider, AT_KEYEXCHANGE, 1024 << 16, &Key);
    ok(!!Success == !!Available, "Unexpected exchange key generation result\n");
    if (!Success)
        return;
    for (i = 0; i < ARRAYSIZE(Flags); ++i)
    {
        Size = sizeof(Plaintext);
        memcpy(Buffer, Plaintext, Size);
        Success = CryptEncrypt(Key, 0, TRUE, Flags[i], Buffer, &Size, sizeof(Buffer));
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
    BOOL Available = TRUE, Success;
    HCRYPTPROV Provider;
    HCRYPTKEY Key = 0;
    ULONG i;

    Buffer[0] = 0xa5;
    ok(RtlGenRandom(NULL, 0), "NULL zero-length request failed\n");
    ok(RtlGenRandom(Buffer, 0), "Zero-length request failed\n");
    ok_int(Buffer[0], 0xa5);
    if (is_reactos())
    {
        /* The ReactOS backend currently has only one trusted source. */
        Available = IsProcessorFeaturePresent(PF_RDRAND_INSTRUCTION_AVAILABLE);
        ok(!RtlGenRandom(NULL, 1), "Accepted a missing output buffer\n");
    }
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
    TestUuid(Available);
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
