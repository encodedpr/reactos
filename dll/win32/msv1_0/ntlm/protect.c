/*
 * PROJECT:     ReactOS MSV1_0
 * LICENSE:     LGPL-2.1-or-later
 * PURPOSE:     NTLMv2 signing and sealing with extended session security
 * COPYRIGHT:   Copyright 2005, 2006 Kai Blin (Wine secur32 NTLM helpers)
 *              See project history for subsequent changes
 */

#include "../precomp.h"
#include "protect.h"
#include "../../secur32/wine/hmac_md5.h"
#include "../../secur32/wine/util.h"

typedef struct _NTLM_SIGNATURE
{
    ULONG Version;
    BYTE Checksum[8];
    ULONG Sequence;
} NTLM_SIGNATURE;

C_ASSERT(sizeof(NTLM_SIGNATURE) == 16);

/* [MS-NLMP] 3.4.5.2 and 3.4.5.3 include the string terminator in the digest.
 * Keep the result inline instead of allocating Wine's helper-process key buffers. */
static VOID
DeriveKey(const BYTE Key[16], PCSTR Label, PBYTE Result)
{
    MD5_CTX Digest;

    MD5Init(&Digest);
    MD5Update(&Digest, Key, 16);
    MD5Update(&Digest, (const BYTE *)Label, lstrlenA(Label) + 1);
    MD5Final(&Digest);
    RtlCopyMemory(Result, Digest.digest, 16);
    RtlSecureZeroMemory(&Digest, sizeof(Digest));
}

static VOID
InitializeDirection(PNTLM_DIRECTION Direction, const BYTE Key[16], BOOLEAN ClientToServer)
{
    BYTE SealingKey[16];

    DeriveKey(Key, ClientToServer ? "session key to client-to-server signing key magic constant"
                                  : "session key to server-to-client signing key magic constant",
              Direction->SigningKey);
    DeriveKey(Key, ClientToServer ? "session key to client-to-server sealing key magic constant"
                                  : "session key to server-to-client sealing key magic constant",
              SealingKey);
    SECUR32_arc4Init(&Direction->Cipher, SealingKey, sizeof(SealingKey));
    RtlSecureZeroMemory(SealingKey, sizeof(SealingKey));
}

NTSTATUS
NtlmInitializeProtection(
    _Out_ PNTLM_PROTECTION State,
    _In_reads_(16) const BYTE Key[16],
    _In_ BOOLEAN Server,
    _In_ ULONG Flags)
{
    const ULONG Required = NTLMSSP_NEGOTIATE_NTLM2 | NTLMSSP_NEGOTIATE_128;

    RtlZeroMemory(State, sizeof(*State));
    if ((Flags & Required) != Required ||
        (Flags & (NTLMSSP_NEGOTIATE_KEY_EXCHANGE | NTLMSSP_NEGOTIATE_DATAGRAM_STYLE)))
        return SEC_E_UNSUPPORTED_FUNCTION;

    InitializeDirection(&State->Send, Key, !Server);
    InitializeDirection(&State->Receive, Key, Server);
    RtlCopyMemory(State->SessionKey, Key, sizeof(State->SessionKey));
    State->Flags = Flags;
    return STATUS_SUCCESS;
}

static BOOLEAN
Overlap(const SecBuffer *Left, const SecBuffer *Right)
{
    ULONG_PTR A = (ULONG_PTR)Left->pvBuffer;
    ULONG_PTR B = (ULONG_PTR)Right->pvBuffer;

    if (!Left->cbBuffer || !Right->cbBuffer)
        return FALSE;
    return A <= B ? B - A < Left->cbBuffer : A - B < Right->cbBuffer;
}

static NTSTATUS
ValidateMessage(PSecBufferDesc Message, PSecBuffer *Token)
{
    BOOLEAN HasData = FALSE;
    ULONG i, j;

    *Token = NULL;
    if (!Message || Message->ulVersion != SECBUFFER_VERSION || !Message->pBuffers)
        return SEC_E_INVALID_TOKEN;

    for (i = 0; i < Message->cBuffers; ++i)
    {
        PSecBuffer Buffer = &Message->pBuffers[i];

        if (Buffer->cbBuffer && !Buffer->pvBuffer)
            return SEC_E_INVALID_TOKEN;
        switch (Buffer->BufferType)
        {
            case SECBUFFER_TOKEN:
                if (*Token)
                    return SEC_E_INVALID_TOKEN;
                *Token = Buffer;
                break;
            case SECBUFFER_DATA:
            case SECBUFFER_DATA | SECBUFFER_READONLY_WITH_CHECKSUM:
                HasData = TRUE;
                break;
            case SECBUFFER_DATA | SECBUFFER_READONLY:
                break;
            case SECBUFFER_EMPTY:
            case SECBUFFER_PADDING:
                if (!Buffer->cbBuffer)
                    continue;
                return SEC_E_INVALID_TOKEN;
            default:
                return SEC_E_INVALID_TOKEN;
        }

        /* A later write must never change bytes that were checked as another buffer. */
        for (j = 0; j < i; ++j)
        {
            PSecBuffer Previous = &Message->pBuffers[j];
            /* The same read-only header may occur twice in the checksum. */
            if ((Buffer->BufferType & (SECBUFFER_READONLY | SECBUFFER_READONLY_WITH_CHECKSUM)) &&
                (Previous->BufferType & (SECBUFFER_READONLY | SECBUFFER_READONLY_WITH_CHECKSUM)))
                continue;
            if (Overlap(Buffer, Previous))
                return SEC_E_INVALID_TOKEN;
        }
    }
    if (!*Token || !HasData)
        return SEC_E_INVALID_TOKEN;
    if ((*Token)->cbBuffer < sizeof(NTLM_SIGNATURE))
        return SEC_E_BUFFER_TOO_SMALL;
    return STATUS_SUCCESS;
}

/* Trial decryption keeps the caller's ciphertext and receive state intact on
 * verification failure. A fixed scratch buffer bounds memory for large messages. */
static VOID
ComputeSignature(PNTLM_DIRECTION Direction, PSecBufferDesc Message,
                 BOOLEAN Decrypt, NTLM_SIGNATURE *Signature)
{
    HMAC_MD5_CTX Hmac;
    arc4_info Trial;
    BYTE Digest[16], Scratch[256];
    ULONG i;

    Signature->Version = 1;
    Signature->Sequence = Direction->Sequence;
    if (Decrypt)
        Trial = Direction->Cipher;
    HMACMD5Init(&Hmac, Direction->SigningKey, sizeof(Direction->SigningKey));
    HMACMD5Update(&Hmac, (const BYTE *)&Signature->Sequence, sizeof(Signature->Sequence));

    for (i = 0; i < Message->cBuffers; ++i)
    {
        PSecBuffer Buffer = &Message->pBuffers[i];
        const BYTE *Data = Buffer->pvBuffer;
        ULONG Remaining = Buffer->cbBuffer;

        if (!Remaining || (Buffer->BufferType != SECBUFFER_DATA &&
            Buffer->BufferType != (SECBUFFER_DATA | SECBUFFER_READONLY_WITH_CHECKSUM)))
            continue;
        if (!Decrypt || Buffer->BufferType != SECBUFFER_DATA)
        {
            HMACMD5Update(&Hmac, Data, Remaining);
            continue;
        }
        while (Remaining)
        {
            ULONG Count = Remaining < sizeof(Scratch) ? Remaining : sizeof(Scratch);
            RtlCopyMemory(Scratch, Data, Count);
            SECUR32_arc4Process(&Trial, Scratch, Count);
            HMACMD5Update(&Hmac, Scratch, Count);
            Data += Count;
            Remaining -= Count;
        }
    }
    HMACMD5Final(&Hmac, Digest);
    RtlCopyMemory(Signature->Checksum, Digest, sizeof(Signature->Checksum));
    RtlSecureZeroMemory(&Hmac, sizeof(Hmac));
    RtlSecureZeroMemory(Digest, sizeof(Digest));
    if (Decrypt)
    {
        RtlSecureZeroMemory(&Trial, sizeof(Trial));
        RtlSecureZeroMemory(Scratch, sizeof(Scratch));
    }
}

NTSTATUS
NtlmProtectMessage(
    _Inout_ PNTLM_PROTECTION State,
    _In_ BOOLEAN Verify,
    _In_ BOOLEAN Seal,
    _Inout_ PSecBufferDesc Message)
{
    PNTLM_DIRECTION Direction = Verify ? &State->Receive : &State->Send;
    NTLM_SIGNATURE Expected, Actual;
    PSecBuffer Token;
    NTSTATUS Status;
    ULONG i;

    if (Seal && !(State->Flags & NTLMSSP_NEGOTIATE_SEAL))
        return SEC_E_UNSUPPORTED_FUNCTION;

    Status = ValidateMessage(Message, &Token);
    if (!NT_SUCCESS(Status))
        return Status;

    /* ALWAYS_SIGN alone is framing for contexts with no integrity service.
     * A negotiated SIGN or SEAL must never use this marker. */
    if (!(State->Flags & NTLMSSP_NEGOTIATE_SIGN))
    {
        static const NTLM_SIGNATURE Marker = {1, {0}, 0};
        if (Seal || (State->Flags & NTLMSSP_NEGOTIATE_SEAL) ||
            !(State->Flags & NTLMSSP_NEGOTIATE_ALWAYS_SIGN))
            return SEC_E_UNSUPPORTED_FUNCTION;
        if (Verify)
            return Token->cbBuffer == sizeof(Marker) &&
                   RtlEqualMemory(Token->pvBuffer, &Marker, sizeof(Marker))
                   ? STATUS_SUCCESS : SEC_E_MESSAGE_ALTERED;
        RtlCopyMemory(Token->pvBuffer, &Marker, sizeof(Marker));
        Token->cbBuffer = sizeof(Marker);
        return STATUS_SUCCESS;
    }

    /* [MS-NLMP] 3.4.4.2 signs plaintext in descriptor order. */
    ComputeSignature(Direction, Message, Verify && Seal, &Expected);
    if (Verify)
    {
        volatile BYTE Difference = 0;

        RtlCopyMemory(&Actual, Token->pvBuffer, sizeof(Actual));
        if (Actual.Version != Expected.Version)
            return SEC_E_INVALID_TOKEN;
        if (Actual.Sequence != Expected.Sequence)
            return SEC_E_OUT_OF_SEQUENCE;
        for (i = 0; i < sizeof(Expected.Checksum); ++i)
            Difference |= Actual.Checksum[i] ^ Expected.Checksum[i];
        if (Difference)
            return SEC_E_MESSAGE_ALTERED;
    }

    if (Seal)
    {
        for (i = 0; i < Message->cBuffers; ++i)
        {
            PSecBuffer Buffer = &Message->pBuffers[i];
            if (Buffer->BufferType == SECBUFFER_DATA && Buffer->cbBuffer)
                SECUR32_arc4Process(&Direction->Cipher, Buffer->pvBuffer, Buffer->cbBuffer);
        }
    }
    if (!Verify)
    {
        RtlCopyMemory(Token->pvBuffer, &Expected, sizeof(Expected));
        Token->cbBuffer = sizeof(Expected);
    }
    ++Direction->Sequence;
    return STATUS_SUCCESS;
}
