/*
 * PROJECT:     ReactOS MSV1_0
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Message protection for connection-oriented NTLMv2 contexts
 * COPYRIGHT:   See project history for authorship
 */

#pragma once

#include "../../secur32/wine/ntlm.h"

typedef struct _NTLM_DIRECTION
{
    BYTE SigningKey[16];
    ULONG Sequence;
    arc4_info Cipher;
} NTLM_DIRECTION, *PNTLM_DIRECTION;

typedef struct _NTLM_PROTECTION
{
    NTLM_DIRECTION Send;
    NTLM_DIRECTION Receive;
    BYTE SessionKey[16];
    ULONG Flags;
} NTLM_PROTECTION, *PNTLM_PROTECTION;

NTSTATUS
NtlmInitializeProtection(
    _Out_ PNTLM_PROTECTION State,
    _In_reads_(16) const BYTE Key[16],
    _In_ BOOLEAN Server,
    _In_ ULONG Flags);

/* The context owner serializes access and clears both directions on deletion. */
NTSTATUS
NtlmProtectMessage(
    _Inout_ PNTLM_PROTECTION State,
    _In_ BOOLEAN Verify,
    _In_ BOOLEAN Seal,
    _Inout_ PSecBufferDesc Message);
