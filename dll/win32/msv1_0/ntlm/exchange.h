/*
 * PROJECT:     ReactOS MSV1_0
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Connection-oriented NTLMv2 package state
 * COPYRIGHT:   See project history for authorship
 */

#pragma once

#include <rpc.h>

/* The package owns these copies. Clear the entire handle on release. */
typedef struct _NTLM_IDENTITY
{
    USHORT UserLength;
    USHORT DomainLength;
    WCHAR User[257];
    WCHAR Domain[256];
    BYTE ResponseKey[16];
} NTLM_IDENTITY, *PNTLM_IDENTITY;

/* The MIC authenticates the original bytes, including any message padding. */
typedef struct _NTLM_EXCHANGE
{
    ULONG Flags;
    BYTE Key[16];
    ULONG NegotiateLength;
    BYTE Negotiate[256];
    ULONG ChallengeLength;
    BYTE Challenge[512];
} NTLM_EXCHANGE, *PNTLM_EXCHANGE;

NTSTATUS
NtlmSetIdentity(PNTLM_IDENTITY Id, const SEC_WINNT_AUTH_IDENTITY_W *Input);

NTSTATUS
NtlmChallenge(PNTLM_EXCHANGE State, PSecBuffer In, PSecBuffer Out, ULONG RequiredFlags);

NTSTATUS
NtlmAuthenticate(PNTLM_EXCHANGE State, const NTLM_IDENTITY *Id, PSecBuffer In, PSecBuffer Out,
                 PCUNICODE_STRING Target);

NTSTATUS
NtlmDefaultAuthenticate(PLUID Id, PNTLM_EXCHANGE State, PUNICODE_STRING Target,
                        PSecBuffer In, PSecBuffer Out);

NTSTATUS
NtlmAccept(PNTLM_EXCHANGE State, const NTLM_IDENTITY *Id, PSecBuffer In, PHANDLE PeerToken);

NTSTATUS
NtlmLocalAuthenticate(PNTLM_EXCHANGE Client, PNTLM_EXCHANGE Server, PSecBuffer Out);

NTSTATUS
NtlmLocalAccept(PNTLM_EXCHANGE Server, PSecBuffer In);

NTSTATUS
NtlmValidateNetwork(PLSA_SAM_PWD_DATA Data, PSAMPR_USER_INFO_BUFFER Account);
