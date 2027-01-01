/*
 * PROJECT:     ReactOS LSA
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Private local SSPI rendezvous, not an NTLM wire extension
 * COPYRIGHT:   See project history for authorship
 */
#pragma once

#define LSAP_LOCAL_NAME "ReactOS Local NTLM"
#define LSAP_LOCAL_ID 0xfffffffeu

enum { LocalOffer = 1, LocalJoin, LocalFinish, LocalCancel };

/* No pointers, caller identities, password material or account keys on this port. */
typedef struct _LSAP_LOCAL_REQUEST
{
    ULONG Operation;
    ULONG NegotiateLength;
    ULONG ChallengeLength;
    BYTE Negotiate[256];
    BYTE Challenge[512];
    BYTE Authenticate[88];
    BYTE ContextKey[16];
} LSAP_LOCAL_REQUEST, *PLSAP_LOCAL_REQUEST;

typedef struct _LSAP_LOCAL_REPLY
{
    HANDLE ClientToken;
    BYTE ContextKey[16];
} LSAP_LOCAL_REPLY;
