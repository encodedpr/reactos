/*
 * PROJECT:     ReactOS LSA
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Private SSPI transport for the native MSV1_0 package
 * COPYRIGHT:   See project history for authorship
 */
#pragma once

#define LSAP_SSPI_NAME "ReactOS NTLM SSP"
#define LSAP_SSPI_ID 0xfffffffdu

enum { SspAcquire = 1, SspFree, SspInitialize, SspAccept, SspDelete, SspQueryToken, SspSizes };

/* Same-bitness LPC. No user pointers cross this boundary. Only SspAcquire
 * can append data, exactly PasswordLength WCHARs of explicit input. */
typedef struct _LSAP_SSP_REQUEST
{
    ULONG Operation;
    ULONG_PTR Credential;
    ULONG_PTR Context;
    ULONG Flags;
    ULONG Representation;
    ULONG InputLength;
    ULONG OutputCapacity;
    BOOLEAN HasOutput;
    BOOLEAN Explicit;
    BOOLEAN HasLogon;
    LUID LogonId;
    ULONG UserLength;
    ULONG DomainLength;
    ULONG PasswordLength;
    ULONG TargetLength;
    WCHAR User[257];
    WCHAR Domain[256];
    WCHAR Target[512];
    BYTE Input[1904];
} LSAP_SSP_REQUEST;

typedef struct _LSAP_SSP_REPLY
{
    ULONG_PTR Id;
    ULONG Attributes;
    LARGE_INTEGER Expiry;
    HANDLE Token;
    ULONG OutputLength;
    ULONG MappedLength;
    BYTE Output[1904];
    BYTE Mapped[1024];
} LSAP_SSP_REPLY;
