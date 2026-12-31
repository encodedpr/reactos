/*
 * PROJECT:     ReactOS MSV1_0
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     In-process access to established NTLM contexts
 * COPYRIGHT:   See project history for authorship
 */
#pragma once

NTSTATUS
NtlmMessage(LSA_SEC_HANDLE Context, BOOLEAN Verify, BOOLEAN Seal, PSecBufferDesc Message);

NTSTATUS
NtlmContextSizes(LSA_SEC_HANDLE Context, PSecPkgContext_Sizes Sizes);
