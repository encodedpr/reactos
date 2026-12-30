/*
 * PROJECT:     ReactOS MSV1_0
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Transfer established NTLM protection state to the user package
 * COPYRIGHT:   See project history for authorship
 */
#pragma once

NTSTATUS
NtlmInitializeUserContexts(PSECPKG_DLL_FUNCTIONS Functions);

VOID
NtlmShutdownUserContexts(VOID);

NTSTATUS
NtlmValidateMappedContext(LSA_SEC_HANDLE Context);

NTSTATUS
NtlmUserMessage(LSA_SEC_HANDLE Context, BOOLEAN Verify, BOOLEAN Seal, PSecBufferDesc Message);

NTSTATUS
NtlmQueryToken(LSA_SEC_HANDLE Context, PHANDLE Token);

NTSTATUS
NtlmContextSizes(LSA_SEC_HANDLE Context, PSecPkgContext_Sizes Sizes);

NTSTATUS
NtlmUserSessionKey(LSA_SEC_HANDLE Context, PSecPkgContext_SessionKey Result);

NTSTATUS
NtlmCheckUserContext(LSA_SEC_HANDLE Context);
