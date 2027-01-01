/*
 * PROJECT:     Authentication Package DLL
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     NTLM Functions returned from SpUserModeInitialize (PSECPKG_USER_FUNCTION_TABLE)
 * COPYRIGHT:   Copyright 2019-2020 Andreas Maier <staubim@quantentunnel.de>
 *
 * The separate user-mode dispatch table follows Samuel Serapión's 2011 MSV1_0 design.
 */

#include "precomp.h"
#include <wincrypt.h>
#include "ntlm/context.h"

#include "wine/debug.h"
WINE_DEFAULT_DEBUG_CHANNEL(msv1_0);

NTSTATUS
NTAPI
SpInstanceInit(
    _In_ ULONG Version,
    _In_ PSECPKG_DLL_FUNCTIONS FunctionTable,
    _Out_opt_ PVOID *UserFunctions)
{
    if (Version != SECPKG_INTERFACE_VERSION || !FunctionTable ||
        !FunctionTable->AllocateHeap || !FunctionTable->FreeHeap)
        return STATUS_INVALID_PARAMETER;

    if (UserFunctions)
        *UserFunctions = NULL;
    return NtlmInitializeUserContexts(FunctionTable);
}

NTSTATUS
NTAPI
UsrSpMakeSignature(
    _In_ LSA_SEC_HANDLE ContextHandle,
    _In_ ULONG QualityOfProtection,
    _Inout_ PSecBufferDesc MessageBuffers,
    _In_ ULONG MessageSequenceNumber)
{
    if (QualityOfProtection)
        return SEC_E_QOP_NOT_SUPPORTED;
    return NtlmUserMessage(ContextHandle, FALSE, FALSE, MessageBuffers);
}

NTSTATUS
NTAPI
UsrSpVerifySignature(
    _In_ LSA_SEC_HANDLE phContext,
    _In_ PSecBufferDesc pMessage,
    _In_ ULONG MessageSeqNo,
    _In_ PULONG pfQOP)
{
    /* The NTLM provider leaves the optional QOP output untouched. */
    return NtlmUserMessage(phContext, TRUE, FALSE, pMessage);
}

NTSTATUS
NTAPI
UsrSpSealMessage(
    _In_ LSA_SEC_HANDLE ContextHandle,
    _In_ ULONG QualityOfProtection,
    _Inout_ PSecBufferDesc MessageBuffers,
    _In_ ULONG MessageSequenceNumber)
{
    if (QualityOfProtection)
        return SEC_E_QOP_NOT_SUPPORTED;
    return NtlmUserMessage(ContextHandle, FALSE, TRUE, MessageBuffers);
}

NTSTATUS
NTAPI
UsrSpUnsealMessage(
    _In_ LSA_SEC_HANDLE ContextHandle,
    _Inout_ PSecBufferDesc MessageBuffers,
    _In_ ULONG MessageSequenceNumber,
    _In_ PULONG QualityOfProtection)
{
    /* NTLM leaves the optional QOP output untouched on Windows 5.2. */
    return NtlmUserMessage(ContextHandle, TRUE, TRUE, MessageBuffers);
}

NTSTATUS
NTAPI
UsrSpGetContextToken(
    _In_ LSA_SEC_HANDLE ContextHandle,
    _Inout_ PHANDLE ImpersonationToken)
{
    TRACE("UsrSpGetContextToken(0x%lx %p)\n",
          ContextHandle, ImpersonationToken);
    return STATUS_NOT_IMPLEMENTED;
}

NTSTATUS
NTAPI
UsrSpQueryContextAttributes(
    _In_ LSA_SEC_HANDLE ContextHandle,
    _In_ ULONG ContextAttribute,
    _Inout_ PVOID Buffer)
{
    if (ContextAttribute == SECPKG_ATTR_SIZES)
        return NtlmContextSizes(ContextHandle, Buffer);
    if (ContextAttribute == SECPKG_ATTR_SESSION_KEY)
        return NtlmUserSessionKey(ContextHandle, Buffer);
    if (ContextAttribute == SECPKG_ATTR_KEY_INFO && Buffer)
    {
        PSecPkgContext_KeyInfoW Info = Buffer;
        NTSTATUS Status = NtlmValidateMappedContext(ContextHandle);
        if (!NT_SUCCESS(Status))
            return Status;

        /* Only 128-bit extended session security can reach this point.
         * Names and legacy algorithm ID match Wine's MSV1_0 key info. */
        Info->sSignatureAlgorithmName = UsrFunctions->AllocateHeap(sizeof(L"HMAC-MD5"));
        if (!Info->sSignatureAlgorithmName)
            return SEC_E_INSUFFICIENT_MEMORY;
        Info->sEncryptAlgorithmName = UsrFunctions->AllocateHeap(sizeof(L"RSADSI RC4"));
        if (!Info->sEncryptAlgorithmName)
        {
            UsrFunctions->FreeHeap(Info->sSignatureAlgorithmName);
            Info->sSignatureAlgorithmName = NULL;
            return SEC_E_INSUFFICIENT_MEMORY;
        }
        RtlCopyMemory(Info->sSignatureAlgorithmName, L"HMAC-MD5", sizeof(L"HMAC-MD5"));
        RtlCopyMemory(Info->sEncryptAlgorithmName, L"RSADSI RC4", sizeof(L"RSADSI RC4"));
        Info->KeySize = 128;
        Info->SignatureAlgorithm = 0xffffff76;
        Info->EncryptAlgorithm = CALG_RC4;
        return STATUS_SUCCESS;
    }
    return SEC_E_UNSUPPORTED_FUNCTION;
}

NTSTATUS
NTAPI
UsrSpCompleteAuthToken(
    _In_ LSA_SEC_HANDLE ContextHandle,
    _In_ PSecBufferDesc InputBuffer)
{
    TRACE("UsrSpCompleteAuthToken(0x%lx %p)\n",
          ContextHandle, InputBuffer);
    return STATUS_NOT_IMPLEMENTED;
}

NTSTATUS
NTAPI
UsrSpFormatCredentials(
    _In_ PSecBuffer Credentials,
    _Inout_ PSecBuffer FormattedCredentials)
{
    TRACE("UsrSpFormatCredentials(%p %p)\n",
          Credentials, FormattedCredentials);

    return SEC_E_UNSUPPORTED_FUNCTION;
}

NTSTATUS
NTAPI
UsrSpMarshallSupplementalCreds(
    _In_ ULONG CredentialSize,
    _In_ PUCHAR Credentials,
    _Inout_ PULONG MarshalledCredSize,
    _Inout_ PVOID *MarshalledCreds)
{
    TRACE("UsrSpMarshallSupplementalCreds(0x%lx %p %p %p)\n",
          CredentialSize, Credentials, MarshalledCredSize, MarshalledCreds);

    return SEC_E_UNSUPPORTED_FUNCTION;
}

NTSTATUS
NTAPI
UsrSpExportSecurityContext(
    _In_ LSA_SEC_HANDLE phContext,
    _In_ ULONG fFlags,
    _Inout_ PSecBuffer pPackedContext,
    _Inout_ PHANDLE pToken)
{
    TRACE("UsrSpExportSecurityContext(0x%lx 0x%lx %p %p)\n",
          phContext, fFlags, pPackedContext, pToken);

    return SEC_E_UNSUPPORTED_FUNCTION;
}

NTSTATUS
NTAPI
UsrSpImportSecurityContext(
    _In_ PSecBuffer pPackedContext,
    _In_ HANDLE Token,
    _Inout_ PLSA_SEC_HANDLE phContext)
{
    TRACE("UsrSpImportSecurityContext(%p %p %p)\n",
          pPackedContext, Token, phContext);

    return SEC_E_UNSUPPORTED_FUNCTION;
}
