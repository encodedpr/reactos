/*
 * PROJECT:     Authentication Package DLL
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Manage user mode contexts (create, destroy, reference)
 * COPYRIGHT:   Copyright 2019-2020 Andreas Maier (staubim@quantentunnel.de)
 */

#include "precomp.h"
#include "ntlm/context.h"
#include "ntlm/protect.h"

typedef struct _NTLM_USER_CONTEXT
{
    LIST_ENTRY Entry;
    LSA_SEC_HANDLE Id;
    ULONG ProcessId;
    LUID LogonId;
    NTLM_PROTECTION Protection;
} NTLM_USER_CONTEXT, *PNTLM_USER_CONTEXT;

static RTL_CRITICAL_SECTION UserLock;
static LIST_ENTRY UserContexts;

NTSTATUS
NtlmInitializeUserContexts(PSECPKG_DLL_FUNCTIONS Functions)
{
    NTSTATUS Status;

    if (UsrFunctions)
        return UsrFunctions == Functions ? STATUS_SUCCESS : STATUS_ALREADY_REGISTERED;

    Status = RtlInitializeCriticalSection(&UserLock);
    if (!NT_SUCCESS(Status))
        return Status;
    InitializeListHead(&UserContexts);
    UsrFunctions = Functions;
    return STATUS_SUCCESS;
}

static VOID
DestroyUserContext(PNTLM_USER_CONTEXT Item)
{
    RtlSecureZeroMemory(Item, sizeof(*Item));
    UsrFunctions->FreeHeap(Item);
}

VOID
NtlmShutdownUserContexts(VOID)
{
    /* Package dispatch has stopped. Drain before releasing the user allocator. */
    if (!UsrFunctions)
        return;
    while (!IsListEmpty(&UserContexts))
    {
        PLIST_ENTRY Entry = RemoveHeadList(&UserContexts);
        DestroyUserContext(CONTAINING_RECORD(Entry, NTLM_USER_CONTEXT, Entry));
    }
    UsrFunctions = NULL;
    RtlDeleteCriticalSection(&UserLock);
}

/* Perform all package callbacks before locking the user table. */
static NTSTATUS
GetOwner(LSA_SEC_HANDLE Id, PSECPKG_CLIENT_INFO Owner)
{
    HANDLE Token;
    TOKEN_STATISTICS Statistics;
    ULONG Size;
    NTSTATUS Status;

    if (!Id || !UsrFunctions)
        return SEC_E_INVALID_HANDLE;
    if (LsaFunctions)
        return LsaFunctions->GetClientInfo(Owner);

    /* A mapped client has no LSA table. Capture the effective caller locally. */
    Status = NtOpenThreadToken(NtCurrentThread(), TOKEN_QUERY, TRUE, &Token);
    if (Status == STATUS_NO_TOKEN)
        Status = NtOpenProcessToken(NtCurrentProcess(), TOKEN_QUERY, &Token);
    if (!NT_SUCCESS(Status))
        return SEC_E_INVALID_HANDLE;
    Status = NtQueryInformationToken(Token, TokenStatistics, &Statistics, sizeof(Statistics), &Size);
    NtClose(Token);
    if (!NT_SUCCESS(Status))
        return SEC_E_INVALID_HANDLE;
    Owner->ProcessID = GetCurrentProcessId();
    Owner->LogonId = Statistics.AuthenticationId;
    return STATUS_SUCCESS;
}

/* An ID is unique even across logons. Check ownership for every use and release. */
static PNTLM_USER_CONTEXT
FindUserContext(LSA_SEC_HANDLE Id, const SECPKG_CLIENT_INFO *Owner)
{
    PLIST_ENTRY Entry;

    for (Entry = UserContexts.Flink; Entry != &UserContexts; Entry = Entry->Flink)
    {
        PNTLM_USER_CONTEXT Item = CONTAINING_RECORD(Entry, NTLM_USER_CONTEXT, Entry);
        if (Item->Id == Id && (!Owner || (Item->ProcessId == Owner->ProcessID &&
                                          RtlEqualLuid(&Item->LogonId, &Owner->LogonId))))
            return Item;
    }
    return NULL;
}

NTSTATUS
NTAPI
UsrSpInitUserModeContext(
    _In_ LSA_SEC_HANDLE ContextHandle,
    _In_ PSecBuffer PackedContext)
{
    SECPKG_CLIENT_INFO Owner;
    PNTLM_USER_CONTEXT Item;
    NTSTATUS Status;

    if (!PackedContext || !PackedContext->pvBuffer ||
        PackedContext->BufferType != SECBUFFER_DATA ||
        PackedContext->cbBuffer != sizeof(NTLM_PROTECTION))
        return SEC_E_INVALID_TOKEN;
    Status = GetOwner(ContextHandle, &Owner);
    if (!NT_SUCCESS(Status))
        return Status;
    if (LsaFunctions)
    {
        Status = NtlmValidateMappedContext(ContextHandle);
        if (!NT_SUCCESS(Status))
            return Status;
    }

    Item = UsrFunctions->AllocateHeap(sizeof(*Item));
    if (!Item)
        return SEC_E_INSUFFICIENT_MEMORY;
    Item->Id = ContextHandle;
    Item->LogonId = Owner.LogonId;
    Item->ProcessId = Owner.ProcessID;
    RtlCopyMemory(&Item->Protection, PackedContext->pvBuffer, sizeof(Item->Protection));

    RtlEnterCriticalSection(&UserLock);
    if (FindUserContext(ContextHandle, NULL))
        Status = SEC_E_OUT_OF_SEQUENCE;
    else
        InsertTailList(&UserContexts, &Item->Entry);
    RtlLeaveCriticalSection(&UserLock);
    if (!NT_SUCCESS(Status))
        DestroyUserContext(Item);
    return Status;
}

NTSTATUS
NtlmCheckUserContext(LSA_SEC_HANDLE Context)
{
    SECPKG_CLIENT_INFO Owner;
    NTSTATUS Status = GetOwner(Context, &Owner);
    if (!NT_SUCCESS(Status))
        return Status;
    RtlEnterCriticalSection(&UserLock);
    Status = FindUserContext(Context, &Owner) ? STATUS_SUCCESS : SEC_E_INVALID_HANDLE;
    RtlLeaveCriticalSection(&UserLock);
    return Status;
}

NTSTATUS
NtlmUserSessionKey(LSA_SEC_HANDLE Context, PSecPkgContext_SessionKey Result)
{
    SECPKG_CLIENT_INFO Owner;
    PNTLM_USER_CONTEXT Item;
    NTSTATUS Status;
    BYTE *Copy;

    if (!Result)
        return SEC_E_INVALID_TOKEN;
    RtlZeroMemory(Result, sizeof(*Result));
    Status = GetOwner(Context, &Owner);
    if (!NT_SUCCESS(Status))
        return Status;
    Copy = UsrFunctions->AllocateHeap(sizeof(Item->Protection.SessionKey));
    if (!Copy)
        return SEC_E_INSUFFICIENT_MEMORY;

    RtlEnterCriticalSection(&UserLock);
    Item = FindUserContext(Context, &Owner);
    if (Item)
    {
        Result->SessionKeyLength = sizeof(Item->Protection.SessionKey);
        RtlCopyMemory(Copy, Item->Protection.SessionKey, Result->SessionKeyLength);
        Result->SessionKey = Copy;
    }
    RtlLeaveCriticalSection(&UserLock);
    if (!Result->SessionKey)
    {
        UsrFunctions->FreeHeap(Copy);
        return SEC_E_INVALID_HANDLE;
    }
    return STATUS_SUCCESS;
}

NTSTATUS
NtlmUserMessage(LSA_SEC_HANDLE Context, BOOLEAN Verify, BOOLEAN Seal, PSecBufferDesc Message)
{
    SECPKG_CLIENT_INFO Owner;
    PNTLM_USER_CONTEXT Item;
    NTSTATUS Status = GetOwner(Context, &Owner);

    if (!NT_SUCCESS(Status))
        return Status;
    /* Serialize sequence updates and deletion without holding an LSA lock. */
    RtlEnterCriticalSection(&UserLock);
    Item = FindUserContext(Context, &Owner);
    Status = Item ? NtlmProtectMessage(&Item->Protection, Verify, Seal, Message)
                  : SEC_E_INVALID_HANDLE;
    RtlLeaveCriticalSection(&UserLock);
    return Status;
}

NTSTATUS
NTAPI
UsrSpDeleteUserModeContext(_In_ LSA_SEC_HANDLE ContextHandle)
{
    SECPKG_CLIENT_INFO Owner;
    PNTLM_USER_CONTEXT Item;
    NTSTATUS Status = GetOwner(ContextHandle, &Owner);

    if (!NT_SUCCESS(Status))
        return Status;
    RtlEnterCriticalSection(&UserLock);
    Item = FindUserContext(ContextHandle, &Owner);
    if (Item)
        RemoveEntryList(&Item->Entry);
    RtlLeaveCriticalSection(&UserLock);
    if (!Item)
        return SEC_E_INVALID_HANDLE;
    DestroyUserContext(Item);
    return STATUS_SUCCESS;
}
