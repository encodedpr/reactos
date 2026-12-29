/*
 * PROJECT:     ReactOS Win32 Base API
 * LICENSE:     LGPL-2.1-or-later
 * PURPOSE:     Create an event with explicit access rights
 * COPYRIGHT:   Copyright 2026 ReactOS contributors
 */

#include "k32_vista.h"
#include <ndk/exfuncs.h>
#include "../include/base_x.h"

HANDLE
WINAPI
CreateEventExW(
    _In_opt_ LPSECURITY_ATTRIBUTES lpEventAttributes,
    _In_opt_ LPCWSTR lpName,
    _In_ DWORD dwFlags,
    _In_ DWORD dwDesiredAccess)
{
    if (dwFlags & ~(CREATE_EVENT_MANUAL_RESET | CREATE_EVENT_INITIAL_SET))
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }

    CreateNtObjectFromWin32Api(Event, Event, dwDesiredAccess,
                               lpEventAttributes,
                               lpName,
                               (dwFlags & CREATE_EVENT_MANUAL_RESET) ?
                                   NotificationEvent : SynchronizationEvent,
                               !!(dwFlags & CREATE_EVENT_INITIAL_SET));
}
