/*
 * PROJECT:     ReactOS Router services
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Single-writer, versioned LAN lease snapshots
 * COPYRIGHT:   See COPYING in the top level directory
 */

#include "service.h"
#include <wchar.h>

ULONGLONG
LanTime(VOID)
{
    FILETIME Time;
    ULARGE_INTEGER Value;
    GetSystemTimeAsFileTime(&Time);
    Value.LowPart = Time.dwLowDateTime;
    Value.HighPart = Time.dwHighDateTime;
    return Value.QuadPart / 10000000 - 11644473600ULL;
}

DWORD
LanRead(LAN_TABLE *Table)
{
    HANDLE File;
    DWORD Size, i, Error = ERROR_INVALID_DATA;

    File = CreateFileW(Lan.Path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                       NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (File == INVALID_HANDLE_VALUE)
        return GetLastError();
    if (GetFileSize(File, NULL) == sizeof(*Table) &&
        ReadFile(File, Table, sizeof(*Table), &Size, NULL) && Size == sizeof(*Table) &&
        Table->Version == 1 && Table->Server == Lan.Address && Table->Mask == Lan.Mask &&
        Table->Count && Table->Count <= LAN_MAX_LEASES)
    {
        for (i = 0; i < Table->Count; i++)
        {
            DHCP_LEASE *Entry = &Table->Entries[i];
            if (((Entry->Address ^ Lan.Address) & Lan.Mask) || Entry->State > LEASE_DECLINED ||
                (i && ntohl(Entry->Address) != ntohl(Table->Entries[i - 1].Address) + 1) ||
                ((Entry->State == LEASE_ACTIVE || Entry->State == LEASE_OFFERED) &&
                 !Entry->KeyLen) || Entry->Name[sizeof(Entry->Name) - 1] ||
                (Entry->Name[0] && !LanLabel(Entry->Name)))
                break;
        }
        if (i == Table->Count)
            Error = ERROR_SUCCESS;
    }
    CloseHandle(File);
    return Error;
}

DWORD
LanSave(const LAN_TABLE *Table)
{
    WCHAR Temp[MAX_PATH + 5];
    HANDLE File;
    DWORD Size, Error = ERROR_SUCCESS;

    wcscpy(Temp, Lan.Path);
    wcscat(Temp, L".new");
    File = CreateFileW(Temp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (File == INVALID_HANDLE_VALUE)
        return GetLastError();
    if (!WriteFile(File, Table, sizeof(*Table), &Size, NULL) || !FlushFileBuffers(File))
        Error = GetLastError();
    else if (Size != sizeof(*Table))
        Error = ERROR_WRITE_FAULT;
    CloseHandle(File);
    if (!Error && !MoveFileExW(Temp, Lan.Path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        Error = GetLastError();
    return Error;
}
