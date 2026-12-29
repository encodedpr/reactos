/*
 * PROJECT:     ReactOS Router services
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Opt-in SCM lifecycle and static LAN binding
 * COPYRIGHT:   See COPYING in the top level directory
 */

#include "service.h"
#include <iphlpapi.h>
#include <stdio.h>
#include <string.h>

LAN_CONFIG Lan;
static SERVICE_STATUS_HANDLE Handle;
static HANDLE Stop;

static BOOL
ReadText(HKEY Key, PCSTR Name, PSTR Text, DWORD Capacity)
{
    DWORD Type, Size = Capacity;
    return RegQueryValueExA(Key, Name, NULL, &Type, (BYTE *)Text, &Size) == ERROR_SUCCESS &&
           Type == REG_SZ && Size > 1 && Text[Size - 1] == 0 && strlen(Text) == Size - 1;
}

BOOL
LanNumber(HKEY Key, PCSTR Name, DWORD *Number)
{
    DWORD Type, Size = sizeof(*Number);
    return RegQueryValueExA(Key, Name, NULL, &Type, (BYTE *)Number, &Size) == ERROR_SUCCESS &&
           Type == REG_DWORD && Size == sizeof(*Number);
}

BOOL
LanParseIPv4(PCSTR Text, ULONG *Address)
{
    struct in_addr Parsed;
    PCSTR Canonical;

    Parsed.s_addr = inet_addr(Text);
    if (ntohl(Parsed.s_addr) < 0x01000000 || ntohl(Parsed.s_addr) >= 0xe0000000)
        return FALSE;
    /* The driver's strict parser must see the same address at boot. */
    Canonical = inet_ntoa(Parsed);
    if (!Canonical || strcmp(Canonical, Text))
        return FALSE;
    *Address = Parsed.s_addr;
    return TRUE;
}

BOOL
LanIPv4(HKEY Key, PCSTR Name, ULONG *Address)
{
    CHAR Text[16];

    return ReadText(Key, Name, Text, sizeof(Text)) && LanParseIPv4(Text, Address);
}

BOOL
LanLabel(PCSTR Name)
{
    UINT i;
    for (i = 0; Name[i]; i++)
    {
        CHAR c = Name[i];
        if (i == 63 || !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                         (c >= '0' && c <= '9') || (c == '-' && i)))
            return FALSE;
    }
    return i && Name[i - 1] != '-';
}

static BOOL
ValidDomain(VOID)
{
    PSTR Label = Lan.Domain, Dot;

    while ((Dot = strchr(Label, '.')) != NULL)
    {
        BOOL Valid;
        *Dot = 0;
        Valid = LanLabel(Label);
        *Dot = '.';
        if (!Valid)
            return FALSE;
        Label = Dot + 1;
    }
    return LanLabel(Label);
}

/* Recheck the selected address on each request, including after a link change. */
BOOL
LanBound(VOID)
{
    IP_ADAPTER_INFO *List, *Adapter;
    ULONG Size = 0, Matches = 0;
    BOOL Valid = FALSE;

    if (GetAdaptersInfo(NULL, &Size) != ERROR_BUFFER_OVERFLOW || !Size)
        return FALSE;
    List = HeapAlloc(GetProcessHeap(), 0, Size);
    if (!List)
        return FALSE;
    if (GetAdaptersInfo(List, &Size) == ERROR_SUCCESS)
    {
        for (Adapter = List; Adapter; Adapter = Adapter->Next)
        {
            IP_ADDR_STRING *IP;
            for (IP = &Adapter->IpAddressList; IP; IP = IP->Next)
            {
                ULONG Mask;

                if (inet_addr(IP->IpAddress.String) != Lan.Address)
                    continue;
                Matches++;
                Mask = inet_addr(IP->IpMask.String);
                if (_stricmp(Adapter->AdapterName, Lan.Adapter) || Adapter->DhcpEnabled ||
                    !Mask || (ntohl(~Mask) & (ntohl(~Mask) + 1)) ||
                    !(Lan.Address & ~Mask) || (Lan.Address | Mask) == INADDR_NONE ||
                    (Lan.Mask && Lan.Mask != Mask))
                    continue;
                Lan.Mask = Mask;
                Lan.Index = Adapter->Index;
                Valid = TRUE;
            }
        }
    }
    HeapFree(GetProcessHeap(), 0, List);
    return Matches == 1 && Valid;
}

static VOID
Report(DWORD State, DWORD Error)
{
    SERVICE_STATUS Status = {0};
    Status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    Status.dwCurrentState = State;
    Status.dwWin32ExitCode = Error;
    if (State == SERVICE_RUNNING)
        Status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    if (State == SERVICE_START_PENDING || State == SERVICE_STOP_PENDING)
    {
        Status.dwWaitHint = 10000;
        Status.dwCheckPoint = 1;
    }
    SetServiceStatus(Handle, &Status);
}

VOID
LanReady(VOID)
{
    Report(SERVICE_RUNNING, ERROR_SUCCESS);
}

static VOID WINAPI
Control(DWORD Code)
{
    if (Code == SERVICE_CONTROL_STOP || Code == SERVICE_CONTROL_SHUTDOWN)
    {
        Report(SERVICE_STOP_PENDING, ERROR_SUCCESS);
        SetEvent(Stop);
    }
    else if (Code == SERVICE_CONTROL_INTERROGATE)
        Report(WaitForSingleObject(Stop, 0) == WAIT_TIMEOUT ?
               SERVICE_RUNNING : SERVICE_STOP_PENDING, ERROR_SUCCESS);
}

static VOID WINAPI
ServiceMain(DWORD Argc, LPWSTR *Argv)
{
    DWORD Error, Length;
    WSADATA Data;
    HKEY Key;
    static const WCHAR Suffix[] = L"\\drivers\\etc\\router.leases";

    Handle = RegisterServiceCtrlHandlerW(ServiceName, Control);
    if (!Handle)
        return;
    Report(SERVICE_START_PENDING, ERROR_SUCCESS);
    Stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!Stop)
    {
        Report(SERVICE_STOPPED, GetLastError());
        return;
    }
    Error = WSAStartup(MAKEWORD(2, 2), &Data);
    if (!Error)
    {
        Error = RegOpenKeyExA(HKEY_LOCAL_MACHINE, LAN_KEY, 0, KEY_READ, &Key);
        if (!Error)
        {
            Length = GetSystemDirectoryW(Lan.Path, MAX_PATH);
            Error = ERROR_INVALID_DATA;
            if (Length && Length <= MAX_PATH - ARRAYSIZE(Suffix) &&
                ReadText(Key, "Adapter", Lan.Adapter, sizeof(Lan.Adapter)) &&
                ReadText(Key, "Domain", Lan.Domain, sizeof(Lan.Domain)) && ValidDomain() &&
                LanIPv4(Key, "Address", &Lan.Address) && ntohl(Lan.Address) >> 24 != 127 &&
                LanBound())
            {
                memcpy(Lan.Path + Length, Suffix, sizeof(Suffix));
                Error = LanRun(Stop, Key);
            }
            RegCloseKey(Key);
        }
        WSACleanup();
    }
    Report(SERVICE_STOPPED, Error);
    CloseHandle(Stop);
}

int wmain(void)
{
    SERVICE_TABLE_ENTRYW Table[] = {{(LPWSTR)ServiceName, ServiceMain}, {NULL, NULL}};
    return StartServiceCtrlDispatcherW(Table) ? 0 : GetLastError();
}
