/*
 * PROJECT:     ReactOS API Tests
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Check route.exe ADD parsing and IPv4 forwarding entries
 */

#include <apitest.h>
#include <winsock2.h>
#include <iphlpapi.h>
#include <stdio.h>

static DWORD
RunAdd(PCSTR Arguments)
{
    CHAR Path[MAX_PATH], Command[256];
    STARTUPINFOA Startup = { sizeof(Startup) };
    PROCESS_INFORMATION Process;
    DWORD Length, Result = MAXDWORD, Wait;
    BOOL Success;

    Length = GetSystemDirectoryA(Path, ARRAYSIZE(Path));
    if (!Length || Length > ARRAYSIZE(Path) - sizeof("\\route.exe"))
    {
        ok(0, "Cannot get system directory\n");
        return MAXDWORD;
    }
    strcat(Path, "\\route.exe");
    sprintf(Command, "route.exe add %s", Arguments);
    Success = CreateProcessA(Path, Command, NULL, NULL, FALSE, CREATE_NO_WINDOW,
                             NULL, NULL, &Startup, &Process);
    if (!Success)
    {
        ok(0, "CreateProcess failed for %s, error %lu\n", Arguments, GetLastError());
        return MAXDWORD;
    }

    CloseHandle(Process.hThread);
    Wait = WaitForSingleObject(Process.hProcess, 30000);
    if (Wait == WAIT_TIMEOUT)
        TerminateProcess(Process.hProcess, 1);
    if (Wait != WAIT_OBJECT_0 || !GetExitCodeProcess(Process.hProcess, &Result))
        ok(0, "Could not get exit code for %s, wait %lu\n", Arguments, Wait);
    CloseHandle(Process.hProcess);
    return Result;
}

/* A failed ADD can still return zero. Check the forwarding table itself. */
static INT
FindRoute(DWORD Destination, PMIB_IPFORWARDROW Row)
{
    PMIB_IPFORWARDTABLE Table;
    DWORD Size = 0, Error, i;
    INT Count = 0;

    Error = GetIpForwardTable(NULL, &Size, FALSE);
    if (Error != ERROR_INSUFFICIENT_BUFFER)
        return -1;
    Table = malloc(Size);
    if (!Table)
        return -1;

    Error = GetIpForwardTable(Table, &Size, FALSE);
    if (Error == NO_ERROR)
    {
        for (i = 0; i < Table->dwNumEntries; ++i)
        {
            if (Table->table[i].dwForwardDest == Destination)
            {
                *Row = Table->table[i];
                ++Count;
            }
        }
    }
    free(Table);
    return Error == NO_ERROR ? Count : -1;
}

static VOID
TestRoute(PCSTR Arguments, PCSTR Destination, PCSTR Mask, DWORD Gateway)
{
    MIB_IPFORWARDROW Row;
    DWORD Address = inet_addr(Destination);
    DWORD Result, Error;
    INT Count;

    Count = FindRoute(Address, &Row);
    if (Count != 0)
    {
        if (Count < 0)
            ok(0, "Could not query routes for %s\n", Destination);
        else
            skip("Route to %s already exists\n", Destination);
        return;
    }

    Result = RunAdd(Arguments);
    Count = FindRoute(Address, &Row);
    trace("add %s returned %lu, routes to %s: %d\n", Arguments, Result, Destination, Count);
    if (Mask)
        ok(Result == 0, "add %s returned %lu\n", Arguments, Result);
    ok(Count == (Mask ? 1 : 0), "add %s produced %d matching routes\n", Arguments, Count);
    if (Count != 1)
        return;

    if (Mask)
        ok(Row.dwForwardMask == inet_addr(Mask), "%s: mask %08lx, expected %s\n",
           Arguments, ntohl(Row.dwForwardMask), Mask);
    ok(Row.dwForwardNextHop == Gateway, "%s: gateway %08lx\n",
       Arguments, ntohl(Row.dwForwardNextHop));
    if (Row.dwForwardNextHop == Gateway)
    {
        Error = DeleteIpForwardEntry(&Row);
        ok(Error == NO_ERROR, "Cannot remove test route to %s, error %lu\n", Destination, Error);
        ok(FindRoute(Address, &Row) == 0, "Test route to %s remains\n", Destination);
    }
}

START_TEST(add)
{
    static const struct
    {
        PCSTR Input;
        PCSTR Destination;
        PCSTR Mask;
        BOOL Legacy;
    } Tests[] =
    {
        { "192.0.2.40", "192.0.2.40", "255.255.255.255" },
        { "192.0.2.41 mask 255.255.255.255", "192.0.2.41", "255.255.255.255" },
        { "192.0.2.64 mask 255.255.255.192", "192.0.2.64", "255.255.255.192" },
        { "192.0.2.65 mask 255.255.255.192", "192.0.2.65", NULL },
        { "192.0.554", "192.0.2.42", "255.255.255.255", TRUE },
        { "192.555", "192.0.2.43", "255.255.255.255", TRUE },
        { "192.0.2.054", "192.0.2.44", "255.255.255.255", TRUE },
        { "192.0.2.0 mask 255.0.255.0", "192.0.2.0", "255.0.255.0", TRUE }
    };
    /* Server 2003 installs these routes. Windows 7 reports success but adds no row. */
    BOOL IsWin7 = GetNTVersion() == _WIN32_WINNT_WIN7;
    CHAR Gateway[16], Arguments[128];
    DWORD Length, Address, i;
    WSADATA Data;

    ok_int(RunAdd(""), 1);
    ok_int(RunAdd("192.0.2.1 mask"), 1);
    ok_int(RunAdd("192.0.2.1 metric"), 1);

    /* These tests temporarily change the active routing table. */
    Length = GetEnvironmentVariableA("ROUTE_TEST_GATEWAY", Gateway, ARRAYSIZE(Gateway));
    if (!winetest_interactive || !Length || Length >= ARRAYSIZE(Gateway))
    {
        skip("Set WINETEST_INTERACTIVE and ROUTE_TEST_GATEWAY on an isolated test machine\n");
        return;
    }

    if (WSAStartup(MAKEWORD(2, 2), &Data) != 0)
    {
        ok(0, "WSAStartup failed\n");
        return;
    }

    Address = inet_addr(Gateway);
    if (Address == INADDR_NONE || Address == INADDR_ANY ||
        strspn(Gateway, "0123456789.") != Length)
    {
        skip("Invalid test gateway\n");
        WSACleanup();
        return;
    }

    ok_int(RunAdd("192.0.2.45"), 1);
    sprintf(Arguments, "192.0.2.46 %s %s", Gateway, Gateway);
    ok_int(RunAdd(Arguments), 1);
    ok_int(RunAdd("192.0.2.47 10.0.2.256"), IsWin7 ? 0 : 1);

    for (i = 0; i < ARRAYSIZE(Tests); ++i)
    {
        sprintf(Arguments, "%s %s", Tests[i].Input, Gateway);
        TestRoute(Arguments, Tests[i].Destination,
                  (IsWin7 && Tests[i].Legacy) ? NULL : Tests[i].Mask, Address);
    }
    WSACleanup();
}
