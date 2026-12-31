/*
 * PROJECT:     ReactOS Advapi32 API Tests
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Check independent logons and the identity of a newly started process
 * COPYRIGHT:   See project history for authorship
 */

#include "precomp.h"
#include <lm.h>
#include <ntsecapi.h>
#include <sddl.h>

typedef struct
{
    WCHAR Name[20];
    WCHAR Password[24];
    BOOL Created;
    PUSER_INFO_23 Info;
    HANDLE Token;
    LUID Id;
} TEST_USER;

static BOOL (WINAPI *pWithToken)(HANDLE, DWORD, LPCWSTR, LPWSTR, DWORD, LPVOID,
                                  LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);

static BOOL
HasIdentity(HANDLE Token, PSID Sid)
{
    BYTE Buffer[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    DWORD Size;

    return GetTokenInformation(Token, TokenUser, Buffer, sizeof(Buffer), &Size) &&
           EqualSid(((PTOKEN_USER)Buffer)->User.Sid, Sid);
}

static VOID
CheckChild(PCSTR Expected)
{
    PSID Sid;
    HANDLE Token;
    BOOL Match;

    if (!ConvertStringSidToSidA(Expected, &Sid))
        ExitProcess(1);
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &Token))
        ExitProcess(2);
    Match = HasIdentity(Token, Sid);
    CloseHandle(Token);
    LocalFree(Sid);
    ExitProcess(Match ? 38 : 3);
}

static VOID
TestLaunch(TEST_USER *User, PCWSTR Computer)
{
    static const char *Names[] = { "AsUser", "WithLogon", "WithToken", "InvalidToken" };
    WCHAR Path[MAX_PATH], Command[2 * MAX_PATH];
    LPWSTR Sid;
    STARTUPINFOW Startup = {0};
    DWORD i, Error, Result, Length;
    BOOL Started;

    Startup.cb = sizeof(Startup);
    /* Let the system select a desktop accessible to the new logon. */
    Startup.lpDesktop = L"";
    Length = GetModuleFileNameW(NULL, Path, ARRAYSIZE(Path));
    if (!Length || Length >= ARRAYSIZE(Path) ||
        !ConvertSidToStringSidW(User->Info->usri23_user_sid, &Sid))
    {
        ok(0, "Cannot prepare child identity test, error %lu\n", GetLastError());
        return;
    }

    for (i = 0; i < ARRAYSIZE(Names); i++)
    {
        PROCESS_INFORMATION Process = {0};
        HANDLE Event = NULL;

        if (i >= 2 && !pWithToken)
        {
            skip("CreateProcessWithTokenW unavailable\n");
            break;
        }
        if (FAILED(StringCchPrintfW(Command, ARRAYSIZE(Command),
                                    L"\"%ls\" AlternateLogon --child %ls", Path, Sid)))
        {
            ok(0, "Child command too long\n");
            break;
        }
        trace("Launch %s\n", Names[i]);
        if (i == 0)
            Started = CreateProcessAsUserW(User->Token, Path, Command, NULL, NULL, FALSE,
                                           CREATE_NO_WINDOW, NULL, NULL, &Startup, &Process);
        else if (i == 1)
            Started = CreateProcessWithLogonW(User->Name, Computer, User->Password, 0, Path,
                                              Command, CREATE_NO_WINDOW, NULL, NULL,
                                              &Startup, &Process);
        else
        {
            if (i == 3)
            {
                Event = CreateEventW(NULL, FALSE, FALSE, NULL);
                if (!Event)
                {
                    ok(0, "Cannot create invalid token fixture\n");
                    break;
                }
            }
            Started = pWithToken(Event ? Event : User->Token, 0, Path, Command,
                                 CREATE_NO_WINDOW | CREATE_SUSPENDED, NULL, NULL,
                                 &Startup, &Process);
        }
        Error = GetLastError();
        if (Event)
            CloseHandle(Event);
        if (!Started && i == 0 && Error == ERROR_PRIVILEGE_NOT_HELD)
        {
            skip("CreateProcessAsUserW requires caller privileges\n");
            continue;
        }
        ok(Started == (i != 3), "%s returned %d, error %lu\n", Names[i], Started, Error);
        if (!Started)
            continue;

        ok(Process.dwProcessId && Process.dwProcessId == GetProcessId(Process.hProcess),
           "%s returned an inconsistent process ID\n", Names[i]);
        ok(Process.dwThreadId != 0, "%s returned no thread ID\n", Names[i]);
        ok(CloseHandle(Process.hThread), "%s returned an unusable thread handle\n", Names[i]);
        if (i >= 2)
        {
            /* WithToken does not grant the user access to the caller's desktop.
             * Check the primary token before desktop initialization instead. */
            HANDLE Token;
            BOOL Opened = OpenProcessToken(Process.hProcess, TOKEN_QUERY, &Token);
            /* On 5.2 the caller may lack query access. Try as this test user. */
            if (!Opened && GetLastError() == ERROR_ACCESS_DENIED && i == 2 &&
                ImpersonateLoggedOnUser(User->Token))
            {
                Opened = OpenProcessToken(Process.hProcess, TOKEN_QUERY, &Token);
                Error = GetLastError();
                if (!RevertToSelf())
                    ExitProcess(1);
                if (!Opened)
                    SetLastError(Error);
            }
            if (Opened)
            {
                ok(HasIdentity(Token, User->Info->usri23_user_sid),
                   "%s assigned the wrong primary token\n", Names[i]);
                CloseHandle(Token);
            }
            else
                ok(0, "Cannot query child token, error %lu\n", GetLastError());
            ok(TerminateProcess(Process.hProcess, 0), "Cannot stop suspended child, error %lu\n",
               GetLastError());
        }
        Result = WaitForSingleObject(Process.hProcess, 10000);
        ok(Result == WAIT_OBJECT_0, "%s wait returned %lu\n", Names[i], Result);
        if (Result == WAIT_OBJECT_0 && i < 2)
        {
            DWORD Code = 0;
            BOOL Exited = GetExitCodeProcess(Process.hProcess, &Code);
            ok(Exited && Code == 38, "%s child identity result %lu\n", Names[i], Code);
        }
        else if (Result == WAIT_TIMEOUT)
        {
            TerminateProcess(Process.hProcess, 1);
            WaitForSingleObject(Process.hProcess, 1000);
        }
        CloseHandle(Process.hProcess);
    }
    if (is_reactos())
    {
        PROCESS_INFORMATION Process = {0};
        HANDLE Impersonation;

        /* Fail after the suspended child exists, before its primary token is installed. */
        if (DuplicateToken(User->Token, SecurityImpersonation, &Impersonation))
        {
            Started = CreateProcessAsUserW(Impersonation, Path, NULL, NULL, NULL, FALSE,
                                           CREATE_SUSPENDED, NULL, NULL, &Startup, &Process);
            Error = GetLastError();
            CloseHandle(Impersonation);
            ok(!Started, "Accepted an impersonation token as primary\n");
            if (Started)
            {
                TerminateProcess(Process.hProcess, 1);
                CloseHandle(Process.hThread);
                CloseHandle(Process.hProcess);
            }
            else
            {
                ok_int(Error, ERROR_BAD_TOKEN_TYPE);
                ok(!Process.hProcess && !Process.hThread && !Process.dwProcessId &&
                   !Process.dwThreadId, "Failed setup returned child information\n");
            }
        }
        else
            ok(0, "Cannot duplicate test token, error %lu\n", GetLastError());

        if (pWithToken)
        {
            WCHAR Block[] = L"LSA_TEST_VALUE=child\0";
            DWORD Code;

            if (SUCCEEDED(StringCchPrintfW(Command, ARRAYSIZE(Command),
                                           L"\"%ls\" AlternateLogon --environment", Path)))
            {
                Started = pWithToken(User->Token, 0, Path, Command,
                                     CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                                     Block, NULL, &Startup, &Process);
                ok(Started, "WithToken environment launch failed, error %lu\n", GetLastError());
                if (Started)
                {
                    if (WaitForSingleObject(Process.hProcess, 10000) != WAIT_OBJECT_0)
                    {
                        ok(0, "Environment child timed out\n");
                        TerminateProcess(Process.hProcess, 1);
                    }
                    else
                        ok(GetExitCodeProcess(Process.hProcess, &Code) && Code == 38,
                           "Child did not receive the supplied environment\n");
                    CloseHandle(Process.hThread);
                    CloseHandle(Process.hProcess);
                }
            }
            ZeroMemory(&Process, sizeof(Process));
            Started = pWithToken(User->Token, LOGON_WITH_PROFILE, Path, NULL, CREATE_SUSPENDED,
                                 NULL, NULL, &Startup, &Process);
            Error = GetLastError();
            ok(!Started, "Unsupported profile launch succeeded\n");
            if (Started)
            {
                TerminateProcess(Process.hProcess, 1);
                CloseHandle(Process.hThread);
                CloseHandle(Process.hProcess);
            }
            else
            {
                ok_int(Error, ERROR_NOT_SUPPORTED);
                ok(!Process.hProcess && !Process.hThread && !Process.dwProcessId &&
                   !Process.dwThreadId, "Unsupported launch returned child information\n");
            }
        }
    }
    LocalFree(Sid);
}

static BOOL
CreateTestUser(TEST_USER *User, DWORD Index, PCWSTR AdminGroup, PWSTR Computer, PSID AdminSid)
{
    USER_INFO_1 Account = {0};
    TOKEN_STATISTICS Stats;
    BYTE Groups[4096];
    PTOKEN_GROUPS List = (PTOKEN_GROUPS)Groups;
    DWORD i, Size, Status;
    BOOL Member = FALSE;

    StringCchPrintfW(User->Name, ARRAYSIZE(User->Name), L"Ros38_%08lx_%lu",
                     GetCurrentProcessId(), Index);
    if (!RtlGenRandom(User->Password, sizeof(User->Password)))
    {
        ok(0, "Cannot generate a temporary password\n");
        return FALSE;
    }
    for (i = 0; i < ARRAYSIZE(User->Password) - 1; ++i)
        User->Password[i] = L'A' + User->Password[i] % 26;
    User->Password[0] = L'a';
    User->Password[1] = L'5';
    User->Password[2] = L'!';
    User->Password[i] = 0;
    Account.usri1_name = User->Name;
    Account.usri1_password = User->Password;
    Account.usri1_priv = USER_PRIV_USER;
    Account.usri1_flags = UF_NORMAL_ACCOUNT | UF_SCRIPT;
    Status = NetUserAdd(NULL, 1, (LPBYTE)&Account, NULL);
    ok(Status == NERR_Success, "NetUserAdd returned %lu\n", Status);
    if (Status != NERR_Success)
        return FALSE;
    User->Created = TRUE;
    Status = NetUserGetInfo(NULL, User->Name, 23, (LPBYTE *)&User->Info);
    ok(Status == NERR_Success, "NetUserGetInfo returned %lu\n", Status);
    if (Status != NERR_Success)
        return FALSE;
    if (!Index)
    {
        LOCALGROUP_MEMBERS_INFO_0 Entry = {User->Info->usri23_user_sid};
        Status = NetLocalGroupAddMembers(NULL, AdminGroup, 0, (LPBYTE)&Entry, 1);
        ok(Status == NERR_Success, "NetLocalGroupAddMembers returned %lu\n", Status);
        if (Status != NERR_Success)
            return FALSE;
    }
    if (!LogonUserW(User->Name, Computer, User->Password, LOGON32_LOGON_INTERACTIVE,
                    LOGON32_PROVIDER_DEFAULT, &User->Token) ||
        !GetTokenInformation(User->Token, TokenStatistics, &Stats, sizeof(Stats), &Size) ||
        !GetTokenInformation(User->Token, TokenGroups, Groups, sizeof(Groups), &Size))
    {
        ok(0, "Cannot obtain logon token for user %lu, error %lu\n", Index, GetLastError());
        return FALSE;
    }
    User->Id = Stats.AuthenticationId;
    ok(HasIdentity(User->Token, User->Info->usri23_user_sid), "Wrong logon SID\n");
    /* A filtered Windows token may carry the Administrators SID as deny-only. */
    for (i = 0; i < List->GroupCount; ++i)
        if (EqualSid(List->Groups[i].Sid, AdminSid))
            Member = TRUE;
    ok(Member == (Index == 0), "Unexpected Administrators membership for user %lu\n", Index);
    return TRUE;
}

static NTSTATUS
SessionStatus(TEST_USER *User)
{
    PSECURITY_LOGON_SESSION_DATA Data = NULL;
    NTSTATUS Status = LsaGetLogonSessionData(&User->Id, &Data);

    if (Data)
        LsaFreeReturnBuffer(Data);
    return Status;
}

START_TEST(AlternateLogon)
{
    TEST_USER Users[3] = {0};
    WCHAR Enabled[2], Computer[MAX_COMPUTERNAME_LENGTH + 1], Group[256], Domain[256];
    BYTE AdminSid[SECURITY_MAX_SID_SIZE];
    DWORD Size = sizeof(AdminSid), GroupSize = ARRAYSIZE(Group), DomainSize = ARRAYSIZE(Domain);
    SID_NAME_USE Use;
    DWORD i, j, Start;
    NTSTATUS Status;
    char **Argv;
    int Argc = winetest_get_mainargs(&Argv);

    if (Argc == 4 && !strcmp(Argv[2], "--child"))
        CheckChild(Argv[3]);
    if (Argc == 3 && !strcmp(Argv[2], "--environment"))
    {
        WCHAR Value[8];
        ExitProcess(GetEnvironmentVariableW(L"LSA_TEST_VALUE", Value, ARRAYSIZE(Value)) == 5 &&
                    !lstrcmpW(Value, L"child") ? 38 : 1);
    }
    if (Argc != 2 ||
        GetEnvironmentVariableW(L"ROSTESTS_DISPOSABLE_LOGON", Enabled, ARRAYSIZE(Enabled)) != 1 ||
        Enabled[0] != L'1')
    {
        skip("Requires an elevated disposable guest with ROSTESTS_DISPOSABLE_LOGON=1\n");
        return;
    }
    pWithToken = (void *)GetProcAddress(GetModuleHandleW(L"advapi32.dll"),
                                        "CreateProcessWithTokenW");
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, AdminSid, &Size) ||
        !LookupAccountSidW(NULL, AdminSid, Group, &GroupSize, Domain, &DomainSize, &Use))
    {
        ok(0, "Cannot identify the Administrators group, error %lu\n", GetLastError());
        return;
    }
    Size = ARRAYSIZE(Computer);
    if (!GetComputerNameW(Computer, &Size))
    {
        ok(0, "Cannot query computer name, error %lu\n", GetLastError());
        return;
    }
    for (i = 0; i < ARRAYSIZE(Users); ++i)
    {
        if (!CreateTestUser(&Users[i], i, Group, Computer, AdminSid))
            goto Cleanup;
        for (j = 0; j < i; ++j)
            ok(!RtlEqualLuid(&Users[i].Id, &Users[j].Id), "Shared authentication LUID\n");
    }
    for (i = 0; i < ARRAYSIZE(Users); ++i)
    {
        trace("Testing user %lu (%s)\n", i, i ? "ordinary" : "administrator");
        ok_hex(SessionStatus(&Users[i]), STATUS_SUCCESS);
        TestLaunch(&Users[i], Computer);
        CloseHandle(Users[i].Token);
        Users[i].Token = NULL;
        Start = GetTickCount();
        while ((Status = SessionStatus(&Users[i])) == STATUS_SUCCESS &&
               GetTickCount() - Start < 5000)
            Sleep(100);
        ok_hex(Status, STATUS_NO_SUCH_LOGON_SESSION);
        for (j = i + 1; j < ARRAYSIZE(Users); ++j)
            ok_hex(SessionStatus(&Users[j]), STATUS_SUCCESS);
    }

Cleanup:
    for (i = 0; i < ARRAYSIZE(Users); ++i)
    {
        SecureZeroMemory(Users[i].Password, sizeof(Users[i].Password));
        if (Users[i].Token)
            CloseHandle(Users[i].Token);
        if (Users[i].Info)
            NetApiBufferFree(Users[i].Info);
        if (Users[i].Created)
        {
            PUSER_INFO_23 Check = NULL;
            ok_int(NetUserDel(NULL, Users[i].Name), NERR_Success);
            ok_int(NetUserGetInfo(NULL, Users[i].Name, 23, (LPBYTE *)&Check), NERR_UserNotFound);
            if (Check)
                NetApiBufferFree(Check);
        }
    }
}
