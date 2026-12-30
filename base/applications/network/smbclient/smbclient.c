/*
 * PROJECT:     ReactOS Applications
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     SMB command line, shell and transfer handling
 * COPYRIGHT:   Copyright 2026 ReactOS contributors
 * CONTRIBUTOR: Samuel Serapion (2026)
 */

#include "smbclient.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <smb2/smb2.h>
#include <smb2/libsmb2.h>

static const SMB_BACKEND *Backend = &Smb2;

static int
Usage(int Result)
{
    puts("Usage: smbclient (-U USER [-W DOMAIN] | -N) [-e] [-m VERSION] COMMAND");
    puts("  Default: SMB2/3. Use -m 2.1 or -m 3.1.1 to require that version.");
    puts("  -e, --encrypt  Require SMB3 encryption with -U. No plaintext fallback.");
#ifdef WITH_SMB1
    puts("  -m NT1 or -m 1.0 selects signed SMB1. Use -U for shares and file commands.");
    puts("  -m NT1 negotiate SERVER   (no credentials)");
#endif
    puts("  shares SERVER");
    puts("  shell SERVER SHARE");
    puts("  ls SERVER SHARE [DIRECTORY]");
    puts("  get SERVER SHARE REMOTE LOCAL");
    puts("  put SERVER SHARE LOCAL REMOTE");
    puts("  mkdir SERVER SHARE DIRECTORY");
    puts("-U reads one password line from stdin and requires signing. -N selects Guest.");
    puts("Transfers create new files only. Use / between remote path components.");
    return Result;
}

BOOL
ReadPassword(char *Password)
{
    HANDLE Input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD Mode, Count, Length = 0;
    char Ch;

    if (GetConsoleMode(Input, &Mode))
    {
        WCHAR Wide[512];
        DWORD Flags = (Mode | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT) & ~ENABLE_ECHO_INPUT;

        if (!SetConsoleMode(Input, Flags))
            return FALSE;
        fprintf(stderr, "Password: ");
        fflush(stderr);
        if (ReadConsoleW(Input, Wide, ARRAYSIZE(Wide), &Count, NULL) &&
            Count && Wide[Count - 1] == L'\n')
        {
            --Count;
            if (Count && Wide[Count - 1] == L'\r')
                --Count;
            if (Count)
                Length = WideCharToMultiByte(CP_UTF8, 0, Wide, Count, Password,
                                             PASSWORD_SIZE - 1, NULL, NULL);
        }
        SecureZeroMemory(Wide, sizeof(Wide));
        if (!SetConsoleMode(Input, Mode))
            Length = 0;
        fputc('\n', stderr);
    }
    else if (GetFileType(Input) != FILE_TYPE_CHAR)
    {
        DWORD Used = 0;
        while (ReadFile(Input, &Ch, 1, &Count, NULL) && Count == 1)
        {
            if (Ch == '\n')
            {
                Length = Used;
                if (Length && Password[Length - 1] == '\r')
                    --Length;
                break;
            }
            if (!Ch || Used == PASSWORD_SIZE - 1)
                break;
            Password[Used++] = Ch;
        }
    }
    if (!Length || memchr(Password, 0, Length))
    {
        fputs("Expected a nonempty password line on stdin.\n", stderr);
        return FALSE;
    }
    Password[Length] = 0;
    return TRUE;
}

static int
Transfer(const char *Local, const char *Remote, BOOL Upload)
{
    unsigned char Buffer[32768];
    BOOL Opened = FALSE;
    HANDLE Handle = INVALID_HANDLE_VALUE;
    LARGE_INTEGER Size;
    uint64_t Offset = 0, Length = 0;
    DWORD Count, Done;
    int Status, Failed = 1;
    BOOL Created = FALSE;

    if (Upload)
    {
        Handle = CreateFileA(Local, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                             FILE_ATTRIBUTE_NORMAL, NULL);
        if (Handle == INVALID_HANDLE_VALUE || GetFileType(Handle) != FILE_TYPE_DISK ||
            !GetFileSizeEx(Handle, &Size))
            goto LocalError;
        Length = Size.QuadPart;
    }
    Opened = Backend->Open(Remote, Upload, &Length);
    if (!Opened)
        goto Done;
    if (!Upload)
    {
        Handle = CreateFileA(Local, GENERIC_WRITE, 0, NULL, CREATE_NEW,
                             FILE_ATTRIBUTE_NORMAL, NULL);
        if (Handle == INVALID_HANDLE_VALUE)
            goto LocalError;
        if (GetFileType(Handle) != FILE_TYPE_DISK)
        {
            fputs("A disk file is required for downloads.\n", stderr);
            goto Done;
        }
    }
    Created = TRUE;

    while (Offset < Length)
    {
        Count = (DWORD)min(Length - Offset, sizeof(Buffer));
        if (Upload)
        {
            if (!ReadFile(Handle, Buffer, Count, &Done, NULL) || !Done)
                goto LocalError;
            Count = Done;
            for (Done = 0; Done < Count; Done += Status)
            {
                Status = Backend->Write(Buffer + Done, Count - Done, Offset + Done);
                if (Status <= 0 || (DWORD)Status > Count - Done)
                    goto Done;
            }
        }
        else
        {
            Status = Backend->Read(Buffer, Count, Offset);
            if (Status <= 0 || (DWORD)Status > Count)
                goto Done;
            Count = Status;
            if (!WriteFile(Handle, Buffer, Count, &Done, NULL) || Done != Count)
                goto LocalError;
        }
        Offset += Count;
    }
    if (!Upload && !FlushFileBuffers(Handle))
        goto LocalError;
    Failed = 0;
    goto Done;

LocalError:
    fprintf(stderr, "Local file error %lu: %s\n", GetLastError(), Local);
Done:
    if (Opened && !Backend->Close(Upload))
        Failed = 1;
    if (Handle != INVALID_HANDLE_VALUE && !CloseHandle(Handle))
        Failed = 1;
    if (!Failed)
        printf("%s %I64u bytes\n", Upload ? "Uploaded" : "Downloaded", Offset);
    else if (Created)
        fprintf(stderr, "Destination may be incomplete: %s\n", Upload ? Remote : Local);
    return Failed;
}

#define SHELL_LIMIT 4096

static void
ShellHelp(void)
{
    puts("pwd | cd DIRECTORY | ls [DIRECTORY] | mkdir DIRECTORY | rmdir DIRECTORY");
    puts("get REMOTE LOCAL | put LOCAL REMOTE | rename OLD NEW | delete FILE");
    puts("help | quit | exit   (quote paths with spaces, use / for the share root)");
}

/* Preserve backslashes in local paths. Quotes surround a complete argument. */
static int
SplitLine(char *Line, char **Args)
{
    int Count = 0;
    char *End;

    for (;;)
    {
        Line += strspn(Line, " \t");
        if (!*Line)
            return Count;
        if (Count == 3)
            return -1;
        if (*Line == '"')
        {
            End = strchr(++Line, '"');
            if (!End || End == Line || (End[1] && End[1] != ' ' && End[1] != '\t'))
                return -1;
        }
        else
        {
            End = Line + strcspn(Line, " \t\"");
            if (*End == '"')
                return -1;
        }
        Args[Count++] = Line;
        if (!*End)
            return Count;
        *End = 0;
        Line = End + 1;
    }
}

/* Both backends take share-relative paths. An empty string denotes the root. */
static BOOL
RemotePath(char *Path, const char *Cwd, const char *Input, BOOL RequireName)
{
    size_t Used, Length;
    char *Slash;
    BOOL Named = FALSE;

    strcpy(Path, (*Input == '/' || *Input == '\\') ? "" : Cwd);
    Used = strlen(Path);
    while (*Input)
    {
        Length = strcspn(Input, "/\\");
        Named = FALSE;
        if (Length == 2 && !strncmp(Input, "..", 2))
        {
            if (!Used)
                return FALSE;
            Slash = strrchr(Path, '/');
            Used = Slash ? (size_t)(Slash - Path) : 0;
        }
        else if (Length && !(Length == 1 && *Input == '.'))
        {
            if (Used + (Used != 0) + Length >= SHELL_LIMIT)
                return FALSE;
            if (Used)
                Path[Used++] = '/';
            memcpy(Path + Used, Input, Length);
            Used += Length;
            Named = TRUE;
        }
        Path[Used] = 0;
        Input += Length;
        if (*Input)
        {
            Named = FALSE;
            ++Input;
        }
    }
    return !RequireName || (Named && Used);
}

static int
ShellCommand(char *Cwd, int Count, char **Args)
{
    char Path[SHELL_LIMIT], Destination[SHELL_LIMIT];
    const char *Verb = Args[0];
    BOOL Cd = !_stricmp(Verb, "cd");
    BOOL List = !_stricmp(Verb, "ls");
    BOOL Get = !_stricmp(Verb, "get");
    BOOL Put = !_stricmp(Verb, "put");
    BOOL Rename = !_stricmp(Verb, "rename");
    BOOL Mkdir = !_stricmp(Verb, "mkdir");
    BOOL Rmdir = !_stricmp(Verb, "rmdir");
    BOOL Delete = !_stricmp(Verb, "delete");
    BOOL Ok;

    if (Count == 1 && !_stricmp(Verb, "pwd"))
    {
        printf("/%s\n", Cwd);
        return 0;
    }
    if (Count == 1 && !_stricmp(Verb, "help"))
    {
        ShellHelp();
        return 0;
    }
    if (!((List && Count <= 2) || ((Cd || Mkdir || Rmdir || Delete) && Count == 2) ||
          ((Get || Put || Rename) && Count == 3)))
    {
        fputs("Invalid command or arguments. Type help for syntax.\n", stderr);
        return 1;
    }

    if (!RemotePath(Path, Cwd, Count == 1 ? "." : Args[Put ? 2 : 1], !Cd && !List) ||
        (Rename && !RemotePath(Destination, Cwd, Args[2], TRUE)))
    {
        fputs("Invalid remote path or path outside the share.\n", stderr);
        return 1;
    }
    if (Cd || Delete || Rmdir)
    {
        if (!*Path)
        {
            Cwd[0] = 0;
            return 0;
        }
        if (!Backend->Path(Delete ? SmbFile : SmbDirectory, Path, NULL))
            goto Error;
        if (Cd)
        {
            strcpy(Cwd, Path);
            return 0;
        }
    }
    if (Rmdir || Rename)
    {
        size_t Length = strlen(Path);
        if (!_strnicmp(Cwd, Path, Length) && (!Cwd[Length] || Cwd[Length] == '/'))
        {
            fputs("Change out of that directory first.\n", stderr);
            return 1;
        }
    }

    if (Get || Put)
        Ok = !Transfer(Args[Put ? 1 : 2], Path, Put);
    else
        Ok = Backend->Path(List ? SmbList : Mkdir ? SmbMkdir : Rename ? SmbRename :
                           Delete ? SmbDelete : SmbRmdir, Path, Rename ? Destination : NULL);
    if (Ok)
        return 0;
Error:
    fprintf(stderr, "%s failed.\n", Verb);
    return 1;
}

static int
RunCommands(BOOL Interactive)
{
    char Cwd[SHELL_LIMIT] = "", Line[SHELL_LIMIT], *Args[3];
    int Count, Ch;
    size_t Used;

    if (Interactive)
        ShellHelp();
    for (;;)
    {
        if (Interactive)
        {
            printf("smb:/%s> ", Cwd);
            fflush(stdout);
        }
        Used = 0;
        while ((Ch = getchar()) != EOF && Ch != '\n')
        {
            if (!Ch || Used == sizeof(Line) - 1)
            {
                fputs("Invalid or overlong command line.\n", stderr);
                return 1;
            }
            Line[Used++] = (char)Ch;
        }
        if (ferror(stdin))
            return 1;
        if (Ch == EOF)
        {
            if (!Used)
                return 0;
            fputs("Incomplete command. End each line with a newline.\n", stderr);
            return 1;
        }
        if (Used && Line[Used - 1] == '\r')
            --Used;
        Line[Used] = 0;
        Count = SplitLine(Line, Args);
        if (!Count)
            continue;
        if (Count == 1 && (!_stricmp(Args[0], "quit") || !_stricmp(Args[0], "exit")))
            return 0;
        if (Count < 0)
            fputs("Bad quoting or too many arguments.\n", stderr);
        else if (!ShellCommand(Cwd, Count, Args))
            continue;

        /* Do not run a script's remaining commands in the wrong directory after a failure. */
        if (!Interactive)
            return 1;
    }
}

static int
Shell(void)
{
    HANDLE Input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD Mode;
    int Result;

    if (!GetConsoleMode(Input, &Mode))
        return RunCommands(FALSE);

    /* ReactOS only appends LF on Enter when processed input is enabled. */
    if (!SetConsoleMode(Input, Mode | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT |
                               ENABLE_ECHO_INPUT))
        return 1;
    Result = RunCommands(TRUE);
    if (!SetConsoleMode(Input, Mode))
        return 1;
    return Result;
}

int main(int argc, char **argv)
{
    enum smb2_negotiate_version Dialect = SMB2_VERSION_ANY;
    const char *User = NULL, *Domain = NULL, *Command, *Share;
    BOOL Legacy = FALSE, Probe = FALSE, Encrypt = FALSE;
    BOOL Guest = FALSE, Shares, List, Get, Put, Mkdir, RunShell;
    WSADATA Data;
    int Index, Result = 1;

    if (argc == 2 && !strcmp(argv[1], "--help"))
        return Usage(0);
    for (Index = 1; Index < argc; ++Index)
        if (!*argv[Index])
            return Usage(2);

    ++argv;
    --argc;
    while (argc && argv[0][0] == '-')
    {
        if ((!strcmp(argv[0], "-e") || !strcmp(argv[0], "--encrypt")) && !Encrypt)
        {
            Encrypt = TRUE;
            ++argv;
            --argc;
            continue;
        }
        if (!strcmp(argv[0], "-N") && !Guest)
        {
            Guest = TRUE;
            ++argv;
            --argc;
            continue;
        }
        if (argc < 2)
            return Usage(2);
        if (!strcmp(argv[0], "-U") && !User)
            User = argv[1];
        else if (!strcmp(argv[0], "-W") && !Domain)
            Domain = argv[1];
        else if (!strcmp(argv[0], "-m") && !Legacy && Dialect == SMB2_VERSION_ANY)
        {
#ifdef WITH_SMB1
            if (!_stricmp(argv[1], "NT1") || !strcmp(argv[1], "1.0"))
            {
                Legacy = TRUE;
                Backend = &Smb1;
            }
            else
#endif
            if (!strcmp(argv[1], "2.1"))
                Dialect = SMB2_VERSION_0210;
            else if (!strcmp(argv[1], "3.1.1"))
                Dialect = SMB2_VERSION_0311;
            else
                return Usage(2);
        }
        else
            return Usage(2);
        argv += 2;
        argc -= 2;
    }
    if (argc < 2)
        return Usage(2);
    if (Encrypt && (!User || Guest || Legacy || Dialect == SMB2_VERSION_0210))
    {
        fputs("Encryption requires -U and SMB3. Omit -m or use -m 3.1.1.\n", stderr);
        return 2;
    }
    Command = argv[0];
    Probe = Legacy && !strcmp(Command, "negotiate") && argc == 2;
    if (Probe ? (User || Guest || Domain) : (User ? Guest : (!Guest || Domain || Legacy)))
        return Usage(2);
    Shares = !strcmp(Command, "shares") && argc == 2;
    RunShell = !strcmp(Command, "shell") && argc == 3;
    List = !strcmp(Command, "ls") && (argc == 3 || argc == 4);
    Get = !strcmp(Command, "get") && argc == 5;
    Put = !strcmp(Command, "put") && argc == 5;
    Mkdir = !strcmp(Command, "mkdir") && argc == 4;
    if (!Probe && !Shares && !RunShell && !List && !Get && !Put && !Mkdir)
        return Usage(2);
    Share = Probe ? NULL : Shares ? "IPC$" : argv[2];

    if (getenv("NTLM_USER_FILE"))
    {
        fputs("Unset NTLM_USER_FILE before running smbclient.\n", stderr);
        return 2;
    }
    if (WSAStartup(MAKEWORD(2, 2), &Data))
        return 1;
    Result = Backend->Connect(argv[1], Share, User, Domain, Dialect, Encrypt);
    if (!Result && !Probe)
    {
        if (Shares)
            Result = !Backend->ListShares();
        else if (RunShell)
            Result = Shell();
        else
        {
            char Cwd[SHELL_LIMIT] = "";
            char *Args[] = {argv[0], argc > 3 ? argv[3] : NULL, argc > 4 ? argv[4] : NULL};
            Result = ShellCommand(Cwd, argc - 2, Args);
        }
    }
    if (!Backend->Disconnect())
    {
        fputs("Disconnect failed.\n", stderr);
        Result = 1;
    }
    WSACleanup();
    return Result;
}
