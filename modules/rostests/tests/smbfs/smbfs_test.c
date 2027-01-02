/*
 * PROJECT:     ReactOS Tests
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Exercise synthetic and remote SMBFS drives through Win32
 * COPYRIGHT:   Copyright 2026 ReactOS contributors
 * CONTRIBUTOR: Samuel Serapion (2026)
 */

#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#define CHECK(Expr) do { if (!(Expr)) return Failed(__LINE__, #Expr, GetLastError()); } while (0)

static int
Failed(int Line, const char *Expression, DWORD Error)
{
    printf("SMBFS FAIL line %d: %s (last error %lu)\n", Line, Expression, Error);
    fflush(stdout);
    return 1;
}

static HANDLE
Open(PCWSTR Path, DWORD Access)
{
    return CreateFileW(Path, Access, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
}

static HANDLE
CreateNew(PCWSTR Path)
{
    return CreateFileW(Path, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                       CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
}

static int
TestWrites(void)
{
    static const WCHAR Directory[] = L"Z:\\smbfs-qa";
    static const WCHAR Source[] = L"Z:\\smbfs-qa\\new.bin";
    static const WCHAR Renamed[] = L"Z:\\smbfs-qa\\renamed.bin";
    static const BYTE Patch[] = "SMBFS-QA";
    const DWORD PatchOffset = 4 * 65536 - 3;
    static BYTE Data[4 * 65536 + 37];
    BYTE Original[sizeof(Patch)];
    LARGE_INTEGER Offset;
    HANDLE File;
    DWORD Count, Index;

    CHECK(CreateDirectoryW(Directory, NULL));
    File = CreateNew(Source);
    CHECK(File != INVALID_HANDLE_VALUE);
    for (Index = 0; Index < sizeof(Data); ++Index)
        Data[Index] = (BYTE)(Index % 251);
    CHECK(WriteFile(File, Data, sizeof(Data), &Count, NULL) && Count == sizeof(Data));
    CHECK(GetFileSizeEx(File, &Offset) && Offset.QuadPart == sizeof(Data));

    memcpy(Original, Data + PatchOffset, sizeof(Original));
    Offset.QuadPart = PatchOffset;
    CHECK(SetFilePointerEx(File, Offset, NULL, FILE_BEGIN));
    CHECK(WriteFile(File, Patch, sizeof(Patch), &Count, NULL) && Count == sizeof(Patch));

    /* Read from zero so the 256 KiB batch boundary splits the patch. */
    Offset.QuadPart = 0;
    CHECK(SetFilePointerEx(File, Offset, NULL, FILE_BEGIN));
    ZeroMemory(Data, sizeof(Data));
    CHECK(ReadFile(File, Data, sizeof(Data), &Count, NULL) && Count == sizeof(Data));
    CHECK(!memcmp(Data + PatchOffset, Patch, sizeof(Patch)));
    memcpy(Data + PatchOffset, Original, sizeof(Original));
    for (Index = 0; Index < Count; ++Index)
        CHECK(Data[Index] == Index % 251);

    Offset.QuadPart = PatchOffset;
    CHECK(SetFilePointerEx(File, Offset, NULL, FILE_BEGIN));
    CHECK(WriteFile(File, Original, sizeof(Original), &Count, NULL));
    CHECK(Count == sizeof(Original));
    CHECK(FlushFileBuffers(File));
    CHECK(CloseHandle(File));
    puts("SMBFS create, write, seek and flush PASS");
    fflush(stdout);

    CHECK(CreateNew(Source) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_EXISTS);
    CHECK(MoveFileW(Source, Renamed));
    CHECK(Open(Source, GENERIC_READ) == INVALID_HANDLE_VALUE);
    CHECK(GetLastError() == ERROR_FILE_NOT_FOUND);
    File = Open(Renamed, GENERIC_READ);
    CHECK(File != INVALID_HANDLE_VALUE);
    CHECK(GetFileSizeEx(File, &Offset) && Offset.QuadPart == sizeof(Data));
    ZeroMemory(Data, sizeof(Data));
    CHECK(ReadFile(File, Data, sizeof(Data), &Count, NULL) && Count == sizeof(Data));
    for (Index = 0; Index < Count; ++Index)
        CHECK(Data[Index] == Index % 251);
    CHECK(CloseHandle(File));
    CHECK(DeleteFileW(Renamed));
    CHECK(RemoveDirectoryW(Directory));
    puts("SMBFS collision, rename, readback and removal PASS");
    fflush(stdout);

    File = CreateNew(L"Z:\\proof.bin");
    CHECK(File != INVALID_HANDLE_VALUE);
    /* Preserve the fixture's documents\\example.bin comparison. */
    CHECK(WriteFile(File, Data, 65573, &Count, NULL) && Count == 65573);
    CHECK(FlushFileBuffers(File));
    CHECK(CloseHandle(File));
    puts("SMBFS WRITE PASS");
    fflush(stdout);
    return 0;
}

static int
TestWatch(void)
{
    static OVERLAPPED Watch;
    static DWORD Buffer[1024];
    HANDLE File, Directory;
    DWORD Count;
    BYTE First;

    File = CreateFileW(L"Z:\\Welcome.txt", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                       NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(File != INVALID_HANDLE_VALUE && GetLastError() == ERROR_ALREADY_EXISTS);
    CHECK(ReadFile(File, &First, 1, &Count, NULL) && Count == 1);
    CHECK(CloseHandle(File));
    puts("SMBFS OPEN_ALWAYS PASS");

    Directory = CreateFileW(L"Z:\\", FILE_LIST_DIRECTORY,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                            NULL);
    CHECK(Directory != INVALID_HANDLE_VALUE);
    Watch.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(Watch.hEvent != NULL);
    CHECK(ReadDirectoryChangesW(Directory, Buffer, sizeof(Buffer), FALSE,
                                FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &Watch, NULL));
    CHECK(WaitForSingleObject(Watch.hEvent, 500) == WAIT_TIMEOUT);
    puts("SMBFS watch ready");
    fflush(stdout);
    CHECK(WaitForSingleObject(Watch.hEvent, 20000) == WAIT_OBJECT_0);
    CHECK(GetOverlappedResult(Directory, &Watch, &Count, FALSE));
    CHECK(Count == 0); /* The watcher requests a rescan. */
    CHECK(GetFileAttributesW(L"Z:\\watch-test.txt") != INVALID_FILE_ATTRIBUTES);
    CHECK(ResetEvent(Watch.hEvent));
    CHECK(ReadDirectoryChangesW(Directory, Buffer, sizeof(Buffer), FALSE,
                                FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &Watch, NULL));
    CHECK(CancelIo(Directory));
    CHECK(WaitForSingleObject(Watch.hEvent, 5000) == WAIT_OBJECT_0);
    CHECK(!GetOverlappedResult(Directory, &Watch, &Count, FALSE));
    CHECK(GetLastError() == ERROR_OPERATION_ABORTED);
    CHECK(CloseHandle(Watch.hEvent));
    CHECK(CloseHandle(Directory));
    puts("SMBFS directory change and cancellation PASS");
    return 0;
}

int
main(int argc, char **argv)
{
    static const WCHAR Hello[] = L"Z:\\hello.txt";
    static const char Text[] = "Hello from SMBFS!\r\n";
    WCHAR Label[MAX_PATH];
    WIN32_FIND_DATAW Entry;
    BY_HANDLE_FILE_INFORMATION Info, Other;
    HANDLE Search, First, Second, File;
    DWORD Count, Error, Index, Files = 0, Dirs = 0, Entries = 0;
    LARGE_INTEGER Offset;
    static BYTE Buffer[65573];
    BOOL Write = argc == 2 && !strcmp(argv[1], "--write");
    BOOL Remote = Write || (argc == 2 && !strcmp(argv[1], "--remote"));

    if (argc == 2 && !strcmp(argv[1], "--watch"))
        return TestWatch();
    if (argc != 1 && !Remote)
        return 2;

    CHECK(GetDriveTypeW(L"Z:\\") == DRIVE_REMOTE);
    CHECK(GetVolumeInformationW(L"Z:\\", Label, MAX_PATH, NULL, NULL, NULL, NULL, 0));
    CHECK(!wcscmp(Label, L"SMBFS"));

    Search = FindFirstFileW(L"Z:\\*", &Entry);
    CHECK(Search != INVALID_HANDLE_VALUE);
    do
    {
        CHECK(++Entries <= 4);
        if (!wcscmp(Entry.cFileName, L"hello.txt"))
        {
            CHECK(!(Entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY));
            ++Files;
        }
        else if (!wcscmp(Entry.cFileName, L"documents"))
        {
            CHECK(Entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY);
            ++Dirs;
        }
        else
            CHECK(!wcscmp(Entry.cFileName, L".") || !wcscmp(Entry.cFileName, L".."));
    } while (FindNextFileW(Search, &Entry));
    CHECK(GetLastError() == ERROR_NO_MORE_FILES);
    CHECK(FindClose(Search));
    CHECK(Files == 1 && Dirs == 1);

    Search = FindFirstFileW(L"Z:\\documents\\*.bin", &Entry);
    CHECK(Search != INVALID_HANDLE_VALUE);
    CHECK(!wcscmp(Entry.cFileName, L"example.bin"));
    CHECK(Entry.nFileSizeHigh == 0 && Entry.nFileSizeLow == 65573);
    CHECK(!FindNextFileW(Search, &Entry) && GetLastError() == ERROR_NO_MORE_FILES);
    CHECK(FindClose(Search));
    Search = FindFirstFileW(L"Z:\\*.bin", &Entry);
    CHECK(Search == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(Open(L"Z:\\missing.txt", GENERIC_READ) == INVALID_HANDLE_VALUE);
    CHECK(GetLastError() == ERROR_FILE_NOT_FOUND);

    First = Open(Hello, GENERIC_READ);
    CHECK(First != INVALID_HANDLE_VALUE);
    Second = Open(Hello, GENERIC_READ);
    CHECK(Second != INVALID_HANDLE_VALUE);
    CHECK(GetFileInformationByHandle(First, &Info));
    CHECK(GetFileInformationByHandle(Second, &Other));
    CHECK(Info.nFileIndexHigh || Info.nFileIndexLow);
    CHECK(Info.nFileIndexHigh == Other.nFileIndexHigh && Info.nFileIndexLow == Other.nFileIndexLow);
    CHECK(Info.nFileSizeHigh == 0 && Info.nFileSizeLow == sizeof(Text) - 1);
    CHECK(ReadFile(First, Buffer, 5, &Count, NULL));
    CHECK(Count == 5 && !memcmp(Buffer, Text, Count));
    CHECK(ReadFile(Second, Buffer, sizeof(Buffer), &Count, NULL));
    CHECK(Count == sizeof(Text) - 1 && !memcmp(Buffer, Text, Count));
    CHECK(ReadFile(Second, Buffer, sizeof(Buffer), &Count, NULL) && Count == 0);
    CHECK(CloseHandle(Second));
    CHECK(ReadFile(First, Buffer, sizeof(Buffer), &Count, NULL));
    CHECK(Count == sizeof(Text) - 6 && !memcmp(Buffer, Text + 5, Count));
    CHECK(CloseHandle(First));

    File = Open(L"Z:\\documents\\example.bin", GENERIC_READ);
    CHECK(File != INVALID_HANDLE_VALUE);
    CHECK(GetFileSizeEx(File, &Offset) && Offset.QuadPart == sizeof(Buffer));
    CHECK(ReadFile(File, Buffer, sizeof(Buffer), &Count, NULL));
    CHECK(Count == sizeof(Buffer));
    for (Index = 0; Index < Count; ++Index)
        CHECK(Buffer[Index] == Index % 251);
    ZeroMemory(Buffer, sizeof(Buffer));
    Offset.QuadPart = 65530;
    CHECK(SetFilePointerEx(File, Offset, NULL, FILE_BEGIN));
    CHECK(ReadFile(File, Buffer, sizeof(Buffer), &Count, NULL));
    CHECK(Count == 65573 - Offset.LowPart);
    for (Index = 0; Index < Count; ++Index)
        CHECK(Buffer[Index] == (Offset.LowPart + Index) % 251);
    CHECK(CloseHandle(File));

    if (!Write)
    {
        CHECK(Open(Hello, GENERIC_WRITE) == INVALID_HANDLE_VALUE);
        Error = GetLastError();
        CHECK(Error == ERROR_ACCESS_DENIED || Error == ERROR_WRITE_PROTECT);
        CHECK(CreateNew(L"Z:\\proof.bin") == INVALID_HANDLE_VALUE);
        Error = GetLastError();
        CHECK(Error == ERROR_ACCESS_DENIED || Error == ERROR_WRITE_PROTECT);
    }
    if (Remote)
    {
        DWORD Total = 0;
        Search = FindFirstFileW(L"Z:\\documents\\*.dat", &Entry);
        CHECK(Search != INVALID_HANDLE_VALUE);
        CHECK(!wcscmp(Entry.cFileName, L"caf\x00e9.dat"));
        CHECK(FindClose(Search));
        File = Open(L"Z:\\documents\\caf\x00e9.dat", GENERIC_READ);
        CHECK(File != INVALID_HANDLE_VALUE);
        CHECK(GetFileSizeEx(File, &Offset) && Offset.QuadPart == 262181);
        do
        {
            CHECK(ReadFile(File, Buffer, sizeof(Buffer), &Count, NULL));
            CHECK(Count <= 262181 - Total);
            for (Index = 0; Index < Count; ++Index, ++Total)
                CHECK(Buffer[Index] == (BYTE)(Total * 31 + (Total >> 8) + 11));
        } while (Count);
        CHECK(Total == 262181);
        CHECK(CloseHandle(File));
        puts("SMBFS verified 262181 remote bytes");
        fflush(stdout);
    }
    if (Write)
        return TestWrites();
    puts("SMBFS PASS");
    fflush(stdout);
    return 0;
}
