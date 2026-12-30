/*
 * PROJECT:     ReactOS Tests
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Exercise the libsmb2 client offline or on an isolated guest share
 * COPYRIGHT:   Copyright 2026 ReactOS contributors
 * CONTRIBUTOR: Samuel Serapion (2026)
 */

#include <winsock2.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <smb2/smb2.h>
#include <smb2/libsmb2.h>
#include <smb2/libsmb2-raw.h>
#include <smb2/libsmb2-share-enum.h>

static int
TestParser(struct smb2_context *Context)
{
    struct smb2_url *Url;
    int Valid;

    Url = smb2_parse_url(Context, "smb://fixture.invalid/demo/hello.txt?vers=3.1.1");
    if (!Url)
        return 1;

    Valid = Url->server && !strcmp(Url->server, "fixture.invalid") &&
            Url->share && !strcmp(Url->share, "demo") &&
            Url->path && !strcmp(Url->path, "hello.txt");
    smb2_destroy_url(Url);
    if (!Valid)
        return 1;

    Url = smb2_parse_url(Context, "smb://fixture.invalid/demo?vers=1.0");
    if (Url)
    {
        smb2_destroy_url(Url);
        return 1;
    }
    return 0;
}

static int
TestGuestShare(struct smb2_context *Context, const char *Server, const char *Expected,
               enum smb2_negotiate_version Version)
{
    struct smb2_share_enum_reply *Reply;
    uint32_t Index;
    int Found = 0;
    int Status;

    smb2_set_timeout(Context, 10);
    smb2_set_version(Context, Version);
    Status = smb2_connect_share(Context, Server, "IPC$", "Guest");
    if (Status)
    {
        printf("IPC$ connection failed (%d, NT status %08x)\n", Status,
               smb2_get_nterror(Context));
        return 1;
    }

    if (Version != SMB2_VERSION_ANY && smb2_get_dialect(Context) != Version)
    {
        puts("Unexpected IPC$ dialect");
        smb2_disconnect_share(Context);
        return 1;
    }
    Reply = smb2_share_enum_sync(Context, SMB2_SHARE_INFO_0);
    if (Reply)
    {
        printf("Dialect 0x%04x, shares %u\n", smb2_get_dialect(Context),
               (unsigned int)Reply->entries_read);
        if (Reply->level == SMB2_SHARE_INFO_0 && Reply->share_info.info_0)
        {
            for (Index = 0; Index < Reply->entries_read; ++Index)
            {
                const char *Name = Reply->share_info.info_0[Index].netname;
                if (Name && !strcmp(Name, Expected))
                {
                    Found = 1;
                    break;
                }
            }
        }
        smb2_free_data(Context, Reply);
    }
    else
    {
        puts("Share enumeration failed");
    }
    Status = smb2_disconnect_share(Context);
    return !Found || Status != 0;
}

/* A partial last block catches transfers that silently round down to a block boundary. */
#define FIXTURE_SIZE (256 * 1024 + 37)

static unsigned char
FixtureByte(unsigned int Offset, unsigned int Seed)
{
    return (unsigned char)(Offset * 31 + (Offset >> 8) + Seed);
}

static int
TestFile(struct smb2_context *Context, const char *Name, int Upload, unsigned int Seed)
{
    unsigned char Buffer[32768];
    struct smb2_stat_64 Info;
    struct smb2fh *File;
    unsigned int Offset = 0, Count, Index;
    int Status, Failed = 1;

    File = smb2_open(Context, Name, Upload ? _O_WRONLY | _O_CREAT | _O_EXCL : _O_RDONLY);
    if (!File)
    {
        printf("Open %s failed (NT status %08x)\n", Name, smb2_get_nterror(Context));
        return 1;
    }
    if (!Upload && (smb2_fstat(Context, File, &Info) || Info.smb2_size != FIXTURE_SIZE))
        goto Done;

    while (Offset < FIXTURE_SIZE)
    {
        Count = min(sizeof(Buffer), FIXTURE_SIZE - Offset);
        if (Upload)
        {
            for (Index = 0; Index < Count; Index++)
                Buffer[Index] = FixtureByte(Offset + Index, Seed);
            Status = smb2_pwrite(Context, File, Buffer, Count, Offset);
        }
        else
        {
            Status = smb2_pread(Context, File, Buffer, Count, Offset);
        }
        if (Status <= 0 || (unsigned int)Status > Count)
            goto Done;
        if (!Upload)
        {
            for (Index = 0; Index < (unsigned int)Status; Index++)
            {
                if (Buffer[Index] != FixtureByte(Offset + Index, Seed))
                {
                    printf("Data mismatch at byte %u\n", Offset + Index);
                    goto Done;
                }
            }
        }
        Offset += Status;
    }
    Failed = Upload && smb2_fsync(Context, File);

Done:
    if (smb2_close(Context, File))
        Failed = 1;
    printf("%s %s bytes=%u %s\n", Upload ? "WRITE" : "READ", Name, Offset,
           Failed ? "FAIL" : "PASS");
    return Failed;
}

static int
TestTransfer(struct smb2_context *Context, const char *Server, const char *Share,
             enum smb2_negotiate_version Version)
{
    const char *Name = Version == SMB2_VERSION_0210 ? "from-router-0210.bin" :
                                                      "from-router-0311.bin";
    int Failed;

    smb2_set_timeout(Context, 10);
    smb2_set_version(Context, Version);
    if (smb2_connect_share(Context, Server, Share, "Guest"))
    {
        printf("Share connection failed (NT status %08x)\n", smb2_get_nterror(Context));
        return 1;
    }
    printf("File dialect 0x%04x\n", smb2_get_dialect(Context));
    Failed = smb2_get_dialect(Context) != Version ||
             TestFile(Context, "from-server.bin", 0, 11) ||
             TestFile(Context, Name, 1, 97) ||
             TestFile(Context, Name, 0, 97);
    return smb2_disconnect_share(Context) != 0 || Failed;
}

int main(int argc, char **argv)
{
    struct smb2_libversion Version;
    enum smb2_negotiate_version Dialect = SMB2_VERSION_ANY;
    struct smb2_context *Context;
    WSADATA Data;
    int Result = 1;

    if (argc == 5 && !strcmp(argv[1], "--transfer") && *argv[3] && *argv[4])
    {
        if (!strcmp(argv[2], "2.1"))
            Dialect = SMB2_VERSION_0210;
        else if (!strcmp(argv[2], "3.1.1"))
            Dialect = SMB2_VERSION_0311;
        else
            return 2;
    }
    else if (argc != 1 && (argc != 4 || strcmp(argv[1], "--guest") || !*argv[2] || !*argv[3]))
    {
        puts("Usage: smb2_test [--guest server expected-share]");
        puts("       smb2_test --transfer 2.1|3.1.1 server fixture-share");
        return 2;
    }
    /* Context creation consults this file even when parsing URLs offline. */
    if (getenv("NTLM_USER_FILE"))
    {
        puts("Run in a clean test environment without NTLM_USER_FILE");
        return 2;
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    smb2_get_libsmb2Version(&Version);
    printf("libsmb2 %u.%u.%u\n", Version.major_version, Version.minor_version,
           Version.patch_version);
    if (Version.major_version != 7 || Version.minor_version || Version.patch_version)
        return 1;

    if (WSAStartup(MAKEWORD(2, 2), &Data))
        return 1;
    Context = smb2_init_context();
    if (Context)
    {
        if (argc == 1)
            Result = TestParser(Context);
        else
            Result = TestGuestShare(Context, argv[argc - 2], argv[argc - 1], Dialect);
        smb2_destroy_context(Context);
    }
    if (!Result && Dialect != SMB2_VERSION_ANY)
    {
        Context = smb2_init_context();
        Result = !Context || TestTransfer(Context, argv[3], argv[4], Dialect);
        smb2_destroy_context(Context);
    }
    WSACleanup();
    printf("%s: %s\n", argc == 1 ? "Offline parser" : argc == 4 ? "Guest share" : "Transfer",
           Result ? "FAIL" : "PASS");
    return Result;
}
