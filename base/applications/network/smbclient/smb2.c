/*
 * PROJECT:     ReactOS Applications
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     SMB2/3 file operations
 * COPYRIGHT:   Copyright 2026 ReactOS contributors
 * CONTRIBUTOR: Samuel Serapion (2026)
 */

#include "smbclient.h"
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <smb2/smb2.h>
#include <smb2/libsmb2.h>
#include <smb2/libsmb2-raw.h>
#include <smb2/libsmb2-share-enum.h>

static struct smb2_context *Context;
static struct smb2fh *File;
static BOOL Connected;

static BOOL
Success(int Status)
{
    if (Status && *smb2_get_error(Context))
        fprintf(stderr, "%s\n", smb2_get_error(Context));
    return !Status;
}

static BOOL
ListShares(void)
{
    struct smb2_share_enum_reply *Reply;
    uint32_t Index;
    BOOL Ok = FALSE;

    Reply = smb2_share_enum_sync(Context, SMB2_SHARE_INFO_0);
    if (!Reply)
        return Success(1);

    if (Reply->level == SMB2_SHARE_INFO_0 && (!Reply->entries_read || Reply->share_info.info_0))
    {
        for (Index = 0; Index < Reply->entries_read; ++Index)
        {
            const char *Name = Reply->share_info.info_0[Index].netname;
            if (!Name)
                break;
            puts(Name);
        }
        Ok = Index == Reply->entries_read;
    }
    smb2_free_data(Context, Reply);
    return Ok;
}

static int
ListDirectory(const char *Path)
{
    struct smb2dir *Directory = smb2_opendir(Context, Path);
    struct smb2dirent *Entry;

    if (!Directory)
        return 1;

    while ((Entry = smb2_readdir(Context, Directory)) != NULL)
    {
        if (!strcmp(Entry->name, ".") || !strcmp(Entry->name, ".."))
            continue;
        printf("%s %I64u %s\n", Entry->st.smb2_type == SMB2_TYPE_DIRECTORY ? "DIR " : "FILE",
               Entry->st.smb2_size, Entry->name);
    }
    smb2_closedir(Context, Directory);
    return 0;
}

static int
Connect(char *Host, const char *Share, const char *User, const char *Domain, int Dialect,
        BOOL Encrypt)
{
    char Password[PASSWORD_SIZE] = {0};

    Context = smb2_init_context();
    if (!Context)
        return 1;
    smb2_set_timeout(Context, 20);
    smb2_set_version(Context, Encrypt && Dialect == SMB2_VERSION_ANY ? SMB2_VERSION_ANY3 : Dialect);
    if (Encrypt)
        smb2_set_seal(Context, 1);
    smb2_set_authentication(Context, SMB2_SEC_NTLMSSP);
    smb2_set_user(Context, User ? User : "Guest");
    if (User)
    {
        BOOL Valid;

        if (Domain)
            smb2_set_domain(Context, Domain);
        smb2_set_sign(Context, 1);
        Valid = ReadPassword(Password);
        if (Valid)
            smb2_set_password(Context, Password);
        SecureZeroMemory(Password, sizeof(Password));
        if (!Valid)
            return 2;
    }
    if (smb2_connect_share(Context, Host, Share, NULL))
    {
        if (smb2_get_nterror(Context))
            fprintf(stderr, "Connection failed (NT status %08x): %s\n",
                    smb2_get_nterror(Context), smb2_get_error(Context));
        else
            fprintf(stderr, "Connection failed: %s\n", smb2_get_error(Context));
        return 1;
    }
    Connected = TRUE;
    printf("SMB dialect 0x%04x\n", smb2_get_dialect(Context));
    if ((Dialect != SMB2_VERSION_ANY && smb2_get_dialect(Context) != Dialect) ||
        (Encrypt && smb2_get_dialect(Context) < SMB2_VERSION_0300))
    {
        fputs("Unexpected dialect.\n", stderr);
        return 1;
    }
    if (Encrypt)
        puts("SMB3 encryption required");
    return 0;
}

static BOOL
Disconnect(void)
{
    BOOL Ok = !Connected || !smb2_disconnect_share(Context);
    if (Context)
        smb2_destroy_context(Context);
    return Ok;
}

static BOOL
PathAction(enum SMB_ACTION Action, const char *Path, const char *Destination)
{
    struct smb2_stat_64 Info;

    switch (Action)
    {
        case SmbList:
            return Success(ListDirectory(Path));
        case SmbFile:
        case SmbDirectory:
            if (!Success(smb2_stat(Context, Path, &Info)))
                return FALSE;
            return Info.smb2_type == (Action == SmbFile ? SMB2_TYPE_FILE : SMB2_TYPE_DIRECTORY);
        case SmbMkdir:
            return Success(smb2_mkdir(Context, Path));
        case SmbRename:
            return Success(smb2_rename(Context, Path, Destination));
        case SmbDelete:
            return Success(smb2_unlink(Context, Path));
        case SmbRmdir:
            return Success(smb2_rmdir(Context, Path));
    }
    return FALSE;
}

static BOOL
Open(const char *Path, BOOL Upload, uint64_t *Length)
{
    struct smb2_stat_64 Info;

    File = smb2_open(Context, Path, Upload ? _O_WRONLY | _O_CREAT | _O_EXCL : _O_RDONLY);
    if (!File)
        return Success(1);
    if (!Upload)
    {
        if (!Success(smb2_fstat(Context, File, &Info)) || Info.smb2_type != SMB2_TYPE_FILE)
        {
            smb2_close(Context, File);
            return FALSE;
        }
        *Length = Info.smb2_size;
    }
    return TRUE;
}

static int
Read(BYTE *Buffer, DWORD Count, uint64_t Offset)
{
    int Result = smb2_pread(Context, File, Buffer, Count, Offset);
    if (Result < 0)
        Success(Result);
    return Result;
}

static int
Write(const BYTE *Buffer, DWORD Count, uint64_t Offset)
{
    int Result = smb2_pwrite(Context, File, Buffer, Count, Offset);
    if (Result < 0)
        Success(Result);
    return Result;
}

static BOOL
Close(BOOL Upload)
{
    BOOL Ok = !Upload || Success(smb2_fsync(Context, File));
    return Success(smb2_close(Context, File)) && Ok;
}

const SMB_BACKEND Smb2 = {Connect, Disconnect, ListShares, PathAction, Open, Read, Write, Close};
