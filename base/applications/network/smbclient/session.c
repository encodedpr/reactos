/*
 * PROJECT:     ReactOS Applications
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     SMB password input and SMB2/3 session setup
 * COPYRIGHT:   Copyright 2026 ReactOS contributors
 * CONTRIBUTOR: Samuel Serapion (2026)
 */

#include "smbclient.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <smb2/smb2.h>
#include <smb2/libsmb2.h>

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

int
ConnectShare(struct smb2_context **Session, char *Host, const char *Share,
             const char *User, const char *Domain, int Dialect, BOOL Encrypt)
{
    struct smb2_context *Context;
    char Password[PASSWORD_SIZE] = {0};

    *Session = NULL;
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
        {
            smb2_destroy_context(Context);
            return 2;
        }
    }
    if (smb2_connect_share(Context, Host, Share, NULL))
    {
        if (smb2_get_nterror(Context))
            fprintf(stderr, "Connection failed (NT status %08x): %s\n",
                    smb2_get_nterror(Context), smb2_get_error(Context));
        else
            fprintf(stderr, "Connection failed: %s\n", smb2_get_error(Context));
        smb2_destroy_context(Context);
        return 1;
    }
    printf("SMB dialect 0x%04x\n", smb2_get_dialect(Context));
    if ((Dialect != SMB2_VERSION_ANY && smb2_get_dialect(Context) != Dialect) ||
        (Encrypt && smb2_get_dialect(Context) < SMB2_VERSION_0300))
    {
        fputs("Unexpected dialect.\n", stderr);
        DisconnectShare(Context);
        return 1;
    }
    if (Encrypt)
        puts("SMB3 encryption required");
    *Session = Context;
    return 0;
}

BOOL
DisconnectShare(struct smb2_context *Context)
{
    BOOL Ok = !Context || !smb2_disconnect_share(Context);
    if (Context)
        smb2_destroy_context(Context);
    return Ok;
}
