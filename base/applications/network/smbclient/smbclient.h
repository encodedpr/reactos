/*
 * PROJECT:     ReactOS Applications
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Single-session SMB file operations
 * COPYRIGHT:   Copyright 2026 ReactOS contributors
 * CONTRIBUTOR: Samuel Serapion (2026)
 */

#pragma once

#include <winsock2.h>
#include <windows.h>
#include <stdint.h>

#define PASSWORD_SIZE 512

enum SMB_ACTION
{
    SmbList, SmbFile, SmbDirectory, SmbMkdir, SmbRename, SmbDelete, SmbRmdir
};

/* The CLI owns one connection and transfers one file at a time. */
typedef struct
{
    int (*Connect)(char *Host, const char *Share, const char *User, const char *Domain,
                   int Dialect, BOOL Encrypt);
    BOOL (*Disconnect)(void);
    BOOL (*ListShares)(void);
    BOOL (*Path)(enum SMB_ACTION Action, const char *Path, const char *Destination);
    BOOL (*Open)(const char *Path, BOOL Upload, uint64_t *Size);
    int (*Read)(BYTE *Buffer, DWORD Count, uint64_t Offset);
    int (*Write)(const BYTE *Buffer, DWORD Count, uint64_t Offset);
    BOOL (*Close)(BOOL Upload);
} SMB_BACKEND;

extern const SMB_BACKEND Smb2;
#ifdef WITH_SMB1
extern const SMB_BACKEND Smb1;
#endif
BOOL ReadPassword(char *Password);

struct smb2_context;
int ConnectShare(struct smb2_context **Session, char *Host, const char *Share,
                 const char *User, const char *Domain, int Dialect, BOOL Encrypt);
BOOL DisconnectShare(struct smb2_context *Session);
