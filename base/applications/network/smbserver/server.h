/*
 * PROJECT:     ReactOS Applications
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     SMB2 single-share server
 * COPYRIGHT:   Copyright 2026 ReactOS contributors
 */

#pragma once

#include "../smbclient/smbclient.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <smb2/smb2.h>
#include <smb2/libsmb2.h>
#include <smb2/libsmb2-raw.h>
#include <smb2/smb2-errors.h>

typedef struct
{
    WCHAR Path[MAX_PATH];
    HANDLE Handle, Find;
    WIN32_FIND_DATAW Data;
    BOOL Directory, Connected, Compound, Delete, CanRename, Writable;
    smb2_file_id Id;
} SERVER_FILE;

#define SESSION struct smb2_server *Server, struct smb2_context *Context
#define REQUEST(Op) SESSION, struct smb2_##Op##_request *Request
#define COMMAND(Op) REQUEST(Op), struct smb2_##Op##_reply *Reply

BOOL SetRoot(const char *Path);
void ReleaseFile(SERVER_FILE *File);
SERVER_FILE *SmbLookup(struct smb2_context *Context, const uint8_t *FileId);
int SmbError(struct smb2_context *Context, uint16_t Command, uint32_t Status);
int OpenFileRequest(COMMAND(create));
int ReadRequest(COMMAND(read));
int WriteRequest(COMMAND(write));
int FlushRequest(REQUEST(flush));
int CloseRequest(COMMAND(close));
int RenameRequest(REQUEST(set_info));
int QueryInfo(COMMAND(query_info));
int QueryDirectory(COMMAND(query_directory));
