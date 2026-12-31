/*
 * PROJECT:     ReactOS
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     SMB2/3 operations for SMBFS
 * COPYRIGHT:   Copyright 2026 ReactOS contributors
 * CONTRIBUTOR: Samuel Serapion (2026)
 */

#pragma once
#include "../smbclient/smbclient.h"
#include <smbfs.h>

int MountShare(int argc, char **argv, BOOL *Writable);
void ServeRemote(const SMBFS_REQUEST *Request, SMBFS_REPLY *Reply);
BOOL UnmountShare(void);
