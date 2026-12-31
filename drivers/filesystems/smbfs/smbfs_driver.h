/*
 * PROJECT:     ReactOS
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Synthetic read-only SMBFS redirector
 * COPYRIGHT:   Copyright 2026 ReactOS contributors
 * CONTRIBUTOR: Samuel Serapion (2026)
 */

#pragma once
#define MINIRDR__NAME "smbfs"
#include <rx.h>
#include <smbfs.h>

typedef struct
{
    ULONG Id, Attributes, Size, Index, Generation;
} SMBFS_OPEN;

typedef struct
{
    ULONG Id, Attributes, Size;
    WCHAR Name[64];
} SMBFS_ENTRY;

BOOLEAN SmbMounted(SMBFS_OPEN *Open);
NTSTATUS SmbEnumerate(SMBFS_OPEN *Open, ULONG Index, SMBFS_ENTRY *Entry);
NTSTATUS NTAPI SmbQueryFile(PRX_CONTEXT Context);
NTSTATUS NTAPI SmbQueryVolume(PRX_CONTEXT Context);
NTSTATUS NTAPI SmbQueryDirectory(PRX_CONTEXT Context);
