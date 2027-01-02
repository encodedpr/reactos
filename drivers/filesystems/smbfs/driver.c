/*
 * PROJECT:     ReactOS
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     SMBFS redirector
 * COPYRIGHT:   Copyright 2026 ReactOS contributors
 * CONTRIBUTOR: Samuel Serapion (2026)
 */

#include "smbfs_driver.h"
#undef INVALID_HANDLE_VALUE
#include <ndk/obfuncs.h>

/* One outstanding upcall. Never hold State across a wait for the worker. */
static KMUTEX Queue, State;
static KEVENT RequestReady, Done;
static PFILE_OBJECT Owner;
static HANDLE LetterHandle;
static ULONG Generation, Serial;
static BOOLEAN Pending, Started, Writable;
static LUID Logon;
static SMBFS_REQUEST Request;
static SMBFS_REPLY Reply;
static MINIRDR_DISPATCH Ops;
static PNOTIFY_SYNC NotifySync;
static UNICODE_STRING WatchRoot = RTL_CONSTANT_STRING(L"\\");
static struct
{
    SMBFS_OPEN *Open;
    LIST_ENTRY List;
} Watches[SMBFS_MAX_HANDLES];
static ULONG NextWatch;
static UNICODE_STRING Letter = RTL_CONSTANT_STRING(L"\\??\\Z:");
static UNICODE_STRING Target = RTL_CONSTANT_STRING(L"\\Device\\Smbfs\\;Z:\\synthetic\\share");

static VOID
SmbLock(PKMUTEX Mutex)
{
    KeWaitForSingleObject(Mutex, Executive, KernelMode, FALSE, NULL);
}

static VOID
SmbUnlock(PKMUTEX Mutex)
{
    KeReleaseMutex(Mutex, FALSE);
}

/* FsRtl owns pending IRPs and cancellation. State protects the open and its slot. */
static VOID
StopWatch(ULONG Index)
{
    if (Watches[Index].Open)
    {
        FsRtlNotifyCleanup(NotifySync, &Watches[Index].List, Watches[Index].Open);
        Watches[Index].Open = NULL;
    }
}

static NTSTATUS NTAPI
DirectoryControl(PDEVICE_OBJECT Device, PIRP Irp)
{
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT File = Stack->FileObject;
    SMBFS_OPEN *Open;
    NTSTATUS Status = STATUS_NOT_A_DIRECTORY;
    ULONG Index;

    /* RDBSS has no asynchronous low-I/O completion path yet. */
    if (Stack->MinorFunction != IRP_MN_NOTIFY_CHANGE_DIRECTORY)
        return RxFsdDispatch((PRDBSS_DEVICE_OBJECT)Device, Irp);

    SmbLock(&State);
    if (File->FsContext && NodeType(File->FsContext) == RDBSS_STORAGE_NTC(FileTypeDirectory) &&
        File->FsContext2 && NodeType(File->FsContext2) == RDBSS_NTC_FOBX)
    {
        Open = ((PMRX_FOBX)File->FsContext2)->Context;
        Index = Open->Id - 1;
        if (!Owner || Open->Generation != Generation || Index >= RTL_NUMBER_OF(Watches))
            Status = STATUS_NETWORK_NAME_DELETED;
        else if (!(Open->Access & FILE_LIST_DIRECTORY))
            Status = STATUS_ACCESS_DENIED;
        else if (Stack->Flags & SL_WATCH_TREE)
            Status = STATUS_NOT_SUPPORTED;
        else if (Watches[Index].Open && Watches[Index].Open != Open)
            Status = STATUS_DEVICE_BUSY;
        else
        {
            _SEH2_TRY
            {
                if (!NotifySync)
                    FsRtlNotifyInitializeSync(&NotifySync);
                if (!Watches[Index].Open)
                    InitializeListHead(&Watches[Index].List);
                FsRtlNotifyChangeDirectory(NotifySync, Open, (PSTRING)&WatchRoot,
                                           &Watches[Index].List, FALSE,
                                           Stack->Parameters.NotifyDirectory.CompletionFilter, Irp);
                Watches[Index].Open = Open;
                Status = STATUS_PENDING;
            }
            _SEH2_EXCEPT(EXCEPTION_EXECUTE_HANDLER)
            {
                Status = _SEH2_GetExceptionCode();
            }
            _SEH2_END;
        }
    }
    SmbUnlock(&State);
    if (Status != STATUS_PENDING)
    {
        Irp->IoStatus.Status = Status;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
    }
    return Status;
}

static BOOLEAN
ValidReply(const SMBFS_REPLY *Input, ULONG Bytes)
{
    ULONG Index;
    ULONG Payload = Bytes - SMBFS_REPLY_HEADER;

    if (Request.Operation == SMBFS_READ && Input->Error == SMBFS_OK)
        return Input->Id == Request.Id && Input->Size == Payload && Payload <= Request.Length;
    if (Payload)
        return FALSE;
    if (Input->Error != SMBFS_OK)
        return Input->Error <= SMBFS_MISSING;
    if (Request.Operation == SMBFS_WRITE)
        return Input->Id == Request.Id && Input->Size <= Request.Length;
    if (Request.Operation != SMBFS_LOOKUP && Request.Operation != SMBFS_ENUM)
        return Input->Id == Request.Id;
    if (!Input->Id)
        return TRUE; /* Missing path or end of enumeration. */
    if (Request.Operation == SMBFS_LOOKUP && Input->Action != FILE_OPENED &&
        !(Writable && (Input->Action == FILE_CREATED || Input->Action == FILE_OVERWRITTEN)))
        return FALSE;
    if (Input->Size > MAXLONGLONG ||
        (Input->Attributes != FILE_ATTRIBUTE_DIRECTORY &&
         !(Writable && Input->Attributes == FILE_ATTRIBUTE_NORMAL) &&
         Input->Attributes != FILE_ATTRIBUTE_READONLY))
        return FALSE;

    for (Index = 0; Index < RTL_NUMBER_OF(Input->Name); ++Index)
    {
        WCHAR Ch = Input->Name[Index];
        if (!Ch)
            return Index != 0 || Request.Operation == SMBFS_LOOKUP;
        if (Ch == L'\\' || Ch == L'/' || Ch == L':')
            return FALSE;
    }
    return FALSE;
}

static NTSTATUS NTAPI
Control(PRX_CONTEXT Context)
{
    PFILE_OBJECT File = Context->CurrentIrpSp->FileObject;
    PLOWIO_CONTEXT Io = &Context->LowIoContext;
    ULONG Code = Io->ParamsFor.IoCtl.IoControlCode;
    NTSTATUS Status = STATUS_INVALID_DEVICE_REQUEST;
    LARGE_INTEGER Timeout;
    SECURITY_SUBJECT_CONTEXT Subject;
    PACCESS_TOKEN Token;

    Context->InformationToReturn = 0;
    if (Context->MajorFunction != IRP_MJ_DEVICE_CONTROL)
        return Status;

    if (Code == IOCTL_SMBFS_START)
    {
        SmbLock(&State);
        Status = Started ? STATUS_SUCCESS : RxStartMinirdr(Context, &Context->PostRequest);
        if (Status == STATUS_SUCCESS)
            Started = TRUE;
        SmbUnlock(&State);
        if (Status == STATUS_PENDING && Context->PostRequest)
            return STATUS_MORE_PROCESSING_REQUIRED;
        return Status;
    }

    SmbLock(&State);
    if ((Code == IOCTL_SMBFS_MOUNT || Code == IOCTL_SMBFS_MOUNT_WRITE) && Started && !Owner)
    {
        OBJECT_ATTRIBUTES Attributes;

        SeCaptureSubjectContext(&Subject);
        Token = SeQuerySubjectContextToken(&Subject);
        Status = SeTokenIsAdmin(Token) ? SeQueryAuthenticationIdToken(Token, &Logon)
                                       : STATUS_ACCESS_DENIED;
        SeReleaseSubjectContext(&Subject);
        if (NT_SUCCESS(Status))
        {
            /* Closing this temporary link never removes a replacement by name. */
            InitializeObjectAttributes(&Attributes, &Letter, OBJ_KERNEL_HANDLE |
                                       OBJ_CASE_INSENSITIVE, NULL, NULL);
            Status = ZwCreateSymbolicLinkObject(&LetterHandle, SYMBOLIC_LINK_ALL_ACCESS,
                                                &Attributes, &Target);
        }
        if (NT_SUCCESS(Status))
        {
            Owner = File;
            Writable = Code == IOCTL_SMBFS_MOUNT_WRITE;
            ++Generation;
        }
    }
    else if (File != Owner)
        Status = STATUS_ACCESS_DENIED;
    else if (Code == IOCTL_SMBFS_CHANGED &&
             Io->ParamsFor.IoCtl.InputBufferLength == sizeof(SMBFS_CHANGE))
    {
        SMBFS_CHANGE *Change = Io->ParamsFor.IoCtl.pInputBuffer;
        ULONG Index = Change->Id - 1;

        if (Index < RTL_NUMBER_OF(Watches) && Watches[Index].Open)
        {
            /* No individual names are buffered. Ask consumers to rescan the directory. */
            FsRtlNotifyFullReportChange(NotifySync, &Watches[Index].List, (PSTRING)&WatchRoot,
                                        WatchRoot.Length, NULL, NULL, Change->Filter, 0, NULL);
        }
        Status = STATUS_SUCCESS;
    }
    else if (Code == IOCTL_SMBFS_GET &&
             Io->ParamsFor.IoCtl.OutputBufferLength == sizeof(Request))
    {
        SmbUnlock(&State);
        Timeout.QuadPart = -2500000;
        Status = KeWaitForSingleObject(&RequestReady, Executive, KernelMode, FALSE, &Timeout);
        SmbLock(&State);
        if (Status == STATUS_SUCCESS && Pending && File == Owner)
        {
            ULONG Bytes = SMBFS_REQUEST_HEADER;
            if (Request.Operation == SMBFS_WRITE)
                Bytes += Request.Length;
            RtlCopyMemory(Io->ParamsFor.IoCtl.pOutputBuffer, &Request, Bytes);
            Context->InformationToReturn = Bytes;
        }
        else if (Status == STATUS_SUCCESS && Pending)
        {
            /* An old waiter consumed the new mount's signal. */
            KeSetEvent(&RequestReady, IO_NO_INCREMENT, FALSE);
            Status = STATUS_NETWORK_NAME_DELETED;
        }
        else if (Status == STATUS_TIMEOUT && File == Owner)
        {
            ULONG Index;
            /* Only use idle turns, one watched directory per turn. */
            for (Index = 0; Index < RTL_NUMBER_OF(Watches); ++Index)
            {
                NextWatch = (NextWatch + 1) % RTL_NUMBER_OF(Watches);
                if (Watches[NextWatch].Open)
                {
                    SMBFS_REQUEST *Poll = Io->ParamsFor.IoCtl.pOutputBuffer;
                    RtlZeroMemory(Poll, SMBFS_REQUEST_HEADER);
                    Poll->Operation = SMBFS_POLL;
                    Poll->Id = NextWatch + 1;
                    Context->InformationToReturn = SMBFS_REQUEST_HEADER;
                    break;
                }
            }
            Status = STATUS_SUCCESS;
        }
    }
    else if (Code == IOCTL_SMBFS_REPLY &&
             Io->ParamsFor.IoCtl.InputBufferLength >= SMBFS_REPLY_HEADER &&
             Io->ParamsFor.IoCtl.InputBufferLength <= sizeof(Reply))
    {
        SMBFS_REPLY *Input = Io->ParamsFor.IoCtl.pInputBuffer;
        /* Reject late opens so the worker tears down any unclaimed handles. */
        if (!Pending || Input->Serial != Request.Serial)
            Status = STATUS_IO_TIMEOUT;
        else if (!ValidReply(Input, Io->ParamsFor.IoCtl.InputBufferLength))
            Status = STATUS_DATA_ERROR;
        else
        {
            RtlCopyMemory(&Reply, Input, Io->ParamsFor.IoCtl.InputBufferLength);
            Pending = FALSE;
            KeSetEvent(&Done, IO_NO_INCREMENT, FALSE);
            Status = STATUS_SUCCESS;
        }
    }
    SmbUnlock(&State);
    return Status;
}

static NTSTATUS NTAPI
Cleanup(PDEVICE_OBJECT Device, PIRP Irp)
{
    SmbLock(&State);
    if (Owner && IoGetCurrentIrpStackLocation(Irp)->FileObject == Owner)
    {
        ULONG Index;
        Owner = NULL;
        for (Index = 0; Index < RTL_NUMBER_OF(Watches); ++Index)
            StopWatch(Index);
        Writable = FALSE;
        Pending = FALSE;
        KeClearEvent(&RequestReady);
        KeSetEvent(&Done, IO_NO_INCREMENT, FALSE);
        ZwClose(LetterHandle);
        LetterHandle = NULL;
    }
    SmbUnlock(&State);
    return RxFsdDispatch((PRDBSS_DEVICE_OBJECT)Device, Irp);
}

BOOLEAN
SmbMounted(SMBFS_OPEN *Open)
{
    BOOLEAN Mounted;

    SmbLock(&State);
    Mounted = Owner && Open->Generation == Generation;
    SmbUnlock(&State);
    return Mounted;
}

static NTSTATUS
WorkerStatus(ULONG Error)
{
    switch (Error)
    {
        case SMBFS_DENIED:    return STATUS_ACCESS_DENIED;
        case SMBFS_IO_ERROR:  return STATUS_IO_DEVICE_ERROR;
        case SMBFS_BUSY:      return STATUS_DEVICE_BUSY;
        case SMBFS_BAD_NAME:  return STATUS_OBJECT_NAME_INVALID;
        case SMBFS_SHARING:   return STATUS_SHARING_VIOLATION;
        case SMBFS_EXISTS:    return STATUS_OBJECT_NAME_COLLISION;
        case SMBFS_NOT_EMPTY: return STATUS_DIRECTORY_NOT_EMPTY;
        case SMBFS_NOT_DIR:   return STATUS_NOT_A_DIRECTORY;
        case SMBFS_IS_DIR:    return STATUS_FILE_IS_A_DIRECTORY;
        case SMBFS_DISK_FULL: return STATUS_DISK_FULL;
        case SMBFS_MISSING:   return STATUS_OBJECT_NAME_NOT_FOUND;
        default:              return STATUS_DATA_ERROR;
    }
}

static NTSTATUS
Exchange(SMBFS_OPEN *Open, ULONG Operation, PUNICODE_STRING Name, ULONGLONG Offset,
         SMBFS_ENTRY *Entry, PVOID Data, PULONG Length)
{
    NTSTATUS Status = STATUS_NETWORK_NAME_DELETED;
    LARGE_INTEGER Timeout;
    ULONG Index;

    if (Name && (Name->Length >= sizeof(Request.Path) || (Name->Length & 1)))
        return STATUS_OBJECT_NAME_INVALID;
    if (Name)
    {
        for (Index = 0; Index < Name->Length / sizeof(WCHAR); ++Index)
            if (!Name->Buffer[Index])
                return STATUS_OBJECT_NAME_INVALID;
    }

    Timeout.QuadPart = -30 * 10000000LL;
    if (KeWaitForSingleObject(&Queue, Executive, KernelMode, FALSE, &Timeout) != STATUS_SUCCESS)
        return STATUS_IO_TIMEOUT;
    SmbLock(&State);
    if (!Owner || Open->Generation != Generation)
        goto Exit;

    RtlZeroMemory(&Request, SMBFS_REQUEST_HEADER);
    Request.Serial = ++Serial;
    Request.Operation = Operation;
    Request.Id = Open->Id;
    Request.Offset = Offset;
    if (Name && Name->Length)
        RtlCopyMemory(Request.Path, Name->Buffer, Name->Length);
    if (Operation == SMBFS_LOOKUP)
    {
        PNT_CREATE_PARAMETERS Params = &((PRX_CONTEXT)Data)->Create.NtCreateParameters;
        Request.Access = Params->DesiredAccess;
        Request.Disposition = Params->Disposition;
        Request.Options = Params->CreateOptions;
        Request.ShareAccess = Params->ShareAccess;
    }
    if (Length)
        Request.Length = min(*Length, SMBFS_DATA_SIZE);
    if (Operation == SMBFS_WRITE)
        RtlCopyMemory(Request.Data, Data, Request.Length);

    KeClearEvent(&Done);
    Pending = TRUE;
    KeSetEvent(&RequestReady, IO_NO_INCREMENT, FALSE);
    SmbUnlock(&State);

    KeWaitForSingleObject(&Done, Executive, KernelMode, FALSE, &Timeout);
    SmbLock(&State);
    if (!Owner || Open->Generation != Generation)
        goto Exit;
    /* A reply accepted under State at the timeout boundary still belongs to us. */
    if (Pending || Reply.Serial != Request.Serial)
    {
        Pending = FALSE;
        KeClearEvent(&RequestReady);
        Status = STATUS_IO_TIMEOUT;
        goto Exit;
    }

    Status = STATUS_SUCCESS;
    if (Reply.Error)
        Status = WorkerStatus(Reply.Error);
    else if (Operation == SMBFS_READ || Operation == SMBFS_WRITE)
    {
        *Length = (ULONG)Reply.Size;
        if (Operation == SMBFS_READ)
            RtlCopyMemory(Data, Reply.Data, *Length);
        else if (!*Length)
            Status = STATUS_IO_DEVICE_ERROR;
    }
    else if (!Reply.Id)
        Status = Operation == SMBFS_ENUM ? STATUS_NO_MORE_FILES : STATUS_OBJECT_NAME_NOT_FOUND;
    else if (Operation == SMBFS_LOOKUP)
    {
        ((PRX_CONTEXT)Data)->Create.ReturnedCreateInformation = Reply.Action;
        Open->Id = Reply.Id;
        Open->FileId = Reply.FileId;
        Open->Attributes = Reply.Attributes;
        Open->Size = Reply.Size;
    }
    else if (Operation == SMBFS_ENUM)
    {
        Entry->FileId = Reply.FileId;
        Entry->Attributes = Reply.Attributes;
        Entry->Size = Reply.Size;
        RtlCopyMemory(Entry->Name, Reply.Name, sizeof(Entry->Name));
    }
Exit:
    SmbUnlock(&State);
    SmbUnlock(&Queue);
    return Status;
}

NTSTATUS
SmbEnumerate(SMBFS_OPEN *Open, ULONG Index, SMBFS_ENTRY *Entry)
{
    return Exchange(Open, SMBFS_ENUM, NULL, Index, Entry, NULL, NULL);
}

static VOID
ReleaseOpen(SMBFS_OPEN *Open)
{
    /* Cleanup and close both run with the FCB held exclusively. */
    if (Open->Id)
    {
        ULONG Index = Open->Id - 1;
        SmbLock(&State);
        Open->Access = 0;
        if (Index < RTL_NUMBER_OF(Watches) && Watches[Index].Open == Open)
            StopWatch(Index);
        SmbUnlock(&State);
        Exchange(Open, SMBFS_CLOSE, NULL, 0, NULL, NULL, NULL);
        Open->Id = 0;
    }
}

static NTSTATUS NTAPI
OpenFile(PRX_CONTEXT Context)
{
    PNT_CREATE_PARAMETERS Params = &Context->Create.NtCreateParameters;
    PMRX_SRV_OPEN Server = Context->pRelevantSrvOpen;
    PMRX_FCB Fcb = Context->pFcb;
    SMBFS_OPEN Open = {0};
    FCB_INIT_PACKET Packet;
    ULONG Links = 1;
    LARGE_INTEGER Size, Time = {0};
    LUID User;
    BOOLEAN Directory;
    RX_FILE_TYPE Type;
    NTSTATUS Status;

    if (Params->Disposition < FILE_OPEN || Params->Disposition > FILE_OVERWRITE_IF ||
        (Params->CreateOptions & FILE_DELETE_ON_CLOSE) ||
        (Params->DesiredAccess & (WRITE_DAC | WRITE_OWNER)))
        return STATUS_ACCESS_DENIED;
    if ((Params->Disposition == FILE_OVERWRITE || Params->Disposition == FILE_OVERWRITE_IF) &&
        (!(Params->DesiredAccess & FILE_WRITE_DATA) ||
         (Params->CreateOptions & FILE_DIRECTORY_FILE)))
        return STATUS_ACCESS_DENIED;

    Status = SeQueryAuthenticationIdToken(SeQuerySubjectContextToken(
        &Params->SecurityContext->AccessState->SubjectSecurityContext), &User);
    if (!NT_SUCCESS(Status))
        return Status;

    SmbLock(&State);
    Open.Generation = Generation;
    Open.Writable = Writable;
    Open.Access = Params->DesiredAccess;
    if (!RtlEqualLuid(&User, &Logon))
        Status = STATUS_ACCESS_DENIED;
    SmbUnlock(&State);
    if (!NT_SUCCESS(Status))
        return Status;

    if (!Open.Writable &&
        ((Params->Disposition != FILE_OPEN && Params->Disposition != FILE_OPEN_IF) ||
         (Open.Access & (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
                         FILE_WRITE_ATTRIBUTES | FILE_DELETE_CHILD | DELETE))))
        return STATUS_ACCESS_DENIED;

    Status = Exchange(&Open, SMBFS_LOOKUP, Server->pAlreadyPrefixedName, 0, NULL, Context, NULL);
    if (!NT_SUCCESS(Status))
        return Status;

    Directory = BooleanFlagOn(Open.Attributes, FILE_ATTRIBUTE_DIRECTORY);
    Type = RDBSS_STORAGE_NTC(Directory ? FileTypeDirectory : FileTypeFile);
    if (!Directory && (Params->CreateOptions & FILE_DIRECTORY_FILE))
        Status = STATUS_NOT_A_DIRECTORY;
    else if (Directory && (Params->CreateOptions & FILE_NON_DIRECTORY_FILE))
        Status = STATUS_FILE_IS_A_DIRECTORY;
    else if (!RxIsFcbAcquiredExclusive(Fcb))
        Status = RxAcquireExclusiveFcbResourceInMRx(Fcb);

    if (NT_SUCCESS(Status) && Fcb->OpenCount && NodeType(Fcb) != Type)
        Status = STATUS_SHARING_VIOLATION;
    if (NT_SUCCESS(Status))
    {
        Context->pFobx = RxCreateNetFobx(Context, Server);
        if (!Context->pFobx)
            Status = STATUS_INSUFFICIENT_RESOURCES;
    }
    if (!NT_SUCCESS(Status))
    {
        ReleaseOpen(&Open);
        return Status;
    }

    /* Even exclusive opens must reach the worker for each read and write. */
    SetFlag(Server->Flags, SRVOPEN_FLAG_NO_BUFFERING_STATE_CHANGE |
                           SRVOPEN_FLAG_DONTUSE_READ_CACHING |
                           SRVOPEN_FLAG_DONTUSE_WRITE_CACHING);
    *(SMBFS_OPEN *)Context->pFobx->Context = Open;
    /* An overwrite can change EOF while another handle still references the FCB. */
    Size.QuadPart = Open.Size;
    RxFormInitPacket(Packet, &Open.Attributes, &Links, &Time, &Time, &Time, &Time,
                     &Size, &Size, &Size);
    RxFinishFcbInitialization(Fcb, Type, &Packet);
    return STATUS_SUCCESS;
}

static NTSTATUS NTAPI
FlushFile(PRX_CONTEXT Context)
{
    SMBFS_OPEN *Open = Context->pFobx->Context;

    if (!Open->Writable || !(Open->Access & (FILE_WRITE_DATA | FILE_APPEND_DATA)))
        return STATUS_ACCESS_DENIED;
    return Exchange(Open, SMBFS_FLUSH, NULL, 0, NULL, NULL, NULL);
}

static ULONG NTAPI
ExtendFile(PRX_CONTEXT Context, PLARGE_INTEGER FileSize, PLARGE_INTEGER AllocationSize)
{
    SMBFS_OPEN *Open = Context->pFobx->Context;

    if (!Open->Writable || !(Open->Access & (FILE_WRITE_DATA | FILE_APPEND_DATA)))
        return STATUS_ACCESS_DENIED;
    /* The server grows the file on write. An allocation hint must not change EOF. */
    *AllocationSize = *FileSize;
    return STATUS_SUCCESS;
}

static NTSTATUS NTAPI
TransferFile(PRX_CONTEXT Context)
{
    PLOWIO_CONTEXT Io = &Context->LowIoContext;
    SMBFS_OPEN *Open = Context->pFobx->Context;
    BOOLEAN Write = Io->Operation == LOWIO_OP_WRITE;
    ULONGLONG Offset = Io->ParamsFor.ReadWrite.ByteOffset;
    ULONGLONG Size = Context->pFcb->Header.FileSize.QuadPart;
    ULONG Count = Io->ParamsFor.ReadWrite.ByteCount;
    PMDL Mdl = Io->ParamsFor.ReadWrite.Buffer;
    PUCHAR Buffer;
    ULONG Total = 0, Length;
    NTSTATUS Status;

    Context->IoStatusBlock.Information = 0;
    if (!SmbMounted(Open))
        return STATUS_NETWORK_NAME_DELETED;
    if (Write && (!Open->Writable || !(Open->Access & (FILE_WRITE_DATA | FILE_APPEND_DATA))))
        return STATUS_ACCESS_DENIED;
    if (!Count)
        return STATUS_SUCCESS;
    if (!Mdl || Count > MmGetMdlByteCount(Mdl) || Offset > (ULONGLONG)MAXLONGLONG - Count)
        return STATUS_INVALID_PARAMETER;
    if (!Write)
    {
        if (Offset >= Size)
            return STATUS_END_OF_FILE;
        if (Size - Offset < Count)
            Count = (ULONG)(Size - Offset);
    }
    Buffer = MmGetSystemAddressForMdlSafe(Mdl, NormalPagePriority);
    if (!Buffer)
        return STATUS_INSUFFICIENT_RESOURCES;

    while (Total < Count)
    {
        if (BooleanFlagOn(Context->Flags, RX_CONTEXT_FLAG_CANCELLED))
        {
            if (!Write || !Total)
                return STATUS_CANCELLED;
            break; /* RDBSS needs the committed byte count to update EOF. */
        }
        Length = Count - Total;
        Status = Exchange(Open, Write ? SMBFS_WRITE : SMBFS_READ, NULL, Offset + Total,
                          NULL, Buffer + Total, &Length);
        if (!NT_SUCCESS(Status) && !Total)
            return Status;
        if (!NT_SUCCESS(Status) || !Length)
            break;
        Total += Length;
    }
    Context->IoStatusBlock.Information = Total;
    if (Write && BooleanFlagOn(Context->Flags, RX_CONTEXT_FLAG_WRITE_THROUGH))
        return FlushFile(Context);
    return Total ? STATUS_SUCCESS : STATUS_END_OF_FILE;
}

static NTSTATUS NTAPI
SetFileInfo(PRX_CONTEXT Context)
{
    SMBFS_OPEN *Open = Context->pFobx->Context;
    PVOID Buffer = Context->Info.Buffer;
    LONG Length = Context->Info.Length;

    if (!Open->Writable || !(Open->Access & DELETE))
        return STATUS_ACCESS_DENIED;

    if (Context->Info.FileInformationClass == FileDispositionInformation)
    {
        PFILE_DISPOSITION_INFORMATION Info = Buffer;
        ULONG Delete;

        if (!Info || Length < (LONG)sizeof(*Info))
            return STATUS_INFO_LENGTH_MISMATCH;
        Delete = !!Info->DeleteFile;
        return Exchange(Open, SMBFS_DELETE, NULL, 0, NULL, NULL, &Delete);
    }

    if (Context->Info.FileInformationClass == FileRenameInformation)
    {
        PFILE_RENAME_INFORMATION Info = Buffer;
        LONG Header = FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName);
        UNICODE_STRING Name;

        if (!Info || Length < Header || Info->FileNameLength > (ULONG)(Length - Header))
            return STATUS_INFO_LENGTH_MISMATCH;
        /* A bare relative name has no resolved parent and cannot be sent as share-relative. */
        if (!Context->CurrentIrpSp->Parameters.SetFile.FileObject ||
            Info->ReplaceIfExists || Context->Info.ReplaceIfExists)
            return STATUS_NOT_SUPPORTED;
        if (!Info->FileNameLength || Info->FileNameLength >= sizeof(Request.Path) ||
            (Info->FileNameLength & 1))
            return STATUS_OBJECT_NAME_INVALID;

        /* RDBSS resolves the target directory and supplies the path within this share. */
        Name.Buffer = Info->FileName;
        Name.Length = Name.MaximumLength = (USHORT)Info->FileNameLength;
        return Exchange(Open, SMBFS_RENAME, &Name, 0, NULL, NULL, NULL);
    }

    return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI
Start(PRX_CONTEXT Context, PRDBSS_DEVICE_OBJECT Device)
{
    return STATUS_SUCCESS;
}

static NTSTATUS NTAPI
CreateServer(PMRX_SRV_CALL Server, PMRX_SRVCALL_CALLBACK_CONTEXT Callback)
{
    Callback->RecommunicateContext = NULL;
    Callback->Status = STATUS_SUCCESS;
    Callback->SrvCalldownStructure->CallBack(Callback);
    return STATUS_PENDING;
}

static NTSTATUS NTAPI
Winner(PMRX_SRV_CALL Server, BOOLEAN Won, PVOID Data)
{
    return STATUS_SUCCESS;
}

static VOID NTAPI
ExtractRoot(PUNICODE_STRING Path, PMRX_SRV_CALL Server, PUNICODE_STRING Root,
            PUNICODE_STRING Rest)
{
    USHORT Start = min(Server->pSrvCallName->Length, Path->Length) / sizeof(WCHAR);
    USHORT End = Start;

    while (End < Path->Length / sizeof(WCHAR) && (End == Start || Path->Buffer[End] != L'\\'))
        ++End;
    Root->Buffer = Path->Buffer + Start;
    Root->MaximumLength = Root->Length = (End - Start) * sizeof(WCHAR);
    if (Rest)
    {
        Rest->Buffer = Path->Buffer + End;
        Rest->MaximumLength = Rest->Length = Path->Length - End * sizeof(WCHAR);
    }
}

static NTSTATUS NTAPI
CreateRoot(PMRX_CREATENETROOT_CONTEXT Context)
{
    PMRX_NET_ROOT Root = ((PMRX_V_NET_ROOT)Context->pVNetRoot)->pNetRoot;
    UNICODE_STRING Expected = RTL_CONSTANT_STRING(L"\\synthetic\\share");
    NTSTATUS Status = STATUS_BAD_NETWORK_NAME;

    if (RtlEqualUnicodeString(Root->pNetRootName, &Expected, TRUE))
    {
        Root->MRxNetRootState = MRX_NET_ROOT_STATE_GOOD;
        Root->DeviceType = FILE_DEVICE_DISK;
        Status = STATUS_SUCCESS;
    }
    Context->NetRootStatus = Context->VirtualNetRootStatus = Status;
    Context->Callback(Context);
    return STATUS_PENDING;
}

static NTSTATUS NTAPI
SeparateOpen(PRX_CONTEXT Context)
{
    return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI
CloseOpen(PRX_CONTEXT Context)
{
    if (Context->pFobx)
        ReleaseOpen(Context->pFobx->Context);
    return STATUS_SUCCESS;
}

static NTSTATUS NTAPI
FreeFcb(PMRX_FCB Fcb)
{
    return STATUS_SUCCESS;
}

static NTSTATUS NTAPI
FreeFobx(PMRX_FOBX Fobx)
{
    return STATUS_SUCCESS;
}

DRIVER_INITIALIZE DriverEntry;

NTSTATUS NTAPI
DriverEntry(PDRIVER_OBJECT Driver, PUNICODE_STRING RegistryPath)
{
    static UNICODE_STRING Name = RTL_CONSTANT_STRING(L"\\Device\\Smbfs");
    PRDBSS_DEVICE_OBJECT Device;
    NTSTATUS Status;

    Status = RxDriverEntry(Driver, RegistryPath);
    if (!NT_SUCCESS(Status))
        return Status;

    KeInitializeMutex(&Queue, 0);
    KeInitializeMutex(&State, 0);
    KeInitializeEvent(&RequestReady, SynchronizationEvent, FALSE);
    KeInitializeEvent(&Done, SynchronizationEvent, FALSE);
    ZeroAndInitializeNodeType(&Ops, RDBSS_NTC_MINIRDR_DISPATCH, sizeof(Ops));
    Ops.MRxFlags = RDBSS_MANAGE_FOBX_EXTENSION;
    Ops.MRxFobxSize = sizeof(SMBFS_OPEN);
    Ops.MRxStart = Start;
    Ops.MRxDevFcbXXXControlFile = Control;
    Ops.MRxCreateSrvCall = CreateServer;
    Ops.MRxSrvCallWinnerNotify = Winner;
    Ops.MRxExtractNetRootName = ExtractRoot;
    Ops.MRxCreateVNetRoot = CreateRoot;
    Ops.MRxCreate = OpenFile;
    Ops.MRxShouldTryToCollapseThisOpen = SeparateOpen;
    Ops.MRxCleanupFobx = CloseOpen;
    Ops.MRxCloseSrvOpen = CloseOpen;
    Ops.MRxDeallocateForFcb = FreeFcb;
    Ops.MRxDeallocateForFobx = FreeFobx;
    Ops.MRxQueryFileInfo = SmbQueryFile;
    Ops.MRxSetFileInfo = SetFileInfo;
    Ops.MRxQueryVolumeInfo = SmbQueryVolume;
    Ops.MRxQueryDirectory = SmbQueryDirectory;
    Ops.MRxExtendForCache = ExtendFile;
    Ops.MRxExtendForNonCache = ExtendFile;
    Ops.MRxLowIOSubmit[LOWIO_OP_READ] = TransferFile;
    Ops.MRxLowIOSubmit[LOWIO_OP_WRITE] = TransferFile;
    Ops.MRxFlush = FlushFile;

    Status = RxRegisterMinirdr(&Device, Driver, &Ops, RX_REGISTERMINI_FLAG_DONT_PROVIDE_UNCS |
                               RX_REGISTERMINI_FLAG_DONT_PROVIDE_MAILSLOTS, &Name, 0,
                               FILE_DEVICE_NETWORK_FILE_SYSTEM, FILE_REMOTE_DEVICE);
    if (!NT_SUCCESS(Status))
        return Status;

    Driver->MajorFunction[IRP_MJ_CLEANUP] = Cleanup;
    Driver->MajorFunction[IRP_MJ_DIRECTORY_CONTROL] = DirectoryControl;
    Driver->DriverUnload = NULL;
    return STATUS_SUCCESS;
}
