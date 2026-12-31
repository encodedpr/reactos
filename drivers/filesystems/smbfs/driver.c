/*
 * PROJECT:     ReactOS
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Read-only SMBFS redirector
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
static BOOLEAN Pending, Started;
static LUID Logon;
static SMBFS_REQUEST Request;
static SMBFS_REPLY Reply;
static MINIRDR_DISPATCH Ops;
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

static BOOLEAN
ValidReply(const SMBFS_REPLY *Input)
{
    ULONG Index;

    if (Input->Error != SMBFS_OK)
        return Input->Error <= SMBFS_SHARING;
    if (Request.Operation == SMBFS_READ)
        return Input->Id == Request.Id && Input->Size <= Request.Length;
    if (Request.Operation == SMBFS_CLOSE)
        return Input->Id == Request.Id;
    if (!Input->Id)
        return TRUE; /* Missing path or end of enumeration. */
    if (Input->Size > MAXLONGLONG ||
        (Input->Attributes != FILE_ATTRIBUTE_DIRECTORY &&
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
    if (Code == IOCTL_SMBFS_MOUNT && Started && !Owner)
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
            ++Generation;
        }
    }
    else if (File != Owner)
        Status = STATUS_ACCESS_DENIED;
    else if (Code == IOCTL_SMBFS_GET &&
             Io->ParamsFor.IoCtl.OutputBufferLength == sizeof(Request))
    {
        SmbUnlock(&State);
        Timeout.QuadPart = -2500000;
        Status = KeWaitForSingleObject(&RequestReady, Executive, KernelMode, FALSE, &Timeout);
        SmbLock(&State);
        if (Status == STATUS_SUCCESS && Pending && File == Owner)
        {
            RtlCopyMemory(Io->ParamsFor.IoCtl.pOutputBuffer, &Request, sizeof(Request));
            Context->InformationToReturn = sizeof(Request);
        }
        else if (Status == STATUS_SUCCESS && Pending)
        {
            /* An old waiter consumed the new mount's signal. */
            KeSetEvent(&RequestReady, IO_NO_INCREMENT, FALSE);
            Status = STATUS_NETWORK_NAME_DELETED;
        }
        else if (Status == STATUS_TIMEOUT)
            Status = STATUS_SUCCESS;
    }
    else if (Code == IOCTL_SMBFS_REPLY &&
             Io->ParamsFor.IoCtl.InputBufferLength == sizeof(Reply))
    {
        SMBFS_REPLY *Input = Io->ParamsFor.IoCtl.pInputBuffer;
        /* Reject late opens so the worker tears down any unclaimed handles. */
        if (!Pending || Input->Serial != Request.Serial)
            Status = STATUS_IO_TIMEOUT;
        else if (!ValidReply(Input))
            Status = STATUS_DATA_ERROR;
        else
        {
            Reply = *Input;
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
        Owner = NULL;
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
        case SMBFS_DENIED:   return STATUS_ACCESS_DENIED;
        case SMBFS_IO_ERROR: return STATUS_IO_DEVICE_ERROR;
        case SMBFS_BUSY:     return STATUS_DEVICE_BUSY;
        case SMBFS_BAD_NAME: return STATUS_OBJECT_NAME_INVALID;
        case SMBFS_SHARING:  return STATUS_SHARING_VIOLATION;
        default:             return STATUS_DATA_ERROR;
    }
}

static NTSTATUS
Exchange(SMBFS_OPEN *Open, ULONG Operation, PUNICODE_STRING Name, ULONGLONG Offset,
         SMBFS_ENTRY *Entry, PVOID Data, PULONG Length)
{
    NTSTATUS Status = STATUS_NETWORK_NAME_DELETED;
    LARGE_INTEGER Timeout;

    if (Name && (Name->Length >= sizeof(Request.Path) || (Name->Length & 1)))
        return STATUS_OBJECT_NAME_INVALID;

    Timeout.QuadPart = -30 * 10000000LL;
    if (KeWaitForSingleObject(&Queue, Executive, KernelMode, FALSE, &Timeout) != STATUS_SUCCESS)
        return STATUS_IO_TIMEOUT;
    SmbLock(&State);
    if (!Owner || Open->Generation != Generation)
        goto Exit;

    RtlZeroMemory(&Request, sizeof(Request));
    Request.Serial = ++Serial;
    Request.Operation = Operation;
    Request.Id = Open->Id;
    Request.Offset = Offset;
    if (Name && Name->Length)
        RtlCopyMemory(Request.Path, Name->Buffer, Name->Length);
    if (Length)
        Request.Length = min(*Length, sizeof(Reply.Data));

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
    else if (Operation == SMBFS_READ)
    {
        *Length = (ULONG)Reply.Size;
        RtlCopyMemory(Data, Reply.Data, *Length);
    }
    else if (!Reply.Id)
        Status = Operation == SMBFS_ENUM ? STATUS_NO_MORE_FILES : STATUS_OBJECT_NAME_NOT_FOUND;
    else if (Operation == SMBFS_LOOKUP)
    {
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
    NTSTATUS Status;

    if (Params->Disposition != FILE_OPEN || (Params->CreateOptions & FILE_DELETE_ON_CLOSE) ||
        (Params->DesiredAccess & (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
                                  FILE_WRITE_ATTRIBUTES | FILE_DELETE_CHILD | DELETE |
                                  WRITE_DAC | WRITE_OWNER)))
        return STATUS_ACCESS_DENIED;

    Status = SeQueryAuthenticationIdToken(SeQuerySubjectContextToken(
        &Params->SecurityContext->AccessState->SubjectSecurityContext), &User);
    if (!NT_SUCCESS(Status))
        return Status;

    SmbLock(&State);
    Open.Generation = Generation;
    if (!RtlEqualLuid(&User, &Logon))
        Status = STATUS_ACCESS_DENIED;
    SmbUnlock(&State);
    if (!NT_SUCCESS(Status))
        return Status;

    Status = Exchange(&Open, SMBFS_LOOKUP, Server->pAlreadyPrefixedName, 0, NULL, NULL, NULL);
    if (!NT_SUCCESS(Status))
        return Status;

    Directory = BooleanFlagOn(Open.Attributes, FILE_ATTRIBUTE_DIRECTORY);
    if (!Directory && (Params->CreateOptions & FILE_DIRECTORY_FILE))
        Status = STATUS_NOT_A_DIRECTORY;
    else if (Directory && (Params->CreateOptions & FILE_NON_DIRECTORY_FILE))
        Status = STATUS_FILE_IS_A_DIRECTORY;
    else if (!RxIsFcbAcquiredExclusive(Fcb))
        Status = RxAcquireExclusiveFcbResourceInMRx(Fcb);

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

    *(SMBFS_OPEN *)Context->pFobx->Context = Open;
    if (!Fcb->OpenCount)
    {
        Size.QuadPart = Open.Size;
        RxFormInitPacket(Packet, &Open.Attributes, &Links, &Time, &Time, &Time, &Time,
                         &Size, &Size, &Size);
        RxFinishFcbInitialization(Fcb, RDBSS_STORAGE_NTC(Directory ? FileTypeDirectory
                                                                   : FileTypeFile), &Packet);
    }
    Context->Create.ReturnedCreateInformation = FILE_OPENED;
    return STATUS_SUCCESS;
}

static NTSTATUS NTAPI
ReadFile(PRX_CONTEXT Context)
{
    PLOWIO_CONTEXT Io = &Context->LowIoContext;
    SMBFS_OPEN *Open = Context->pFobx->Context;
    ULONGLONG Offset = Io->ParamsFor.ReadWrite.ByteOffset;
    ULONG Count = Io->ParamsFor.ReadWrite.ByteCount;
    PMDL Mdl = Io->ParamsFor.ReadWrite.Buffer;
    PUCHAR Buffer;
    ULONG Total = 0, Length;
    NTSTATUS Status;

    Context->IoStatusBlock.Information = 0;
    if (!SmbMounted(Open))
        return STATUS_NETWORK_NAME_DELETED;
    if (!Count)
        return STATUS_SUCCESS;
    if (!Mdl || Count > MmGetMdlByteCount(Mdl))
        return STATUS_INVALID_PARAMETER;
    if (Offset >= Open->Size)
        return STATUS_END_OF_FILE;
    Buffer = MmGetSystemAddressForMdlSafe(Mdl, NormalPagePriority);
    if (!Buffer)
        return STATUS_INSUFFICIENT_RESOURCES;

    if (Open->Size - Offset < Count)
        Count = (ULONG)(Open->Size - Offset);
    while (Total < Count)
    {
        if (BooleanFlagOn(Context->Flags, RX_CONTEXT_FLAG_CANCELLED))
            return STATUS_CANCELLED;
        Length = Count - Total;
        Status = Exchange(Open, SMBFS_READ, NULL, Offset + Total, NULL, Buffer + Total, &Length);
        if (!NT_SUCCESS(Status) && !Total)
            return Status;
        if (!NT_SUCCESS(Status) || !Length)
            break;
        Total += Length;
    }
    Context->IoStatusBlock.Information = Total;
    return Total ? STATUS_SUCCESS : STATUS_END_OF_FILE;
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
    Ops.MRxQueryVolumeInfo = SmbQueryVolume;
    Ops.MRxQueryDirectory = SmbQueryDirectory;
    Ops.MRxLowIOSubmit[LOWIO_OP_READ] = ReadFile;

    Status = RxRegisterMinirdr(&Device, Driver, &Ops, RX_REGISTERMINI_FLAG_DONT_PROVIDE_UNCS |
                               RX_REGISTERMINI_FLAG_DONT_PROVIDE_MAILSLOTS, &Name, 0,
                               FILE_DEVICE_NETWORK_FILE_SYSTEM, FILE_REMOTE_DEVICE);
    if (!NT_SUCCESS(Status))
        return Status;

    Driver->MajorFunction[IRP_MJ_CLEANUP] = Cleanup;
    Driver->DriverUnload = NULL;
    return STATUS_SUCCESS;
}
