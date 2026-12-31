/*
 * PROJECT:     uACPI-NT
 * LICENSE:     MIT (https://spdx.org/licenses/MIT)
 * PURPOSE:     Device power states, S to D capability map and wake arming
 * COPYRIGHT:   Copyright 2026 Justin Miller <justin.miller@reactos.org>
 *              Copyright 2026 Samuel Serapion
 */

#include <uacpint.h>
#define NDEBUG
#include <debug.h>

/* Serialize the shared wake mask and the lifetime of its armed devices. */
static KMUTEX WakeMutex;
static LIST_ENTRY ArmedDevices;

VOID
NTAPI
UacpiNtWakeInitialize(VOID)
{
    KeInitializeMutex(&WakeMutex, 0);
    InitializeListHead(&ArmedDevices);
}

static
VOID
NTAPI
UacpiNtWakeLock(VOID)
{
    KeWaitForSingleObject(&WakeMutex, Executive, KernelMode, FALSE, NULL);
}

static
VOID
NTAPI
UacpiNtWakeUnlock(VOID)
{
    KeReleaseMutex(&WakeMutex, FALSE);
}

VOID
NTAPI
UacpiNtWakeStart(
    _Inout_ PUACPINT_WAKE Wake)
{
    UacpiNtWakeLock();
    Wake->Removing = FALSE;
    UacpiNtWakeUnlock();
}

BOOLEAN
NTAPI
UacpiNtNodeHasChild(
    _In_ uacpi_namespace_node *Node,
    _In_z_ const char *Name)
{
    uacpi_namespace_node *Child = NULL;

    if (!Node)
        return FALSE;

    if (uacpi_unlikely_error(uacpi_namespace_node_find(Node, Name, &Child)))
        return FALSE;

    return (Child != NULL);
}

static
BOOLEAN
NTAPI
UacpiNtPowerEvalMethod(
    _In_ uacpi_namespace_node *Node,
    _In_z_ const char *Name)
{
    uacpi_status UacpiStatus;

    UacpiStatus = uacpi_eval(Node, Name, NULL, NULL);
    if (uacpi_likely_success(UacpiStatus))
        return TRUE;

    if (UacpiStatus != UACPI_STATUS_NOT_FOUND)
        DPRINT1("uACPI-NT: %s failed: %s\n", Name, uacpi_status_to_string(UacpiStatus));

    return FALSE;
}

/*
 * ACPI 6.6, sections 7.3.13 and 7.4.2. The _PRW ceiling must name a
 * supported sleep state. Windows Server 2003 and Windows 7 reject an absent
 * S3 even when S1 is available. S4 (OS hibernation) and S5 are separate.
 */
static
BOOLEAN
NTAPI
UacpiNtSleepStateSupported(
    _In_ ULONG SleepState)
{
    char Name[5] = { '_', 'S', '0', '_', '\0' };

    if (SleepState >= 4)
        return TRUE;

    Name[2] = (char)('0' + SleepState);
    return UacpiNtNodeHasChild(uacpi_namespace_root(), Name);
}

static
BOOLEAN
NTAPI
UacpiNtQuerySleepDeviceState(
    _In_ uacpi_namespace_node *Node,
    _In_ ULONG SleepState,
    _Out_ PDEVICE_POWER_STATE DeviceState)
{
    char Name[5] = { '_', 'S', '0', 'D', '\0' };
    uacpi_u64 Value = 0;

    Name[2] = (char)('0' + SleepState);

    if (uacpi_unlikely_error(uacpi_eval_simple_integer(Node, Name, &Value)) || Value > 3)
    {
        *DeviceState = PowerDeviceUnspecified;
        return FALSE;
    }

    *DeviceState = (DEVICE_POWER_STATE)(PowerDeviceD0 + (ULONG)Value);
    return TRUE;
}

/* The wake D state: _SxD first, then the mapped state if valid, else D3 */
static
DEVICE_POWER_STATE
NTAPI
UacpiNtWakeDeviceState(
    _In_ uacpi_namespace_node *Node,
    _In_ ULONG SleepState,
    _In_opt_ PDEVICE_CAPABILITIES Capabilities)
{
    DEVICE_POWER_STATE DeviceState;
    SYSTEM_POWER_STATE SystemState = (SYSTEM_POWER_STATE)(PowerSystemWorking + SleepState);

    if (UacpiNtQuerySleepDeviceState(Node, SleepState, &DeviceState))
        return DeviceState;

    if (Capabilities &&
        Capabilities->DeviceState[SystemState] >= PowerDeviceD0 &&
        Capabilities->DeviceState[SystemState] <= PowerDeviceD3)
    {
        return Capabilities->DeviceState[SystemState];
    }

    return PowerDeviceD3;
}

/* _PRW as a package of at least two elements, NULL otherwise. Caller unrefs. */
static
uacpi_object *
NTAPI
UacpiNtEvalPrw(
    _In_ uacpi_namespace_node *Node,
    _Out_ uacpi_object_array *Package)
{
    uacpi_object *Object = NULL;

    Package->objects = NULL;
    Package->count = 0;

    if (uacpi_unlikely_error(uacpi_eval(Node, "_PRW", NULL, &Object)) || !Object)
        return NULL;

    if (uacpi_object_get_type(Object) != UACPI_OBJECT_PACKAGE ||
        uacpi_unlikely_error(uacpi_object_get_package(Object, Package)) ||
        Package->count < 2)
    {
        uacpi_object_unref(Object);
        return NULL;
    }

    return Object;
}

/* _PRW[1] as a sleep state number, 0 when out of range */
static
ULONG
NTAPI
UacpiNtPrwSleepState(
    _In_ uacpi_object_array *Package)
{
    uacpi_u64 Deepest = 0;

    if (uacpi_unlikely_error(uacpi_object_get_integer(Package->objects[1], &Deepest)))
        return 0;

    if (Deepest < 1 || Deepest > 5)
        return 0;

    return (ULONG)Deepest;
}

NTSTATUS
NTAPI
UacpiNtPowerSetDeviceState(
    _In_ PUACPINT_PDO Pdo,
    _In_ DEVICE_POWER_STATE DeviceState)
{
    static const char *MethodNames[] = { "_PS0", "_PS1", "_PS2", "_PS3" };
    PUACPINT_POWER_RESOURCE NewList[UACPINT_MAX_POWER_RESOURCES];
    ULONG NewCount = 0;
    ULONG Index;

    if (!Pdo->Node)
        return STATUS_SUCCESS;

    if (DeviceState < PowerDeviceD0 || DeviceState > PowerDeviceD3)
        return STATUS_SUCCESS;

    Index = DeviceState - PowerDeviceD0;

    /* Resources for the new state go on before _PSx, unused ones go off after */
    if (!UacpiNtPowerResAcquireForState(Pdo, DeviceState, NewList, &NewCount))
        return STATUS_DEVICE_POWER_FAILURE;

    UacpiNtPowerEvalMethod(Pdo->Node, MethodNames[Index]);
    UacpiNtPowerResReleaseDelta(Pdo, NewList, NewCount);

    Pdo->CurrentDState = DeviceState;
    Pdo->DStateKnown = TRUE;

    DPRINT("uACPI-NT: %s now in D%lu\n", Pdo->Name, Index);
    return STATUS_SUCCESS;
}

static
VOID
NTAPI
UacpiNtCopyPowerCaps(
    _Out_ PDEVICE_CAPABILITIES Destination,
    _In_ PDEVICE_CAPABILITIES Source)
{
    RtlCopyMemory(Destination->DeviceState,
                  Source->DeviceState,
                  sizeof(Destination->DeviceState));

    Destination->DeviceWake = Source->DeviceWake;
    Destination->SystemWake = Source->SystemWake;
    Destination->DeviceD1 = Source->DeviceD1;
    Destination->DeviceD2 = Source->DeviceD2;
    Destination->WakeFromD0 = Source->WakeFromD0;
    Destination->WakeFromD1 = Source->WakeFromD1;
    Destination->WakeFromD2 = Source->WakeFromD2;
    Destination->WakeFromD3 = Source->WakeFromD3;
}

/* _PRW gives SystemWake, _SxW is not consulted */
static
VOID
NTAPI
UacpiNtPowerMapWake(
    _In_ PUACPINT_PDO Pdo,
    _Inout_ PDEVICE_CAPABILITIES Capabilities)
{
    uacpi_object_array Package;
    uacpi_object *Object;
    DEVICE_POWER_STATE DeviceWake;
    ULONG SleepState;

    Object = UacpiNtEvalPrw(Pdo->Node, &Package);
    if (!Object)
        return;

    SleepState = UacpiNtPrwSleepState(&Package);
    if (SleepState != 0)
    {
        if (UacpiNtSleepStateSupported(SleepState))
        {
            Capabilities->SystemWake = (SYSTEM_POWER_STATE)(PowerSystemWorking + SleepState);

            DeviceWake = UacpiNtWakeDeviceState(Pdo->Node, SleepState, Capabilities);
            Capabilities->DeviceWake = DeviceWake;

            /* Only the bit for DeviceWake itself, like acpi.sys */
            Capabilities->WakeFromD0 = (DeviceWake == PowerDeviceD0);
            Capabilities->WakeFromD1 = (DeviceWake == PowerDeviceD1);
            Capabilities->WakeFromD2 = (DeviceWake == PowerDeviceD2);
            Capabilities->WakeFromD3 = (DeviceWake == PowerDeviceD3);

            DPRINT("uACPI-NT: %s wakes from S%lu in D%lu\n",
                   Pdo->Name,
                   SleepState,
                   (ULONG)(DeviceWake - PowerDeviceD0));
        }
        else
        {
            DPRINT("uACPI-NT: %s _PRW wake state S%lu is not supported\n",
                   Pdo->Name,
                   SleepState);
        }
    }

    uacpi_object_unref(Object);
}

VOID
NTAPI
UacpiNtPowerBuildStateMap(
    _In_ PUACPINT_PDO Pdo,
    _Inout_ PDEVICE_CAPABILITIES Capabilities)
{
    DEVICE_POWER_STATE DeviceState;
    BOOLEAN HasD1;
    BOOLEAN HasD2;
    ULONG SystemState;

    if (Pdo->CapsMapDone)
    {
        UacpiNtCopyPowerCaps(Capabilities, &Pdo->CapsMap);
        return;
    }

    for (SystemState = 0; SystemState < PowerSystemMaximum; SystemState++)
    {
        Capabilities->DeviceState[SystemState] =
            (SystemState == PowerSystemWorking) ? PowerDeviceD0 : PowerDeviceD3;
    }

    Capabilities->DeviceWake = PowerDeviceUnspecified;
    Capabilities->SystemWake = PowerSystemUnspecified;

    if (!Pdo->Node)
        return;

    /* D0 and D3 always exist, D1 and D2 need a _PSx or _PRx */
    HasD1 = UacpiNtNodeHasChild(Pdo->Node, "_PS1") || UacpiNtNodeHasChild(Pdo->Node, "_PR1");
    HasD2 = UacpiNtNodeHasChild(Pdo->Node, "_PS2") || UacpiNtNodeHasChild(Pdo->Node, "_PR2");
    Capabilities->DeviceD1 = HasD1;
    Capabilities->DeviceD2 = HasD2;

    /* _S1D to _S4D, moved deeper onto a state the device has */
    for (SystemState = PowerSystemSleeping1; SystemState <= PowerSystemHibernate; SystemState++)
    {
        if (!UacpiNtQuerySleepDeviceState(Pdo->Node, SystemState - PowerSystemWorking,
                                          &DeviceState))
            continue;

        if (DeviceState == PowerDeviceD1 && !HasD1)
            DeviceState = HasD2 ? PowerDeviceD2 : PowerDeviceD3;

        if (DeviceState == PowerDeviceD2 && !HasD2)
            DeviceState = PowerDeviceD3;

        Capabilities->DeviceState[SystemState] = DeviceState;
    }

    UacpiNtPowerMapWake(Pdo, Capabilities);

    /* The AML answers do not change for the life of the PDO */
    UacpiNtCopyPowerCaps(&Pdo->CapsMap, Capabilities);
    Pdo->CapsMapDone = TRUE;
}

/*
 * Filtered foreign PDOs: the bus driver filled the D states and knows
 * nothing about _PRW, so only the wake fields are merged in.
 */
VOID
NTAPI
UacpiNtPowerMergeWakeCaps(
    _In_ uacpi_namespace_node *Node,
    _Inout_ PDEVICE_CAPABILITIES Capabilities)
{
    uacpi_object_array Package;
    uacpi_object *Object;
    SYSTEM_POWER_STATE SystemWake;
    DEVICE_POWER_STATE DeviceWake;
    ULONG SleepState;

    if (!Node || !Capabilities)
        return;

    Object = UacpiNtEvalPrw(Node, &Package);
    if (!Object)
        return;

    SleepState = UacpiNtPrwSleepState(&Package);
    if (SleepState != 0 && UacpiNtSleepStateSupported(SleepState))
    {
        SystemWake = (SYSTEM_POWER_STATE)(PowerSystemWorking + SleepState);

        /* Both the bus and the GPE limit how deep the device can wake from */
        if (Capabilities->SystemWake == PowerSystemUnspecified ||
            Capabilities->SystemWake > SystemWake)
        {
            Capabilities->SystemWake = SystemWake;
        }

        DeviceWake = UacpiNtWakeDeviceState(Node, SleepState, Capabilities);

        if (Capabilities->DeviceWake < DeviceWake)
            Capabilities->DeviceWake = DeviceWake;

        switch (DeviceWake)
        {
            case PowerDeviceD0:
                Capabilities->WakeFromD0 = TRUE;
                break;

            case PowerDeviceD1:
                Capabilities->WakeFromD1 = TRUE;
                break;

            case PowerDeviceD2:
                Capabilities->WakeFromD2 = TRUE;
                break;

            default:
                Capabilities->WakeFromD3 = TRUE;
                break;
        }

        DPRINT("uACPI-NT: filter wake caps S%lu D%lu\n",
               SleepState,
               (ULONG)(DeviceWake - PowerDeviceD0));
    }

    uacpi_object_unref(Object);
}

VOID
NTAPI
UacpiNtWakeInit(
    _Out_ PUACPINT_WAKE Wake,
    _In_ uacpi_namespace_node *Node)
{
    uacpi_object_name Name;

    Wake->Node = Node;
    Wake->SystemWake = PowerSystemUnspecified;
    Wake->DeviceWake = PowerDeviceUnspecified;
    Wake->RequestedSystemState = PowerSystemUnspecified;

    if (!Node)
    {
        Wake->Name[0] = '?';
        Wake->Name[1] = ANSI_NULL;
        return;
    }

    Name = uacpi_namespace_node_name(Node);
    RtlCopyMemory(Wake->Name, Name.text, sizeof(Name.text));
    Wake->Name[sizeof(Name.text)] = ANSI_NULL;
}

/* _PRW[0] is a FADT index or a pair of a GPE block reference and a local index. */
static
BOOLEAN
NTAPI
UacpiNtResolveWakeGpe(
    _Inout_ PUACPINT_WAKE Wake,
    _In_ uacpi_object *Event)
{
    uacpi_namespace_node *Device = NULL;
    uacpi_object_array Pair;
    uacpi_event_info Info;
    uacpi_u64 Line;
    uacpi_bool IsDevice;
    BOOLEAN Named = uacpi_object_get_type(Event) == UACPI_OBJECT_PACKAGE;

    if (Named)
    {
        if (uacpi_unlikely_error(uacpi_object_get_package(Event, &Pair)) ||
            Pair.count != 2 ||
            uacpi_unlikely_error(uacpi_object_resolve_as_aml_namepath(
                Pair.objects[0], Wake->Node, &Device)) ||
            !Device ||
            uacpi_unlikely_error(uacpi_namespace_node_is(Device, UACPI_OBJECT_DEVICE, &IsDevice)) ||
            !IsDevice)
        {
            return FALSE;
        }

        if (GlobalAcpiFdo && Device == GlobalAcpiFdo->FadtGpeDevice)
            Device = NULL;

        Event = Pair.objects[1];
    }

    if (uacpi_unlikely_error(uacpi_object_get_integer(Event, &Line)) ||
        Line > (Device ? MAXUSHORT : MAXUCHAR))
    {
        return FALSE;
    }

    /* Never claim WAIT_WAKE for an unregistered block or an out-of-range bit. */
    if (uacpi_unlikely_error(uacpi_gpe_info(Device, (uacpi_u16)Line, &Info)))
        return FALSE;

    Wake->GpeDevice = Device;
    Wake->GpeLine = (uacpi_u16)Line;
    return TRUE;
}

static
BOOLEAN
NTAPI
UacpiNtWakeParsePrw(
    _Inout_ PUACPINT_WAKE Wake)
{
    uacpi_object_array Package;
    uacpi_object *Object;
    ULONG SleepState;

    if (Wake->GpeParsed)
        return Wake->GpeValid;

    Wake->GpeParsed = TRUE;

    if (!Wake->Node)
        return FALSE;

    Object = UacpiNtEvalPrw(Wake->Node, &Package);
    if (!Object)
        return FALSE;

    SleepState = UacpiNtPrwSleepState(&Package);
    Wake->GpeValid = SleepState != 0 && UacpiNtSleepStateSupported(SleepState) &&
                     UacpiNtResolveWakeGpe(Wake, Package.objects[0]) &&
                     UacpiNtPowerResParseWake(Wake, &Package);
    if (Wake->GpeValid)
    {
        Wake->SystemWake = (SYSTEM_POWER_STATE)(PowerSystemWorking + SleepState);
        Wake->DeviceWake = UacpiNtWakeDeviceState(Wake->Node, SleepState, NULL);
    }

    uacpi_object_unref(Object);
    return Wake->GpeValid;
}

BOOLEAN
NTAPI
UacpiNtWakeHasPrw(
    _Inout_ PUACPINT_WAKE Wake)
{
    BOOLEAN Valid;

    UacpiNtWakeLock();
    Valid = !Wake->Removing && UacpiNtWakeParsePrw(Wake);
    UacpiNtWakeUnlock();
    return Valid;
}

/*
 * Switch the device's own wake circuit. Windows 8 and later prefer _DSW so
 * the firmware knows the target sleep depth, earlier releases only use _PSW.
 */
static
BOOLEAN
NTAPI
UacpiNtWakeSetPsw(
    _Inout_ PUACPINT_WAKE Wake,
    _In_ BOOLEAN Enable)
{
    uacpi_object_array Arguments;
    uacpi_object *EnableArg;
    uacpi_status Status;
#if (NTDDI_VERSION >= NTDDI_WIN8)
    uacpi_object *DswArgs[3];
    uacpi_u64 TargetSystem = 0;
    uacpi_u64 TargetDevice = 0;
    ULONG i;
#endif

    if (!Wake->Node)
        return FALSE;

    if (!Wake->PswParsed)
    {
#if (NTDDI_VERSION >= NTDDI_WIN8)
        Wake->HasDsw = UacpiNtNodeHasChild(Wake->Node, "_DSW");
#endif
        Wake->HasPsw = Wake->HasDsw ? FALSE : UacpiNtNodeHasChild(Wake->Node, "_PSW");
        Wake->PswParsed = TRUE;
    }

    if (!Wake->HasDsw && !Wake->HasPsw)
        return TRUE;

#if (NTDDI_VERSION >= NTDDI_WIN8)
    if (Wake->HasDsw)
    {
        if (Enable && Wake->RequestedSystemState > PowerSystemWorking)
            TargetSystem = (uacpi_u64)(Wake->RequestedSystemState - PowerSystemWorking);

        if (Enable && Wake->DeviceWake >= PowerDeviceD0 && Wake->DeviceWake <= PowerDeviceD3)
            TargetDevice = (uacpi_u64)(Wake->DeviceWake - PowerDeviceD0);

        DswArgs[0] = uacpi_object_create_integer(Enable ? 1 : 0);
        DswArgs[1] = uacpi_object_create_integer(TargetSystem);
        DswArgs[2] = uacpi_object_create_integer(TargetDevice);

        Status = UACPI_STATUS_OUT_OF_MEMORY;
        if (DswArgs[0] && DswArgs[1] && DswArgs[2])
        {
            Arguments.objects = DswArgs;
            Arguments.count = RTL_NUMBER_OF(DswArgs);
            Status = uacpi_eval(Wake->Node, "_DSW", &Arguments, NULL);
        }

        for (i = 0; i < RTL_NUMBER_OF(DswArgs); i++)
        {
            if (DswArgs[i])
                uacpi_object_unref(DswArgs[i]);
        }
        return uacpi_likely_success(Status);
    }
#endif

    EnableArg = uacpi_object_create_integer(Enable ? 1 : 0);
    if (!EnableArg)
        return FALSE;

    Arguments.objects = &EnableArg;
    Arguments.count = 1;
    Status = uacpi_eval(Wake->Node, "_PSW", &Arguments, NULL);
    uacpi_object_unref(EnableArg);
    return uacpi_likely_success(Status);
}

/* Unlike the runtime enable, uACPI's wake mask is one bit, not a count. */
static
VOID
NTAPI
UacpiNtWakeMaskIfUnused(
    _In_ PUACPINT_WAKE Wake)
{
    PLIST_ENTRY Entry;
    PUACPINT_WAKE Other;

    for (Entry = ArmedDevices.Flink; Entry != &ArmedDevices; Entry = Entry->Flink)
    {
        Other = CONTAINING_RECORD(Entry, UACPINT_WAKE, ArmedLink);
        if (!Other->DepthSuspended && Other->GpeDevice == Wake->GpeDevice &&
            Other->GpeLine == Wake->GpeLine)
        {
            return;
        }
    }
    uacpi_disable_gpe_for_wake(Wake->GpeDevice, Wake->GpeLine);
}

/* WakeMutex held. Release exactly the references acquired during arming. */
static
VOID
NTAPI
UacpiNtWakeDisarm(
    _Inout_ PUACPINT_WAKE Wake)
{
    if (!Wake->Armed)
        return;

    RemoveEntryList(&Wake->ArmedLink);
    Wake->Armed = FALSE;
    Wake->DepthSuspended = FALSE;
    uacpi_disable_gpe(Wake->GpeDevice, Wake->GpeLine);
    UacpiNtWakeMaskIfUnused(Wake);
    UacpiNtWakeSetPsw(Wake, FALSE);
    UacpiNtPowerResReleaseWake(Wake->WakeResources, Wake->WakeResourceCount);
}

VOID
NTAPI
UacpiNtWakeSuspendShallow(
    _In_ SYSTEM_POWER_STATE Target)
{
    PLIST_ENTRY Entry;
    PUACPINT_WAKE Wake;

    UacpiNtWakeLock();
    for (Entry = ArmedDevices.Flink; Entry != &ArmedDevices; Entry = Entry->Flink)
    {
        Wake = CONTAINING_RECORD(Entry, UACPINT_WAKE, ArmedLink);
        if (!Wake->DepthSuspended && Wake->RequestedSystemState != PowerSystemUnspecified &&
            Wake->RequestedSystemState < Target)
        {
            Wake->DepthSuspended = TRUE;
            UacpiNtWakeMaskIfUnused(Wake);
        }
    }
    UacpiNtWakeUnlock();
}

VOID
NTAPI
UacpiNtWakeRestoreSuspended(VOID)
{
    PLIST_ENTRY Entry;
    PUACPINT_WAKE Wake;

    UacpiNtWakeLock();
    for (Entry = ArmedDevices.Flink; Entry != &ArmedDevices; Entry = Entry->Flink)
    {
        Wake = CONTAINING_RECORD(Entry, UACPINT_WAKE, ArmedLink);
        if (Wake->DepthSuspended &&
            uacpi_likely_success(uacpi_enable_gpe_for_wake(Wake->GpeDevice, Wake->GpeLine)))
        {
            Wake->DepthSuspended = FALSE;
        }
    }
    UacpiNtWakeUnlock();
}

VOID
NTAPI
UacpiNtWakeReArmAfterHibernate(VOID)
{
    PLIST_ENTRY Entry;

    UacpiNtWakeLock();
    for (Entry = ArmedDevices.Flink; Entry != &ArmedDevices; Entry = Entry->Flink)
        UacpiNtWakeSetPsw(CONTAINING_RECORD(Entry, UACPINT_WAKE, ArmedLink), TRUE);
    UacpiNtWakeUnlock();
}

/* The cancel callback may have claimed the IRP but not yet queued its work item. */
static
VOID
NTAPI
UacpiNtFinishWaitWake(
    _In_ PIRP Irp,
    _In_ NTSTATUS Status)
{
    PDEVICE_OBJECT Owner = IoGetCurrentIrpStackLocation(Irp)->DeviceObject;

    IoFreeWorkItem(Irp->Tail.Overlay.DriverContext[1]);
    UacpiNtCompleteIrp(Irp, Status, 0);
    ObDereferenceObject(Owner);
}

static
VOID
NTAPI
UacpiNtWakeDisarmWorker(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PVOID Context)
{
    PIRP Irp = Context;
    PUACPINT_WAKE Wake = Irp->Tail.Overlay.DriverContext[0];

    UNREFERENCED_PARAMETER(DeviceObject);
    UacpiNtWakeLock();
    ASSERT(Wake->WaitWakeIrp == Irp);
    Wake->WaitWakeIrp = NULL;
    UacpiNtWakeDisarm(Wake);
    UacpiNtWakeUnlock();
    UacpiNtFinishWaitWake(Irp, STATUS_CANCELLED);
}

static
VOID
NTAPI
UacpiNtWaitWakeCancel(
    _Inout_ PDEVICE_OBJECT DeviceObject,
    _Inout_ PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    IoReleaseCancelSpinLock(Irp->CancelIrql);
    IoQueueWorkItem(Irp->Tail.Overlay.DriverContext[1], UacpiNtWakeDisarmWorker,
                    DelayedWorkQueue, Irp);
}

/* If cancellation already owns the IRP its worker will complete it. */
static
PIRP
NTAPI
UacpiNtWakeClaimIrp(
    _Inout_ PUACPINT_WAKE Wake)
{
    PIRP Irp = Wake->WaitWakeIrp;

    if (!Irp || !IoSetCancelRoutine(Irp, NULL))
        return NULL;

    Wake->WaitWakeIrp = NULL;
    return Irp;
}

VOID
NTAPI
UacpiNtWakeComplete(
    _Inout_ PUACPINT_WAKE Wake)
{
    PIRP Irp;

    UacpiNtWakeLock();
    Irp = UacpiNtWakeClaimIrp(Wake);
    if (Irp)
        UacpiNtWakeDisarm(Wake);
    UacpiNtWakeUnlock();
    if (!Irp)
        return;

    if (UacpiNtSystemResuming != 0 &&
        InterlockedCompareExchange(&UacpiNtWakeSourceClaimed, 1, 0) == 0)
    {
        PoSetSystemWake(Irp);
    }

    /* Completion can immediately submit another WAIT_WAKE. */
    UacpiNtFinishWaitWake(Irp, STATUS_SUCCESS);
}

VOID
NTAPI
UacpiNtWakeTeardown(
    _Inout_ PUACPINT_WAKE Wake)
{
    PIRP Irp;

    UacpiNtWakeLock();
    Wake->Removing = TRUE;
    Irp = UacpiNtWakeClaimIrp(Wake);
    UacpiNtWakeDisarm(Wake);
    UacpiNtWakeUnlock();
    if (Irp)
        UacpiNtFinishWaitWake(Irp, STATUS_NO_SUCH_DEVICE);
}

static
NTSTATUS
NTAPI
UacpiNtArmAtPassiveLevel(
    _Inout_ PUACPINT_WAKE Wake,
    _Inout_ PIRP Irp)
{
    PIO_STACK_LOCATION IoStack = IoGetCurrentIrpStackLocation(Irp);
    SYSTEM_POWER_STATE Requested = IoStack->Parameters.WaitWake.PowerState;
    uacpi_status UacpiStatus;
    NTSTATUS Status;

    ASSERT(KeGetCurrentIrql() == PASSIVE_LEVEL);
    UacpiNtWakeLock();
    Status = STATUS_NO_SUCH_DEVICE;
    if (Wake->Removing)
        goto Fail;

    Status = STATUS_DEVICE_BUSY;
    if (Wake->WaitWakeIrp || Wake->SettingUp)
        goto Fail;

    Status = STATUS_NOT_SUPPORTED;
    if (!UacpiNtWakeParsePrw(Wake))
    {
        PDEVICE_OBJECT Owner = IoStack->DeviceObject;
        PUACPINT_SHARED Shared = Owner->DeviceExtension;
        PDEVICE_OBJECT Lower;

        if (Shared->Type != UacpiNtDevObjFilter)
            goto Fail;

        /* The underlying bus still owns wake when the filter has no usable _PRW. */
        Lower = ((PUACPINT_FLT)Shared)->LowerDevice;
        ObReferenceObject(Lower);
        UacpiNtWakeUnlock();
        IoFreeWorkItem(Irp->Tail.Overlay.DriverContext[1]);
        /* A deferred IRP must retain the pending flag in our own stack location. */
        IoCopyCurrentIrpStackLocationToNext(Irp);
        Status = PoCallDriver(Lower, Irp);
        ObDereferenceObject(Lower);
        ObDereferenceObject(Owner);
        return Status;
    }

    if (Requested > Wake->SystemWake)
    {
        Status = STATUS_INVALID_DEVICE_STATE;
        goto Fail;
    }

    if (Irp->Cancel)
    {
        Status = STATUS_CANCELLED;
        goto Fail;
    }

    if (!Wake->SetupDone)
    {
        /* Setup may drain Notify workers that need WakeMutex. Reserve this slot first. */
        Wake->SettingUp = TRUE;
        UacpiNtWakeUnlock();
        UacpiStatus = uacpi_setup_gpe_for_wake(Wake->GpeDevice, Wake->GpeLine, Wake->Node);
        UacpiNtWakeLock();
        Wake->SettingUp = FALSE;
        if (Wake->Removing)
        {
            Status = STATUS_NO_SUCH_DEVICE;
            goto Fail;
        }

        /* A re-enumerated PDO may already have a handler for this namespace node. */
        if (uacpi_unlikely_error(UacpiStatus) && UacpiStatus != UACPI_STATUS_ALREADY_EXISTS)
            goto Fail;
        Wake->SetupDone = TRUE;
    }

    Status = STATUS_DEVICE_POWER_FAILURE;
    if (!UacpiNtPowerResAcquireWake(Wake))
        goto Fail;

    Status = STATUS_NOT_SUPPORTED;
    if (uacpi_unlikely_error(uacpi_enable_gpe_for_wake(Wake->GpeDevice, Wake->GpeLine)))
        goto ReleaseResources;

    /* uACPI clears stale status only for the first runtime user of this line. */
    if (uacpi_unlikely_error(uacpi_enable_gpe(Wake->GpeDevice, Wake->GpeLine)))
    {
        UacpiNtWakeMaskIfUnused(Wake);
        goto ReleaseResources;
    }

    Wake->RequestedSystemState = Requested;
    Wake->Armed = TRUE;
    InsertTailList(&ArmedDevices, &Wake->ArmedLink);
    if (!UacpiNtWakeSetPsw(Wake, TRUE))
    {
        UacpiNtWakeDisarm(Wake);
        Status = STATUS_DEVICE_POWER_FAILURE;
        goto Fail;
    }

    IoSetCancelRoutine(Irp, UacpiNtWaitWakeCancel);
    if (Irp->Cancel && IoSetCancelRoutine(Irp, NULL))
    {
        UacpiNtWakeDisarm(Wake);
        Status = STATUS_CANCELLED;
        goto Fail;
    }

    IoMarkIrpPending(Irp);
    Wake->WaitWakeIrp = Irp;
    UacpiNtWakeUnlock();
    return STATUS_PENDING;

ReleaseResources:
    UacpiNtPowerResReleaseWake(Wake->WakeResources, Wake->WakeResourceCount);
Fail:
    UacpiNtWakeUnlock();
    UacpiNtFinishWaitWake(Irp, Status);
    return Status;
}

static
VOID
NTAPI
UacpiNtWakeArmWorker(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PVOID Context)
{
    PIRP Irp = Context;

    UNREFERENCED_PARAMETER(DeviceObject);
    UacpiNtArmAtPassiveLevel(Irp->Tail.Overlay.DriverContext[0], Irp);
}

NTSTATUS
NTAPI
UacpiNtWakeArm(
    _Inout_ PUACPINT_WAKE Wake,
    _In_ PIRP Irp)
{
    PIO_STACK_LOCATION IoStack = IoGetCurrentIrpStackLocation(Irp);
    PIO_WORKITEM CancelWork;

    CancelWork = IoAllocateWorkItem(IoStack->DeviceObject);
    if (!CancelWork)
        return UacpiNtCompleteIrp(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);

    /* IoAllocateWorkItem only stores the pointer. Pin even a filter below the stack top. */
    ObReferenceObject(IoStack->DeviceObject);
    Irp->Tail.Overlay.DriverContext[0] = Wake;
    Irp->Tail.Overlay.DriverContext[1] = CancelWork;

    /* PoCallDriver can present WAIT_WAKE at DISPATCH_LEVEL. Both AML and
     * the wake mutex need a passive worker before even checking _PRW. */
    if (KeGetCurrentIrql() != PASSIVE_LEVEL)
    {
        IoMarkIrpPending(Irp);
        IoQueueWorkItem(CancelWork, UacpiNtWakeArmWorker, DelayedWorkQueue, Irp);
        return STATUS_PENDING;
    }

    return UacpiNtArmAtPassiveLevel(Wake, Irp);
}

/* The PDO is the bottom of its stack, every power IRP completes here */
NTSTATUS
NTAPI
UacpiNtPdoSetPower(
    _In_ PUACPINT_PDO Pdo,
    _In_ PIRP Irp)
{
    PIO_STACK_LOCATION IoStack = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS Status = STATUS_SUCCESS;

    PoStartNextPowerIrp(Irp);

    switch (IoStack->MinorFunction)
    {
        case IRP_MN_WAIT_WAKE:
            return UacpiNtWakeArm(&Pdo->Wake, Irp);

        /* System IRPs are only acknowledged, the device IRP follows */
        case IRP_MN_SET_POWER:
            if (IoStack->Parameters.Power.Type == DevicePowerState)
            {
                Status = UacpiNtPowerSetDeviceState(Pdo,
                                                    IoStack->Parameters.Power.State.DeviceState);
                if (NT_SUCCESS(Status))
                {
                    PoSetPowerState(Pdo->Shared.Self, DevicePowerState,
                                    IoStack->Parameters.Power.State);
                }
            }
            break;

        case IRP_MN_QUERY_POWER:
            break;

        /* Unhandled minors such as POWER_SEQUENCE are left as they came */
        default:
            Status = Irp->IoStatus.Status;
            break;
    }

    return UacpiNtCompleteIrp(Irp, Status, Irp->IoStatus.Information);
}
