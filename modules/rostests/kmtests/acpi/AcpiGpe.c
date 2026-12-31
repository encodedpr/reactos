/*
 * PROJECT:     ReactOS kernel mode tests
 * LICENSE:     SPDX-License-Identifier: GPL-2.0-or-later
 * PURPOSE:     Check wake capabilities and resources with the AcpiGpe.asl SSDT
 * COPYRIGHT:   Copyright 2026 Samuel Serapion
 */

#include <kmt_test.h>
#include <acpiioct.h>
#include <poclass.h>
#include <initguid.h>
#include <wdmguid.h>

#define SLEEP_BIT(State) (1UL << ((State) - PowerSystemWorking))
#define BUTTON_COUNT 17
#define EJECT_CHILDREN (3UL << BUTTON_COUNT)
#define EJECT_SUBTREE (EJECT_CHILDREN | (1UL << 7))
#define ALL_BUTTONS ((1UL << BUTTON_COUNT) - 1)

static NTSTATUS
SendIrp(PDEVICE_OBJECT Pdo, PIRP Irp, PKEVENT Event, PIO_STATUS_BLOCK IoStatus)
{
    NTSTATUS Status = IoCallDriver(Pdo, Irp);

    if (Status == STATUS_PENDING)
    {
        KeWaitForSingleObject(Event, Executive, KernelMode, FALSE, NULL);
        Status = IoStatus->Status;
    }
    return Status;
}

static ULONG
EvalInteger(PDEVICE_OBJECT Pdo, PCSTR Method)
{
    ACPI_EVAL_INPUT_BUFFER Input = {0};
    ACPI_EVAL_OUTPUT_BUFFER Output = {0};
    IO_STATUS_BLOCK IoStatus;
    KEVENT Event;
    PIRP Irp;
    NTSTATUS Status;

    Input.Signature = ACPI_EVAL_INPUT_BUFFER_SIGNATURE;
    RtlCopyMemory(Input.MethodName, Method, 4);
    KeInitializeEvent(&Event, NotificationEvent, FALSE);
    Irp = IoBuildDeviceIoControlRequest(IOCTL_ACPI_EVAL_METHOD, Pdo,
                                        &Input, sizeof(Input), &Output, sizeof(Output),
                                        FALSE, &Event, &IoStatus);
    if (!Irp)
    {
        ok(FALSE, "%s: unable to allocate evaluation IRP\n", Method);
        return MAXULONG;
    }

    Status = SendIrp(Pdo, Irp, &Event, &IoStatus);
    if (!NT_SUCCESS(Status) || Output.Signature != ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE ||
        Output.Count != 1 || Output.Argument[0].Type != ACPI_METHOD_ARGUMENT_INTEGER)
    {
        ok(FALSE, "%s: expected one integer, status %lx\n", Method, Status);
        return MAXULONG;
    }
    return Output.Argument[0].Argument;
}

static VOID
WaitForValue(PDEVICE_OBJECT Pdo, PCSTR Method, ULONG Expected)
{
    LARGE_INTEGER Delay;
    ULONG Value, Attempt;

    Delay.QuadPart = -20 * 10000;
    for (Attempt = 0; Attempt < 150; Attempt++)
    {
        Value = EvalInteger(Pdo, Method);
        if (Value == Expected || Value == MAXULONG)
            break;
        KeDelayExecutionThread(KernelMode, FALSE, &Delay);
    }
    ok(Value == Expected, "%s returned %lu, expected %lu\n", Method, Value, Expected);
}

static NTSTATUS
QueryCapabilities(PDEVICE_OBJECT Pdo, PDEVICE_CAPABILITIES Caps)
{
    IO_STATUS_BLOCK IoStatus;
    PIO_STACK_LOCATION Stack;
    KEVENT Event;
    PIRP Irp;

    KeInitializeEvent(&Event, NotificationEvent, FALSE);
    Irp = IoBuildSynchronousFsdRequest(IRP_MJ_PNP, Pdo, NULL, 0, NULL, &Event, &IoStatus);
    if (!Irp)
        return STATUS_INSUFFICIENT_RESOURCES;

    Irp->IoStatus.Status = STATUS_NOT_SUPPORTED;
    Irp->IoStatus.Information = 0;
    Stack = IoGetNextIrpStackLocation(Irp);
    Caps->Size = sizeof(*Caps);
    Caps->Version = 1;
    Caps->Address = Caps->UINumber = MAXULONG;
    Stack->MinorFunction = IRP_MN_QUERY_CAPABILITIES;
    Stack->Parameters.DeviceCapabilities.Capabilities = Caps;
    return SendIrp(Pdo, Irp, &Event, &IoStatus);
}

/* Server 2003 and Windows 7 leave absent S1-S3 entries unspecified.
 * Without _SxD, a supported sleep state maps to D3. */
static VOID
CheckDefaultMap(PDEVICE_CAPABILITIES Caps, ULONG SleepMask)
{
    ULONG State;
    DEVICE_POWER_STATE Expected;

    ok_eq_ulong(Caps->DeviceState[PowerSystemWorking], PowerDeviceD0);
    ok_eq_ulong(Caps->DeviceState[PowerSystemHibernate], PowerDeviceD3);
    for (State = PowerSystemSleeping1; State <= PowerSystemSleeping3; State++)
    {
        Expected = (SleepMask & SLEEP_BIT(State)) ? PowerDeviceD3 : PowerDeviceUnspecified;
        ok(Caps->DeviceState[State] == Expected,
           "S%lu mapped to %u, expected %u\n", State - PowerSystemWorking,
           Caps->DeviceState[State], Expected);
    }
}

static VOID
CheckButton(PDEVICE_OBJECT Pdo, ULONG Index, ULONG SleepMask)
{
    DEVICE_CAPABILITIES Caps = {0};
    SYSTEM_POWER_STATE Depth = PowerSystemSleeping3;
    BOOLEAN Capable, Armed;
    DEVICE_POWER_STATE ExpectedWake;
    ULONG State, Count;
    NTSTATUS Status;

    /* KMBC has a valid _PRW, but its last resource cannot turn on. */
    Capable = (SleepMask & SLEEP_BIT(Depth)) &&
              (Index <= 2 || Index == 4 || Index == 10 || Index == 12 || Index == 16);
    Armed = Capable && Index != 12;

    State = EvalInteger(Pdo, "KMST");
    ok(State == Armed, "Button %lu: _PSW state %lu, expected %u\n", Index, State, Armed);

    Status = QueryCapabilities(Pdo, &Caps);
    ok_eq_hex(Status, STATUS_SUCCESS);
    if (NT_SUCCESS(Status))
    {
        ok(Caps.SystemWake == (Capable ? Depth : PowerSystemUnspecified),
           "Button %lu: unexpected SystemWake %u\n", Index, Caps.SystemWake);
        /* KMB1 and KMB4 request D1. Only KMB4 can stop at D2 on the way to D3. */
        ExpectedWake = !Capable ? PowerDeviceUnspecified :
                       (Index == 4 ? PowerDeviceD2 : PowerDeviceD3);
        ok(Caps.DeviceWake == ExpectedWake && !Caps.WakeFromD0 && !Caps.WakeFromD1 &&
           Caps.WakeFromD2 == (ExpectedWake == PowerDeviceD2) &&
           Caps.WakeFromD3 == (ExpectedWake == PowerDeviceD3),
           "Button %lu: DeviceWake %u, expected %u or inconsistent wake flags\n",
           Index, Caps.DeviceWake, ExpectedWake);
        if (Index == 1 || Index == 4)
        {
            ok(!Caps.DeviceD1 && Caps.DeviceD2 == (Index == 4),
               "Button %lu: unsupported intermediate state\n", Index);
            ok_eq_ulong(Caps.DeviceState[Depth], ExpectedWake);
        }
        if (Index == 2)
            CheckDefaultMap(&Caps, SleepMask);
    }

    if (Index <= 2 || Index == 4)
    {
        Count = EvalInteger(Pdo, "KMCT");
        if (!Armed)
        {
            ok_eq_ulong(Count, 0);
            return;
        }
        ok(Count > 0 && Count != MAXULONG, "Button %lu: _PSW was not called\n", Index);
        State = EvalInteger(Pdo, "KMTR");
        ok_eq_ulong(State, 1);
        if (Count != MAXULONG && State == 1 && Count != 0)
            WaitForValue(Pdo, "KMCT", Count + 2);
        State = EvalInteger(Pdo, "KMST");
        ok_eq_ulong(State, 1);
    }
}

/* With no PDO array, just check which test interfaces are still active. */
static ULONG
FindButtons(PDEVICE_OBJECT *Pdos, PFILE_OBJECT *LeafFile)
{
    PWSTR Links, Link, Id;
    PDEVICE_OBJECT Top;
    PFILE_OBJECT File;
    UNICODE_STRING Name;
    NTSTATUS Status;
    ULONG Seen = 0, Index;

    Status = IoGetDeviceInterfaces(&GUID_DEVICE_SYS_BUTTON, NULL, 0, &Links);
    if (Status == STATUS_OBJECT_NAME_NOT_FOUND || Status == STATUS_OBJECT_PATH_NOT_FOUND)
        return 0;
    if (!NT_SUCCESS(Status))
    {
        ok_eq_hex(Status, STATUS_SUCCESS);
        return 0;
    }

    for (Link = Links; *Link; Link += wcslen(Link) + 1)
    {
        Id = wcsstr(Link, L"ACPI#PNP0C0E#KM");
        if (!Id)
            continue;

        Id += RTL_NUMBER_OF(L"ACPI#PNP0C0E#KM") - 1;
        if (!wcsncmp(Id, L"IRQ", 3))
        {
            Id += 3;
            if (*Id < L'0' || *Id > L'4' || Id[1] != L'#')
                continue;
            if (*Id == L'4')
            {
                /* Only a valid _PRW can impose the dependency on MISS. */
                Seen |= 1UL << (BUTTON_COUNT + 2);
                continue;
            }
            Index = 13 + (*Id - L'0');
        }
        else if (!wcsncmp(Id, L"EJ", 2) && (Id[2] == L'0' || Id[2] == L'1'))
        {
            Id += 2;
            Index = BUTTON_COUNT + (*Id - L'0');
        }
        else if (!wcsncmp(Id, L"GPE", 3))
        {
            Id += 3;
            if (*Id >= L'0' && *Id <= L'9')
                Index = *Id - L'0';
            else if (*Id >= L'A' && *Id <= L'C')
                Index = *Id - L'A' + 10;
            else
                continue;
        }
        else
            continue;

        if (Id[1] != L'#' || (Seen & (1UL << Index)))
            continue;
        Seen |= 1UL << Index;
        if (!Pdos || Index == BUTTON_COUNT)
            continue;

        RtlInitUnicodeString(&Name, Link);
        Status = IoGetDeviceObjectPointer(&Name, FILE_READ_ATTRIBUTES, &File, &Top);
        ok_eq_hex(Status, STATUS_SUCCESS);
        if (NT_SUCCESS(Status))
        {
            if (Index == BUTTON_COUNT + 1)
                *LeafFile = File;
            else
            {
                Pdos[Index] = IoGetDeviceAttachmentBaseRef(Top);
                ObDereferenceObject(File);
            }
        }
    }
    ExFreePool(Links);
    return Seen;
}

/* Keep the IRP until the test has observed its final status, even on a fast completion. */
static NTSTATUS NTAPI
PowerComplete(PDEVICE_OBJECT Device, PIRP Irp, PVOID Context)
{
    UNREFERENCED_PARAMETER(Device);
    UNREFERENCED_PARAMETER(Irp);
    KeSetEvent(Context, IO_NO_INCREMENT, FALSE);
    return STATUS_MORE_PROCESSING_REQUIRED;
}

static VOID
CheckPowerIrp(PDEVICE_OBJECT Pdo, UCHAR Minor, BOOLEAN PreCancel, BOOLEAN Raised,
              BOOLEAN HasS3)
{
    PIO_STACK_LOCATION Stack;
    KEVENT Done;
    KIRQL OldIrql;
    NTSTATUS Status;
    PIRP Irp;

    Irp = IoAllocateIrp(Pdo->StackSize, FALSE);
    ok(Irp != NULL, "Cannot allocate power IRP\n");
    if (!Irp)
        return;

    KeInitializeEvent(&Done, NotificationEvent, FALSE);
    Stack = IoGetNextIrpStackLocation(Irp);
    Stack->MajorFunction = IRP_MJ_POWER;
    Stack->MinorFunction = Minor;
    if (Minor == IRP_MN_WAIT_WAKE)
    {
        Stack->Parameters.WaitWake.PowerState = PowerSystemSleeping3;
    }
    else
    {
        Stack->Parameters.Power.Type = DevicePowerState;
        Stack->Parameters.Power.State.DeviceState = PowerDeviceD1;
    }
    IoSetCompletionRoutine(Irp, PowerComplete, &Done, TRUE, TRUE, TRUE);
    if (PreCancel)
        IoCancelIrp(Irp);

    /* PoCallDriver forwards WAIT_WAKE directly, even at DISPATCH_LEVEL. */
    if (Raised)
        KeRaiseIrql(DISPATCH_LEVEL, &OldIrql);
    Status = PoCallDriver(Pdo, Irp);
    if (Raised)
        KeLowerIrql(OldIrql);

    if (Minor == IRP_MN_SET_POWER)
    {
        ok_eq_hex(Status, STATUS_DEVICE_POWER_FAILURE);
    }
    else if (!HasS3)
    {
        ok_eq_hex(Status, Raised ? STATUS_PENDING : STATUS_NOT_SUPPORTED);
        if (Status == STATUS_PENDING && !PreCancel)
            IoCancelIrp(Irp);
    }
    else if (PreCancel)
    {
        ok_eq_hex(Status, Raised ? STATUS_PENDING : STATUS_CANCELLED);
    }
    else
    {
        ok_eq_hex(Status, STATUS_PENDING);
        if (Status == STATUS_PENDING)
        {
            ok_eq_ulong(EvalInteger(Pdo, "KMST"), 1);
            IoCancelIrp(Irp);
        }
    }

    KeWaitForSingleObject(&Done, Executive, KernelMode, FALSE, NULL);
    if (Minor == IRP_MN_WAIT_WAKE)
        ok_eq_hex(Irp->IoStatus.Status, HasS3 ? STATUS_CANCELLED : STATUS_NOT_SUPPORTED);
    else
        ok_eq_hex(Irp->IoStatus.Status, STATUS_DEVICE_POWER_FAILURE);
    IoFreeIrp(Irp);
    ok_eq_ulong(EvalInteger(Pdo, "KMST"), 0);
}

/* The fixed button has no namespace node. Only KCAN lets us own its wake IRP. */
static VOID
CheckPowerDevices(PDRIVER_OBJECT Driver, ULONG SleepMask)
{
    PDEVICE_OBJECT *Devices;
    WCHAR Id[64], *Entry;
    ULONG Count, Bytes, Index, Length;
    NTSTATUS Status;
    BOOLEAN Found = FALSE;
    BOOLEAN HasS3 = !!(SleepMask & SLEEP_BIT(PowerSystemSleeping3));

    Status = IoEnumerateDeviceObjectList(Driver, NULL, 0, &Count);
    ok_eq_hex(Status, STATUS_BUFFER_TOO_SMALL);
    if (Status != STATUS_BUFFER_TOO_SMALL)
        return;

    Bytes = Count * sizeof(*Devices);
    Devices = ExAllocatePoolWithTag(PagedPool, Bytes, 'epGK');
    ok(Devices != NULL, "Cannot allocate ACPI device list\n");
    if (!Devices)
        return;

    Status = IoEnumerateDeviceObjectList(Driver, Devices, Bytes, &Count);
    ok_eq_hex(Status, STATUS_SUCCESS);
    if (NT_SUCCESS(Status))
    {
        for (Index = 0; Index < Count; Index++)
        {
            PDEVICE_OBJECT Device = Devices[Index];

            if (Device->DeviceType == FILE_DEVICE_ACPI &&
                NT_SUCCESS(IoGetDeviceProperty(Device, DevicePropertyHardwareID,
                                               sizeof(Id), Id, &Length)))
            {
                /* The legacy ACPI ID can follow a vendor-specific ID. */
                Id[RTL_NUMBER_OF(Id) - 1] = UNICODE_NULL;
                for (Entry = Id; Entry < Id + Length / sizeof(WCHAR) && *Entry;
                     Entry += wcslen(Entry) + 1)
                {
                    if (!_wcsicmp(Entry, L"ACPI\\FixedButton"))
                    {
                        DEVICE_CAPABILITIES Caps = {0};

                        trace("Checking fixed button power map\n");
                        Caps.DeviceD1 = Caps.DeviceD2 = TRUE;
                        Caps.WakeFromD0 = Caps.WakeFromD3 = TRUE;
                        Status = QueryCapabilities(Device, &Caps);
                        ok_eq_hex(Status, STATUS_SUCCESS);
                        if (NT_SUCCESS(Status))
                        {
                            CheckDefaultMap(&Caps, SleepMask);
                            ok(!Caps.DeviceD1 && !Caps.DeviceD2 &&
                               !Caps.WakeFromD0 && !Caps.WakeFromD3,
                               "Fixed button inherited unsupported power flags\n");
                        }
                        break;
                    }
                    if (wcscmp(Entry, L"ACPI\\KMT0003"))
                        continue;

                    Found = TRUE;
                    CheckPowerIrp(Device, IRP_MN_WAIT_WAKE, TRUE, FALSE, HasS3);
                    CheckPowerIrp(Device, IRP_MN_WAIT_WAKE, TRUE, TRUE, HasS3);
                    CheckPowerIrp(Device, IRP_MN_WAIT_WAKE, FALSE, FALSE, HasS3);
                    CheckPowerIrp(Device, IRP_MN_SET_POWER, FALSE, FALSE, HasS3);
                    ok_eq_ulong(EvalInteger(Device, "KMD1"), 1);
                    break;
                }
            }
            ObDereferenceObject(Device);
        }
    }
    ExFreePoolWithTag(Devices, 'epGK');
    ok(Found, "Missing KCAN test device\n");
}

/* IoUnregisterPlugPlayNotification need not wait for an in-flight callback. */
static KEVENT EjectCancelled;
static LONG LeafQueries;

static NTSTATUS NTAPI
LeafNotification(PVOID Notification, PVOID Context)
{
    PTARGET_DEVICE_REMOVAL_NOTIFICATION Change = Notification;

    UNREFERENCED_PARAMETER(Context);
    if (IsEqualGUID(&Change->Event, &GUID_TARGET_DEVICE_QUERY_REMOVE))
        InterlockedIncrement(&LeafQueries);
    else if (IsEqualGUID(&Change->Event, &GUID_TARGET_DEVICE_REMOVE_CANCELLED))
        KeSetEvent(&EjectCancelled, IO_NO_INCREMENT, FALSE);
    return STATUS_SUCCESS;
}

static NTSTATUS
SetTestUsage(PDEVICE_OBJECT Pdo, BOOLEAN InPath)
{
    IO_STATUS_BLOCK IoStatus;
    PIO_STACK_LOCATION Stack;
    KEVENT Event;
    PIRP Irp;

    KeInitializeEvent(&Event, NotificationEvent, FALSE);
    Irp = IoBuildSynchronousFsdRequest(IRP_MJ_PNP, Pdo, NULL, 0, NULL, &Event, &IoStatus);
    if (!Irp)
        return STATUS_INSUFFICIENT_RESOURCES;

    Irp->IoStatus.Status = STATUS_NOT_SUPPORTED;
    Stack = IoGetNextIrpStackLocation(Irp);
    Stack->MinorFunction = IRP_MN_DEVICE_USAGE_NOTIFICATION;
    Stack->Parameters.UsageNotification.InPath = InPath;
    Stack->Parameters.UsageNotification.Type = DeviceUsageTypePaging;
    return SendIrp(Pdo, Irp, &Event, &IoStatus);
}

/* Mark only the fixture parent busy. A veto must roll back the whole subtree. */
static VOID
CheckSoftwareEject(PDEVICE_OBJECT Target, PFILE_OBJECT Leaf, ULONG Before)
{
    LARGE_INTEGER Timeout;
    PVOID Registration;
    NTSTATUS Status, WaitStatus;
    ULONG Seen, Attempt;

    KeInitializeEvent(&EjectCancelled, NotificationEvent, FALSE);
    LeafQueries = 0;
    Status = IoRegisterPlugPlayNotification(EventCategoryTargetDeviceChange, 0, Leaf,
                                            KmtDriverObject, LeafNotification, NULL,
                                            &Registration);
    ok_eq_hex(Status, STATUS_SUCCESS);
    if (!NT_SUCCESS(Status))
        return;

    Status = SetTestUsage(Target, TRUE);
    ok_eq_hex(Status, STATUS_SUCCESS);
    if (NT_SUCCESS(Status))
    {
        IoRequestDeviceEject(Target);
        Timeout.QuadPart = -5 * 1000 * 10000;
        WaitStatus = KeWaitForSingleObject(&EjectCancelled, Executive, KernelMode,
                                           FALSE, &Timeout);
        ok_eq_hex(WaitStatus, STATUS_SUCCESS);
        ok_eq_long(LeafQueries, 1);
        Seen = FindButtons(NULL, NULL);
        ok_eq_hex(Seen, Before);
        Status = SetTestUsage(Target, FALSE);
        ok_eq_hex(Status, STATUS_SUCCESS);
        if (WaitStatus != STATUS_SUCCESS || Seen != Before)
            Status = STATUS_UNSUCCESSFUL;
    }
    IoUnregisterPlugPlayNotification(Registration);
    if (!NT_SUCCESS(Status))
        return;

    trace("Leaf query cancelled after parent veto, retrying software eject\n");
    IoRequestDeviceEject(Target);
    Timeout.QuadPart = -20 * 10000;
    for (Attempt = 0; Attempt < 150; Attempt++)
    {
        Seen = FindButtons(NULL, NULL);
        if (!(Seen & EJECT_SUBTREE))
            break;
        KeDelayExecutionThread(KernelMode, FALSE, &Timeout);
    }
    /* Do not accept a lost monitor or an unrelated sibling disappearing. */
    ok_eq_hex(Seen, Before & ~EJECT_SUBTREE);
}

START_TEST(AcpiGpe)
{
    PDEVICE_OBJECT Pdos[BUTTON_COUNT] = {0};
    PFILE_OBJECT Leaf = NULL;
    ULONG Seen, Index, SleepMask;
    BOOLEAN HasS3;

    Seen = FindButtons(Pdos, &Leaf);
    if (skip(Seen != 0, "Requires the AcpiGpe.asl test SSDT\n"))
        return;

    SleepMask = Pdos[9] ? EvalInteger(Pdos[9], "KMSS") : 0;
    ok(!(SleepMask & ~0x0eUL), "Invalid firmware sleep mask %lx\n", SleepMask);
    trace("ACPI sleep mask %lx (bits 1-3 represent S1-S3)\n", SleepMask);
    HasS3 = !!(SleepMask & SLEEP_BIT(PowerSystemSleeping3));
    ok_eq_hex(Seen, ALL_BUTTONS | EJECT_CHILDREN | (HasS3 ? 0 : (1UL << (BUTTON_COUNT + 2))));
    if (Pdos[9])
        ok_eq_ulong(EvalInteger(Pdos[9], "KMPW"), HasS3);
    if (Pdos[0] && Pdos[10] && Pdos[9])
        CheckPowerDevices(Pdos[0]->DriverObject, SleepMask);

    for (Index = 0; Index < BUTTON_COUNT; Index++)
    {
        if (Pdos[Index])
            CheckButton(Pdos[Index], Index, SleepMask);
    }
    /* KMBA signals a wake once from inside its first _PSW(1). */
    if (Pdos[10])
        ok_eq_ulong(EvalInteger(Pdos[10], "KMCT"), HasS3 ? 2 : 0);
    if (Pdos[9])
        ok_eq_ulong(EvalInteger(Pdos[9], "KMPW"), HasS3);

    if (Leaf)
    {
        if (Pdos[7] && (Seen & EJECT_CHILDREN) == EJECT_CHILDREN)
            CheckSoftwareEject(Pdos[7], Leaf, Seen);
        ObDereferenceObject(Leaf);
    }

    for (Index = 0; Index < BUTTON_COUNT; Index++)
    {
        if (Pdos[Index])
            ObDereferenceObject(Pdos[Index]);
    }
}
