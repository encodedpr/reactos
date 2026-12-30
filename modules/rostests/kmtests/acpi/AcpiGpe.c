/*
 * PROJECT:     ReactOS kernel mode tests
 * LICENSE:     SPDX-License-Identifier: GPL-2.0-or-later
 * PURPOSE:     Check wake, eject and hot removal with the AcpiGpe.asl SSDT
 * COPYRIGHT:   Copyright 2026 Samuel Serapion
 */

#include <kmt_test.h>
#include <acpiioct.h>
#include <poclass.h>

#define BUTTON_COUNT 15
#define ALL_BUTTONS ((1UL << BUTTON_COUNT) - 1)
#define SLEEP_BIT(State) (1UL << ((State) - PowerSystemWorking))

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
QueryPnp(PDEVICE_OBJECT Pdo, PDEVICE_CAPABILITIES Caps, PDEVICE_RELATIONS *Relations)
{
    IO_STATUS_BLOCK IoStatus;
    PIO_STACK_LOCATION Stack;
    KEVENT Event;
    PIRP Irp;
    NTSTATUS Status;

    KeInitializeEvent(&Event, NotificationEvent, FALSE);
    Irp = IoBuildSynchronousFsdRequest(IRP_MJ_PNP, Pdo, NULL, 0, NULL, &Event, &IoStatus);
    if (!Irp)
        return STATUS_INSUFFICIENT_RESOURCES;

    Irp->IoStatus.Status = STATUS_NOT_SUPPORTED;
    Irp->IoStatus.Information = 0;
    Stack = IoGetNextIrpStackLocation(Irp);
    if (Caps)
    {
        Stack->MinorFunction = IRP_MN_QUERY_CAPABILITIES;
        Stack->Parameters.DeviceCapabilities.Capabilities = Caps;
    }
    else
    {
        Stack->MinorFunction = IRP_MN_QUERY_DEVICE_RELATIONS;
        Stack->Parameters.QueryDeviceRelations.Type = EjectionRelations;
    }

    Status = SendIrp(Pdo, Irp, &Event, &IoStatus);
    if (Relations && NT_SUCCESS(Status))
        *Relations = (PDEVICE_RELATIONS)IoStatus.Information;
    return Status;
}

static VOID
CheckButton(PDEVICE_OBJECT Pdo, ULONG Index, ULONG SleepMask)
{
    DEVICE_CAPABILITIES Caps = {0};
    SYSTEM_POWER_STATE Depth = PowerSystemSleeping3;
    BOOLEAN Armed;
    ULONG State, Count;
    NTSTATUS Status;

    /* Server 2003 R2 and Windows 7 SP1 reject a missing _Sx even if S1 exists. */
    if (Index == 13)
        Depth = PowerSystemSleeping1;
    else if (Index == 14)
        Depth = PowerSystemSleeping2;
    Armed = (SleepMask & SLEEP_BIT(Depth)) &&
            (Index <= 2 || Index == 4 || Index == 10 || Index >= 13);

    State = EvalInteger(Pdo, "KMST");
    ok(State == Armed, "KMGPE%lX: _PSW state %lu, expected %u\n", Index, State, Armed);

    Caps.Size = sizeof(Caps);
    Caps.Version = 1;
    Caps.Address = Caps.UINumber = MAXULONG;
    Status = QueryPnp(Pdo, &Caps, NULL);
    ok_eq_hex(Status, STATUS_SUCCESS);
    if (NT_SUCCESS(Status))
    {
        /* KMGPEC has a valid _PRW but its power resource fails to turn on. */
        if (Index != 12 || !(SleepMask & SLEEP_BIT(Depth)))
        {
            ok(Caps.SystemWake == (Armed ? Depth : PowerSystemUnspecified),
               "KMGPE%lX: unexpected SystemWake %u\n", Index, Caps.SystemWake);
            if (Armed)
            {
                ok(Caps.DeviceWake == PowerDeviceD3 && Caps.WakeFromD3,
                   "KMGPE%lX: missing D3 wake capability\n", Index);
            }
            else
            {
                ok(Caps.DeviceWake == PowerDeviceUnspecified && !Caps.WakeFromD0 &&
                   !Caps.WakeFromD1 && !Caps.WakeFromD2 && !Caps.WakeFromD3,
                   "KMGPE%lX: unusable _PRW advertised wake capability\n", Index);
            }
        }
        /* The Windows power data map has no device state for an absent S1-S3.
         * KMB2 has no _SxD methods, so supported states default to D3. */
        if (Index == 2)
        {
            for (State = PowerSystemSleeping1; State <= PowerSystemSleeping3; State++)
            {
                DEVICE_POWER_STATE Expected = (SleepMask & SLEEP_BIT(State)) ?
                                              PowerDeviceD3 : PowerDeviceUnspecified;
                ok(Caps.DeviceState[State] == Expected,
                   "S%lu mapped to %u, expected %u\n", State - PowerSystemWorking,
                   Caps.DeviceState[State], Expected);
            }
        }
        if (Index == 7)
        {
            ok(Caps.EjectSupported, "Missing _EJ0 capability\n");
            ok(Caps.LockSupported, "Missing _LCK capability\n");
            ok(Caps.Removable, "Missing _RMV capability\n");
        }
    }

    if (Index <= 2 || Index == 4)
    {
        Count = EvalInteger(Pdo, "KMCT");
        if (!Armed)
        {
            ok_eq_ulong(Count, 0);
            return;
        }
        ok(Count > 0 && Count != MAXULONG, "KMGPE%lX: _PSW was not called\n", Index);
        State = EvalInteger(Pdo, "KMTR");
        ok_eq_ulong(State, 1);
        if (Count != MAXULONG && State == 1 && Count != 0)
            WaitForValue(Pdo, "KMCT", Count + 2);
        State = EvalInteger(Pdo, "KMST");
        ok_eq_ulong(State, 1);
    }
}

static VOID
CheckEjectionRelations(PDEVICE_OBJECT Target, PDEVICE_OBJECT Dependent)
{
    PDEVICE_RELATIONS Relations = NULL;
    NTSTATUS Status;
    ULONG i;

    Status = QueryPnp(Target, NULL, &Relations);
    ok_eq_hex(Status, STATUS_SUCCESS);
    ok(Relations != NULL, "_EJD dependent missing from EjectionRelations\n");
    if (!Relations)
        return;

    ok_eq_ulong(Relations->Count, 1);
    if (Relations->Count)
        ok_eq_pointer(Relations->Objects[0], Dependent);
    for (i = 0; i < Relations->Count; i++)
        ObDereferenceObject(Relations->Objects[i]);
    ExFreePool(Relations);
}

/* With no PDO array, just check which test interfaces are still active. */
static ULONG
FindButtons(PDEVICE_OBJECT *Pdos)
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
        Id = wcsstr(Link, L"ACPI#PNP0C0E#KMGPE");
        if (!Id)
            continue;

        Id += RTL_NUMBER_OF(L"ACPI#PNP0C0E#KMGPE") - 1;
        if (*Id >= L'0' && *Id <= L'9')
            Index = *Id - L'0';
        else if (*Id >= L'A' && *Id <= L'E')
            Index = *Id - L'A' + 10;
        else
            continue;

        if (Id[1] != L'#' || (Seen & (1UL << Index)))
            continue;
        Seen |= 1UL << Index;
        if (!Pdos)
            continue;

        RtlInitUnicodeString(&Name, Link);
        Status = IoGetDeviceObjectPointer(&Name, FILE_READ_ATTRIBUTES, &File, &Top);
        ok_eq_hex(Status, STATUS_SUCCESS);
        if (NT_SUCCESS(Status))
        {
            Pdos[Index] = IoGetDeviceAttachmentBaseRef(Top);
            ObDereferenceObject(File);
        }
    }
    ExFreePool(Links);
    return Seen;
}

static VOID
CheckRemoval(PDEVICE_OBJECT Monitor)
{
    LARGE_INTEGER Delay;
    ULONG Attempt, State, Seen;

    State = EvalInteger(Monitor, "KMON");
    ok_eq_ulong(State, 15);
    if (State != 15)
        return;

    State = EvalInteger(Monitor, "KMHR");
    ok_eq_ulong(State, 1);
    State = EvalInteger(Monitor, "KMEJ");
    ok_eq_ulong(State, 1);
    WaitForValue(Monitor, "KMON", 0);

    Delay.QuadPart = -20 * 10000;
    for (Attempt = 0; Attempt < 150; Attempt++)
    {
        Seen = FindButtons(NULL);
        if (!(Seen & ((1UL << 6) | (1UL << 7))))
            break;
        KeDelayExecutionThread(KernelMode, FALSE, &Delay);
    }
    ok(Seen & (1UL << 9), "Lost the test monitor\n");
    ok(!(Seen & (1UL << 6)), "KMGPE6 still present after hot removal\n");
    ok(!(Seen & (1UL << 7)), "KMGPE7 still present after eject\n");
}

START_TEST(AcpiGpe)
{
    PDEVICE_OBJECT Pdos[BUTTON_COUNT] = {0};
    ULONG Seen, Index, Power, SleepMask;

    Seen = FindButtons(Pdos);
    if (skip(Seen != 0, "Requires the AcpiGpe.asl test SSDT\n"))
        return;

    ok_eq_hex(Seen, ALL_BUTTONS);
    SleepMask = Pdos[9] ? EvalInteger(Pdos[9], "KMSS") : 0;
    ok(!(SleepMask & ~0x0eUL), "Invalid firmware sleep mask %lx\n", SleepMask);
    trace("ACPI sleep mask %lx (bits 1-3 represent S1-S3)\n", SleepMask);
    for (Index = 0; Index < BUTTON_COUNT; Index++)
    {
        if (Pdos[Index])
            CheckButton(Pdos[Index], Index, SleepMask);
    }
    if (Pdos[7] && Pdos[8])
        CheckEjectionRelations(Pdos[7], Pdos[8]);

    /* Do not hold the target or its dependents open during removal. */
    for (Index = 0; Index < BUTTON_COUNT; Index++)
    {
        if (Index != 9 && Pdos[Index])
            ObDereferenceObject(Pdos[Index]);
    }
    if (Pdos[9])
    {
        Power = EvalInteger(Pdos[9], "KMPW");
        /* Both power-resource users declare S3. Neither should arm without it. */
        ok_eq_ulong(Power, !!(SleepMask & SLEEP_BIT(PowerSystemSleeping3)));
        if (Seen == ALL_BUTTONS)
            CheckRemoval(Pdos[9]);
        ObDereferenceObject(Pdos[9]);
    }
}
