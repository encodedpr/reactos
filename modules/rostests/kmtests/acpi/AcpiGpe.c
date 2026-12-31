/*
 * PROJECT:     ReactOS kernel mode tests
 * LICENSE:     SPDX-License-Identifier: GPL-2.0-or-later
 * PURPOSE:     Check wake capabilities and resources with the AcpiGpe.asl SSDT
 * COPYRIGHT:   Copyright 2026 Samuel Serapion
 */

#include <kmt_test.h>
#include <acpiioct.h>
#include <poclass.h>

#define BUTTON_COUNT 17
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
                ok(FALSE, "KMIRQ4 started without its second resource provider\n");
                continue;
            }
            Index = 13 + (*Id - L'0');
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
CheckPowerIrp(PDEVICE_OBJECT Pdo, UCHAR Minor, BOOLEAN PreCancel, BOOLEAN Raised)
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
        ok_eq_hex(Irp->IoStatus.Status, STATUS_CANCELLED);
    else
        ok_eq_hex(Irp->IoStatus.Status, STATUS_DEVICE_POWER_FAILURE);
    IoFreeIrp(Irp);
    ok_eq_ulong(EvalInteger(Pdo, "KMST"), 0);
}

/* Find only the SSDT's non-button PDO. The other buttons own their wake IRPs. */
static VOID
CheckSharedResource(PDRIVER_OBJECT Driver)
{
    PDEVICE_OBJECT *Devices;
    WCHAR Id[64], *Entry;
    ULONG Count, Bytes, Index, Length;
    NTSTATUS Status;
    BOOLEAN Found = FALSE;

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
                    if (wcscmp(Entry, L"ACPI\\KMT0003"))
                        continue;

                    Found = TRUE;
                    CheckPowerIrp(Device, IRP_MN_WAIT_WAKE, TRUE, FALSE);
                    CheckPowerIrp(Device, IRP_MN_WAIT_WAKE, TRUE, TRUE);
                    CheckPowerIrp(Device, IRP_MN_WAIT_WAKE, FALSE, FALSE);
                    CheckPowerIrp(Device, IRP_MN_SET_POWER, FALSE, FALSE);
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

START_TEST(AcpiGpe)
{
    PDEVICE_OBJECT Pdos[BUTTON_COUNT] = {0};
    ULONG Seen, Index, Power;

    Seen = FindButtons(Pdos);
    if (skip(Seen != 0, "Requires the AcpiGpe.asl test SSDT\n"))
        return;

    ok_eq_hex(Seen, ALL_BUTTONS);
    if (Pdos[9])
        ok_eq_ulong(EvalInteger(Pdos[9], "KMPW"), 1);
    if (Pdos[0] && Pdos[10] && Pdos[9])
        CheckSharedResource(Pdos[0]->DriverObject);

    for (Index = 0; Index < BUTTON_COUNT; Index++)
    {
        if (Pdos[Index])
        {
            BOOLEAN Armed = Index <= 2 || Index == 4 || Index == 10 || Index == 16;
            ULONG State = EvalInteger(Pdos[Index], "KMST");
            ok(State == Armed, "Button %lu: _PSW state %lu, expected %u\n",
               Index, State, Armed);
        }
    }
    /* KMBA signals a wake once from inside its first _PSW(1). */
    if (Pdos[10])
    {
        ULONG Calls = EvalInteger(Pdos[10], "KMCT");
        ok(Calls == 2, "KMBA armed %lu times, expected 2\n", Calls);
    }
    if (Pdos[9])
    {
        Power = EvalInteger(Pdos[9], "KMPW");
        ok_eq_ulong(Power, 1);
    }

    for (Index = 0; Index < BUTTON_COUNT; Index++)
    {
        if (Pdos[Index])
            ObDereferenceObject(Pdos[Index]);
    }
}
