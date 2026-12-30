/*
 * PROJECT:     ReactOS kernel mode tests
 * LICENSE:     SPDX-License-Identifier: GPL-2.0-or-later
 * PURPOSE:     Check automatic WAIT_WAKE arming with the AcpiGpe.asl SSDT
 * COPYRIGHT:   Copyright 2026 Samuel Serapion
 */

#include <kmt_test.h>
#include <acpiioct.h>
#include <poclass.h>

static VOID
CheckButton(PUNICODE_STRING Link, ULONG Index)
{
    ACPI_EVAL_INPUT_BUFFER Input = {0};
    ACPI_EVAL_OUTPUT_BUFFER Output = {0};
    PDEVICE_OBJECT Top, Pdo;
    PFILE_OBJECT File;
    IO_STATUS_BLOCK IoStatus;
    KEVENT Event;
    PIRP Irp;
    NTSTATUS Status;
    /* Valid SCI, alias, legacy, dedicated and compatible shared blocks. */
    BOOLEAN Armed = Index < 3 || Index == 4 || Index == 13;

    Status = IoGetDeviceObjectPointer(Link, FILE_READ_ATTRIBUTES, &File, &Top);
    ok_eq_hex(Status, STATUS_SUCCESS);
    if (!NT_SUCCESS(Status))
        return;

    Pdo = IoGetDeviceAttachmentBaseRef(Top);
    Input.Signature = ACPI_EVAL_INPUT_BUFFER_SIGNATURE;
    RtlCopyMemory(Input.MethodName, "KMST", 4);
    KeInitializeEvent(&Event, NotificationEvent, FALSE);
    Irp = IoBuildDeviceIoControlRequest(IOCTL_ACPI_EVAL_METHOD, Pdo,
                                        &Input, sizeof(Input), &Output, sizeof(Output),
                                        FALSE, &Event, &IoStatus);
    ok(Irp != NULL, "Unable to allocate evaluation IRP\n");
    if (Irp)
    {
        Status = IoCallDriver(Pdo, Irp);
        if (Status == STATUS_PENDING)
        {
            KeWaitForSingleObject(&Event, Executive, KernelMode, FALSE, NULL);
            Status = IoStatus.Status;
        }

        ok_eq_hex(Status, STATUS_SUCCESS);
        if (NT_SUCCESS(Status))
        {
            ok_eq_hex(Output.Signature, ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE);
            ok_eq_ulong(Output.Count, 1);
            ok_eq_uint(Output.Argument[0].Type, ACPI_METHOD_ARGUMENT_INTEGER);
            ok(Output.Argument[0].Argument == Armed,
               "%wZ returned _PSW state %lu, expected %u\n",
               Link, Output.Argument[0].Argument, Armed);
        }
    }
    ObDereferenceObject(Pdo);
    ObDereferenceObject(File);
}

START_TEST(AcpiGpe)
{
    PWSTR Links, Link, Id;
    UNICODE_STRING Name;
    NTSTATUS Status;
    ULONG Seen = 0, Index;

    Status = IoGetDeviceInterfaces(&GUID_DEVICE_SYS_BUTTON, NULL, 0, &Links);
    ok_eq_hex(Status, STATUS_SUCCESS);
    if (!NT_SUCCESS(Status))
        return;

    /* Only the synthetic sleep buttons implement the KMST method. */
    for (Link = Links; *Link; Link += wcslen(Link) + 1)
    {
        Id = wcsstr(Link, L"ACPI#PNP0C0E#KM");
        if (!Id)
            continue;

        Id += RTL_NUMBER_OF(L"ACPI#PNP0C0E#KM") - 1;
        if (!wcsncmp(Id, L"GPE", 3))
            Index = 0;
        else if (!wcsncmp(Id, L"IRQ", 3))
            Index = 10;
        else
            continue;

        Id += 3;
        if (*Id < L'0' || *Id > (Index ? L'3' : L'9') || Id[1] != L'#')
            continue;
        Index += *Id - L'0';
        Seen |= 1UL << Index;
        RtlInitUnicodeString(&Name, Link);
        CheckButton(&Name, Index);
    }
    ExFreePool(Links);

    if (!skip(Seen != 0, "Requires the AcpiGpe.asl test SSDT\n"))
    {
        ok_eq_hex(Seen, 0x3fff);
    }
}
