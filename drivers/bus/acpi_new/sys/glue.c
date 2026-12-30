/*
 * PROJECT:     uACPI-NT
 * LICENSE:     MIT (https://spdx.org/licenses/MIT)
 * PURPOSE:     uACPI interpreter bring up and teardown
 * COPYRIGHT:   Copyright 2026 Justin Miller <justin.miller@reactos.org>
 */

#include <uacpint.h>
#include <uacpi/notify.h>
#include <uacpi/internal/event.h>
#define NDEBUG
#include <debug.h>

/* Runs at DISPATCH_LEVEL from the SCI DPC or at PASSIVE_LEVEL from a work item */
static
uacpi_status
UacpiNtGlobalNotify(
    _In_opt_ uacpi_handle Context,
    _In_ uacpi_namespace_node *Node,
    _In_ uacpi_u64 Value)
{
    UNREFERENCED_PARAMETER(Context);

    DPRINT("uACPI-NT: Notify(%.4s, 0x%I64X)\n", uacpi_namespace_node_name(Node).text, Value);
    UacpiNtRouteNotify(Node, (ULONG)Value);
    return UACPI_STATUS_OK;
}

static
VOID
NTAPI
UacpiNtInstallEventHandlers(
    _In_ PUACPINT_FDO Fdo)
{
    uacpi_status UacpiStatus;

    /* A handler on the root sees notifies for every node */
    UacpiStatus = uacpi_install_notify_handler(uacpi_namespace_root(), UacpiNtGlobalNotify, NULL);
    if (uacpi_unlikely_error(UacpiStatus))
        DPRINT1("uACPI-NT: global Notify handler failed: %s\n",
                uacpi_status_to_string(UacpiStatus));
    else
        DPRINT("uACPI-NT: global Notify handler installed\n");

    /* The resource hub must be bound before enumeration, failure is not fatal */
    UacpiNtConnectResourceHub();
    UacpiNtSerialBusInit();

    UacpiNtFixedButtonInit(Fdo);
}

/* Masks every GPE and clears pending events so a level SCI cannot storm */
static
VOID
NTAPI
UacpiNtQuiesceEvents(VOID)
{
    uacpi_status UacpiStatus;

    UacpiStatus = uacpi_disable_all_gpes();
    if (uacpi_unlikely_error(UacpiStatus))
        DPRINT1("uACPI-NT: disabling GPEs failed: %s\n", uacpi_status_to_string(UacpiStatus));

    UacpiStatus = uacpi_clear_all_events();
    if (uacpi_unlikely_error(UacpiStatus))
        DPRINT1("uACPI-NT: clearing events failed: %s\n", uacpi_status_to_string(UacpiStatus));
}

NTSTATUS
NTAPI
UacpiNtBringUpInterpreter(
    _In_ PUACPINT_FDO Fdo)
{
    uacpi_status UacpiStatus;
    NTSTATUS Status;

    PAGED_CODE();

    /* uACPI may schedule work and signal from here on */
    UacpiNtHostDeferInitialize();

    /* Enter ACPI mode and honor _OSI */
    UacpiStatus = uacpi_initialize(0);
    if (uacpi_unlikely_error(UacpiStatus))
    {
        DPRINT1("uACPI-NT: uacpi_initialize failed: %s\n", uacpi_status_to_string(UacpiStatus));
        return STATUS_UNSUCCESSFUL;
    }

    /* AML can load more tables later, so copy the firmware's own tables to the registry first */
    UacpiNtMirrorTablesToRegistry();

    /* GPIO regions must have their handler before they exist, so no _REG runs early */
    UacpiNtGpioRegionInit();

    /* Loads the DSDT and SSDTs, the SCI is recorded here */
    UacpiStatus = uacpi_namespace_load();
    if (uacpi_unlikely_error(UacpiStatus))
    {
        DPRINT1("uACPI-NT: uacpi_namespace_load failed: %s\n", uacpi_status_to_string(UacpiStatus));
        return STATUS_UNSUCCESSFUL;
    }

    UacpiNtHalPmHandshake();
    UacpiNtIrqLibInitialize();
    UacpiNtResInitialize();
    UacpiNtQuiesceEvents();

    /* The SCI needs IrqLib and has to be up before any GPE is enabled */
    Status = UacpiNtHostConnectSci();
    if (!NT_SUCCESS(Status))
    {
        DPRINT1("uACPI-NT: SCI connect failed 0x%lx\n", Status);
        return Status;
    }

    UacpiNtHalStartPmTimer();

    /* _INI methods often read the EC */
    UacpiNtEcInitialize();

    UacpiStatus = uacpi_namespace_initialize();
    if (uacpi_unlikely_error(UacpiStatus))
    {
        DPRINT1("uACPI-NT: uacpi_namespace_initialize failed: %s\n",
                uacpi_status_to_string(UacpiStatus));
        return STATUS_UNSUCCESSFUL;
    }

    UacpiNtPlatformOscNegotiate();
    UacpiNtPowerResInit();

    /* Handlers go in first, a GPE firing during install can deadlock */
    UacpiNtInstallEventHandlers(Fdo);
    /* Install SCI-sharing blocks before uACPI enables their runtime methods. */
    UacpiNtInitializeGpeBlocks(Fdo);

    /*
     * Wake GPEs are marked per device on WAIT_WAKE, not here. A failure only costs the
     * runtime GPE methods, the namespace still serves every device.
     */
    UacpiStatus = uacpi_finalize_gpe_initialization();
    if (uacpi_unlikely_error(UacpiStatus))
    {
        DPRINT1("uACPI-NT: uacpi_finalize_gpe_initialization failed: %s\n",
                uacpi_status_to_string(UacpiStatus));
    }

    UacpiNtRegisterFirmwareTables(Fdo->Shared.Self->DriverObject);

    Fdo->InterpreterReady = TRUE;
    DPRINT("uACPI-NT: interpreter up\n");
    return STATUS_SUCCESS;
}

/* Everything that can still reach uACPI goes first, then its whole state is reset */
VOID
NTAPI
UacpiNtTearDownInterpreter(
    _In_ PUACPINT_FDO Fdo)
{
    PAGED_CODE();

    UacpiNtMsiDiagDisarm();
    UacpiNtUnregisterFirmwareTables(Fdo->Shared.Self->DriverObject);
    Fdo->InterpreterReady = FALSE;
    Fdo->FadtGpeDevice = NULL;

    if (GlobalAcpiFdo == Fdo)
        GlobalAcpiFdo = NULL;

    /* Disconnects the SCI and drains pending work before the namespace is freed */
    uacpi_state_reset();
}
