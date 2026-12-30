/*
 * PROJECT:     ReactOS kernel mode tests
 * LICENSE:     SPDX-License-Identifier: GPL-2.0-or-later
 * PURPOSE:     AcpiGpe fixture for a disposable i440fx guest with SCI on IRQ 9
 * COPYRIGHT:   Copyright 2026 Samuel Serapion
 *
 * Compile with iasl AcpiGpe.asl and add -acpitable file=AcpiGpe.aml to QEMU.
 * Reserve I/O 0x506-0x50B for test-only register pairs. For a write trace,
 * attach one isa-debugcon per byte with readback=0. IRQ 5 must be free.
 * Expect 0x08 at 0x507, 0x509 and 0x50B. Never load this table on physical hardware.
 */
DefinitionBlock ("", "SSDT", 2, "REACT ", "KMGPE   ", 1)
{
    Scope (\_SB)
    {
        // QEMU i440fx overrides the SCI to active-high, level-triggered in the MADT.
        Device (GPEB)
        {
            Name (_HID, "ACPI0006")
            Name (_UID, 0)
            Name (_CRS, ResourceTemplate ()
            {
                FixedIO (0x0506, 2)
                IRQ (Level, ActiveHigh, Shared) { 9 }
            })
        }

        Device (FAL0)
        {
            Name (_HID, "ACPI0006")
            Name (_UID, 1)
        }

        Device (GIRQ)
        {
            Name (_HID, "ACPI0006")
            Name (_UID, 2)
            Name (_CRS, ResourceTemplate ()
            {
                FixedIO (0x0508, 2)
                IRQ (Level, ActiveHigh, Shared) { 5 }
            })
        }

        Device (FAL1)
        {
            Name (_HID, "ACPI0006")
            Name (_UID, 3)
        }

        Device (GOVR)
        {
            Name (_HID, "ACPI0006")
            Name (_UID, 4)
            Name (_CRS, ResourceTemplate ()
            {
                FixedIO (0x0506, 2)
                IRQ (Level, ActiveHigh, Shared) { 9 }
            })
        }

        // IRQ 5 follows the active-high example in ACPI 6.6 section 9.9.
        // The first three claims must fail before touching the last pair.
        Device (GBSC)
        {
            Name (_HID, "ACPI0006")
            Name (_UID, 5)
            Name (_CRS, ResourceTemplate ()
            {
                FixedIO (0x050A, 2)
                IRQ (Level, ActiveLow, Shared) { 9 }
            })
        }

        Device (GBEX)
        {
            Name (_HID, "ACPI0006")
            Name (_UID, 6)
            Name (_CRS, ResourceTemplate ()
            {
                FixedIO (0x050A, 2)
                IRQ (Level, ActiveHigh, Exclusive) { 5 }
            })
        }

        Device (GBLO)
        {
            Name (_HID, "ACPI0006")
            Name (_UID, 7)
            Name (_CRS, ResourceTemplate ()
            {
                FixedIO (0x050A, 2)
                IRQ (Level, ActiveLow, Shared) { 5 }
            })
        }

        Device (GSHR)
        {
            Name (_HID, "ACPI0006")
            Name (_UID, 8)
            Name (_CRS, ResourceTemplate ()
            {
                FixedIO (0x050A, 2)
                IRQ (Level, ActiveHigh, Shared) { 5 }
            })
        }

        // Named GPE on the SCI
        Device (KMB0)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMGPE0")
            Name (_PRW, Package () { Package () { \_SB.GPEB, 3 }, 3 })
            Name (ARMD, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) }
            Method (KMST, 0) { Return (ARMD) }
        }

        // First resource-less block aliases the FADT
        Device (KMB1)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMGPE1")
            Name (_PRW, Package () { Package () { \_SB.FAL0, 6 }, 3 })
            Name (ARMD, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) }
            Method (KMST, 0) { Return (ARMD) }
        }

        // Ordinary FADT GPE
        Device (KMB2)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMGPE2")
            Name (_PRW, Package () { 7, 3 })
            Name (ARMD, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) }
            Method (KMST, 0) { Return (ARMD) }
        }

        // Beyond the eight events in the block
        Device (KMB3)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMGPE3")
            Name (_PRW, Package () { Package () { \_SB.GPEB, 8 }, 3 })
            Name (ARMD, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) }
            Method (KMST, 0) { Return (ARMD) }
        }

        // Different interrupt
        Device (KMB4)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMGPE4")
            Name (_PRW, Package () { Package () { \_SB.GIRQ, 3 }, 3 })
            Name (ARMD, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) }
            Method (KMST, 0) { Return (ARMD) }
        }

        // Second resource-less device
        Device (KMB5)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMGPE5")
            Name (_PRW, Package () { Package () { \_SB.FAL1, 4 }, 3 })
            Name (ARMD, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) }
            Method (KMST, 0) { Return (ARMD) }
        }

        // Invalid block reference
        Device (KMB6)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMGPE6")
            Name (_PRW, Package () { Package () { One, 3 }, 3 })
            Name (ARMD, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) }
            Method (KMST, 0) { Return (ARMD) }
        }

        // Missing line number
        Device (KMB7)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMGPE7")
            Name (_PRW, Package () { Package () { \_SB.GPEB }, 3 })
            Name (ARMD, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) }
            Method (KMST, 0) { Return (ARMD) }
        }

        // FADT alias outside the guest's register range
        Device (KMB8)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMGPE8")
            Name (_PRW, Package () { Package () { \_SB.FAL0, 254 }, 3 })
            Name (ARMD, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) }
            Method (KMST, 0) { Return (ARMD) }
        }

        // Second block describing registers already owned by GPEB
        Device (KMB9)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMGPE9")
            Name (_PRW, Package () { Package () { \_SB.GOVR, 2 }, 3 })
            Name (ARMD, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) }
            Method (KMST, 0) { Return (ARMD) }
        }

        Device (KMI0)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMIRQ0")
            Name (_PRW, Package () { Package () { \_SB.GBSC, 3 }, 3 })
            Name (ARMD, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) }
            Method (KMST, 0) { Return (ARMD) }
        }

        Device (KMI1)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMIRQ1")
            Name (_PRW, Package () { Package () { \_SB.GBEX, 3 }, 3 })
            Name (ARMD, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) }
            Method (KMST, 0) { Return (ARMD) }
        }

        Device (KMI2)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMIRQ2")
            Name (_PRW, Package () { Package () { \_SB.GBLO, 3 }, 3 })
            Name (ARMD, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) }
            Method (KMST, 0) { Return (ARMD) }
        }

        Device (KMI3)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMIRQ3")
            Name (_PRW, Package () { Package () { \_SB.GSHR, 3 }, 3 })
            Name (ARMD, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) }
            Method (KMST, 0) { Return (ARMD) }
        }
    }
}
