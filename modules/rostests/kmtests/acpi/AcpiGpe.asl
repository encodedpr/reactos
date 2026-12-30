/*
 * PROJECT:     ReactOS kernel mode tests
 * LICENSE:     SPDX-License-Identifier: GPL-2.0-or-later
 * PURPOSE:     AcpiGpe fixture for a disposable PC guest with SCI on IRQ 9
 * COPYRIGHT:   Copyright 2026 Samuel Serapion
 *
 * Compile with iasl AcpiGpe.asl and add -acpitable file=AcpiGpe.aml to QEMU.
 * Reserve I/O 0x506-0x509 for test-only register pairs. For a write trace,
 * attach one isa-debugcon per byte with readback=0. IRQ 5 must be free.
 * For VirtualBox, install as CustomTable0 with PowerS1Enabled=1. Leave S3
 * absent to test _PRW declarations that name an unsupported sleep state.
 * Never load this table on physical hardware.
 */
DefinitionBlock ("", "SSDT", 2, "REACT ", "KMGPE   ", 1)
{
    Scope (\_SB)
    {
        Device (GPEB)
        {
            Name (_HID, "ACPI0006")
            Name (_UID, 0)
            Name (_CRS, ResourceTemplate ()
            {
                FixedIO (0x0506, 2)
                IRQ (Level, ActiveLow, Shared) { 9 }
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
                IRQ (Level, ActiveLow, Shared) { 5 }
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
                IRQ (Level, ActiveLow, Shared) { 9 }
            })
        }

        PowerResource (PWRA, 3, 0)
        {
            Name (ACTV, Zero)
            Method (_STA, 0) { Return (ACTV) }
            Method (_ON, 0) { Store (One, ACTV) }
            Method (_OFF, 0) { Store (Zero, ACTV) }
        }

        // The first resource of KMBC must be released if the second fails.
        PowerResource (PWRB, 3, 0)
        {
            Name (ACTV, Zero)
            Name (USED, Zero)
            Method (_STA, 0) { Return (ACTV) }
            Method (_ON, 0) { Store (One, ACTV) Store (One, USED) }
            Method (_OFF, 0) { Store (Zero, ACTV) }
        }

        // Deliberately missing _ON.
        PowerResource (PWRC, 3, 1)
        {
            Method (_STA, 0) { Return (Zero) }
            Method (_OFF, 0) {}
        }

        // Named GPE on the SCI
        Device (KMB0)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMGPE0")
            Name (_PRW, Package () { Package () { \_SB.GPEB, 3 }, 3 })
            Name (ARMD, Zero)
            Name (CALL, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) Increment (CALL) }
            Method (KMCT, 0) { Return (CALL) }
            Method (KMTR, 0) { Notify (\_SB.KMB0, 2) Return (One) }
            Method (KMST, 0) { Return (ARMD) }
        }

        // First resource-less block aliases the FADT
        Device (KMB1)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMGPE1")
            Name (_PRW, Package () { Package () { \_SB.FAL0, 6 }, 3 })
            Name (ARMD, Zero)
            Name (CALL, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) Increment (CALL) }
            Method (KMCT, 0) { Return (CALL) }
            Method (KMTR, 0) { Notify (\_SB.KMB1, 2) Return (One) }
            Method (KMST, 0) { Return (ARMD) }
        }

        // S3 control. Compare with the S1 and S2 FADT buttons below.
        Device (KMB2)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMGPE2")
            Name (_PRW, Package () { 7, 3 })
            Name (ARMD, Zero)
            Name (CALL, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) Increment (CALL) }
            Method (KMCT, 0) { Return (CALL) }
            Method (KMTR, 0) { Notify (\_SB.KMB2, 2) Return (One) }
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

        // Dedicated interrupt
        Device (KMB4)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMGPE4")
            Name (_PRW, Package () { Package () { \_SB.GIRQ, 3 }, 3 })
            Name (ARMD, Zero)
            Name (CALL, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) Increment (CALL) }
            Method (KMCT, 0) { Return (CALL) }
            Method (KMTR, 0) { Notify (\_SB.KMB4, 2) Return (One) }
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
            Name (PRES, 0x0F)
            Method (_STA, 0) { Return (PRES) }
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
            Name (PRES, 0x0F)
            Name (LKST, One)
            Name (_RMV, One)
            Method (_STA, 0) { Return (PRES) }
            Method (_LCK, 1) { Store (Arg0, LKST) }
            Method (_EJ0, 1)
            {
                If (LAnd (LEqual (Arg0, One), LEqual (LKST, Zero)))
                {
                    Store (Zero, PRES)
                }
            }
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
            Name (_EJD, "\\_SB.KMB7")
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
            Method (KMEJ, 0) { Notify (\_SB.KMB7, 3) Return (One) }
            Method (KMON, 0) { Return (\_SB.KMB7._STA ()) }
            Method (KMHR, 0)
            {
                Store (Zero, \_SB.KMB6.PRES)
                Notify (\_SB.KMB6, One)
                Return (One)
            }
            // Read the platform namespace independently of the driver's reported map.
            Method (KMSS, 0)
            {
                Store (Zero, Local0)
                If (CondRefOf (\_S1)) { Or (Local0, 2, Local0) }
                If (CondRefOf (\_S2)) { Or (Local0, 4, Local0) }
                If (CondRefOf (\_S3)) { Or (Local0, 8, Local0) }
                Return (Local0)
            }
            Method (KMPW, 0)
            {
                If (LAnd (\_SB.PWRA.ACTV, LAnd (\_SB.PWRB.USED, LNot (\_SB.PWRB.ACTV))))
                {
                    Return (One)
                }
                Return (Zero)
            }
        }

        Device (KMBA)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMGPEA")
            Name (_PRW, Package () { Package () { \_SB.GPEB, 4 }, 3, \_SB.PWRA })
            Name (ARMD, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) }
            Method (KMST, 0) { Return (ARMD) }
        }

        // A Device cannot serve as a PowerResource.
        Device (KMBB)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMGPEB")
            Name (_PRW, Package () { Package () { \_SB.GPEB, 5 }, 3, \_SB.GPEB })
            Name (ARMD, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) }
            Method (KMST, 0) { Return (ARMD) }
        }

        Device (KMBC)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMGPEC")
            Name (_PRW, Package () { Package () { \_SB.GPEB, 6 }, 3, \_SB.PWRB, \_SB.PWRC })
            Name (ARMD, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) }
            Method (KMST, 0) { Return (ARMD) }
        }

        // These GPEs are within the first FADT register on both virtual platforms.
        Device (KMBD)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMGPED")
            Name (_PRW, Package () { 3, 1 })
            Name (ARMD, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) }
            Method (KMST, 0) { Return (ARMD) }
        }

        Device (KMBE)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMGPEE")
            Name (_PRW, Package () { 4, 2 })
            Name (ARMD, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) }
            Method (KMST, 0) { Return (ARMD) }
        }
    }
}
