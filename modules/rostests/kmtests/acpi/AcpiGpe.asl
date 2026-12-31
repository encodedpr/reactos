/*
 * PROJECT:     ReactOS kernel mode tests
 * LICENSE:     SPDX-License-Identifier: GPL-2.0-or-later
 * PURPOSE:     AcpiGpe fixture for a disposable i440fx guest with SCI on IRQ 9
 * COPYRIGHT:   Copyright 2026 Samuel Serapion
 *
 * Compile with iasl AcpiGpe.asl and add -acpitable file=AcpiGpe.aml to QEMU.
 * Reserve I/O 0x506-0x50B for test-only register pairs. For a write trace,
 * attach one isa-debugcon per byte with readback=0. IRQ 5 must be free.
 * To test S1 or S2, supply the matching root _S1 or _S2 package.
 * Disable S3 for the single-state profiles. No sleep transition is needed.
 * With S3 present expect 0x08 at 0x507, 0x509 and 0x50B.
 * Never load this table on physical hardware.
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

        PowerResource (PWRA, 3, 0)
        {
            Name (ACTV, Zero)
            Method (_STA, 0) { Return (ACTV) }
            Method (_ON, 0) { Store (One, ACTV) }
            Method (_OFF, 0) { Store (Zero, ACTV) }
        }

        // KMBC must release PWRB without switching off the shared PWRA.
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

        // A dependency on this absent device must only block a valid wake request.
        Device (MISS)
        {
            Name (_HID, "KMT0001")
            Name (_STA, Zero)
        }

        PowerResource (PWRD, 3, 1)
        {
            Name (_DEP, Package () { \_SB.MISS })
            Method (_STA, 0) { Return (Zero) }
            Method (_ON, 0) {}
            Method (_OFF, 0) {}
        }

        // Keep the D1 rollback check independent of KMBC.
        PowerResource (PWRE, 3, 0)
        {
            Name (ACTV, Zero)
            Name (USED, Zero)
            Method (_STA, 0) { Return (ACTV) }
            Method (_ON, 0) { Store (One, ACTV) Store (One, USED) }
            Method (_OFF, 0) { Store (Zero, ACTV) }
        }

        // Named GPE on the SCI
        Device (KMB0)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMGPE0")
            Name (_PRW, Package () { Package () { \_SB.GPEB, 3 }, 3, \_SB.PWRA })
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
            Name (_S3D, One) // D1 is absent. Round to the next supported D-state.
            Name (ARMD, Zero)
            Name (CALL, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) Increment (CALL) }
            Method (KMCT, 0) { Return (CALL) }
            Method (KMTR, 0) { Notify (\_SB.KMB1, 2) Return (One) }
            Method (KMST, 0) { Return (ARMD) }
        }

        // Ordinary FADT GPE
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

            // A transitive eject dependent enumerated by another bus.
            Device (KMB5)
            {
                Name (_HID, "PNP0C0E")
                Name (_UID, "KMGPE5")
                Name (_EJD, "\\_SB.KMB8")
                Name (_PRW, Package () { Package () { \_SB.FAL1, 4 }, 3 })
                Name (ARMD, Zero)
                Method (_PSW, 1) { Store (Arg0, ARMD) }
                Method (KMST, 0) { Return (ARMD) }
            }
        }

        // Dedicated interrupt
        Device (KMB4)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMGPE4")
            Name (_PRW, Package () { Package () { \_SB.GIRQ, 3 }, 3 })
            Name (_S3D, One) // D1 is absent. Round to the next supported D-state.
            Method (_PS2, 0) {}
            Name (ARMD, Zero)
            Name (CALL, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) Increment (CALL) }
            Method (KMCT, 0) { Return (CALL) }
            Method (KMTR, 0) { Notify (\_SB.KMB4, 2) Return (One) }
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
            Name (ATMP, Zero)
            Name (PSTA, Zero)
            Method (_PS3, 0) { Store (3, PSTA) }
            Method (_PS0, 0) { Store (Zero, PSTA) }
            Name (_RMV, One)
            Method (_STA, 0) { Return (PRES) }
            Method (_LCK, 1) { Store (Arg0, LKST) }
            Method (_EJ0, 1)
            {
                // Simulate a latch that refuses the first request.
                Increment (ATMP)
                If (LAnd (LGreater (ATMP, One), LAnd (LEqual (Arg0, One), LEqual (LKST, Zero))))
                {
                    Store (Zero, PRES)
                }
            }
            Name (_PRW, Package () { Package () { \_SB.GPEB }, 3 })
            Name (ARMD, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) }
            Method (KMST, 0) { Return (ARMD) }

            // The leaf must survive a veto from its grandparent.
            Device (KEJ0)
            {
                Name (_HID, "PNP0C0E")
                Name (_UID, "KMEJ0")
                Device (KEJ1)
                {
                    Name (_HID, "PNP0C0E")
                    Name (_UID, "KMEJ1")
                }
            }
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
            Method (KMAT, 0) { Return (\_SB.KMB7.ATMP) }
            Method (KMLK, 0) { Return (\_SB.KMB7.LKST) }
            Method (KMP0, 0) { Return (\_SB.KMB7.PSTA) }
            Method (KMIN, 0)
            {
                Store (0x0F, \_SB.KMB6.PRES)
                Notify (\_SB.KMB6, One)
                Return (One)
            }
            Method (KMRP, 0)
            {
                Store (0x0F, \_SB.KMB7.PRES)
                Notify (\_SB.KMB7, One)
                Return (One)
            }
            Method (KMHP, 0)
            {
                Store (Zero, \_SB.KMB7.PRES)
                Notify (\_SB.KMB7, One)
                Return (One)
            }
            Method (KMEJ, 0) { Notify (\_SB.KMB7, 3) Return (One) }
            Method (KMON, 0) { Return (\_SB.KMB7._STA ()) }
            // KMI4 has no devnode on S3 systems because MISS never starts.
            Method (KMHB, 0) { Notify (\_SB.KMI4, Zero) Return (One) }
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

        // Share both GPE 3 and PWRA with KMB0.
        Device (KMBA)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMGPEA")
            Name (_PRW, Package () { Package () { \_SB.GPEB, 3 }, 3, \_SB.PWRA })
            Name (ARMD, Zero)
            Name (CALL, Zero)
            Method (_PSW, 1)
            {
                Store (Arg0, ARMD)
                If (Arg0)
                {
                    Increment (CALL)
                    If (LEqual (CALL, One))
                    {
                        // Give the notification worker time to run before arming returns.
                        Notify (\_SB.KMBA, 2)
                        Sleep (100)
                    }
                }
            }
            Method (KMCT, 0) { Return (CALL) }
            Method (KMST, 0) { Return (ARMD) }
        }

        // A Device cannot serve as a PowerResource.
        Device (KMBB)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMGPEB")
            Name (_PRW, Package () { Package () { \_SB.GPEB, 5 }, 3, \_SB.GPEB, \_SB.PWRD })
            Name (ARMD, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) }
            Method (KMST, 0) { Return (ARMD) }
        }

        Device (KMBC)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMGPEC")
            // Reverse order. The lower-order resources must be acquired first.
            Name (_PRW, Package () {
                Package () { \_SB.GPEB, 6 }, 3, \_SB.PWRC, \_SB.PWRA, \_SB.PWRB })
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

        // No button driver. The kmtest owns this device's WAIT_WAKE.
        Device (KCAN)
        {
            Name (_HID, "KMT0003")
            Name (_PRW, Package () { Package () { \_SB.GPEB, 3 }, 3, \_SB.PWRA })
            // PWRC cannot turn on. _PS1 must not run with a partial set.
            Name (_PR1, Package () { \_SB.PWRE, \_SB.PWRC })
            Name (DONE, Zero)
            Method (_PS1, 0) { Store (One, DONE) }
            Method (KMD1, 0)
            {
                // AML logical true is Ones. Return a stable integer to the test.
                If (LAnd (LNot (DONE), LAnd (\_SB.PWRE.USED, LNot (\_SB.PWRE.ACTV))))
                {
                    Return (One)
                }
                Return (Zero)
            }
            Name (ARMD, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) }
            Method (KMST, 0) { Return (ARMD) }
        }

        // The second resource holds this button back only when S3 exists.
        Device (KMI4)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMIRQ4")
            Name (_PRW, Package () { Package () { \_SB.GPEB, 7 }, 3, \_SB.PWRA, \_SB.PWRD })
        }

        // FADT GPEs 3 and 4 test the exact _PRW depth independently of S3.
        Device (KMBD)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMGPED")
            Name (_PRW, Package () { 3, 1 })
            Name (ARMD, Zero)
            Name (CALL, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) Increment (CALL) }
            Method (KMCT, 0) { Return (CALL) }
            Method (KMTR, 0) { Notify (\_SB.KMBD, 2) Return (One) }
            Method (KMST, 0) { Return (ARMD) }
        }

        Device (KMBE)
        {
            Name (_HID, "PNP0C0E")
            Name (_UID, "KMGPEE")
            Name (_PRW, Package () { 4, 2 })
            Name (ARMD, Zero)
            Name (CALL, Zero)
            Method (_PSW, 1) { Store (Arg0, ARMD) Increment (CALL) }
            Method (KMCT, 0) { Return (CALL) }
            Method (KMTR, 0) { Notify (\_SB.KMBE, 2) Return (One) }
            Method (KMST, 0) { Return (ARMD) }
        }
    }
}
