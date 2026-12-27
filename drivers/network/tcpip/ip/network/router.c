/*
 * COPYRIGHT:   See COPYING in the top level directory
 * PROJECT:     ReactOS TCP/IP protocol driver
 * FILE:        network/router.c
 * PURPOSE:     IP routing subsystem
 * PROGRAMMERS: Casper S. Hornstrup (chorns@users.sourceforge.net)
 * NOTES:
 *   This file holds authoritative routing information.
 *   Information queries on the route table should be handled here.
 *   This information should always override the route cache info.
 * REVISIONS:
 *   CSH 01/08-2000 Created
 */

#include "precomp.h"
#include <ipifcons.h>

LIST_ENTRY FIBListHead;
KSPIN_LOCK FIBLock;

UINT
ProcessAutoMetric(
    _In_ PIP_INTERFACE Interface)
{
    if (Interface == Loopback)
        return 1;

    if (Interface->Metric != 0)
        return Interface->Metric;

    /* Auto metric */
    if (Interface->Speed > 2000000000)
        return 5;
    else if (Interface->Speed > 200000000)
        return 10;
    else if (Interface->Speed > 80000000)
        return 20;
    else if (Interface->Speed > 20000000)
        return 25;
    else if (Interface->Speed > 4000000)
        return 30;
    else if (Interface->Speed > 500000)
        return 40;
    else
        return 50;
}


VOID FreeFIB(
    PVOID Object)
/*
 * FUNCTION: Frees an forward information base object
 * ARGUMENTS:
 *     Object = Pointer to an forward information base structure
 */
{
    ExFreePoolWithTag(Object, FIB_TAG);
}


VOID DestroyFIBE(
    PFIB_ENTRY FIBE)
/*
 * FUNCTION: Destroys an forward information base entry
 * ARGUMENTS:
 *     FIBE = Pointer to FIB entry
 * NOTES:
 *     The forward information base lock must be held when called
 */
{
    TI_DbgPrint(DEBUG_ROUTER, ("Called. FIBE (0x%X).\n", FIBE));

    /* Unlink the FIB entry from the list */
    RemoveEntryList(&FIBE->ListEntry);

    /* And free the FIB entry */
    FreeFIB(FIBE);
}


VOID DestroyFIBEs(
    VOID)
/*
 * FUNCTION: Destroys all forward information base entries
 * NOTES:
 *     The forward information base lock must be held when called
 */
{
    PLIST_ENTRY CurrentEntry;
    PLIST_ENTRY NextEntry;
    PFIB_ENTRY Current;

    /* Search the list and remove every FIB entry we find */
    CurrentEntry = FIBListHead.Flink;
    while (CurrentEntry != &FIBListHead) {
        NextEntry = CurrentEntry->Flink;
	Current = CONTAINING_RECORD(CurrentEntry, FIB_ENTRY, ListEntry);
        /* Destroy the FIB entry */
        DestroyFIBE(Current);
        CurrentEntry = NextEntry;
    }
}


UINT CopyFIBs(PIP_INTERFACE IF, PFIB_ENTRY Target, UINT Capacity)
{
    UINT Count = 0;
    PLIST_ENTRY Link;
    KIRQL OldIrql;

    TcpipAcquireSpinLock(&FIBLock, &OldIrql);
    for (Link = FIBListHead.Flink; Link != &FIBListHead; Link = Link->Flink)
    {
        PFIB_ENTRY Entry = CONTAINING_RECORD(Link, FIB_ENTRY, ListEntry);
        if (Entry->Interface != IF)
            continue;
        if (Target)
        {
            if (Count == Capacity)
                break;
            Target[Count] = *Entry;
        }
        Count++;
    }
    TcpipReleaseSpinLock(&FIBLock, OldIrql);
    return Count;
}

/* Called with FIBLock held. */
static PFIB_ENTRY
FindRoute(PIP_ADDRESS Network, PIP_ADDRESS Netmask, PIP_ADDRESS Gateway, PIP_INTERFACE Interface)
{
    PLIST_ENTRY Link;
    for (Link = FIBListHead.Flink; Link != &FIBListHead; Link = Link->Flink)
    {
        PFIB_ENTRY Entry = CONTAINING_RECORD(Link, FIB_ENTRY, ListEntry);
        if (Entry->Interface == Interface && AddrIsEqual(Network, &Entry->NetworkAddress) &&
            AddrIsEqual(Netmask, &Entry->Netmask) && AddrIsEqual(Gateway, &Entry->Gateway))
            return Entry;
    }
    return NULL;
}

BOOLEAN RouterAddRoute(PIP_ADDRESS NetworkAddress, PIP_ADDRESS Netmask,
                       PIP_ADDRESS Gateway, PIP_INTERFACE Interface, UINT Metric)
{
    ULONG HostBits = ~DN2H(Netmask->Address.IPv4Address);
    PFIB_ENTRY Entry;
    KIRQL OldIrql, FibIrql;
    BOOLEAN Added = FALSE;
    PLIST_ENTRY Link;

    if ((HostBits & (HostBits + 1)) ||
        (NetworkAddress->Address.IPv4Address & ~Netmask->Address.IPv4Address))
        return FALSE;

    Entry = ExAllocatePoolWithTag(NonPagedPool, sizeof(*Entry), FIB_TAG);
    if (!Entry)
        return FALSE;

    /* Don't publish a route after IPUnregisterInterface has removed the adapter. */
    TcpipAcquireSpinLock(&InterfaceListLock, &OldIrql);
    for (Link = InterfaceListHead.Flink; Link != &InterfaceListHead; Link = Link->Flink)
    {
        ULONG Mask, Local, Hop;
        if (CONTAINING_RECORD(Link, IP_INTERFACE, ListEntry) != Interface)
            continue;

        Mask = Interface->Netmask.Address.IPv4Address;
        Local = Interface->Unicast.Address.IPv4Address;
        if (!Mask || !Local)
            break;
        if (Gateway)
        {
            Hop = Gateway->Address.IPv4Address;
            if (Hop == Local || ((Hop ^ Local) & Mask) ||
                !(Hop & ~Mask) || (Hop | Mask) == MAXULONG)
                break;
        }
        else
            Gateway = &Interface->Unicast;

        Entry->NetworkAddress = *NetworkAddress;
        Entry->Netmask = *Netmask;
        Entry->Gateway = *Gateway;
        Entry->Interface = Interface;
        Entry->Metric = Metric ? Metric : ProcessAutoMetric(Interface);

        TcpipAcquireSpinLock(&FIBLock, &FibIrql);
        if (!FindRoute(NetworkAddress, Netmask, Gateway, Interface))
        {
            InsertTailList(&FIBListHead, &Entry->ListEntry);
            Added = TRUE;
        }
        TcpipReleaseSpinLock(&FIBLock, FibIrql);
        break;
    }
    TcpipReleaseSpinLock(&InterfaceListLock, OldIrql);
    if (!Added)
        FreeFIB(Entry);
    return Added;
}

/* Prefer the longest matching prefix, then the lowest route metric.
 * Forwarding callers hold InterfaceListLock until they acquire adapter rundown. */
PIP_INTERFACE RouterLookup(PIP_ADDRESS Destination, PIP_ADDRESS NextHop, PBOOLEAN Ambiguous)
{
    PFIB_ENTRY Best = NULL;
    PIP_INTERFACE Interface = NULL;
    PLIST_ENTRY Link;
    ULONG BestMask = 0;
    KIRQL OldIrql;

    if (Ambiguous)
        *Ambiguous = FALSE;
    TcpipAcquireSpinLock(&FIBLock, &OldIrql);
    for (Link = FIBListHead.Flink; Link != &FIBListHead; Link = Link->Flink)
    {
        PFIB_ENTRY Entry = CONTAINING_RECORD(Link, FIB_ENTRY, ListEntry);
        ULONG Mask = Entry->Netmask.Address.IPv4Address;
        ULONG Status;
        PIP_INTERFACE IF = Entry->Interface;
        if ((Destination->Address.IPv4Address & Mask) != Entry->NetworkAddress.Address.IPv4Address)
            continue;
        GetInterfaceConnectionStatus(IF, &Status);
        if (Status != MIB_IF_OPER_STATUS_OPERATIONAL || !IF->Netmask.Address.IPv4Address ||
            ((Entry->Gateway.Address.IPv4Address ^ IF->Unicast.Address.IPv4Address) &
             IF->Netmask.Address.IPv4Address))
            continue;

        Mask = DN2H(Mask);
        if (!Best || Mask > BestMask || (Mask == BestMask && Entry->Metric < Best->Metric))
        {
            Best = Entry;
            BestMask = Mask;
            if (Ambiguous)
                *Ambiguous = FALSE;
        }
        else if (Ambiguous && Mask == BestMask && Entry->Metric == Best->Metric)
            *Ambiguous = TRUE;
    }

    if (Best)
    {
        Interface = Best->Interface;
        *NextHop = AddrIsEqual(&Best->Gateway, &Interface->Unicast) ? *Destination : Best->Gateway;
    }
    TcpipReleaseSpinLock(&FIBLock, OldIrql);
    return Interface;
}

PNEIGHBOR_CACHE_ENTRY RouteGetRouteToDestination(PIP_ADDRESS Destination)
{
    IP_ADDRESS NextHop = *Destination;
    PIP_INTERFACE Interface = FindOnLinkInterface(Destination);

    if (!Interface)
        Interface = RouterLookup(Destination, &NextHop, NULL);
    return Interface ? NBFindOrCreateNeighbor(Interface, &NextHop, FALSE) : NULL;
}

VOID RouterRemoveRoutesForInterface(PIP_INTERFACE Interface)
{
    KIRQL OldIrql;
    PLIST_ENTRY CurrentEntry;
    PLIST_ENTRY NextEntry;
    PFIB_ENTRY Current;

    TcpipAcquireSpinLock(&FIBLock, &OldIrql);

    CurrentEntry = FIBListHead.Flink;
    while (CurrentEntry != &FIBListHead) {
        NextEntry = CurrentEntry->Flink;
        Current = CONTAINING_RECORD(CurrentEntry, FIB_ENTRY, ListEntry);

        if (Interface == Current->Interface)
            DestroyFIBE(Current);

        CurrentEntry = NextEntry;
    }

    TcpipReleaseSpinLock(&FIBLock, OldIrql);
}

NTSTATUS RouterRemoveRoute(PIP_ADDRESS Target, PIP_ADDRESS Netmask,
                           PIP_ADDRESS Gateway, PIP_INTERFACE Interface)
{
    PFIB_ENTRY Entry;
    KIRQL OldIrql;

    TcpipAcquireSpinLock(&FIBLock, &OldIrql);
    Entry = FindRoute(Target, Netmask, Gateway, Interface);
    if (Entry)
        DestroyFIBE(Entry);
    TcpipReleaseSpinLock(&FIBLock, OldIrql);
    return Entry ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

NTSTATUS RouterStartup(
    VOID)
/*
 * FUNCTION: Initializes the routing subsystem
 * RETURNS:
 *     Status of operation
 */
{
    TI_DbgPrint(DEBUG_ROUTER, ("Called.\n"));

    /* Initialize the Forward Information Base */
    InitializeListHead(&FIBListHead);
    TcpipInitializeSpinLock(&FIBLock);

    return STATUS_SUCCESS;
}


NTSTATUS RouterShutdown(
    VOID)
/*
 * FUNCTION: Shuts down the routing subsystem
 * RETURNS:
 *     Status of operation
 */
{
    KIRQL OldIrql;

    TI_DbgPrint(DEBUG_ROUTER, ("Called.\n"));

    /* Clear Forward Information Base */
    TcpipAcquireSpinLock(&FIBLock, &OldIrql);
    DestroyFIBEs();
    TcpipReleaseSpinLock(&FIBLock, OldIrql);

    return STATUS_SUCCESS;
}

/* EOF */
