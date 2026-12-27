/*
 * COPYRIGHT:   See COPYING in the top level directory
 * PROJECT:     ReactOS TCP/IP protocol driver
 * FILE:        network/neighbor.c
 * PURPOSE:     Neighbor address cache
 * PROGRAMMERS: Casper S. Hornstrup (chorns@users.sourceforge.net)
 * REVISIONS:
 *   CSH 01/08-2000 Created
 */

#include "precomp.h"

NEIGHBOR_CACHE_TABLE NeighborCache[NB_HASHMASK + 1];

VOID NBCompleteSend( PVOID Context,
		     PNDIS_PACKET NdisPacket,
		     NDIS_STATUS Status ) {
    PNEIGHBOR_PACKET Packet = (PNEIGHBOR_PACKET)Context;
    TI_DbgPrint(MID_TRACE, ("Called\n"));
    ASSERT_KM_POINTER(Packet);
    ASSERT_KM_POINTER(Packet->Complete);
    Packet->Complete( Packet->Context, Packet->Packet, Status );
    TI_DbgPrint(MID_TRACE, ("Completed\n"));
    ExFreePoolWithTag( Packet, NEIGHBOR_PACKET_TAG );
    TI_DbgPrint(MID_TRACE, ("Freed\n"));
}

/* Must be called with table lock acquired */
VOID NBFlushPacketQueue( PNEIGHBOR_CACHE_ENTRY NCE,
			 NTSTATUS ErrorCode ) {
    PLIST_ENTRY PacketEntry;
    PNEIGHBOR_PACKET Packet;

    while( !IsListEmpty(&NCE->PacketQueue) ) {
        PacketEntry = RemoveHeadList(&NCE->PacketQueue);
	Packet = CONTAINING_RECORD
	    ( PacketEntry, NEIGHBOR_PACKET, Next );

        ASSERT_KM_POINTER(Packet);

	TI_DbgPrint
	    (MID_TRACE,
	     ("PacketEntry: %x, NdisPacket %x\n",
	      PacketEntry, Packet->Packet));

        ASSERT_KM_POINTER(Packet->Complete);
	Packet->Complete( Packet->Context,
                          Packet->Packet,
                          ErrorCode );

	ExFreePoolWithTag( Packet, NEIGHBOR_PACKET_TAG );
    }
}

VOID NBTimeout(VOID)
/*
 * FUNCTION: Neighbor address cache timeout handler
 * NOTES:
 *     This routine is called by IPTimeout to remove outdated cache
 *     entries.
 */
{
    UINT i;
    PNEIGHBOR_CACHE_ENTRY *PrevNCE;
    PNEIGHBOR_CACHE_ENTRY NCE;
    NDIS_STATUS Status;

    for (i = 0; i <= NB_HASHMASK; i++) {
        TcpipAcquireSpinLockAtDpcLevel(&NeighborCache[i].Lock);

        for (PrevNCE = &NeighborCache[i].Cache;
             (NCE = *PrevNCE) != NULL;) {
            if (NCE->State & NUD_INCOMPLETE)
            {
                /* A reply cannot rescue a queue being flushed on this tick. */
                if (!NCE->EventTimer || NCE->EventCount + 1 < NCE->EventTimer)
                    NBSendSolicit(NCE);
                if (NCE->EventTimer == 0)
                {
                    NCE->EventCount++;
                    if (NCE->EventCount == ARP_INCOMPLETE_TIMEOUT)
                    {
                        NBFlushPacketQueue(NCE, NDIS_STATUS_NETWORK_UNREACHABLE);
                        NCE->EventCount = 0;
                    }
                }
            }

            /* Check if event timer is running */
            if (NCE->EventTimer > 0)  {
                ASSERT(!(NCE->State & NUD_PERMANENT));
                NCE->EventCount++;

                if (NCE->EventCount < NCE->EventTimer && NCE->EventCount >= ARP_RATE &&
                    (NCE->EventCount - ARP_RATE) % ARP_TIMEOUT_RETRANSMISSION == 0)
                {
                    /* We haven't gotten a packet from them in
                     * EventCount seconds so we mark them as stale
                     * and solicit now */
                    NCE->State |= NUD_STALE;
                    NBSendSolicit(NCE);
                }
                if (NCE->EventTimer - NCE->EventCount == 0) {
                    /* Unlink and destroy the NCE */
                    *PrevNCE = NCE->Next;

                    /* Choose the proper failure status */
                    if (NCE->State & NUD_INCOMPLETE)
                    {
                        /* We couldn't get an address to this IP at all */
                        Status = NDIS_STATUS_HOST_UNREACHABLE;
                    }
                    else
                    {
                        /* This guy was stale for way too long */
                        Status = NDIS_STATUS_REQUEST_ABORTED;
                    }

                    NBFlushPacketQueue(NCE, Status);

                    ExFreePoolWithTag(NCE, NCE_TAG);

                    continue;
                }
            }
            PrevNCE = &NCE->Next;
        }

        TcpipReleaseSpinLockFromDpcLevel(&NeighborCache[i].Lock);
    }
}

VOID NBStartup(VOID)
/*
 * FUNCTION: Starts the neighbor cache
 */
{
    UINT i;

    TI_DbgPrint(DEBUG_NCACHE, ("Called.\n"));

    for (i = 0; i <= NB_HASHMASK; i++) {
	NeighborCache[i].Cache = NULL;
	TcpipInitializeSpinLock(&NeighborCache[i].Lock);
    }
}

VOID NBShutdown(VOID)
/*
 * FUNCTION: Shuts down the neighbor cache
 */
{
  PNEIGHBOR_CACHE_ENTRY NextNCE;
  PNEIGHBOR_CACHE_ENTRY CurNCE;
  KIRQL OldIrql;
  UINT i;

  TI_DbgPrint(DEBUG_NCACHE, ("Called.\n"));

  /* Remove possible entries from the cache */
  for (i = 0; i <= NB_HASHMASK; i++)
    {
      TcpipAcquireSpinLock(&NeighborCache[i].Lock, &OldIrql);

      CurNCE = NeighborCache[i].Cache;
      while (CurNCE) {
          NextNCE = CurNCE->Next;

          /* Flush wait queue */
	  NBFlushPacketQueue( CurNCE, NDIS_STATUS_NOT_ACCEPTED );

          ExFreePoolWithTag(CurNCE, NCE_TAG);

	  CurNCE = NextNCE;
      }

    NeighborCache[i].Cache = NULL;

    TcpipReleaseSpinLock(&NeighborCache[i].Lock, OldIrql);
  }

  TI_DbgPrint(MAX_TRACE, ("Leaving.\n"));
}

VOID NBSendSolicit(PNEIGHBOR_CACHE_ENTRY NCE)
/*
 * FUNCTION: Sends a neighbor solicitation message
 * ARGUMENTS:
 *   NCE = Pointer to NCE of neighbor to solicit
 * NOTES:
 *   May be called with lock held on NCE's table
 */
{
    TI_DbgPrint(DEBUG_NCACHE, ("Called. NCE (0x%X).\n", NCE));

    ARPTransmit(&NCE->Address,
                (NCE->State & NUD_INCOMPLETE) ? NULL : NCE->LinkAddress,
                NCE->Interface);
}

VOID NBDestroyNeighborsForInterface(PIP_INTERFACE Interface)
{
    KIRQL OldIrql;
    PNEIGHBOR_CACHE_ENTRY *PrevNCE;
    PNEIGHBOR_CACHE_ENTRY NCE;
    ULONG i;

    KeRaiseIrql(DISPATCH_LEVEL, &OldIrql);
    for (i = 0; i <= NB_HASHMASK; i++)
    {
        TcpipAcquireSpinLockAtDpcLevel(&NeighborCache[i].Lock);

        for (PrevNCE = &NeighborCache[i].Cache;
             (NCE = *PrevNCE) != NULL;)
        {
            if (NCE->Interface == Interface)
            {
                /* Unlink and destroy the NCE */
                *PrevNCE = NCE->Next;

                NBFlushPacketQueue(NCE, NDIS_STATUS_REQUEST_ABORTED);
                ExFreePoolWithTag(NCE, NCE_TAG);

                continue;
            }
            else
            {
                PrevNCE = &NCE->Next;
            }
        }

        TcpipReleaseSpinLockFromDpcLevel(&NeighborCache[i].Lock);
    }
    KeLowerIrql(OldIrql);
}

static PNEIGHBOR_CACHE_ENTRY NBAllocateNeighbor(
  PIP_INTERFACE Interface,
  PIP_ADDRESS Address,
  PVOID LinkAddress,
  UINT LinkAddressLength,
  UCHAR State,
  UINT EventTimer)
/*
 * FUNCTION: Allocates an unlinked neighbor cache entry
 * ARGUMENTS:
 *   Interface         = Pointer to interface
 *   Address           = Pointer to IP address
 *   LinkAddress       = Pointer to link address (may be NULL)
 *   LinkAddressLength = Length of link address
 *   State             = State of NCE
 * RETURNS:
 *   Pointer to NCE, NULL there is not enough free resources
 */
{
  PNEIGHBOR_CACHE_ENTRY NCE;
  IP_ADDRESS InternalAddress;

  TI_DbgPrint
      (DEBUG_NCACHE,
       ("Called. Interface (0x%X)  Address (0x%X)  "
	"LinkAddress (0x%X)  LinkAddressLength (%d)  State (0x%X)\n",
	Interface, Address, LinkAddress, LinkAddressLength, State));

  NCE = ExAllocatePoolWithTag
      (NonPagedPool, sizeof(NEIGHBOR_CACHE_ENTRY) + LinkAddressLength,
       NCE_TAG);
  if (NCE == NULL)
    {
      TI_DbgPrint(MIN_TRACE, ("Insufficient resources.\n"));
      return NULL;
    }

  RtlCopyMemory(&InternalAddress, Address, sizeof(*Address));

  /* Map 127.x.x.x adresses to the loopback address (127.0.0.1) */
  if ((InternalAddress.Address.IPv4Address & LOOPBACK_ADDRMASK_IPv4) == (LOOPBACK_ADDRESS_IPv4 & LOOPBACK_ADDRMASK_IPv4))
    InternalAddress.Address.IPv4Address = LOOPBACK_ADDRESS_IPv4;

  NCE->Interface = Interface;
  NCE->Address = InternalAddress;
  NCE->LinkAddressLength = LinkAddressLength;
  NCE->LinkAddress = (PVOID)&NCE[1];
  if( LinkAddress )
      RtlCopyMemory(NCE->LinkAddress, LinkAddress, LinkAddressLength);
  else
      memset(NCE->LinkAddress, 0xff, LinkAddressLength);
  NCE->State = State;
  NCE->EventTimer = EventTimer;
  NCE->EventCount = 0;
  InitializeListHead( &NCE->PacketQueue );

  TI_DbgPrint(MID_TRACE,("NCE: %x\n", NCE));

  return NCE;
}

static UINT NBHash(PIP_ADDRESS Address)
{
    UINT Hash = Address->Address.IPv4Address;
    Hash ^= Hash >> 16;
    Hash ^= Hash >> 8;
    Hash ^= Hash >> 4;
    return Hash & NB_HASHMASK;
}

PNEIGHBOR_CACHE_ENTRY NBAddNeighbor(
  PIP_INTERFACE Interface,
  PIP_ADDRESS Address,
  PVOID LinkAddress,
  UINT LinkAddressLength,
  UCHAR State,
  UINT EventTimer)
{
  KIRQL OldIrql;
  UINT HashValue;
  PNEIGHBOR_CACHE_ENTRY NCE;

  NCE = NBAllocateNeighbor(Interface, Address, LinkAddress, LinkAddressLength, State, EventTimer);
  if (!NCE)
      return NULL;

  HashValue = NBHash(&NCE->Address);
  TcpipAcquireSpinLock(&NeighborCache[HashValue].Lock, &OldIrql);

  NCE->Next = NeighborCache[HashValue].Cache;
  NeighborCache[HashValue].Cache = NCE;

  TcpipReleaseSpinLock(&NeighborCache[HashValue].Lock, OldIrql);

  return NCE;
}

/* Caller holds the bucket lock. */
static PNEIGHBOR_CACHE_ENTRY
NBLookupLocked(PNEIGHBOR_CACHE_TABLE Bucket, PIP_INTERFACE Interface, PIP_ADDRESS Address)
{
    PNEIGHBOR_CACHE_ENTRY NCE;

    for (NCE = Bucket->Cache; NCE; NCE = NCE->Next)
    {
        if (NCE->Interface == Interface && AddrIsEqual(Address, &NCE->Address))
            break;
    }
    return NCE;
}

VOID NBUpdateNeighbor(PIP_INTERFACE Interface, PIP_ADDRESS Address,
                      PVOID LinkAddress, BOOLEAN ExistingOnly)
{
    PNEIGHBOR_CACHE_TABLE Bucket = &NeighborCache[NBHash(Address)];
    PNEIGHBOR_CACHE_ENTRY NCE;
    LIST_ENTRY Ready;
    KIRQL OldIrql;
    UCHAR Mac[IEEE_802_ADDR_LENGTH];

    /* Copy the sender address before raising IRQL. ARP buffers are paged. */
    if (LinkAddress)
        RtlCopyMemory(Mac, LinkAddress, sizeof(Mac));

    InitializeListHead(&Ready);
    TcpipAcquireSpinLock(&Bucket->Lock, &OldIrql);
    NCE = NBLookupLocked(Bucket, Interface, Address);
    if ((!NCE && ExistingOnly) || (NCE && (NCE->State & NUD_PERMANENT)))
    {
        TcpipReleaseSpinLock(&Bucket->Lock, OldIrql);
        return;
    }
    if (!LinkAddress)
    {
        if (NCE && !(NCE->State & NUD_INCOMPLETE))
        {
            RtlFillMemory(NCE->LinkAddress, NCE->LinkAddressLength, 0xff);
            NCE->State = NUD_INCOMPLETE;
            NCE->EventCount = 0;
            if (NCE->EventTimer)
                NCE->EventTimer = ARP_INCOMPLETE_TIMEOUT;
        }
    }
    else if (!NCE)
    {
        NCE = NBAllocateNeighbor(Interface, Address, Mac, sizeof(Mac), 0, ARP_COMPLETE_TIMEOUT);
        if (NCE)
        {
            NCE->Next = Bucket->Cache;
            Bucket->Cache = NCE;
        }
    }
    else if (NCE->LinkAddressLength == sizeof(Mac))
    {
        RtlCopyMemory(NCE->LinkAddress, Mac, sizeof(Mac));
        NCE->State = 0;
        NCE->EventCount = 0;
        if (NCE->EventTimer)
            NCE->EventTimer = ARP_COMPLETE_TIMEOUT;

        /* Transfer the entire queue before expiry can remove this neighbor. */
        InsertHeadList(&NCE->PacketQueue, &Ready);
        RemoveEntryList(&NCE->PacketQueue);
        InitializeListHead(&NCE->PacketQueue);
    }
    TcpipReleaseSpinLock(&Bucket->Lock, OldIrql);

    while (!IsListEmpty(&Ready))
    {
        PLIST_ENTRY Entry = RemoveHeadList(&Ready);
        PNEIGHBOR_PACKET Pending = CONTAINING_RECORD(Entry, NEIGHBOR_PACKET, Next);

        PC(Pending->Packet)->DLComplete = NBCompleteSend;
        PC(Pending->Packet)->Context = Pending;
        Interface->Transmit(Interface->Context, Pending->Packet, 0, Mac, LAN_PROTO_IPv4);
    }
}

VOID
NBResetNeighborTimeout(PIP_INTERFACE Interface, PIP_ADDRESS Address)
{
    KIRQL OldIrql;
    PNEIGHBOR_CACHE_TABLE Bucket = &NeighborCache[NBHash(Address)];
    PNEIGHBOR_CACHE_ENTRY NCE;

    TcpipAcquireSpinLock(&Bucket->Lock, &OldIrql);
    NCE = NBLookupLocked(Bucket, Interface, Address);
    if (NCE && !(NCE->State & NUD_INCOMPLETE))
        NCE->EventCount = 0;
    TcpipReleaseSpinLock(&Bucket->Lock, OldIrql);
}

PNEIGHBOR_CACHE_ENTRY NBLocateNeighbor(
  PIP_ADDRESS Address,
  PIP_INTERFACE Interface)
/*
 * FUNCTION: Locates a neighbor in the neighbor cache
 * ARGUMENTS:
 *   Address = Pointer to IP address
 *   Interface = Pointer to IP interface
 * RETURNS:
 *   Pointer to NCE, NULL if not found
 * NOTES:
 *   If the NCE is found, it is referenced. The caller is
 *   responsible for dereferencing it again after use
 */
{
  PNEIGHBOR_CACHE_ENTRY NCE;
  UINT HashValue;
  KIRQL OldIrql;
  PIP_INTERFACE FirstInterface;
  IP_ADDRESS InternalAddress;

  TI_DbgPrint(DEBUG_NCACHE, ("Called. Address (0x%X).\n", Address));

  RtlCopyMemory(&InternalAddress, Address, sizeof(*Address));

  /* Map 127.x.x.x adresses to the loopback address (127.0.0.1) */
  if ((InternalAddress.Address.IPv4Address & LOOPBACK_ADDRMASK_IPv4) == (LOOPBACK_ADDRESS_IPv4 & LOOPBACK_ADDRMASK_IPv4))
    InternalAddress.Address.IPv4Address = LOOPBACK_ADDRESS_IPv4;

  HashValue = NBHash(&InternalAddress);

  TcpipAcquireSpinLock(&NeighborCache[HashValue].Lock, &OldIrql);

  /* If there's no adapter specified, we'll look for a match on
   * each one. */
  if (Interface == NULL)
  {
      FirstInterface = GetDefaultInterface();
      Interface = FirstInterface;
  }
  else
  {
      FirstInterface = NULL;
  }

  do
  {
      NCE = NBLookupLocked(&NeighborCache[HashValue], Interface, &InternalAddress);

      if (NCE != NULL)
          break;
  }
  while ((FirstInterface != NULL) &&
         ((Interface = GetDefaultInterface()) != FirstInterface));

  if ((NCE == NULL) && (FirstInterface != NULL))
  {
      /* This time we'll even match loopback NCEs */
      NCE = NeighborCache[HashValue].Cache;
      while (NCE != NULL)
      {
         if (AddrIsEqual(&InternalAddress, &NCE->Address))
         {
             break;
         }

         NCE = NCE->Next;
      }
  }

  TcpipReleaseSpinLock(&NeighborCache[HashValue].Lock, OldIrql);

  TI_DbgPrint(MAX_TRACE, ("Leaving.\n"));

  return NCE;
}

PNEIGHBOR_CACHE_ENTRY NBFindOrCreateNeighbor(
  PIP_INTERFACE Interface,
  PIP_ADDRESS Address,
  BOOLEAN NoTimeout)
/*
 * FUNCTION: Tries to find a neighbor and if unsuccesful, creates a new NCE
 * ARGUMENTS:
 *   Interface = Pointer to interface to use (in case NCE is not found)
 *   Address   = Pointer to IP address
 * RETURNS:
 *   Pointer to NCE, NULL if there is not enough free resources
 * NOTES:
 *   The NCE is referenced if found or created. The caller is
 *   responsible for dereferencing it again after use
 */
{
  PNEIGHBOR_CACHE_ENTRY NCE;

  TI_DbgPrint(DEBUG_NCACHE, ("Called. Interface (0x%X)  Address (0x%X).\n", Interface, Address));

  NCE = NBLocateNeighbor(Address, Interface);
  if (NCE == NULL)
    {
        TI_DbgPrint(MID_TRACE,("BCAST: %s\n", A2S(&Interface->Broadcast)));
        if( AddrIsEqual(Address, &Interface->Broadcast) ||
            AddrIsUnspecified(Address) ) {
            TI_DbgPrint(MID_TRACE,("Packet targeted at broadcast addr\n"));
            NCE = NBAddNeighbor(Interface, Address, NULL,
                                Interface->AddressLength, NUD_PERMANENT, 0);
        } else {
            NCE = NBAddNeighbor(Interface, Address, NULL,
                                Interface->AddressLength, NUD_INCOMPLETE, NoTimeout ? 0 : ARP_INCOMPLETE_TIMEOUT);
            if (!NCE) return NULL;
            NBSendSolicit(NCE);
        }
    }

  return NCE;
}

/* Lookup and enqueue under one lock. Expiry may free the entry as soon as we unlock. */
static BOOLEAN NBSubmitPacket(PIP_INTERFACE Interface, PIP_ADDRESS Address,
                              PNDIS_PACKET Packet, PNEIGHBOR_PACKET_COMPLETE Complete,
                              PVOID Context, BOOLEAN Forward)
{
    PNEIGHBOR_CACHE_TABLE Bucket = &NeighborCache[NBHash(Address)];
    PNEIGHBOR_CACHE_ENTRY NCE;
    PNEIGHBOR_PACKET Pending;
    BOOLEAN Solicit = FALSE;
    UCHAR Mac[IEEE_802_ADDR_LENGTH];
    KIRQL OldIrql;

    TcpipAcquireSpinLock(&Bucket->Lock, &OldIrql);
    NCE = NBLookupLocked(Bucket, Interface, Address);
    if (!NCE && !Forward)
        goto Failure;

    if (NCE && !(NCE->State & NUD_INCOMPLETE))
    {
        if (Interface != Loopback)
        {
            if (NCE->LinkAddressLength != sizeof(Mac) ||
                (Forward && (*(PUCHAR)NCE->LinkAddress & 1)))
                goto Failure;
            RtlCopyMemory(Mac, NCE->LinkAddress, sizeof(Mac));
        }

        TcpipReleaseSpinLock(&Bucket->Lock, OldIrql);
        PC(Packet)->DLComplete = Complete;
        PC(Packet)->Context = Context;
        Interface->Transmit(Interface->Context, Packet, 0, Mac, LAN_PROTO_IPv4);
        return TRUE;
    }

    Pending = ExAllocatePoolWithTag(NonPagedPool, sizeof(*Pending), NEIGHBOR_PACKET_TAG);
    if (!Pending)
        goto Failure;

    if (!NCE)
    {
        NCE = NBAllocateNeighbor(Interface, Address, NULL, sizeof(Mac),
                                 NUD_INCOMPLETE, ARP_INCOMPLETE_TIMEOUT);
        if (!NCE)
        {
            ExFreePoolWithTag(Pending, NEIGHBOR_PACKET_TAG);
            goto Failure;
        }
        NCE->Next = Bucket->Cache;
        Bucket->Cache = NCE;
        Solicit = TRUE;
    }
    Pending->Packet = Packet;
    Pending->Complete = Complete;
    Pending->Context = Context;
    InsertTailList(&NCE->PacketQueue, &Pending->Next);
    TcpipReleaseSpinLock(&Bucket->Lock, OldIrql);

    if (Solicit)
        ARPTransmit(Address, NULL, Interface);
    return TRUE;

Failure:
    TcpipReleaseSpinLock(&Bucket->Lock, OldIrql);
    return FALSE;
}

BOOLEAN NBForwardPacket(PIP_INTERFACE Interface, PIP_ADDRESS Address,
                        PNDIS_PACKET Packet, PNEIGHBOR_PACKET_COMPLETE Complete)
{
    return NBSubmitPacket(Interface, Address, Packet, Complete, NULL, TRUE);
}

BOOLEAN NBQueuePacket(PNEIGHBOR_CACHE_ENTRY NCE, PNDIS_PACKET Packet,
                      PNEIGHBOR_PACKET_COMPLETE Complete, PVOID Context)
{
    IP_ADDRESS Address = NCE->Address;
    return NBSubmitPacket(NCE->Interface, &Address, Packet, Complete, Context, FALSE);
}

VOID NBRemoveNeighbor(
  PNEIGHBOR_CACHE_ENTRY NCE)
/*
 * FUNCTION: Removes a neighbor from the neighbor cache
 * ARGUMENTS:
 *   NCE = Pointer to NCE to remove from cache
 * NOTES:
 *   The NCE must be in a safe state
 */
{
  PNEIGHBOR_CACHE_ENTRY *PrevNCE;
  PNEIGHBOR_CACHE_ENTRY CurNCE;
  ULONG HashValue;
  KIRQL OldIrql;

  TI_DbgPrint(DEBUG_NCACHE, ("Called. NCE (0x%X).\n", NCE));

  HashValue = NBHash(&NCE->Address);

  TcpipAcquireSpinLock(&NeighborCache[HashValue].Lock, &OldIrql);

  /* Search the list and remove the NCE from the list if found */
  for (PrevNCE = &NeighborCache[HashValue].Cache;
    (CurNCE = *PrevNCE) != NULL;
    PrevNCE = &CurNCE->Next)
    {
      if (CurNCE == NCE)
        {
          /* Found it, now unlink it from the list */
          *PrevNCE = CurNCE->Next;

	  NBFlushPacketQueue( CurNCE, NDIS_STATUS_REQUEST_ABORTED );
          ExFreePoolWithTag(CurNCE, NCE_TAG);

	  break;
        }
    }

  TcpipReleaseSpinLock(&NeighborCache[HashValue].Lock, OldIrql);
}

ULONG NBCopyNeighbors
(PIP_INTERFACE Interface,
 PIPARP_ENTRY ArpTable)
{
  PNEIGHBOR_CACHE_ENTRY CurNCE;
  KIRQL OldIrql;
  UINT Size = 0, i;

  for (i = 0; i <= NB_HASHMASK; i++) {
      TcpipAcquireSpinLock(&NeighborCache[i].Lock, &OldIrql);
      for( CurNCE = NeighborCache[i].Cache;
	   CurNCE;
	   CurNCE = CurNCE->Next ) {
	  if( CurNCE->Interface == Interface &&
              !AddrIsEqual( &CurNCE->Address, &CurNCE->Interface->Unicast ) ) {
	      if( ArpTable ) {
		  ArpTable[Size].Index = Interface->Index;
		  ArpTable[Size].AddrSize = CurNCE->LinkAddressLength;
		  RtlCopyMemory
		      (ArpTable[Size].PhysAddr,
		       CurNCE->LinkAddress,
		       CurNCE->LinkAddressLength);
		  ArpTable[Size].LogAddr = CurNCE->Address.Address.IPv4Address;
		  if( CurNCE->State & NUD_PERMANENT )
		      ArpTable[Size].Type = ARP_ENTRY_STATIC;
		  else if( CurNCE->State & NUD_INCOMPLETE )
		      ArpTable[Size].Type = ARP_ENTRY_INVALID;
		  else
		      ArpTable[Size].Type = ARP_ENTRY_DYNAMIC;
	      }
	      Size++;
	  }
      }
      TcpipReleaseSpinLock(&NeighborCache[i].Lock, OldIrql);
  }

  return Size;
}
