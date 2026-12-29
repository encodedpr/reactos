/*
 * COPYRIGHT:   See COPYING in the top level directory
 * PROJECT:     ReactOS TCP/IP protocol driver
 * FILE:        network/receive.c
 * PURPOSE:     Internet Protocol receive routines
 * PROGRAMMERS: Casper S. Hornstrup (chorns@users.sourceforge.net)
 * NOTES:       The IP datagram reassembly algorithm is taken from
 *              from RFC 815
 * REVISIONS:
 *   CSH 01/08-2000 Created
 */

#include "precomp.h"
#include <icmp.h>
#include "lwip/prot/dhcp.h"
#include "lwip/prot/iana.h"

LIST_ENTRY ReassemblyListHead;
KSPIN_LOCK ReassemblyListLock;
NPAGED_LOOKASIDE_LIST IPDRList;
NPAGED_LOOKASIDE_LIST IPFragmentList;
NPAGED_LOOKASIDE_LIST IPHoleList;

/* Keep at least half the 2,000 shared packet descriptors out of reassembly. */
#define IP_MAX_RETAINED_FRAGMENTS 1000
static UINT QueuedFragments;

PIPDATAGRAM_HOLE CreateHoleDescriptor(
  ULONG First,
  ULONG Last)
/*
 * FUNCTION: Returns a pointer to a IP datagram hole descriptor
 * ARGUMENTS:
 *     First = Offset of first octet of the hole
 *     Last  = Offset of last octet of the hole
 * RETURNS:
 *     Pointer to descriptor, NULL if there was not enough free
 *     resources
 */
{
	PIPDATAGRAM_HOLE Hole;

	TI_DbgPrint(DEBUG_IP, ("Called. First (%d)  Last (%d).\n", First, Last));

	Hole = ExAllocateFromNPagedLookasideList(&IPHoleList);
	if (!Hole) {
	    TI_DbgPrint(MIN_TRACE, ("Insufficient resources.\n"));
	    return NULL;
	}

	Hole->First = First;
	Hole->Last  = Last;

	TI_DbgPrint(DEBUG_IP, ("Returning hole descriptor at (0x%X).\n", Hole));

	return Hole;
}


VOID FreeIPDR(
  PIPDATAGRAM_REASSEMBLY IPDR)
/*
 * FUNCTION: Frees an IP datagram reassembly structure
 * ARGUMENTS:
 *     IPDR = Pointer to IP datagram reassembly structure
 */
{
  PLIST_ENTRY CurrentEntry;
  PLIST_ENTRY NextEntry;
  PIPDATAGRAM_HOLE CurrentH;
  PIP_FRAGMENT CurrentF;

  TI_DbgPrint(DEBUG_IP, ("Freeing IP datagram reassembly descriptor (0x%X).\n", IPDR));

  /* Free all descriptors */
  CurrentEntry = IPDR->HoleListHead.Flink;
  while (CurrentEntry != &IPDR->HoleListHead) {
    NextEntry = CurrentEntry->Flink;
	  CurrentH = CONTAINING_RECORD(CurrentEntry, IPDATAGRAM_HOLE, ListEntry);
    /* Unlink it from the list */
    RemoveEntryList(CurrentEntry);

    TI_DbgPrint(DEBUG_IP, ("Freeing hole descriptor at (0x%X).\n", CurrentH));

    /* And free the hole descriptor */
    ExFreeToNPagedLookasideList(&IPHoleList, CurrentH);

    CurrentEntry = NextEntry;
  }

  /* Free all fragments */
  CurrentEntry = IPDR->FragmentListHead.Flink;
  while (CurrentEntry != &IPDR->FragmentListHead) {
    NextEntry = CurrentEntry->Flink;
	  CurrentF = CONTAINING_RECORD(CurrentEntry, IP_FRAGMENT, ListEntry);
    /* Unlink it from the list */
    RemoveEntryList(CurrentEntry);

    TI_DbgPrint(DEBUG_IP, ("Freeing fragment packet at (0x%X).\n", CurrentF->Packet));

    /* Free the fragment data buffer */
    if (CurrentF->ReturnPacket)
    {
        NdisReturnPackets(&CurrentF->Packet, 1);
    }
    else
    {
        FreeNdisPacket(CurrentF->Packet);
    }

    TI_DbgPrint(DEBUG_IP, ("Freeing fragment at (0x%X).\n", CurrentF));

    /* And free the fragment descriptor */
    ExFreeToNPagedLookasideList(&IPFragmentList, CurrentF);
    CurrentEntry = NextEntry;
  }

  if (IPDR->IPv4Header)
  {
      TI_DbgPrint(DEBUG_IP, ("Freeing IPDR header at (0x%X).\n", IPDR->IPv4Header));
      ExFreePoolWithTag(IPDR->IPv4Header, PACKET_BUFFER_TAG);
  }

  TI_DbgPrint(DEBUG_IP, ("Freeing IPDR data at (0x%X).\n", IPDR));

  ExFreeToNPagedLookasideList(&IPDRList, IPDR);
}


static VOID RemoveIPDR(
  PIPDATAGRAM_REASSEMBLY IPDR)
/*
 * FUNCTION: Removes an IP datagram reassembly structure from the global list
 * ARGUMENTS:
 *     IPDR = Pointer to IP datagram reassembly structure
 */
{
  ASSERT(QueuedFragments >= IPDR->FragmentCount);
  QueuedFragments -= IPDR->FragmentCount;
  RemoveEntryList(&IPDR->ListEntry);
}


static PIPDATAGRAM_REASSEMBLY GetReassemblyInfo(
  PIP_PACKET IPPacket)
/*
 * FUNCTION: Returns a pointer to an IP datagram reassembly structure
 * ARGUMENTS:
 *     IPPacket = Pointer to IP packet
 * NOTES:
 *     A datagram is identified by four paramters, which are
 *     Source and destination address, protocol number and
 *     identification number
 */
{
  PLIST_ENTRY CurrentEntry;
  PIPDATAGRAM_REASSEMBLY Current;
  PIPv4_HEADER Header = (PIPv4_HEADER)IPPacket->Header;

  TI_DbgPrint(DEBUG_IP, ("Searching for IPDR for IP packet at (0x%X).\n", IPPacket));

  /* FIXME: Assume IPv4 */

  CurrentEntry = ReassemblyListHead.Flink;
  while (CurrentEntry != &ReassemblyListHead) {
	  Current = CONTAINING_RECORD(CurrentEntry, IPDATAGRAM_REASSEMBLY, ListEntry);
    if (AddrIsEqual(&IPPacket->SrcAddr, &Current->SrcAddr) &&
      (Header->Id == Current->Id) &&
      (Header->Protocol == Current->Protocol) &&
      (AddrIsEqual(&IPPacket->DstAddr, &Current->DstAddr))) {
      return Current;
    }
    CurrentEntry = CurrentEntry->Flink;
  }

  return NULL;
}


BOOLEAN
ReassembleDatagram(
  PIP_PACKET             IPPacket,
  PIPDATAGRAM_REASSEMBLY IPDR)
/*
 * FUNCTION: Reassembles an IP datagram
 * ARGUMENTS:
 *     IPDR = Pointer to IP datagram reassembly structure
 * NOTES:
 *     This routine concatenates fragments into a complete IP datagram.
 *     The caller has unlinked the completed datagram under ReassemblyListLock.
 * RETURNS:
 *     Pointer to IP packet, NULL if there was not enough free resources
 * NOTES:
 *     At this point, header is expected to point to the IP header
 */
{
  PLIST_ENTRY CurrentEntry;
  PIP_FRAGMENT Fragment;
  PCHAR Data;

  PAGED_CODE();

  TI_DbgPrint(DEBUG_IP, ("Reassembling datagram from IPDR at (0x%X).\n", IPDR));
  TI_DbgPrint(DEBUG_IP, ("IPDR->HeaderSize = %d\n", IPDR->HeaderSize));
  TI_DbgPrint(DEBUG_IP, ("IPDR->DataSize = %d\n", IPDR->DataSize));

  if (!IPDR->IPv4Header || IPDR->DataSize > MAXUSHORT - IPDR->HeaderSize)
      return FALSE;

  IPPacket->TotalSize  = IPDR->HeaderSize + IPDR->DataSize;
  IPPacket->HeaderSize = IPDR->HeaderSize;

  RtlCopyMemory(&IPPacket->SrcAddr, &IPDR->SrcAddr, sizeof(IP_ADDRESS));
  RtlCopyMemory(&IPPacket->DstAddr, &IPDR->DstAddr, sizeof(IP_ADDRESS));

  /* Allocate space for full IP datagram */
  IPPacket->Header = ExAllocatePoolWithTag(NonPagedPool, IPPacket->TotalSize, PACKET_BUFFER_TAG);
  if (!IPPacket->Header) {
    TI_DbgPrint(MIN_TRACE, ("Insufficient resources.\n"));
    (*IPPacket->Free)(IPPacket);
    return FALSE;
  }
  IPPacket->MappedHeader = FALSE;

  /* Copy the header into the buffer */
  RtlCopyMemory(IPPacket->Header, IPDR->IPv4Header, IPDR->HeaderSize);

  Data = (PVOID)((ULONG_PTR)IPPacket->Header + IPDR->HeaderSize);
  IPPacket->Data = Data;

  /* Copy data from all fragments into buffer */
  CurrentEntry = IPDR->FragmentListHead.Flink;
  while (CurrentEntry != &IPDR->FragmentListHead) {
    Fragment = CONTAINING_RECORD(CurrentEntry, IP_FRAGMENT, ListEntry);

    /* Earlier fragments may have arrived before the final length was known. */
    if (Fragment->Offset > IPDR->DataSize ||
        Fragment->Size > IPDR->DataSize - Fragment->Offset ||
        CopyPacketToBuffer(Data + Fragment->Offset,
                           Fragment->Packet,
                           Fragment->PacketOffset,
                           Fragment->Size) != Fragment->Size)
    {
        IPPacket->Free(IPPacket);
        return FALSE;
    }

    CurrentEntry = CurrentEntry->Flink;
  }

  return TRUE;
}


VOID ProcessFragment(
  PIP_INTERFACE IF,
  PIP_PACKET IPPacket)
/*
 * FUNCTION: Processes an IP datagram or fragment
 * ARGUMENTS:
 *     IF       = Pointer to IP interface packet was receive on
 *     IPPacket = Pointer to IP packet
 * NOTES:
 *     This routine reassembles fragments and, if a whole datagram can
 *     be assembled, passes the datagram on to the IP protocol dispatcher
 */
{
  KIRQL OldIrql;
  PIPDATAGRAM_REASSEMBLY IPDR;
  PLIST_ENTRY CurrentEntry;
  PIPDATAGRAM_HOLE Hole, NewHole;
  UINT FragFirst, FragLast, PayloadSize;
  BOOLEAN MoreFragments;
  PIPv4_HEADER IPv4Header;
  IP_PACKET Datagram;
  PIP_FRAGMENT Fragment;
  BOOLEAN Success;

  /* FIXME: Assume IPv4 */

  IPv4Header = (PIPv4_HEADER)IPPacket->Header;

  /* Hole endpoints are inclusive offsets in the IP payload. */
  FragFirst = (WN2H(IPv4Header->FlagsFragOfs) & IPv4_FRAGOFS_MASK) << 3;
  MoreFragments = (WN2H(IPv4Header->FlagsFragOfs) & IPv4_MF_MASK) != 0;
  PayloadSize = IPPacket->TotalSize - IPPacket->HeaderSize;
  if (FragFirst + PayloadSize > MAXUSHORT - IPPacket->HeaderSize ||
      (MoreFragments && (!PayloadSize || (PayloadSize & 7))))
      return;
  FragLast = PayloadSize ? FragFirst + PayloadSize - 1 : FragFirst;

  /* Lookup and mutation must be atomic with timeout and eviction. */
  TcpipAcquireSpinLock(&ReassemblyListLock, &OldIrql);
  while (QueuedFragments >= IP_MAX_RETAINED_FRAGMENTS)
  {
      IPDR = CONTAINING_RECORD(ReassemblyListHead.Flink, IPDATAGRAM_REASSEMBLY, ListEntry);
      RemoveIPDR(IPDR);
      TcpipReleaseSpinLock(&ReassemblyListLock, OldIrql);
      FreeIPDR(IPDR);
      IF->Stats.InDiscarded++;
      TcpipAcquireSpinLock(&ReassemblyListLock, &OldIrql);
  }

  IPDR = GetReassemblyInfo(IPPacket);
  if (IPDR) {
    /* Reset the timeout since we received a fragment */
    IPDR->TimeoutCount = 0;
  } else {
    TI_DbgPrint(DEBUG_IP, ("Starting new assembly.\n"));

    /* We don't have a reassembly structure, create one */
    IPDR = ExAllocateFromNPagedLookasideList(&IPDRList);
    if (!IPDR) {
      TcpipReleaseSpinLock(&ReassemblyListLock, OldIrql);
      return;
    }

    /* A partial datagram can expire before its first fragment supplies a header. */
    RtlZeroMemory(IPDR, sizeof(*IPDR));

    /* Create a descriptor spanning from zero to infinity.
       Actually, we use a value slightly greater than the
       maximum number of octets an IP datagram can contain */
    Hole = CreateHoleDescriptor(0, 65536);
    if (!Hole) {
      /* We don't have the resources to process this packet, discard it */
      ExFreeToNPagedLookasideList(&IPDRList, IPDR);
      TcpipReleaseSpinLock(&ReassemblyListLock, OldIrql);
      return;
    }
    AddrInitIPv4(&IPDR->SrcAddr, IPv4Header->SrcAddr);
    AddrInitIPv4(&IPDR->DstAddr, IPv4Header->DstAddr);
    IPDR->Id         = IPv4Header->Id;
    IPDR->Protocol   = IPv4Header->Protocol;
    InitializeListHead(&IPDR->FragmentListHead);
    InitializeListHead(&IPDR->HoleListHead);
    InsertTailList(&IPDR->HoleListHead, &Hole->ListEntry);

    InsertTailList(&ReassemblyListHead, &IPDR->ListEntry);
  }

  CurrentEntry = IPDR->HoleListHead.Flink;
  for (;;) {
    if (CurrentEntry == &IPDR->HoleListHead)
        break;

    Hole = CONTAINING_RECORD(CurrentEntry, IPDATAGRAM_HOLE, ListEntry);

    TI_DbgPrint(DEBUG_IP, ("Comparing Fragment (%d,%d) to Hole (%d,%d).\n",
      FragFirst, FragLast, Hole->First, Hole->Last));

    if ((FragFirst > Hole->Last) || (FragLast < Hole->First)) {
      TI_DbgPrint(MID_TRACE, ("No overlap.\n"));
      /* The fragment does not overlap with the hole, try next
         descriptor in the list */

      CurrentEntry = CurrentEntry->Flink;
      continue;
    }

    /* The fragment overlap with the hole, unlink the descriptor */
    RemoveEntryList(CurrentEntry);

    if (FragFirst > Hole->First) {
      NewHole = CreateHoleDescriptor(Hole->First, FragFirst - 1);
      if (!NewHole) {
        /* We don't have the resources to process this packet, discard it */
        ExFreeToNPagedLookasideList(&IPHoleList, Hole);
        goto Discard;
      }

      /* Put the new descriptor in the list */
      InsertTailList(&IPDR->HoleListHead, &NewHole->ListEntry);
    }

    if ((FragLast < Hole->Last) && MoreFragments) {
      NewHole = CreateHoleDescriptor(FragLast + 1, Hole->Last);
      if (!NewHole) {
        /* We don't have the resources to process this packet, discard it */
        ExFreeToNPagedLookasideList(&IPHoleList, Hole);
        goto Discard;
      }

      /* Put the new hole descriptor in the list */
      InsertTailList(&IPDR->HoleListHead, &NewHole->ListEntry);
    }

    ExFreeToNPagedLookasideList(&IPHoleList, Hole);

    /* If this is the first fragment, save the IP header */
    if (FragFirst == 0) {
        IPDR->IPv4Header = ExAllocatePoolWithTag(NonPagedPool,
                                                 IPPacket->HeaderSize,
                                                 PACKET_BUFFER_TAG);
        if (!IPDR->IPv4Header)
        {
            goto Discard;
        }

        RtlCopyMemory(IPDR->IPv4Header, IPPacket->Header, IPPacket->HeaderSize);
        IPDR->HeaderSize = IPPacket->HeaderSize;

        TI_DbgPrint(DEBUG_IP, ("First fragment found. Header buffer is at (0x%X). "
                               "Header size is (%d).\n", &IPDR->IPv4Header, IPPacket->HeaderSize));

    }

    /* Create a buffer, copy the data into it and put it
       in the fragment list */

    Fragment = ExAllocateFromNPagedLookasideList(&IPFragmentList);
    if (!Fragment) {
      /* We don't have the resources to process this packet, discard it */
      goto Discard;
    }

    TI_DbgPrint(DEBUG_IP, ("Fragment descriptor allocated at (0x%X).\n", Fragment));

    Fragment->Size = PayloadSize;
    Fragment->Packet = IPPacket->NdisPacket;
    Fragment->ReturnPacket = IPPacket->ReturnPacket;
    Fragment->PacketOffset = IPPacket->Position + IPPacket->HeaderSize;
    Fragment->Offset = FragFirst;

    /* Disassociate the NDIS packet so it isn't freed upon return from IPReceive() */
    IPPacket->NdisPacket = NULL;

    /* If this is the last fragment, compute and save the datagram data size */
    if (!MoreFragments)
      IPDR->DataSize = FragFirst + Fragment->Size;

    /* Put the fragment in the list */
    InsertTailList(&IPDR->FragmentListHead, &Fragment->ListEntry);
    ++IPDR->FragmentCount;
    ++QueuedFragments;
    break;
  }

  TI_DbgPrint(DEBUG_IP, ("Done searching for hole descriptor.\n"));

  if (IsListEmpty(&IPDR->HoleListHead)) {
    /* Hole list is empty which means a complete datagram can be assembled.
       Assemble the datagram and pass it to an upper layer protocol */

    TI_DbgPrint(DEBUG_IP, ("Complete datagram received.\n"));

    RemoveIPDR(IPDR);
    TcpipReleaseSpinLock(&ReassemblyListLock, OldIrql);

    /* FIXME: Assumes IPv4 */
    IPInitializePacket(&Datagram, IP_ADDRESS_V4);

    Success = ReassembleDatagram(&Datagram, IPDR);

    FreeIPDR(IPDR);

    if (!Success)
      /* Not enough free resources, discard the packet */
      return;

    DISPLAY_IP_PACKET(&Datagram);

    /* Give the packet to the protocol dispatcher */
    IPDispatchProtocol(IF, &Datagram);

    /* We're done with this datagram */
    TI_DbgPrint(MAX_TRACE, ("Freeing datagram at (0x%X).\n", Datagram));
    Datagram.Free(&Datagram);
  } else
    TcpipReleaseSpinLock(&ReassemblyListLock, OldIrql);
  return;

Discard:
  RemoveIPDR(IPDR);
  TcpipReleaseSpinLock(&ReassemblyListLock, OldIrql);
  FreeIPDR(IPDR);
}


VOID IPFreeReassemblyList(
  VOID)
/*
 * FUNCTION: Frees all IP datagram reassembly structures in the list
 */
{
  KIRQL OldIrql;
  PLIST_ENTRY CurrentEntry, NextEntry;
  PIPDATAGRAM_REASSEMBLY Current;

  TcpipAcquireSpinLock(&ReassemblyListLock, &OldIrql);

  CurrentEntry = ReassemblyListHead.Flink;
  while (CurrentEntry != &ReassemblyListHead) {
    NextEntry = CurrentEntry->Flink;
    Current = CONTAINING_RECORD(CurrentEntry, IPDATAGRAM_REASSEMBLY, ListEntry);

    /* Unlink it from the list */
    RemoveIPDR(Current);

    /* And free the descriptor */
    FreeIPDR(Current);

    CurrentEntry = NextEntry;
  }

  TcpipReleaseSpinLock(&ReassemblyListLock, OldIrql);
}


VOID IPDatagramReassemblyTimeout(
  VOID)
/*
 * FUNCTION: IP datagram reassembly timeout handler
 * NOTES:
 *     This routine is called by IPTimeout to free any resources used
 *     to hold IP fragments that have taken too long to reassemble
 */
{
    PLIST_ENTRY CurrentEntry, NextEntry;
    PIPDATAGRAM_REASSEMBLY CurrentIPDR;
    LIST_ENTRY Expired;

    InitializeListHead(&Expired);
    TcpipAcquireSpinLockAtDpcLevel(&ReassemblyListLock);

    CurrentEntry = ReassemblyListHead.Flink;
    while (CurrentEntry != &ReassemblyListHead)
    {
       NextEntry = CurrentEntry->Flink;
       CurrentIPDR = CONTAINING_RECORD(CurrentEntry, IPDATAGRAM_REASSEMBLY, ListEntry);

       if (++CurrentIPDR->TimeoutCount == MAX_TIMEOUT_COUNT)
       {
           RemoveIPDR(CurrentIPDR);
           InsertTailList(&Expired, CurrentEntry);
       }

       CurrentEntry = NextEntry;
    }

    TcpipReleaseSpinLockFromDpcLevel(&ReassemblyListLock);

    /* Returning packets may call back into a miniport. */
    while (!IsListEmpty(&Expired))
    {
        CurrentEntry = RemoveHeadList(&Expired);
        FreeIPDR(CONTAINING_RECORD(CurrentEntry, IPDATAGRAM_REASSEMBLY, ListEntry));
    }
}

static BOOLEAN IsLocalIPv4Destination(PIP_INTERFACE IF, PIP_PACKET Packet)
{
    PIPv4_HEADER Header = Packet->Header;
    IPv4_RAW_ADDRESS Destination = Header->DstAddr;

    if (IF == Loopback)
        return TRUE;

    if (Destination == 0 ||
        (Destination & LOOPBACK_ADDRMASK_IPv4) == (LOOPBACK_ADDRESS_IPv4 & LOOPBACK_ADDRMASK_IPv4))
        return FALSE;

    /* Preserve limited broadcast, multicast and addresses owned by this host. */
    return Destination == 0xFFFFFFFF ||
           (Destination & DH2N(0xF0000000)) == DH2N(0xE0000000) ||
           AddrLocateInterface(&Packet->DstAddr) != NULL;
}

static BOOLEAN IsDhcpReply(PIP_INTERFACE IF, PIP_PACKET Packet)
{
    PIPv4_HEADER Header = Packet->Header;
    IPv4_RAW_ADDRESS Destination = Header->DstAddr;
    UDP_HEADER Udp;
    struct dhcp_msg Reply;

    /* DHCP may offer a new address even after the client installed a fallback. */
    if (!Destination ||
        (Destination & LOOPBACK_ADDRMASK_IPv4) == (LOOPBACK_ADDRESS_IPv4 & LOOPBACK_ADDRMASK_IPv4) ||
        Header->Protocol != IPPROTO_UDP ||
        (WN2H(Header->FlagsFragOfs) & (IPv4_MF_MASK | IPv4_FRAGOFS_MASK)) ||
        Packet->TotalSize < Packet->HeaderSize + sizeof(Udp) + DHCP_OPTIONS_OFS)
        return FALSE;

    if (CopyPacketToBuffer((PCHAR)&Udp, Packet->NdisPacket,
                           Packet->Position + Packet->HeaderSize, sizeof(Udp)) != sizeof(Udp) ||
        Udp.SourcePort != WH2N(LWIP_IANA_PORT_DHCP_SERVER) ||
        Udp.DestPort != WH2N(LWIP_IANA_PORT_DHCP_CLIENT) ||
        WN2H(Udp.Length) != Packet->TotalSize - Packet->HeaderSize)
        return FALSE;

    return CopyPacketToBuffer((PCHAR)&Reply, Packet->NdisPacket,
                              Packet->Position + Packet->HeaderSize + sizeof(Udp),
                              DHCP_OPTIONS_OFS) == DHCP_OPTIONS_OFS &&
           Reply.op == DHCP_BOOTREPLY && Reply.cookie == DH2N(DHCP_MAGIC_COOKIE) &&
           Reply.yiaddr.addr == Destination && Reply.htype == LWIP_IANA_HWTYPE_ETHERNET &&
           Reply.hlen == IEEE_802_ADDR_LENGTH && IF->AddressLength == Reply.hlen &&
           RtlCompareMemory(Reply.chaddr, IF->Address, Reply.hlen) == Reply.hlen;
}

static BOOLEAN IsForwardableAddress(ULONG Address)
{
    ULONG Host = DN2H(Address);

    return Host >= 0x01000000 && Host < 0xE0000000 &&
           (Host >> 24) != 127 && (Host >> 16) != 0xA9FE;
}

static BOOLEAN ValidForwardHop(PIP_INTERFACE IF, PIP_ADDRESS NextHop)
{
    ULONG Local = IF->Unicast.Address.IPv4Address;
    ULONG Mask = IF->Netmask.Address.IPv4Address;
    ULONG Hop = NextHop->Address.IPv4Address;

    return IF != Loopback && IF->Context && IF->AddressLength == IEEE_802_ADDR_LENGTH &&
           IsForwardableAddress(Local) && IsForwardableAddress(Hop) &&
           !((Local ^ Hop) & Mask) && (Hop & ~Mask) && (Hop | Mask) != MAXULONG;
}

static PIP_INTERFACE
ReferenceForwardingInterface(PIP_INTERFACE In, PIP_PACKET Packet, PIP_ADDRESS NextHop,
                             PIP_ADDRESS ReturnHop, PBOOLEAN NoRoute)
{
    IF_LIST_ITER(CurrentIF);
    PIP_INTERFACE Out = NULL;
    ULONG Source = Packet->SrcAddr.Address.IPv4Address;
    ULONG Destination = Packet->DstAddr.Address.IPv4Address;
    BOOLEAN Tie;
    KIRQL OldIrql;

    *NoRoute = FALSE;
    if (!IsForwardableAddress(Source) || !IsForwardableAddress(Destination))
        return NULL;

    TcpipAcquireSpinLock(&InterfaceListLock, &OldIrql);
    ForEachInterface(CurrentIF)
    {
        ULONG Local = CurrentIF->Unicast.Address.IPv4Address;
        if (Source == Local || Destination == Local)
            goto Done;
    } EndFor(CurrentIF);

    /* Require an unambiguous reverse path through the receiving interface. */
    if (RouterLookup(&Packet->SrcAddr, ReturnHop, &Tie) != In || Tie ||
        !ValidForwardHop(In, ReturnHop))
        goto Done;

    Out = RouterLookup(&Packet->DstAddr, NextHop, &Tie);
    if (!Out)
        *NoRoute = TRUE;
    else if (Out == In || Tie || !ValidForwardHop(Out, NextHop) ||
             !ExAcquireRundownProtection(&((PLAN_ADAPTER)Out->Context)->Rundown))
        Out = NULL;
Done:
    TcpipReleaseSpinLock(&InterfaceListLock, OldIrql);
    return Out;
}

/* Bound nonpaged memory held while waiting for ARP. */
#define MAX_PENDING_FORWARDS 64
static LONG PendingForwards;

static VOID FragmentComplete(PVOID Context, PNDIS_PACKET Packet, NDIS_STATUS Status)
{
    FreeNdisPacket(Packet);
    InterlockedDecrement(&PendingForwards);
}

static VOID ForwardComplete(PVOID Context, PNDIS_PACKET Packet, NDIS_STATUS Status)
{
    if (Status == NDIS_STATUS_SUCCESS)
        InterlockedIncrement(&IPForwardedDatagrams);
    FragmentComplete(Context, Packet, Status);
}

/* Each queued fragment must outlive the receive buffer even on a cold ARP lookup. */
static BOOLEAN
ForwardFragment(PIP_INTERFACE Out, PIP_ADDRESS NextHop, PIP_PACKET Packet,
                UINT Offset, UINT Length, USHORT Flags)
{
    PNDIS_PACKET Copy;
    PIPv4_HEADER Header;
    PCHAR Data;
    UINT Size = Packet->HeaderSize + Length;

    if (InterlockedIncrement(&PendingForwards) > MAX_PENDING_FORWARDS ||
        AllocatePacketWithBuffer(&Copy, NULL, Size) != NDIS_STATUS_SUCCESS)
    {
        InterlockedDecrement(&PendingForwards);
        return FALSE;
    }

    GetDataPtr(Copy, 0, &Data, &Size);
    RtlCopyMemory(Data, Packet->Header, Packet->HeaderSize);
    if (CopyPacketToBuffer(Data + Packet->HeaderSize, Packet->NdisPacket,
                           Packet->Position + Packet->HeaderSize + Offset, Length) == Length)
    {
        Header = (PIPv4_HEADER)Data;
        Header->Ttl--;
        Header->TotalLength = WH2N((USHORT)Size);
        Header->FlagsFragOfs = WH2N(Flags);
        Header->Checksum = 0;
        Header->Checksum = (USHORT)IPv4Checksum(Header, sizeof(*Header), 0);
        /* Count each input datagram once, even if it needs several output frames. */
        if (NBForwardPacket(Out, NextHop, Copy,
                            Offset ? FragmentComplete : ForwardComplete))
            return TRUE;
    }
    FragmentComplete(NULL, Copy, NDIS_STATUS_FAILURE);
    return FALSE;
}

static VOID ForwardIPv4(PIP_INTERFACE In, PIP_PACKET Packet)
{
    PIPv4_HEADER Header = Packet->Header;
    PIP_INTERFACE Out;
    USHORT Flags = WN2H(Header->FlagsFragOfs);
    UINT Payload = Packet->TotalSize - Packet->HeaderSize;
    UINT Mtu, Offset = 0;
    BOOLEAN NoRoute;
    IP_ADDRESS NextHop, ReturnHop;

    /* shortcut: drop IPv4 options until forwarding supports option copy rules. */
    if (!Packet->Directed || Packet->HeaderSize != sizeof(*Header) ||
        (Flags & 0x8000) || ((Flags & IPv4_MF_MASK) && (Payload & 7)) ||
        ((Flags & (IPv4_MF_MASK | IPv4_FRAGOFS_MASK)) && (!Payload || (Flags & IPv4_DF_MASK))) ||
        (Flags & IPv4_FRAGOFS_MASK) * 8 + Packet->TotalSize > MAXUSHORT)
        return;

    Out = ReferenceForwardingInterface(In, Packet, &NextHop, &ReturnHop, &NoRoute);
    if (!Out)
    {
        if (NoRoute)
            ICMPForwardError(In, &ReturnHop, Packet, ICMP_TYPE_DEST_UNREACH, ICMP_CODE_DU_NET_UNREACH, 0);
        return;
    }

    Mtu = Out->MTU;
    if (Header->Ttl <= 1)
    {
        ICMPForwardError(In, &ReturnHop, Packet, ICMP_TYPE_TIME_EXCEEDED, ICMP_CODE_TE_TTL, 0);
    }
    else if (Mtu >= 68 && Packet->TotalSize > Mtu && (Flags & IPv4_DF_MASK))
    {
        ICMPForwardError(In, &ReturnHop, Packet, ICMP_TYPE_DEST_UNREACH, ICMP_CODE_DU_FRAG_DF_SET,
                         (USHORT)Mtu);
    }
    else if (Mtu >= 68)
    {
        UINT MaxData = Mtu - Packet->HeaderSize;
        do
        {
            UINT Length = Payload - Offset;
            /* Refragment relative to the original datagram and preserve its MF bit. */
            USHORT Fragment = (USHORT)(Flags + Offset / 8);
            if (Length > MaxData)
            {
                Length = MaxData & ~7U;
                Fragment |= IPv4_MF_MASK;
            }
            if (!ForwardFragment(Out, &NextHop, Packet, Offset, Length, Fragment))
                break;
            Offset += Length;
        } while (Offset < Payload);
    }

    ExReleaseRundownProtection(&((PLAN_ADAPTER)Out->Context)->Rundown);
}

static VOID IPv4Receive(PIP_INTERFACE IF, PIP_PACKET IPPacket, UCHAR FirstByte)
/*
 * FUNCTION: Receives an IPv4 datagram (or fragment)
 * ARGUMENTS:
 *     Context  = Pointer to context information (IP_INTERFACE)
 *     IPPacket = Pointer to IP packet
 */
{
    USHORT TotalLength;
    BOOLEAN Local, Fragmented;
    PIPv4_HEADER Header;

    TI_DbgPrint(DEBUG_IP, ("Received IPv4 datagram.\n"));

    IPPacket->HeaderSize = (FirstByte & 0x0F) << 2;
    TI_DbgPrint(DEBUG_IP, ("IPPacket->HeaderSize = %d\n", IPPacket->HeaderSize));

    if (IPPacket->HeaderSize < sizeof(IPv4_HEADER) ||
        IPPacket->HeaderSize > IPv4_MAX_HEADER_SIZE) {
        TI_DbgPrint(MIN_TRACE, ("Datagram received with incorrect header size (%d).\n",
	      IPPacket->HeaderSize));
        /* Discard packet */
        return;
    }

    if (IPPacket->Position + IPPacket->HeaderSize > IPPacket->TotalSize)
        return;
    if (IPPacket->NdisPacket)
    {
        IPPacket->Header = ExAllocatePoolWithTag(NonPagedPool, IPPacket->HeaderSize,
                                                 PACKET_BUFFER_TAG);
        IPPacket->MappedHeader = FALSE;
        if (!IPPacket->Header ||
            CopyPacketToBuffer(IPPacket->Header, IPPacket->NdisPacket, IPPacket->Position,
                               IPPacket->HeaderSize) != IPPacket->HeaderSize)
            return;
    }

    /* Checksum IPv4 header */
    if (!IPv4CorrectChecksum(IPPacket->Header, IPPacket->HeaderSize)) {
        TI_DbgPrint(MIN_TRACE, ("Datagram received with bad checksum. Checksum field (0x%X)\n",
	      WN2H(((PIPv4_HEADER)IPPacket->Header)->Checksum)));
        /* Discard packet */
        return;
    }

    TotalLength = WN2H(((PIPv4_HEADER)IPPacket->Header)->TotalLength);
    if (TotalLength < IPPacket->HeaderSize ||
        IPPacket->Position + TotalLength > IPPacket->TotalSize)
        return;
    IPPacket->TotalSize = TotalLength;

    AddrInitIPv4(&IPPacket->SrcAddr, ((PIPv4_HEADER)IPPacket->Header)->SrcAddr);
    AddrInitIPv4(&IPPacket->DstAddr, ((PIPv4_HEADER)IPPacket->Header)->DstAddr);

    /* A bind to the router's LAN address alone cannot distinguish WAN ingress.
     * Apply the optional strong receive rule before fragment reassembly. */
    if (RouterLanAddress && IF != Loopback &&
        IPPacket->DstAddr.Address.IPv4Address == RouterLanAddress &&
        IF->Unicast.Address.IPv4Address != RouterLanAddress)
        return;

    TI_DbgPrint(MID_TRACE,("IPPacket->Position = %d\n",
                           IPPacket->Position));

    Header = IPPacket->Header;
    Fragmented = (WN2H(Header->FlagsFragOfs) & (IPv4_MF_MASK | IPv4_FRAGOFS_MASK)) != 0;
    Local = IsLocalIPv4Destination(IF, IPPacket);
    if (!IPPacket->NdisPacket)
    {
        /* The worker owns a contiguous UDP frame through synchronous dispatch. */
        if (Local && !Fragmented)
        {
            IPPacket->Data = (PUCHAR)Header + IPPacket->HeaderSize;
            IPDispatchProtocol(IF, IPPacket);
            return;
        }

        /* Forwarding, DHCP inspection and fragment retention use NDIS packets. */
        if (AllocatePacketWithBuffer(&IPPacket->NdisPacket, (PCHAR)Header, TotalLength)
            != NDIS_STATUS_SUCCESS)
        {
            IF->Stats.InDiscarded++;
            return;
        }
    }

    if (!Local && !IsDhcpReply(IF, IPPacket))
    {
        if (IPForwardingEnabled)
            ForwardIPv4(IF, IPPacket);
        return;
    }

    ProcessFragment(IF, IPPacket);
}


VOID IPReceive( PIP_INTERFACE IF, PIP_PACKET IPPacket )
/*
 * FUNCTION: Receives an IP datagram (or fragment)
 * ARGUMENTS:
 *     IF       = Interface
 *     IPPacket = Pointer to IP packet
 */
{
    UCHAR FirstByte;
    UINT Version;

    /* Read in the first IP header byte for version information */
    if (!IPPacket->NdisPacket)
    {
        ASSERT(IPPacket->MappedHeader && IPPacket->Header && IPPacket->TotalSize);
        FirstByte = *(PUCHAR)IPPacket->Header;
    }
    else if (CopyPacketToBuffer((PCHAR)&FirstByte, IPPacket->NdisPacket,
                                IPPacket->Position, sizeof(FirstByte)) != sizeof(FirstByte))
    {
        TI_DbgPrint(MIN_TRACE, ("Failed to copy in first byte\n"));
        IPPacket->Free(IPPacket);
        return;
    }

    /* Check that IP header has a supported version */
    Version = (FirstByte >> 4);

    switch (Version) {
        case 4:
            IPPacket->Type = IP_ADDRESS_V4;
            IPv4Receive(IF, IPPacket, FirstByte);
            break;
        case 6:
            IPPacket->Type = IP_ADDRESS_V6;
            TI_DbgPrint(MAX_TRACE, ("Datagram of type IPv6 discarded.\n"));
            break;
        default:
            TI_DbgPrint(MIN_TRACE, ("Datagram has an unsupported IP version %d.\n", Version));
            break;
    }

    IPPacket->Free(IPPacket);
}

/* EOF */
