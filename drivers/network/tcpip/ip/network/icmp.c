/*
 * COPYRIGHT:   See COPYING in the top level directory
 * PROJECT:     ReactOS TCP/IP protocol driver
 * FILE:        network/icmp.c
 * PURPOSE:     Internet Control Message Protocol routines
 * PROGRAMMERS: Casper S. Hornstrup (chorns@users.sourceforge.net)
 * REVISIONS:
 *   CSH 01/08-2000 Created
 */

#include "precomp.h"

#include <icmp.h>

NTSTATUS ICMPStartup()
{
    IPRegisterProtocol(IPPROTO_ICMP, ICMPReceive);

    return STATUS_SUCCESS;
}

NTSTATUS ICMPShutdown()
{
    IPRegisterProtocol(IPPROTO_ICMP, NULL);

    return STATUS_SUCCESS;
}

NTSTATUS ICMPSendDatagram(
    PADDRESS_FILE AddrFile,
    PTDI_CONNECTION_INFORMATION ConnInfo,
    PCHAR BufferData,
    ULONG DataSize,
    PULONG DataUsed )
/*
 * FUNCTION: Sends an ICMP datagram to a remote address
 * ARGUMENTS:
 *     Request   = Pointer to TDI request
 *     ConnInfo  = Pointer to connection information
 *     Buffer    = Pointer to NDIS buffer with data
 *     DataSize  = Size in bytes of data to be sent
 * RETURNS:
 *     Status of operation
 */
{
    TI_DbgPrint(DEBUG_ICMP, ("Sending ICMP datagram (0x%x)\n", AddrFile));

    /* just forward the call to RawIP handler */
    return RawIPSendDatagram(AddrFile, ConnInfo, BufferData, DataSize, DataUsed);
}


/* Limit both error generation per IP timer tick and unresolved ARP work. */
#define ICMP_ERROR_LIMIT 16
static LONG ErrorBudget = ICMP_ERROR_LIMIT;
static LONG PendingErrors;

VOID ICMPResetErrorLimit(VOID)
{
    InterlockedExchange(&ErrorBudget, ICMP_ERROR_LIMIT);
}

static VOID ErrorComplete(PVOID Context, PNDIS_PACKET Packet, NDIS_STATUS Status)
{
    FreeNdisPacket(Packet);
    InterlockedDecrement(&PendingErrors);
}

VOID ICMPForwardError(PIP_INTERFACE Interface, PIP_ADDRESS ReturnHop, PIP_PACKET Packet,
                      UCHAR Type, UCHAR Code, USHORT NextHopMtu)
{
    PIPv4_HEADER Original = Packet->Header;
    PIPv4_HEADER Header;
    IP_PACKET Reply;
    ADDRESS_FILE Sender;
    PICMP_HEADER Error;
    UINT Quote, Size;
    UCHAR OriginalType;

    /* The forwarding path has already validated the link and both addresses. */
    if ((WN2H(Original->FlagsFragOfs) & IPv4_FRAGOFS_MASK) ||
        Packet->TotalSize < Packet->HeaderSize + 8)
        return;

    if (Original->Protocol == IPPROTO_ICMP)
    {
        if (CopyPacketToBuffer((PCHAR)&OriginalType, Packet->NdisPacket,
                               Packet->Position + Packet->HeaderSize, 1) != 1)
            return;
        switch (OriginalType)
        {
            case ICMP_TYPE_DEST_UNREACH:
            case ICMP_TYPE_SOURCE_QUENCH:
            case ICMP_TYPE_REDIRECT:
            case ICMP_TYPE_TIME_EXCEEDED:
            case ICMP_TYPE_PARAMETER:
                return;
        }
    }

    /* RFC 1812 section 4.3.2.3 limits the complete reply to 576 bytes. */
    Size = min(Interface->MTU, 576);
    if (Size < sizeof(IPv4_HEADER) + sizeof(ICMP_HEADER) + Packet->HeaderSize + 8)
        return;
    Quote = min(Packet->TotalSize, Size - sizeof(IPv4_HEADER) - sizeof(ICMP_HEADER));
    Size = sizeof(ICMP_HEADER) + Quote;

    if (ErrorBudget <= 0 || InterlockedDecrement(&ErrorBudget) < 0)
        return;

    IPInitializePacket(&Reply, IP_ADDRESS_V4);
    if (InterlockedIncrement(&PendingErrors) > ICMP_ERROR_LIMIT ||
        AllocatePacketWithBuffer(&Reply.NdisPacket, NULL, sizeof(IPv4_HEADER) + Size) !=
        NDIS_STATUS_SUCCESS)
    {
        InterlockedDecrement(&PendingErrors);
        return;
    }

    Sender.TTL = 128;
    if (!NT_SUCCESS(AddGenericHeaderIPv4(&Sender, &Packet->SrcAddr, 0, &Interface->Unicast, 0,
                                         &Reply, Size, IPPROTO_ICMP, 0, (PVOID *)&Error)) ||
        CopyPacketToBuffer((PCHAR)(Error + 1), Packet->NdisPacket,
                           Packet->Position, Quote) != Quote)
        goto Failure;

    RtlZeroMemory(Error, sizeof(*Error));
    Error->Type = Type;
    Error->Code = Code;
    Error->Seq = WH2N(NextHopMtu); /* Low 16 bits of the unused word, RFC 1191. */
    Error->Checksum = (USHORT)IPv4Checksum(Error, Size, 0);
    Header = Reply.Header;
    Header->Checksum = (USHORT)IPv4Checksum(Header, sizeof(*Header), 0);

    if (NBForwardPacket(Interface, ReturnHop, Reply.NdisPacket, ErrorComplete))
        return;

Failure:
    ErrorComplete(NULL, Reply.NdisPacket, NDIS_STATUS_FAILURE);
}

VOID ICMPReceive(
    PIP_INTERFACE Interface,
    PIP_PACKET IPPacket)
/*
 * FUNCTION: Receives an ICMP packet
 * ARGUMENTS:
 *     NTE      = Pointer to net table entry which the packet was received on
 *     IPPacket = Pointer to an IP packet that was received
 */
{
    PICMP_HEADER ICMPHeader = (PICMP_HEADER)IPPacket->Data;
    UINT32 DataSize = IPPacket->TotalSize - IPPacket->HeaderSize;

    TI_DbgPrint(DEBUG_ICMP, ("ICMPReceive: Size (%d) HeaderSize (%d) Type (%d) Code (%d) Checksum (0x%x)\n",
        IPPacket->TotalSize, IPPacket->HeaderSize, ICMPHeader->Type, ICMPHeader->Code, ICMPHeader->Checksum));

    /* Discard too short packets */
    if (DataSize < sizeof(ICMP_HEADER))
    {
        TI_DbgPrint(DEBUG_ICMP, ("Packet doesn't fit ICMP header. Discarded\n"));
        return;
    }

    /* Discard packets with bad checksum */
    if (!IPv4CorrectChecksum(IPPacket->Data, DataSize))
    {
        TI_DbgPrint(DEBUG_ICMP, ("Bad ICMP checksum. Packet discarded\n"));
        return;
    }

    RawIpReceive(Interface, IPPacket);

    if (ICMPHeader->Type == ICMP_TYPE_ECHO_REQUEST &&
        (Interface == Loopback || AddrIsLocalUnicast(&IPPacket->DstAddr)))
    {
        ICMPReply(Interface, IPPacket, ICMP_TYPE_ECHO_REPLY, 0);
    }
}

VOID ICMPReply(
    PIP_INTERFACE Interface,
    PIP_PACKET IPPacket,
    UCHAR Type,
    UCHAR Code)
/*
 * FUNCTION: Transmits an ICMP packet in response to an incoming packet
 * ARGUMENTS:
 *     NTE      = Pointer to net table entry to use
 *     IPPacket = Pointer to IP packet that was received
 *     Type     = ICMP message type
 *     Code     = ICMP message code
 * NOTES:
 *     We have received a packet from someone and is unable to
 *     process it due to error(s) in the packet or we have run out
 *     of resources. We transmit an ICMP message to the host to
 *     notify him of the problem
 */
{
    UINT DataSize;
    IP_PACKET NewPacket;
    ADDRESS_FILE FakeAddrFile;
    PNEIGHBOR_CACHE_ENTRY NCE;

    TI_DbgPrint(DEBUG_ICMP, ("Called. Type (%d)  Code (%d).\n", Type, Code));

    DataSize = IPPacket->TotalSize - IPPacket->HeaderSize;

    /* First check if we have a route to sender */
    NCE = RouteGetRouteToDestination(&IPPacket->SrcAddr);
    if (!NCE)
    {
        return;
    }

    /* This is the only data needed to generate a packet */
    FakeAddrFile.Protocol = IPPROTO_ICMP;
    FakeAddrFile.TTL = 128;
    FakeAddrFile.DF = FALSE;

    if (!NT_SUCCESS(BuildRawIpPacket(
        &FakeAddrFile, &NewPacket, &IPPacket->SrcAddr, 0, &Interface->Unicast, 0, IPPacket->Data, DataSize)))
    {
        NBDereferenceNeighbor(NCE);
        return;
    }

    ((PICMP_HEADER)NewPacket.Data)->Type     = Type;
    ((PICMP_HEADER)NewPacket.Data)->Code     = Code;
    ((PICMP_HEADER)NewPacket.Data)->Checksum = 0;
    ((PICMP_HEADER)NewPacket.Data)->Checksum = (USHORT)IPv4Checksum(NewPacket.Data, DataSize, 0);

    IPSendDatagram(&NewPacket, NCE);
    NBDereferenceNeighbor(NCE);
}

/* EOF */
