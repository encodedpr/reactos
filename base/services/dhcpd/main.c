/*
 * PROJECT:     ReactOS DHCP Server
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Serve one directly connected LAN and persist leases before ACK
 * COPYRIGHT:   See COPYING in the top level directory
 */

#include "../lan/service.h"
#include <ws2tcpip.h>
#include <netiodef.h>
#include <iphlpapi.h>
#include <versionhelpers.h>

const WCHAR ServiceName[] = L"DhcpServer";
static LAN_TABLE Table;

/* Binary MAC values keyed by address. FF:FF:FF:FF:FF:FF excludes a slot. */
static DWORD
ReadReservations(HKEY Config, ULONG First)
{
    HKEY Key;
    DWORD Error, Index, i;
    static const BYTE Zero[6], Exclude[6] = {255, 255, 255, 255, 255, 255};

    for (i = 0; i < Table.Count; i++)
        ZeroMemory(Table.Entries[i].ReservedMac, 6);
    Error = RegOpenKeyExA(Config, "Reservations", 0, KEY_QUERY_VALUE, &Key);
    if (Error == ERROR_FILE_NOT_FOUND)
        return ERROR_SUCCESS;
    if (Error)
        return Error;

    for (Index = 0; ; Index++)
    {
        CHAR Name[16];
        BYTE Mac[6];
        DWORD Type, Size = sizeof(Mac), Length = sizeof(Name), Slot;
        Error = RegEnumValueA(Key, Index, Name, &Length, NULL, &Type, Mac, &Size);
        if (Error != ERROR_SUCCESS)
            break;
        Error = ERROR_INVALID_DATA;
        if (!LanParseIPv4(Name, &Slot))
            break;
        Slot = ntohl(Slot) - First;
        if (Type != REG_BINARY || Size != sizeof(Mac) || Slot >= Table.Count ||
            !memcmp(Zero, Mac, 6) || memcmp(Table.Entries[Slot].ReservedMac, Zero, 6))
            break;
        if (memcmp(Mac, Exclude, 6))
        {
            if (Mac[0] & 1)
                break;
            for (i = 0; i < Table.Count; i++)
                if (!memcmp(Table.Entries[i].ReservedMac, Mac, 6))
                    break;
            if (i < Table.Count)
                break;
        }
        memcpy(Table.Entries[Slot].ReservedMac, Mac, 6);
    }
    RegCloseKey(Key);
    return Error == ERROR_NO_MORE_ITEMS ? ERROR_SUCCESS : Error;
}

static DWORD
LoadScope(HKEY Config, DHCP_SCOPE *Scope)
{
    DWORD First, Count, i, Error;
    static LAN_TABLE Saved;

    Scope->Server = Lan.Address;
    Scope->Mask = Lan.Mask;
    strcpy(Scope->Domain, Lan.Domain);
    if (!LanIPv4(Config, "PoolStart", &Scope->First) ||
        !LanIPv4(Config, "PoolEnd", &Scope->Last) ||
        !LanIPv4(Config, "Router", &Scope->Router) ||
        !LanIPv4(Config, "Dns", &Scope->Dns) ||
        !LanNumber(Config, "LeaseSeconds", &Scope->Seconds) || !DhcpValidScope(Scope))
        return ERROR_INVALID_DATA;
    First = ntohl(Scope->First);
    Count = ntohl(Scope->Last) - First + 1;
    if (!Count || Count > LAN_MAX_LEASES)
        return ERROR_INVALID_DATA;

    Table.Version = 1;
    Table.Server = Lan.Address;
    Table.Mask = Lan.Mask;
    Table.Count = Count;
    for (i = 0; i < Count; i++)
        Table.Entries[i].Address = htonl(First + i);
    Error = ReadReservations(Config, First);
    if (Error)
        return Error;
    Error = LanRead(&Saved);
    if (Error == ERROR_FILE_NOT_FOUND)
        return ERROR_SUCCESS;
    if (Error)
        return Error;
    if (Saved.Count != Count || Saved.Entries[0].Address != Scope->First)
        return ERROR_INVALID_DATA;
    for (i = 0; i < Count; i++)
    {
        DHCP_LEASE *Entry = &Saved.Entries[i];
        if (Entry->Expires <= LanTime() || Entry->State == LEASE_OFFERED)
            continue;
        if (memcmp(Entry->ReservedMac, Table.Entries[i].ReservedMac, 6))
            return ERROR_INVALID_DATA;
        Table.Entries[i] = *Entry;
    }
    return ERROR_SUCCESS;
}

/* Windows sends a limited UDP broadcast on every adapter, even after bind.
 * Route via the subnet broadcast but keep the limited destination on the
 * wire so clients without an address can receive the offer. */
typedef struct
{
    IPV4_HEADER Ip;
    USHORT SourcePort, DestPort, Length, Checksum;
    BYTE Reply[548];
} DHCP_PACKET_BUFFER;

C_ASSERT(FIELD_OFFSET(DHCP_PACKET_BUFFER, Reply) == 28);

static BOOL
SendReply(SOCKET Socket, SOCKET BroadcastSocket, const DHCP_SCOPE *Scope, SOCKADDR_IN *Peer,
          DHCP_PACKET_BUFFER *Packet, INT Length)
{
    ULONG Address = DhcpReplyAddress(Scope, Peer->sin_addr.s_addr, Packet->Reply[10] & 0x80);
    if (Address == (Scope->Server | ~Scope->Mask))
    {
        if (BroadcastSocket != INVALID_SOCKET)
        {
            DWORD Index;
            INT Total = FIELD_OFFSET(DHCP_PACKET_BUFFER, Reply) + Length;

            Peer->sin_addr.s_addr = Address;
            if (GetBestInterface(Address, &Index) || Index != Lan.Index)
                return FALSE;
            Packet->Ip.VersionAndHeaderLength = IPV4_DEFAULT_VERHLEN;
            Packet->Ip.TotalLength = htons(Total);
            Packet->Ip.TimeToLive = 1;
            Packet->Ip.Protocol = IPPROTO_UDP;
            Packet->Ip.SourceAddress.s_addr = Lan.Address;
            Packet->Ip.DestinationAddress.s_addr = INADDR_BROADCAST;
            Packet->SourcePort = htons(67);
            Packet->DestPort = htons(68);
            Packet->Length = htons(Total - sizeof(Packet->Ip));
            return sendto(BroadcastSocket, (CHAR *)Packet, Total, 0,
                          (SOCKADDR *)Peer, sizeof(*Peer)) == Total;
        }
        /* ReactOS scopes limited broadcasts to the bound UDP interface. */
        Peer->sin_addr.s_addr = INADDR_BROADCAST;
    }
    return sendto(Socket, (CHAR *)Packet->Reply, Length, 0,
                  (SOCKADDR *)Peer, sizeof(*Peer)) == Length;
}

DWORD
LanRun(HANDLE Stop, HKEY Config)
{
    DHCP_SCOPE Scope;
    SOCKADDR_IN Local = {0};
    SOCKET Socket, BroadcastSocket = INVALID_SOCKET;
    DHCP_PACKET_BUFFER Packet = {0};
    BOOL Enabled = TRUE;
    DWORD Error = LoadScope(Config, &Scope);

    if (Error)
        return Error;
    Socket = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (Socket == INVALID_SOCKET)
        return WSAGetLastError();
    Local.sin_family = AF_INET;
    Local.sin_addr.s_addr = Lan.Address;
    Local.sin_port = htons(67);
    if (setsockopt(Socket, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (CHAR *)&Enabled, sizeof(Enabled)) ||
        setsockopt(Socket, SOL_SOCKET, SO_BROADCAST, (CHAR *)&Enabled, sizeof(Enabled)) ||
        bind(Socket, (SOCKADDR *)&Local, sizeof(Local)))
    {
        Error = WSAGetLastError();
        closesocket(Socket);
        return Error;
    }

    if (!IsReactOS())
    {
        BroadcastSocket = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
        if (BroadcastSocket == INVALID_SOCKET ||
            setsockopt(BroadcastSocket, SOL_SOCKET, SO_BROADCAST, (CHAR *)&Enabled, sizeof(Enabled)) ||
            setsockopt(BroadcastSocket, IPPROTO_IP, IP_HDRINCL, (CHAR *)&Enabled, sizeof(Enabled)) ||
            bind(BroadcastSocket, (SOCKADDR *)&Local, sizeof(Local)))
        {
            Error = WSAGetLastError();
            goto Done;
        }
    }
    LanReady();
    while (WaitForSingleObject(Stop, 0) == WAIT_TIMEOUT)
    {
        BYTE Request[1500];
        BOOL Changed = FALSE;
        SOCKADDR_IN Peer;
        INT Size = sizeof(Peer), Length;
        struct timeval Timeout = {0, 250000};
        fd_set Read;

        FD_ZERO(&Read);
        FD_SET(Socket, &Read);
        Length = select(0, &Read, NULL, NULL, &Timeout);
        if (Length == SOCKET_ERROR)
        {
            Error = WSAGetLastError();
            break;
        }
        if (!Length)
            continue;
        Length = recvfrom(Socket, (CHAR *)Request, sizeof(Request), 0, (SOCKADDR *)&Peer, &Size);
        if (Length < 240 || Peer.sin_port != htons(68) || !LanBound())
            continue;
        if (Peer.sin_addr.s_addr && ((Peer.sin_addr.s_addr ^ Lan.Address) & Lan.Mask))
            continue;
        if (memcmp(Request + 12, &Peer.sin_addr, 4))
            continue;
        Length = DhcpReply(&Scope, Table.Entries, Table.Count, LanTime(),
                           Request, Length, Packet.Reply, sizeof(Packet.Reply), &Changed);
        if (Changed)
        {
            Error = LanSave(&Table);
            if (Error)
                break;
        }
        if (Length <= 0)
            continue;

        if (!SendReply(Socket, BroadcastSocket, &Scope, &Peer, &Packet, Length))
            OutputDebugStringW(L"dhcpd: failed to send DHCP response\n");
    }
Done:
    if (BroadcastSocket != INVALID_SOCKET)
        closesocket(BroadcastSocket);
    closesocket(Socket);
    return Error;
}
