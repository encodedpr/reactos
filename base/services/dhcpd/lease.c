/*
 * PROJECT:     ReactOS DHCP Server
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Directly attached Ethernet DHCPv4 clients (RFC 2131, 2132, 6842)
 * COPYRIGHT:   See COPYING in the top level directory
 */

#include <winsock2.h>
#include <string.h>
#include "lease.h"

typedef unsigned char u_int8_t;
typedef unsigned short u_int16_t;
typedef unsigned int u_int32_t;
#include "../dhcpcsvc/include/dhcp.h"

C_ASSERT(FIELD_OFFSET(struct dhcp_packet, options) == DHCP_FIXED_NON_UDP);

typedef struct
{
    BYTE Type, KeyLen, Key[255];
    ULONG Server, Requested;
    CHAR Name[64];
} OPTIONS;

static BOOL
ValidLabel(const CHAR *Text, SIZE_T Size)
{
    SIZE_T i;

    if (!Size || Size > 63 || Text[0] == '-' || Text[Size - 1] == '-')
        return FALSE;
    for (i = 0; i < Size; i++)
    {
        CHAR c = Text[i];
        if (!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') &&
            !(c >= '0' && c <= '9') && c != '-')
            return FALSE;
    }
    return TRUE;
}

static BOOL
OnLink(const DHCP_SCOPE *Scope, ULONG Address)
{
    ULONG Network = Scope->Server & Scope->Mask;
    return (Address & Scope->Mask) == Network && Address != Network &&
           Address != (Network | ~Scope->Mask);
}

BOOL
DhcpValidScope(const DHCP_SCOPE *Scope)
{
    ULONG Hosts = ~ntohl(Scope->Mask), First = ntohl(Scope->First), Last = ntohl(Scope->Last);
    ULONG Server = ntohl(Scope->Server), Router = ntohl(Scope->Router);
    SIZE_T i, Start = 0;

    if (!Scope->Mask || (Hosts & (Hosts + 1)) || (Server | Hosts) == INADDR_BROADCAST ||
        First > Last || Scope->Seconds < 8 ||
        Scope->Seconds == MAXDWORD || !Scope->Dns || ntohl(Scope->Dns) >= 0xe0000000 ||
        Server < 0x01000000 || Server >= 0xe0000000 || (Server >> 24) == 127 ||
        !OnLink(Scope, Scope->Server) || !OnLink(Scope, Scope->Router) ||
        !OnLink(Scope, Scope->First) || !OnLink(Scope, Scope->Last) ||
        (First <= Server && Server <= Last) || (First <= Router && Router <= Last))
        return FALSE;

    if (!Scope->Domain[0])
        return TRUE;
    for (i = 0; i < sizeof(Scope->Domain); i++)
    {
        if (Scope->Domain[i] != '.' && Scope->Domain[i])
            continue;
        if (!ValidLabel(Scope->Domain + Start, i - Start))
            return FALSE;
        if (!Scope->Domain[i])
            return TRUE;
        Start = i + 1;
    }
    return FALSE;
}

static BOOL
ReadOptions(const BYTE *Data, INT Size, OPTIONS *Opt)
{
    while (Size > 0)
    {
        BYTE Code = *Data++, Length;

        Size--;
        if (Code == DHO_END)
            return Opt->Type != 0;
        if (Code == DHO_PAD)
            continue;
        if (Size < 1)
            return FALSE;
        Length = *Data++;
        if (--Size < Length)
            return FALSE;
        switch (Code)
        {
            case DHO_DHCP_MESSAGE_TYPE:
                if (Opt->Type || Length != 1 || !*Data)
                    return FALSE;
                Opt->Type = *Data;
                break;
            case DHO_DHCP_REQUESTED_ADDRESS:
            case DHO_DHCP_SERVER_IDENTIFIER:
            {
                ULONG *Address = Code == DHO_DHCP_SERVER_IDENTIFIER ?
                                 &Opt->Server : &Opt->Requested;
                if (*Address || Length != 4)
                    return FALSE;
                memcpy(Address, Data, 4);
                if (!*Address)
                    return FALSE;
                break;
            }
            case DHO_DHCP_CLIENT_IDENTIFIER:
                if (Opt->KeyLen || Length < 2)
                    return FALSE;
                Opt->KeyLen = Length;
                memcpy(Opt->Key, Data, Length);
                break;
            case DHO_HOST_NAME:
                if (Opt->Name[0])
                    return FALSE;
                if (ValidLabel((const CHAR *)Data, Length))
                    memcpy(Opt->Name, Data, Length);
                break;
            case DHO_DHCP_OPTION_OVERLOAD:
                /* shortcut: support only the main option area for directly attached clients. */
                return FALSE;
        }
        Size -= Length;
        Data += Length;
    }
    return FALSE;
}

static BYTE *
PutLong(BYTE *Out, BYTE Code, ULONG Value)
{
    *Out++ = Code;
    *Out++ = 4;
    memcpy(Out, &Value, 4);
    return Out + 4;
}

static VOID
ClearLease(DHCP_LEASE *Lease)
{
    Lease->Expires = 0;
    Lease->State = LEASE_FREE;
    Lease->KeyLen = 0;
    ZeroMemory(Lease->Key, sizeof(Lease->Key));
    ZeroMemory(Lease->Name, sizeof(Lease->Name));
}

ULONG
DhcpReplyAddress(const DHCP_SCOPE *Scope, ULONG Client, BOOL Broadcast)
{
    /* Winsock sends INADDR_BROADCAST on every interface, even after bind. */
    if (!Client || Broadcast)
        return Scope->Server | ~Scope->Mask;
    return Client;
}

INT
DhcpReply(const DHCP_SCOPE *Scope, DHCP_LEASE *Leases, ULONG Count, ULONGLONG Now,
          const BYTE *Request, INT Length, BYTE *Reply, INT Capacity, BOOL *Changed)
{
    static const BYTE ZeroMac[6] = {0};
    struct dhcp_packet Packet;
    OPTIONS Opt = {0};
    DHCP_LEASE *Owner = NULL, *Free = NULL, *Reserved = NULL, *Lease = NULL;
    ULONG i, Client, Wanted;
    BOOL HasId;
    BYTE Type = DHCPACK, *Out;

    *Changed = FALSE;
    if (Length < 240 || Capacity < DHCP_MIN_LEN || !DhcpValidScope(Scope) ||
        Now > ~(ULONGLONG)0 - MAXDWORD || memcmp(Request + 236, DHCP_OPTIONS_COOKIE, 4))
        return 0;
    memcpy(&Packet, Request, DHCP_FIXED_NON_UDP);
    Client = Packet.ciaddr.s_addr;
    if (Packet.op != BOOTREQUEST || Packet.htype != HTYPE_ETHER || Packet.hlen != 6 ||
        Packet.hops || Packet.giaddr.s_addr || (Packet.chaddr[0] & 1) ||
        !memcmp(Packet.chaddr, ZeroMac, 6) || !ReadOptions(Request + 240, Length - 240, &Opt))
        return 0;

    HasId = Opt.KeyLen != 0;
    if (!HasId)
    {
        Opt.KeyLen = 7;
        Opt.Key[0] = HTYPE_ETHER;
        memcpy(Opt.Key + 1, Packet.chaddr, 6);
    }

    /* Lease ownership follows the client identifier across transaction IDs. */
    for (i = 0; i < Count; i++)
    {
        DHCP_LEASE *Slot = &Leases[i];
        BOOL Fixed = memcmp(Slot->ReservedMac, ZeroMac, 6) != 0;

        if (Fixed && memcmp(Slot->ReservedMac, Packet.chaddr, 6))
            continue;
        if (Fixed)
            Reserved = Slot;
        if (Slot->State == LEASE_FREE || Slot->Expires <= Now)
        {
            if (!Free || Slot->Address == Opt.Requested)
                Free = Slot;
        }
        else if (Slot->KeyLen == Opt.KeyLen && !memcmp(Slot->Key, Opt.Key, Opt.KeyLen))
        {
            Owner = Slot;
        }
    }

    switch (Opt.Type)
    {
        case DHCPDISCOVER:
            if (Opt.Server || Client)
                return 0;
            Lease = Owner ? Owner : (Reserved ? Reserved : Free);
            if (!Lease || (Lease != Owner && Lease->State != LEASE_FREE && Lease->Expires > Now))
                return 0;
            Type = DHCPOFFER;
            if (!Owner)
            {
                ClearLease(Lease);
                Lease->State = LEASE_OFFERED;
                Lease->KeyLen = Opt.KeyLen;
                memcpy(Lease->Key, Opt.Key, Opt.KeyLen);
                memcpy(Lease->Name, Opt.Name, sizeof(Opt.Name));
                Lease->Expires = Now + 60;
                *Changed = TRUE;
            }
            break;

        case DHCPREQUEST:
            if ((Client && (Opt.Requested || Opt.Server)) || (!Client && !Opt.Requested))
                return 0;
            if (Opt.Server && Opt.Server != Scope->Server)
            {
                if (Owner && Owner->State == LEASE_OFFERED)
                {
                    ClearLease(Owner);
                    *Changed = TRUE;
                }
                return 0;
            }
            Wanted = Client ? Client : Opt.Requested;
            if (!Owner && !Opt.Server && !Client && OnLink(Scope, Wanted))
                return 0; /* RFC 2131 section 4.3.2, unknown INIT-REBOOT binding. */
            if (!Owner || Owner->Address != Wanted ||
                (!Opt.Server && Owner->State != LEASE_ACTIVE))
            {
                Type = DHCPNAK;
                break;
            }
            Lease = Owner;
            Lease->State = LEASE_ACTIVE;
            Lease->Expires = Now + Scope->Seconds;
            if (Opt.Name[0])
                memcpy(Lease->Name, Opt.Name, sizeof(Opt.Name));
            /* Only committed leases own names. Keep the first live registration. */
            for (i = 0; Lease->Name[0] && i < Count; i++)
            {
                if (&Leases[i] != Lease && Leases[i].State == LEASE_ACTIVE &&
                    Leases[i].Expires > Now && !_stricmp(Leases[i].Name, Lease->Name))
                    ZeroMemory(Lease->Name, sizeof(Lease->Name));
            }
            *Changed = TRUE;
            break;

        case DHCPRELEASE:
        case DHCPDECLINE:
            if (!Owner || Opt.Server != Scope->Server)
                return 0;
            if (Opt.Type == DHCPDECLINE)
            {
                if (Client || Opt.Requested != Owner->Address)
                    return 0;
                ClearLease(Owner);
                Owner->State = LEASE_DECLINED;
                Owner->Expires = Now + 600;
            }
            else
            {
                if (Opt.Requested || Owner->Address != Client || Owner->State != LEASE_ACTIVE)
                    return 0;
                ClearLease(Owner);
            }
            *Changed = TRUE;
            return 0;

        case DHCPINFORM:
            if (Opt.Server || Opt.Requested || !OnLink(Scope, Client))
                return 0;
            break;

        default:
            return 0;
    }

    ZeroMemory(Reply, DHCP_MIN_LEN);
    Reply[0] = BOOTREPLY;
    Reply[1] = Packet.htype;
    Reply[2] = Packet.hlen;
    memcpy(Reply + 4, Request + 4, 4); /* xid */
    Reply[10] = Type == DHCPNAK ? 0x80 : (Request[10] & 0x80);
    if (Type == DHCPACK)
        memcpy(Reply + 12, &Client, 4);
    if (Lease)
        memcpy(Reply + 16, &Lease->Address, 4);
    memcpy(Reply + 28, Packet.chaddr, 6);
    memcpy(Reply + 236, DHCP_OPTIONS_COOKIE, 4);
    Out = Reply + 240;
    *Out++ = DHO_DHCP_MESSAGE_TYPE;
    *Out++ = 1;
    *Out++ = Type;
    Out = PutLong(Out, DHO_DHCP_SERVER_IDENTIFIER, Scope->Server);
    if (HasId)
    {
        *Out++ = DHO_DHCP_CLIENT_IDENTIFIER;
        *Out++ = Opt.KeyLen;
        memcpy(Out, Opt.Key, Opt.KeyLen);
        Out += Opt.KeyLen;
    }
    if (Lease)
    {
        Out = PutLong(Out, DHO_DHCP_LEASE_TIME, htonl(Scope->Seconds));
        Out = PutLong(Out, DHO_DHCP_RENEWAL_TIME, htonl(Scope->Seconds / 2));
        Out = PutLong(Out, DHO_DHCP_REBINDING_TIME,
                      htonl((ULONG)((ULONGLONG)Scope->Seconds * 7 / 8)));
    }
    if (Type != DHCPNAK)
    {
        SIZE_T Size = strlen(Scope->Domain);
        Out = PutLong(Out, DHO_SUBNET_MASK, Scope->Mask);
        Out = PutLong(Out, DHO_ROUTERS, Scope->Router);
        Out = PutLong(Out, DHO_DOMAIN_NAME_SERVERS, Scope->Dns);
        if (Size && Size + 3 <= DHCP_MIN_LEN - (SIZE_T)(Out - Reply))
        {
            *Out++ = DHO_DOMAIN_NAME;
            *Out++ = (BYTE)Size;
            memcpy(Out, Scope->Domain, Size);
            Out += Size;
        }
    }
    *Out++ = DHO_END;
    return max(BOOTP_MIN_LEN, (INT)(Out - Reply));
}
