/*
 * PROJECT:     ReactOS network drivers
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     IPv4 receive metadata shared by TCPIP and AFD
 */

#pragma once

/* Opt in on registration. Both variants use TDI_EVENT_RECEIVE_DATAGRAM to detach. */
#define AFD_TDI_EVENT_RECEIVE_PKTINFO 0x41464404

typedef struct _AFD_IP_PKTINFO
{
    ULONG Address;        /* Packet destination in network byte order */
    ULONG InterfaceIndex;
} AFD_IP_PKTINFO;

/* TDI_RECEIVE_CONTROL_INFO extends the indication, not the source sockaddr. */
typedef struct _AFD_TDI_DATAGRAM
{
    TA_IP_ADDRESS Source;
    AFD_IP_PKTINFO Info;
} AFD_TDI_DATAGRAM;
