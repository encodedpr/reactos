/*
 * COPYRIGHT:   See COPYING in the top level directory
 * PROJECT:     ReactOS TCP/IP protocol driver
 * FILE:        include/router.h
 * PURPOSE:     IP routing definitions
 */

#pragma once

#include <neighbor.h>


/* Forward Information Base Entry */
typedef struct _FIB_ENTRY {
    LIST_ENTRY ListEntry;         /* Entry on list */
    IP_ADDRESS NetworkAddress;    /* Address of network */
    IP_ADDRESS Netmask;           /* Netmask of network */
    IP_ADDRESS Gateway;           /* Neighbor entries can expire before the route */
    PIP_INTERFACE Interface;
    UINT Metric;                  /* Cost of this route */
} FIB_ENTRY, *PFIB_ENTRY;

/* A NULL gateway installs the directly connected interface route. */
BOOLEAN RouterAddRoute(PIP_ADDRESS NetworkAddress, PIP_ADDRESS Netmask,
                       PIP_ADDRESS Gateway, PIP_INTERFACE Interface, UINT Metric);

PIP_INTERFACE RouterLookup(PIP_ADDRESS Destination, PIP_ADDRESS NextHop, PBOOLEAN Ambiguous);

NTSTATUS RouterRemoveRoute(PIP_ADDRESS Target, PIP_ADDRESS Netmask,
                           PIP_ADDRESS Gateway, PIP_INTERFACE Interface);

NTSTATUS RouterStartup(
    VOID);

NTSTATUS RouterShutdown(
    VOID);

VOID RouterRemoveRoutesForInterface(PIP_INTERFACE Interface);

UINT CopyFIBs(PIP_INTERFACE IF, PFIB_ENTRY Target, UINT Capacity);

UINT ProcessAutoMetric(PIP_INTERFACE Interface);

/* EOF */
