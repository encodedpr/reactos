/*
 * COPYRIGHT:   See COPYING in the top level directory
 * PROJECT:     ReactOS TCP/IP protocol driver
 * FILE:        tcpip/ainfo.c
 * PURPOSE:     Per-socket information.
 * PROGRAMMER:  Cameron Gutman
 */

#include "precomp.h"

TDI_STATUS SetAddressFileInfo(TDIObjectID *ID,
                              PADDRESS_FILE AddrFile,
                              PVOID Buffer,
                              UINT BufferSize)
{
    PCONNECTION_ENDPOINT Connection;
    UINT Value;
    TDI_STATUS Status;

    switch (ID->toi_id)
    {
      case AO_OPTION_TTL:
      case AO_OPTION_IP_DONTFRAGMENT:
         if (BufferSize < sizeof(UINT))
             return TDI_INVALID_PARAMETER;

         Value = *((PUINT)Buffer);
         if (ID->toi_id == AO_OPTION_TTL && (!Value || Value > 255))
             return TDI_INVALID_PARAMETER;

         LockObject(AddrFile);
         if (ID->toi_id == AO_OPTION_TTL)
             AddrFile->TTL = (UCHAR)Value;
         else
             AddrFile->DF = !!Value;

         Connection = NULL;
         if (AddrFile->Protocol == IPPROTO_TCP)
         {
             Connection = AddrFile->Listener ? AddrFile->Listener : AddrFile->Connection;
             if (Connection)
                 ReferenceObject(Connection);
         }
         UnlockObject(AddrFile);

         if (!Connection)
             return TDI_SUCCESS;

         Status = TCPSetIPv4Option(Connection, ID->toi_id, Value);
         DereferenceObject(Connection);
         return Status;

      case AO_OPTION_BROADCAST:
         if (BufferSize < sizeof(UINT))
             return TDI_INVALID_PARAMETER;

         LockObject(AddrFile);
         AddrFile->BCast = *((PUINT)Buffer);
         UnlockObject(AddrFile);

         return TDI_SUCCESS;

      case AO_OPTION_IP_HDRINCL:
         if (BufferSize < sizeof(UINT))
             return TDI_INVALID_PARAMETER;

         LockObject(AddrFile);
         AddrFile->HeaderIncl = *((PUINT)Buffer);
         UnlockObject(AddrFile);

         return TDI_SUCCESS;

      default:
         DbgPrint("Unimplemented option %x\n", ID->toi_id);

         return TDI_INVALID_REQUEST;
    }
}

TDI_STATUS GetAddressFileInfo(TDIObjectID *ID,
                              PADDRESS_FILE AddrFile,
                              PVOID Buffer,
                              PUINT BufferSize)
{
    UNIMPLEMENTED;

    return TDI_INVALID_REQUEST;
}
