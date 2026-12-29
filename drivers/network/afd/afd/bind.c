/*
 * COPYRIGHT:        See COPYING in the top level directory
 * PROJECT:          ReactOS kernel
 * FILE:             drivers/net/afd/afd/bind.c
 * PURPOSE:          Ancillary functions driver
 * PROGRAMMER:       Art Yerkes (ayerkes@speakeasy.net)
 * UPDATE HISTORY:
 * 20040708 Created
 */

#include "afd.h"
#include <tdikrnl.h>

/* Called without the socket mutex. An in-progress indication may need it. */
VOID
DetachDatagramHandler(PAFD_FCB FCB)
{
    PDEVICE_OBJECT Device = IoGetRelatedDeviceObject(FCB->AddressFile.Object);
    PIRP Irp = FCB->DatagramDetachIrp;

    TdiBuildSetEventHandler(Irp, Device, FCB->AddressFile.Object, NULL, NULL,
                            TDI_EVENT_RECEIVE_DATAGRAM, NULL, NULL);
    IoSetNextIrpStackLocation(Irp);
    NT_VERIFY(IoForwardIrpSynchronously(Device, Irp));
    ASSERT(NT_SUCCESS(Irp->IoStatus.Status));
    IoFreeIrp(Irp);
}

NTSTATUS WarmSocketForBind( PAFD_FCB FCB, ULONG ShareType ) {
    NTSTATUS Status;

    AFD_DbgPrint(MID_TRACE,("Called (AF %u)\n",
                            FCB->LocalAddress->Address[0].AddressType));

    if( !FCB->TdiDeviceName.Length || !FCB->TdiDeviceName.Buffer ) {
        AFD_DbgPrint(MIN_TRACE,("Null Device\n"));
        return STATUS_NO_SUCH_DEVICE;
    }
    if( !FCB->LocalAddress ) {
        AFD_DbgPrint(MIN_TRACE,("No local address\n"));
        return STATUS_INVALID_PARAMETER;
    }

    if (FCB->DatagramDetachIrp)
        return STATUS_DEVICE_BUSY;

    Status = TdiOpenAddressFile(&FCB->TdiDeviceName,
                                FCB->LocalAddress,
                                ShareType,
                                &FCB->AddressFile.Handle,
                                &FCB->AddressFile.Object );
    if (!NT_SUCCESS(Status))
        return Status;

    if (FCB->Flags & AFD_ENDPOINT_CONNECTIONLESS)
    {
        if (FCB->Flags & AFD_ENDPOINT_RAW)
        {
            if (!FCB->Recv.Window)
                FCB->Recv.Window = ExAllocatePoolWithTag(PagedPool, FCB->Recv.Size,
                                                         TAG_AFD_DATA_BUFFER);
            Status = FCB->Recv.Window ? RefillDatagramBuffer(FCB) : STATUS_NO_MEMORY;
        }
        else
        {
            PDEVICE_OBJECT Device = IoGetRelatedDeviceObject(FCB->AddressFile.Object);

            /* Closing must be able to unregister even if the system is out of memory. */
            FCB->DatagramDetachIrp = IoAllocateIrp(Device->StackSize + 1, FALSE);
            if (FCB->DatagramDetachIrp)
            {
                Status = TdiSetEventHandler(FCB->AddressFile.Object, AFD_TDI_EVENT_RECEIVE_PKTINFO,
                                            AfdReceiveDatagram, FCB);
                if (Status == STATUS_INVALID_PARAMETER || Status == STATUS_NOT_SUPPORTED ||
                    Status == STATUS_INVALID_DEVICE_REQUEST || Status == STATUS_NOT_IMPLEMENTED)
                {
                    /* Older transports support only the standard source address. */
                    Status = TdiSetEventHandler(FCB->AddressFile.Object, TDI_EVENT_RECEIVE_DATAGRAM,
                                                AfdReceiveDatagram, FCB);
                }
                if (!NT_SUCCESS(Status))
                {
                    IoFreeIrp(FCB->DatagramDetachIrp);
                    FCB->DatagramDetachIrp = NULL;
                }
            }
            else
                Status = STATUS_NO_MEMORY;
        }

        if (!NT_SUCCESS(Status))
        {
            /* No receive was posted. Release the address so bind can be retried. */
            ObDereferenceObject(FCB->AddressFile.Object);
            ZwClose(FCB->AddressFile.Handle);
            FCB->AddressFile.Object = NULL;
            FCB->AddressFile.Handle = INVALID_HANDLE_VALUE;
            if (FCB->Recv.Window)
            {
                ExFreePoolWithTag(FCB->Recv.Window, TAG_AFD_DATA_BUFFER);
                FCB->Recv.Window = NULL;
            }
        }
    }

    AFD_DbgPrint(MID_TRACE,("Returning %x\n", Status));

    return Status;
}

NTSTATUS NTAPI
AfdBindSocket(PDEVICE_OBJECT DeviceObject, PIRP Irp,
              PIO_STACK_LOCATION IrpSp) {
    NTSTATUS Status = STATUS_SUCCESS;
    PFILE_OBJECT FileObject = IrpSp->FileObject;
    PAFD_FCB FCB = FileObject->FsContext;
    PAFD_BIND_DATA BindReq;
    HANDLE UserHandle = NULL;

    UNREFERENCED_PARAMETER(DeviceObject);

    AFD_DbgPrint(MID_TRACE,("Called\n"));

    if( !SocketAcquireStateLock( FCB ) ) return LostSocket( Irp );
    if( !(BindReq = LockRequest( Irp, IrpSp, FALSE, NULL )) )
        return UnlockAndMaybeComplete( FCB, STATUS_NO_MEMORY,
                                       Irp, 0 );
    
    if (FCB->SharedData.State != SOCKET_STATE_CREATED)
        return UnlockAndMaybeComplete(FCB, STATUS_INVALID_PARAMETER, Irp, 0);

    if (FCB->LocalAddress)
    {
        ExFreePoolWithTag(FCB->LocalAddress, TAG_AFD_TRANSPORT_ADDRESS);
    }

    FCB->LocalAddress = TaCopyTransportAddress( &BindReq->Address );

    if (!FCB->LocalAddress)
        return UnlockAndMaybeComplete(FCB, STATUS_NO_MEMORY, Irp, 0);

    if (FCB->Flags & AFD_ENDPOINT_RAW)
        Status = TdiBuildConnectionInfo(&FCB->AddressFrom, FCB->LocalAddress);
    if (NT_SUCCESS(Status))
        Status = WarmSocketForBind(FCB, BindReq->ShareType);
    if (!NT_SUCCESS(Status) && FCB->AddressFrom)
    {
        ExFreePoolWithTag(FCB->AddressFrom, TAG_AFD_TDI_CONNECTION_INFORMATION);
        FCB->AddressFrom = NULL;
    }
    AFD_DbgPrint(MID_TRACE,("FCB->Flags %x\n", FCB->Flags));

    if (NT_SUCCESS(Status))
    {
        Status = ObOpenObjectByPointer(FCB->AddressFile.Object,
                                       0,
                                       NULL,
                                       MAXIMUM_ALLOWED,
                                       *IoFileObjectType,
                                       Irp->RequestorMode,
                                       &UserHandle);
        if (NT_SUCCESS(Status))
            FCB->SharedData.State = SOCKET_STATE_BOUND;
        else if (FCB->DatagramDetachIrp)
        {
            SocketStateUnlock(FCB);
            DetachDatagramHandler(FCB);
            SocketAcquireStateLock(FCB);
            FCB->DatagramDetachIrp = NULL;
            ObDereferenceObject(FCB->AddressFile.Object);
            ZwClose(FCB->AddressFile.Handle);
            FCB->AddressFile.Object = NULL;
            FCB->AddressFile.Handle = INVALID_HANDLE_VALUE;
        }
    }

    /* MSAFD relies on us returning the address file handle in the IOSB */
    return UnlockAndMaybeComplete( FCB, Status, Irp,
                                   (ULONG_PTR)UserHandle);
}
