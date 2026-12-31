/*
 * COPYRIGHT:        See COPYING in the top level directory
 * PROJECT:          ReactOS kernel
 * PURPOSE:          Native DirectDraw implementation
 * FILE:             win32ss/reactx/ntddraw/d3dkmt.c
 * PROGRAMER:        Sebastian Gasiorek (sebastian.gasiorek@reactos.com)
 */

#include <win32k.h>

DWORD
APIENTRY
NtGdiDdDDICreateDCFromMemory(D3DKMT_CREATEDCFROMMEMORY *UserDesc)
{
    D3DKMT_CREATEDCFROMMEMORY Captured, *desc = &Captured;
    HBITMAP hBitmap;
    HANDLE hSecure;
    ULONG Size;
    NTSTATUS Status;
    PSURFACE psurf;
    HDC hDC;

    const struct d3dddi_format_info
    {
        D3DDDIFORMAT format;
        unsigned int bit_count;
        DWORD compression;
        unsigned int palette_size;
        DWORD mask_r, mask_g, mask_b;
    } *format = NULL;
    unsigned int i;

    static const struct d3dddi_format_info format_info[] =
    {
        { D3DDDIFMT_R8G8B8,   24, BI_RGB,       0,   0x00000000, 0x00000000, 0x00000000 },
        { D3DDDIFMT_A8R8G8B8, 32, BI_RGB,       0,   0x00000000, 0x00000000, 0x00000000 },
        { D3DDDIFMT_X8R8G8B8, 32, BI_RGB,       0,   0x00000000, 0x00000000, 0x00000000 },
        { D3DDDIFMT_R5G6B5,   16, BI_BITFIELDS, 0,   0x0000f800, 0x000007e0, 0x0000001f },
        { D3DDDIFMT_X1R5G5B5, 16, BI_BITFIELDS, 0,   0x00007c00, 0x000003e0, 0x0000001f },
        { D3DDDIFMT_A1R5G5B5, 16, BI_BITFIELDS, 0,   0x00007c00, 0x000003e0, 0x0000001f },
        { D3DDDIFMT_A4R4G4B4, 16, BI_BITFIELDS, 0,   0x00000f00, 0x000000f0, 0x0000000f },
        { D3DDDIFMT_X4R4G4B4, 16, BI_BITFIELDS, 0,   0x00000f00, 0x000000f0, 0x0000000f },
        { D3DDDIFMT_P8,       8,  BI_RGB,       256, 0x00000000, 0x00000000, 0x00000000 },
    };

    _SEH2_TRY
    {
        ProbeForWrite(UserDesc, sizeof(*UserDesc), 1);
        Captured = *UserDesc;
    }
    _SEH2_EXCEPT(EXCEPTION_EXECUTE_HANDLER)
    {
        _SEH2_YIELD(return STATUS_INVALID_PARAMETER);
    }
    _SEH2_END;

    if (!desc->pMemory || !desc->Width)
        return STATUS_INVALID_PARAMETER;

    for (i = 0; i < sizeof(format_info) / sizeof(*format_info); ++i)
    {
        if (format_info[i].format == desc->Format)
        {
            format = &format_info[i];
            break;
        }
    }

    if (!format)
        return STATUS_INVALID_PARAMETER;

    if (desc->Width > (UINT_MAX & ~3) / (format->bit_count / 8) ||
        !desc->Pitch || desc->Pitch < ((desc->Width * (format->bit_count / 8) + 3) & ~3u) ||
        !desc->Height || desc->Height > UINT_MAX / desc->Pitch)
    {
        return STATUS_INVALID_PARAMETER;
    }

    if (!desc->hDeviceDc || !(hDC = NtGdiCreateCompatibleDC(desc->hDeviceDc)))
    {
        return STATUS_INVALID_PARAMETER;
    }

    Size = desc->Pitch * desc->Height;
    hSecure = EngSecureMem(desc->pMemory, Size);
    if (!hSecure)
    {
        NtGdiDeleteObjectApp(hDC);
        return STATUS_INVALID_PARAMETER;
    }

    /* Allocate a surface */
    psurf = SURFACE_AllocSurface(STYPE_BITMAP,
                                 desc->Width,
                                 desc->Height,
                                 BitmapFormat(format->bit_count, format->compression),
                                 BMF_TOPDOWN | BMF_NOZEROINIT,
                                 desc->Pitch,
                                 Size,
                                 desc->pMemory);
    if (!psurf)
    {
        EngUnsecureMem(hSecure);
        NtGdiDeleteObjectApp(hDC);
        return STATUS_NO_MEMORY;
    }

    /* The caller owns the DIB bits, including when the screen depth differs. */
    psurf->hSecure = hSecure;
    psurf->flags |= API_BITMAP;
    hBitmap = (HBITMAP)psurf->SurfObj.hsurf;

    /* Allocate a palette for this surface */
    if (format->palette_size || format->compression == BI_BITFIELDS)
    {
        PPALETTE palette = PALETTE_AllocPalette(format->palette_size ? PAL_INDEXED : PAL_BITFIELDS,
                                                format->palette_size, NULL,
                                                format->mask_r, format->mask_g, format->mask_b);
        if (!palette)
        {
            SURFACE_UnlockSurface(psurf);
            NtGdiDeleteObjectApp(hBitmap);
            NtGdiDeleteObjectApp(hDC);
            return STATUS_NO_MEMORY;
        }
        SURFACE_vSetPalette(psurf, palette);
        PALETTE_ShareUnlockPalette(palette);
    }

    SURFACE_UnlockSurface(psurf);

    Status = STATUS_INVALID_PARAMETER;
    if (NtGdiSelectBitmap(hDC, hBitmap))
    {
        _SEH2_TRY
        {
            UserDesc->hDc = hDC;
            UserDesc->hBitmap = hBitmap;
            Status = STATUS_SUCCESS;
        }
        _SEH2_EXCEPT(EXCEPTION_EXECUTE_HANDLER)
        {
            Status = _SEH2_GetExceptionCode();
        }
        _SEH2_END;
    }

    if (!NT_SUCCESS(Status))
    {
        NtGdiDeleteObjectApp(hDC);
        NtGdiDeleteObjectApp(hBitmap);
    }
    return Status;
}

DWORD
APIENTRY
NtGdiDdDDIDestroyDCFromMemory(const D3DKMT_DESTROYDCFROMMEMORY *UserDesc)
{
    D3DKMT_DESTROYDCFROMMEMORY Captured;
    const D3DKMT_DESTROYDCFROMMEMORY *desc = &Captured;

    _SEH2_TRY
    {
        ProbeForRead(UserDesc, sizeof(*UserDesc), 1);
        Captured = *UserDesc;
    }
    _SEH2_EXCEPT(EXCEPTION_EXECUTE_HANDLER)
    {
        _SEH2_YIELD(return STATUS_INVALID_PARAMETER);
    }
    _SEH2_END;

    if (GDI_HANDLE_GET_TYPE(desc->hDc) != GDI_OBJECT_TYPE_DC ||
        GDI_HANDLE_GET_TYPE(desc->hBitmap) != GDI_OBJECT_TYPE_BITMAP)
        return STATUS_INVALID_PARAMETER;

    if (!NtGdiDeleteObjectApp(desc->hDc) || !NtGdiDeleteObjectApp(desc->hBitmap))
        return STATUS_INVALID_PARAMETER;

    return STATUS_SUCCESS;
}
