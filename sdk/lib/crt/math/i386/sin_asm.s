/*
 * COPYRIGHT:         See COPYING in the top level directory
 * PROJECT:           ReactOS kernel
 * PURPOSE:           Run-Time Library
 * FILE:              lib/sdk/crt/math/i386/sin_asm.s
 * PROGRAMER:         Alex Ionescu (alex@relsoft.net)
 *
 * Copyright (C) 2002 Michael Ringgaard.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the project nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.

 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES// LOSS OF USE, DATA, OR PROFITS// OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#include <asm.inc>

PUBLIC _sin
PUBLIC __x87_sincos
EXTERN ___rem_pio2:PROC

/* FUNCTIONS ***************************************************************/
.code

_sin:
        xor     ecx, ecx

/* ECX is 0 for sin, 1 for cos. The hardware argument reduction loses
 * precision near multiples of pi/2 and fails completely for |x| >= 2^63. */
__x87_sincos:
        mov     eax, [esp+8]
        and     eax, HEX(7fffffff)
        cmp     eax, HEX(3fe921fb)      // |x| approximately <= pi/4
        ja      .reduce
        fld     qword ptr [esp+4]
        mov     eax, ecx
        jmp     .evaluate

.reduce:
        cmp     eax, HEX(7ff00000)
        jb      .finite
        fld     qword ptr [esp+4]
        fsub    st, st                  // Quiet NaNs and return indefinite for infinity
        ret

.finite:
        push    ebp
        mov     ebp, esp
        sub     esp, 16                 // double y[2]
        mov     eax, esp
        push    ecx
        push    eax
        push    dword ptr [ebp+12]
        push    dword ptr [ebp+8]
        call    ___rem_pio2
        add     eax, [ebp-20]          // cos(x) is sin(x) one quadrant ahead
        fld     qword ptr [ebp-16]
        fadd    qword ptr [ebp-8]
        mov     esp, ebp
        pop     ebp

.evaluate:
        test    eax, 1
        jnz     .cosine
        fsin
        jmp     .sign
.cosine:
        fcos
.sign:
        test    eax, 2
        jz      .done
        fchs
.done:
        ret

END
