;
; MIT License
; -----------
; 
; Copyright (c) 2002-2019 Advanced Micro Devices, Inc.
; 
; Permission is hereby granted, free of charge, to any person obtaining a copy
; of this Software and associated documentaon files (the "Software"), to deal
; in the Software without restriction, including without limitation the rights
; to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
; copies of the Software, and to permit persons to whom the Software is
; furnished to do so, subject to the following conditions:
; 
; The above copyright notice and this permission notice shall be included in
; all copies or substantial portions of the Software.
; 
; THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
; IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
; FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
; AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
; LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
; OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
; THE SOFTWARE.
;
; $Workfile: fmod.asm $
; $Revision: 4 $
;     $Date: 9/15/04 16:43 $
;
;
; This is an optimized version of fmod.
;
; If building the OS CRTL (_NTSUBSET_ defined), abort.

;		.ERRDEF _NTSUBSET_, "x87 code cannot be used in kernel mode"

DOMAIN		EQU	1			; _DOMAIN
EDOM		EQU	33			; EDOM
FPCODEFMOD	EQU	22			; _FpCodeFmod
INVALID		EQU	8			; AMD_F_INVALID

FPIND		EQU	0fff8000000000000h	; indefinite
FPINF		EQU	07ff0000000000000h	; positive infinity
X87SW_C2	EQU	00400h			; partial remainder

		EXTRN	_handle_error: PROC	; float _handle_error (char *fname, int opcode, unsigned long long value, int type, int flags, int error, double arg1, double arg2, int nargs)

		.const

@fmodz		DB	"fmod", 0

		.CODE

; double fmod [double, double] ----------------------------------

PUBLIC fmod
fmod		PROC	FRAME

		sub	rsp, 40 + 32

		.ALLOCSTACK 40 + 32
		.ENDPROLOG

		movsd	QWORD PTR 24 [rsp + 32], xmm1	; Y
		movsd	QWORD PTR 16 [rsp + 32], xmm0	; X

		; Classify the original bits before loading the x87 stack. FPREM
		; can select the wrong NaN payload when both arguments are NaNs.
		mov	rdx, FPINF
		movd	r8, xmm0
		mov	rax, r8
		btr	rax, 63			; |x|
		cmp	rax, rdx
		ja	@error			; NaN dividend
		je	@raise			; infinite dividend

		movd	r8, xmm1
		mov	rax, r8
		btr	rax, 63			; |y|
		test	rax, rax
		jz	@raise			; zero divisor
		cmp	rax, rdx
		ja	@error			; NaN divisor
		je	@exit			; finite x modulo infinity is x

		DB	0ddh, 44h, 24h, 38h	; fld	QWORD PTR 24 [rsp + 32]
		DB	0ddh, 44h, 24h, 30h	; fld	QWORD PTR 16 [rsp + 32]

@again:
		DB	0d9h, 0f8h		; fprem

		DB	09bh, 0dfh, 0e0h 	; fstsw	ax
		test	ax, X87SW_C2
		jnz	@again	; do it again in case of partial result

		DB	0ddh, 01ch, 024h	; fstp	QWORD PTR [rsp]
		movlpd	xmm0, QWORD PTR [rsp]		; result

		DB	0ddh, 0d8h		; fstp	st(0)

@exit:
		add	rsp, 40 + 32
		ret

		ALIGN	16

@raise:
		mov	eax, INVALID		; raise exception
		mov	r8, FPIND
		jmp	@fail

@error:
		xor	eax, eax		; no exception
		bts	r8, 51			; quiet the selected NaN

@fail:
		lea	rcx, @fmodz		; fname
		mov	edx, FPCODEFMOD		; opcode
;		mov	r8, INDEF		; value
		mov	r9d, DOMAIN		; type
		mov	DWORD PTR  0 [rsp + 32], eax ; flags
		mov	DWORD PTR  8 [rsp + 32], EDOM ; error
		mov	DWORD PTR 32 [rsp + 32], 2 ; nargs
		call	_handle_error		; (char *fname, int opcode, unsigned long long value, int type, int flags, int error, double arg1, double arg2, int nargs)

		jmp	@exit

fmod		ENDP

; ---------------------------------------------------------------

		END
