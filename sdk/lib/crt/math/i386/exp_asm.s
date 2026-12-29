
#include <asm.inc>

PUBLIC _exp

/* FUNCTIONS ***************************************************************/
.code

_exp:
    push ebp
    mov ebp, esp

    fld qword ptr [ebp + 8]
    fxam
    fstsw ax
    fwait
    sahf
    jnp .not_inf
    jnc .not_inf
    test ah, 2
    jz .done
    fstp st
    fldz
    jmp .done
.not_inf:
    /* Preserve the fractional bits of x*log2(e) during range reduction
       even when the caller uses the default 53-bit precision. */
    sub esp, 4
    fnstcw [ebp-2]
    mov ax, word ptr [ebp-2]
    or ax, HEX(0300)
    mov word ptr [ebp-4], ax
    fldcw [ebp-4]
    fldl2e
    fmul st, st(1)
    fst st(1)
    frndint
    fxch st(1)
    fsub st, st(1)
    f2xm1
    fld1
    faddp st(1), st
    fscale
    fstp st(1)
    fldcw [ebp-2]
    mov esp, ebp
.done:
    pop ebp
    ret

END
