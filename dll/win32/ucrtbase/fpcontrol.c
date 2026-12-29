/*
 * PROJECT:     ReactOS Universal C Runtime
 * LICENSE:     LGPL-2.1-or-later
 * PURPOSE:     Floating-point control and status for the UCRT
 * COPYRIGHT:   Copyright 2000 Jon Griffiths (Wine msvcrt/math.c)
 *              Copyright 2026 Samuel Serapion
 *
 * The separate x87/SSE interfaces, fenv_t encoding and rounding functions
 * follow Wine's implementation in dll/win32/msvcrt/math.c.
 */

#include <float.h>
#include <fenv.h>

#ifdef _M_IX86
#include <windef.h>
#include <winbase.h>
#elif defined(_M_AMD64)
#include <xmmintrin.h>
#endif

#if defined(_M_IX86) || defined(_M_AMD64)

/* x87 and MXCSR use the same six bits for status and exception masks.
 * In MXCSR the masks start at bit seven. */
static const unsigned int exception_bits[] =
{
    _EM_INVALID, _EM_DENORMAL, _EM_ZERODIVIDE, _EM_OVERFLOW, _EM_UNDERFLOW, _EM_INEXACT
};

static unsigned int decode_exceptions(unsigned int native)
{
    unsigned int i, flags = 0;

    for (i = 0; i < (sizeof(exception_bits) / sizeof(exception_bits[0])); ++i)
        if (native & (1u << i))
            flags |= exception_bits[i];
    return flags;
}

static unsigned int encode_exceptions(unsigned int flags)
{
    unsigned int i, native = 0;

    for (i = 0; i < (sizeof(exception_bits) / sizeof(exception_bits[0])); ++i)
        if (flags & exception_bits[i])
            native |= 1u << i;
    return native;
}

#ifdef _M_IX86
static unsigned int get_mxcsr(void)
{
    unsigned int value;
#ifdef _MSC_VER
    __asm { stmxcsr value }
#else
    __asm__ __volatile__("stmxcsr %0" : "=m" (value));
#endif
    return value;
}

static void set_mxcsr(unsigned int value)
{
#ifdef _MSC_VER
    __asm { ldmxcsr value }
#else
    __asm__ __volatile__("ldmxcsr %0" : : "m" (value));
#endif
}

static unsigned short encode_x87(unsigned int flags, unsigned short native)
{
    unsigned short control = (unsigned short)((native & ~0x1f3f) | encode_exceptions(flags) |
                                              ((flags & _MCW_RC) << 2));
    if (flags & _IC_AFFINE)
        control |= 0x1000;
    switch (flags & _MCW_PC)
    {
        case _PC_64: control |= 0x300; break;
        case _PC_53: control |= 0x200; break;
    }
    return control;
}

static unsigned int control_x87(unsigned int value, unsigned int mask)
{
    unsigned short native, updated;
    unsigned int flags;

#ifdef _MSC_VER
    __asm { fnstcw native }
#else
    __asm__ __volatile__("fnstcw %0" : "=m" (native));
#endif
    flags = decode_exceptions(native) | ((native >> 2) & _MCW_RC);
    if (native & 0x1000)
        flags |= _IC_AFFINE;
    switch (native & 0x300)
    {
        case 0: flags |= _PC_24; break;
        case 0x200: flags |= _PC_53; break;
    }

    mask &= _MCW_EM | _MCW_RC | _MCW_IC | _MCW_PC;
    if (!((flags ^ value) & mask))
        return flags;

    flags = (flags & ~mask) | (value & mask);
    if ((flags & _MCW_PC) == _MCW_PC)
        flags = (flags & ~_MCW_PC) | _PC_24;
    updated = encode_x87(flags, native);
#ifdef _MSC_VER
    __asm { fldcw updated }
#else
    __asm__ __volatile__("fldcw %0" : : "m" (updated));
#endif
    return flags;
}
#else
#define get_mxcsr _mm_getcsr
#define set_mxcsr _mm_setcsr
#endif

static unsigned int encode_sse(unsigned int flags)
{
    unsigned int native = (encode_exceptions(flags) << 7) | ((flags & _MCW_RC) << 5);

    switch (flags & _MCW_DN)
    {
        case _DN_FLUSH_OPERANDS_SAVE_RESULTS: native |= 0x0040; break;
        case _DN_SAVE_OPERANDS_FLUSH_RESULTS: native |= 0x8000; break;
        case _DN_FLUSH: native |= 0x8040; break;
    }
    return native;
}

static unsigned int control_sse(unsigned int value, unsigned int mask)
{
    unsigned int native = get_mxcsr();
    unsigned int flags = decode_exceptions(native >> 7) | ((native >> 5) & _MCW_RC);

    switch (native & 0x8040)
    {
        case 0x0040: flags |= _DN_FLUSH_OPERANDS_SAVE_RESULTS; break;
        case 0x8000: flags |= _DN_SAVE_OPERANDS_FLUSH_RESULTS; break;
        case 0x8040: flags |= _DN_FLUSH; break;
    }

    mask &= _MCW_EM | _MCW_RC | _MCW_DN;
    if (!((flags ^ value) & mask))
        return flags;

    /* Clear pending exceptions only when changing the controls. */
    flags = (flags & ~mask) | (value & mask);
    set_mxcsr(encode_sse(flags));
    return flags;
}

#ifdef _M_IX86
int __cdecl __control87_2(unsigned int value, unsigned int mask,
                         unsigned int *x87, unsigned int *sse)
{
    if (x87)
        *x87 = control_x87(value, mask);
    if (sse)
        *sse = IsProcessorFeaturePresent(PF_XMMI64_INSTRUCTIONS_AVAILABLE)
                   ? control_sse(value, mask) : 0;
    return 1;
}

unsigned int __cdecl _control87(unsigned int value, unsigned int mask)
{
    unsigned int x87 = control_x87(value, mask);
    unsigned int sse;

    if (!IsProcessorFeaturePresent(PF_XMMI64_INSTRUCTIONS_AVAILABLE))
        return x87;
    sse = control_sse(value, mask);
    if ((x87 ^ sse) & (_MCW_EM | _MCW_RC))
        x87 |= _EM_AMBIGUOUS;
    return x87 | sse;
}

unsigned int __cdecl _controlfp(unsigned int value, unsigned int mask)
{
    return _control87(value, mask & ~_EM_DENORMAL);
}

void __cdecl _statusfp2(unsigned int *x87, unsigned int *sse)
{
    if (x87)
    {
        unsigned short status;
#ifdef _MSC_VER
        __asm { fnstsw status }
#else
        __asm__ __volatile__("fnstsw %0" : "=m" (status));
#endif
        *x87 = decode_exceptions(status);
    }
    if (sse)
        *sse = IsProcessorFeaturePresent(PF_XMMI64_INSTRUCTIONS_AVAILABLE)
                   ? decode_exceptions(get_mxcsr()) : 0;
}

unsigned int __cdecl _statusfp(void)
{
    unsigned int x87, sse;

    _statusfp2(&x87, &sse);
    return x87 | sse;
}

unsigned int __cdecl _clearfp(void)
{
    unsigned int x87, sse;

    _statusfp2(&x87, &sse);
#ifdef _MSC_VER
    __asm { fnclex }
#else
    __asm__ __volatile__("fnclex");
#endif
    if (sse)
        set_mxcsr(get_mxcsr() & ~0x3f);
    return x87 | sse;
}
#else
unsigned int __cdecl _control87(unsigned int value, unsigned int mask)
{
    /* A query must preserve pending exceptions in MXCSR. */
    return control_sse(value, mask);
}
#endif

/* Each upper byte stores a unit's exception flags and rounding mode.
 * The low word contains their union and the unit-specific controls. */
static unsigned int unit_byte(unsigned int flags)
{
    return (flags & FE_ALL_EXCEPT) | ((flags & _EM_DENORMAL) >> 14) |
           ((flags & _MCW_RC) >> 2);
}

static unsigned long encode_env(unsigned int x87, unsigned int sse)
{
    unsigned int x = unit_byte(x87), y = unit_byte(sse);

    return (x << 16) | (y << 24) | ((x | y) & 0x3f) | ((x87 | sse) & _MCW_RC) |
           ((x87 & (_MCW_IC | _MCW_PC)) >> 4) | ((sse & _MCW_DN) >> 14);
}

static unsigned int decode_unit(unsigned int byte)
{
    return (byte & FE_ALL_EXCEPT) | ((byte & 0x20) << 14) | ((byte & 0xc0) << 2);
}

static int decode_env(unsigned long word, unsigned int *x87, unsigned int *sse)
{
#ifdef _M_IX86
    *x87 = decode_unit(word >> 16) | ((word << 4) & (_MCW_IC | _MCW_PC));
#else
    *x87 = 0;
#endif
    *sse = decode_unit(word >> 24) | ((word << 14) & _MCW_DN);
    return encode_env(*x87, *sse) == word;
}

int __cdecl fegetenv(fenv_t *env)
{
    unsigned int x87 = 0, sse;

#ifdef _M_IX86
    __control87_2(0, 0, &x87, &sse);
#else
    sse = _control87(0, 0);
#endif
    env->_Fe_ctl = encode_env(x87, sse);
#ifdef _M_IX86
    _statusfp2(&x87, &sse);
#else
    sse = _statusfp();
#endif
    env->_Fe_stat = encode_env(x87, sse);
    return 0;
}

#ifdef _M_IX86
static void restore_x87(unsigned int control, unsigned int status)
{
    /* Preserve the x87 tag word, register stack and instruction pointers.
     * FNSTENV masks exceptions until FLDENV restores both words. */
    struct
    {
        unsigned short control, reserved, status;
        unsigned short rest[11];
    } state;

#ifdef _MSC_VER
    __asm { fnstenv state }
#else
    __asm__ __volatile__("fnstenv %0" : "=m" (state));
#endif
    state.control = encode_x87(control, state.control);
    state.status = (unsigned short)((state.status & ~0x3f) | encode_exceptions(status));
    if (!(status & _SW_INVALID))
        state.status &= ~0x40; /* stack fault */
#ifdef _MSC_VER
    __asm { fldenv state }
#else
    __asm__ __volatile__("fldenv %0" : : "m" (state));
#endif
}
#endif

int __cdecl fesetenv(const fenv_t *env)
{
    unsigned int xc, xs, yc, ys;

    if (!env->_Fe_ctl && !env->_Fe_stat)
    {
        _fpreset();
        return 0;
    }
    if (!decode_env(env->_Fe_ctl, &xc, &yc) || !decode_env(env->_Fe_stat, &xs, &ys))
        return 1;

#ifdef _M_IX86
    restore_x87(xc, xs);
    if (!IsProcessorFeaturePresent(PF_XMMI64_INSTRUCTIONS_AVAILABLE))
        return 0;
#endif
    set_mxcsr(encode_sse(yc) | encode_exceptions(ys));
    return 0;
}

int __cdecl fetestexcept(int flags)
{
    return _statusfp() & flags;
}

int __cdecl fegetexceptflag(fexcept_t *status, int flags)
{
    unsigned int x87 = 0, sse;

#ifdef _M_IX86
    _statusfp2(&x87, &sse);
#else
    sse = _statusfp();
#endif
    *status = encode_env(x87 & flags, sse & flags);
    return 0;
}

int __cdecl fesetexceptflag(const fexcept_t *status, int flags)
{
    fenv_t env;
    unsigned long mask;

    flags &= FE_ALL_EXCEPT;
    if (!flags)
        return 0;
#ifdef _M_IX86
    mask = encode_env(flags, flags);
#else
    mask = encode_env(0, flags);
#endif
    fegetenv(&env);
    env._Fe_stat = (env._Fe_stat & ~mask) | (*status & mask);
    return fesetenv(&env);
}

int __cdecl feclearexcept(int flags)
{
    const fexcept_t clear = 0;
    return fesetexceptflag(&clear, flags);
}

int __cdecl feholdexcept(fenv_t *env)
{
    fegetenv(env);
    _clearfp();
    _control87(_MCW_EM, _MCW_EM);
    return 0;
}
#endif /* _M_IX86 || _M_AMD64 */

int __cdecl fegetround(void)
{
    return _control87(0, 0) & _MCW_RC;
}

int __cdecl fesetround(int mode)
{
    if (mode & ~_MCW_RC)
        return 1;
    _control87(mode, _MCW_RC);
    return 0;
}

int __cdecl __fpe_flt_rounds(void)
{
    switch (fegetround())
    {
        case _RC_CHOP: return 0;
        case _RC_NEAR: return 1;
        case _RC_UP: return 2;
        default: return 3;
    }
}
