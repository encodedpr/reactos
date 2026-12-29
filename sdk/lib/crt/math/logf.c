/**
 * This file has no copyright assigned and is placed in the Public Domain.
 * This file is part of the w64 mingw-runtime package.
 * No warranty is given; refer to the file DISCLAIMER.PD within this package.
 */
#include <math.h>

#if defined(_MSC_VER) && (defined(_M_ARM) || defined(_M_AMD64))
#pragma function(logf)
#endif /* _MSC_VER */

float logf(float x)
{
#ifdef _M_AMD64
    /* Classify without comparing a quiet NaN or evaluating the CRT's
     * floating point infinity macro, both of which can set extra flags. */
    union { float value; unsigned int bits; } u = { x };
    unsigned int magnitude = u.bits & 0x7fffffff;
    extern float __cdecl _logf_special(float, float, unsigned int);
    if (magnitude > 0x7f800000)
        return _logf_special(x, x + x, 3);
    if (magnitude == 0)
    {
        u.bits = 0xff800000;
        return _logf_special(x, u.value, 1);
    }
    if (u.bits >> 31)
    {
        u.bits = 0xffc00000;
        return _logf_special(x, u.value, 2);
    }
#endif
    return ((float)log((double)x));
}
