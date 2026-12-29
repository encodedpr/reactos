/*
 * PROJECT:     ReactOS Universal CRT
 * LICENSE:     MIT
 * PURPOSE:     Round to the nearest long with halfway cases away from zero
 * COPYRIGHT:   Copyright 2026 Samuel Serapion <samcharly@hotmail.com>
 */

#include <errno.h>
#include <limits.h>
#include <math.h>

extern "C" long __cdecl lround(double x)
{
    if (x > LONG_MIN - 0.5 && x < LONG_MAX + 0.5)
    {
        /* Adding 0.5 first can round the double just below 0.5 up to 1. */
        const long integral = static_cast<long>(x);
        const double fraction = x - integral;
        return integral + (fraction >= 0.5) - (fraction <= -0.5);
    }

    /* As in Piotr Caban's Wine implementation (from musl), bypass _matherr. */
    errno = EDOM;
    return 0;
}

extern "C" long __cdecl lroundf(float x)
{
#if defined(_M_IX86) || defined(_M_AMD64)
    /* At exactly 2^31 the x86 and x64 UCRT return LONG_MIN without setting errno. */
    if (x == 2147483648.0f)
        return LONG_MIN;
#endif
    return lround(x);
}
