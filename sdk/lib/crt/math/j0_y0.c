/*
 * PROJECT:     ReactOS CRT library
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Windows error handling for Bessel functions
 * COPYRIGHT:   Copyright 2026 Samuel Serapion <samcharly@hotmail.com>
 */

#include "bessel.h"

double __cdecl _j0(double x)
{
    if (bessel_special(x))
        return bessel_large(x < 0.0 ? -x : x, 0);
    return __ieee754_j0(x);
}

double __cdecl _y0(double x)
{
    if (x < 0.0)
        return bessel_domain("_y0", x);
    if (x < DBL_MIN)
    {
        /* Y0(x) tends to 2/pi * (log(x) + EulerGamma - log(2)).
         * Round the logarithm to binary64 before scaling on x87. */
        volatile double logarithm = x == 0.0 ? bessel_log_zero(x) : log(x);
        volatile double term = BESSEL_TWO_OVER_PI * logarithm;
        return term - 0.0738042951086872317523;
    }
    if (bessel_special(x))
        return bessel_large(x, 1);
    return __ieee754_y0(x);
}
