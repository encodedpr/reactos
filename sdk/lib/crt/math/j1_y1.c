/*
 * PROJECT:     ReactOS CRT library
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Windows error handling for Bessel functions
 * COPYRIGHT:   Copyright 2026 Samuel Serapion <samcharly@hotmail.com>
 */

#include "bessel.h"

double __cdecl _j1(double x)
{
    if (bessel_special(x))
    {
        double result = bessel_large(x < 0.0 ? -x : x, 0);
        return x < 0.0 && !_isnan(result) ? -result : result;
    }
    return __ieee754_j1(x);
}

double __cdecl _y1(double x)
{
    if (x < 0.0)
        return bessel_domain("_y1", x);
    if (x == 0.0)
    {
        /* Legacy Y1 evaluates J1(x)*log(x) - 1/x even at the pole. */
        double logarithm = bessel_log_zero(x);
        return BESSEL_TWO_OVER_PI * (x * logarithm - 1.0 / x);
    }
    if (bessel_special(x))
        return bessel_large(x, 1);
    return __ieee754_y1(x);
}

double __cdecl ucrt_y1(double x)
{
    if (x == 0.0)
        return bessel_log_zero(x);
    return _y1(x);
}
