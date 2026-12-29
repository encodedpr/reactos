/*
 * PROJECT:     ReactOS CRT library
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Windows error handling for Bessel functions
 * COPYRIGHT:   Copyright 2026 Samuel Serapion <samcharly@hotmail.com>
 */

#include "bessel.h"

/* At the pole or when the asymptotic scale vanishes, the first terms are
 * zeros or nonfinite. Three steps suffice to propagate their signs and NaNs. */
static double
bessel_special_order(int order, double x, double first, double second)
{
    unsigned int n = order < 0 ? 0u - (unsigned int)order : (unsigned int)order;
    unsigned int i;
    for (i = 1; i < n && i <= 3; ++i)
    {
        double next = (2.0 * i / x) * second - first;
        first = second;
        second = next;
    }
    return second;
}

double __cdecl _jn(int order, double x)
{
    if (order == 0 || _isnan(x))
        return _j0(x);
    if (order == 1 || order == -1)
        return _j1(order == 1 ? x : -x);
    if (x == 0.0)
        return 0.0;
    if (bessel_special(x))
    {
        if (order < 0)
            x = -x;
        return bessel_special_order(order, x, _j0(x), _j1(x));
    }
    return __ieee754_jn(order, x);
}

static double
bessel_yn(int order, double x, int ucrt)
{
    double first, second;

    if (x < 0.0)
        return bessel_domain("_yn", x);
    if (order == 0)
        return _y0(x);
    if (order == 1 || order == -1)
    {
        second = ucrt ? ucrt_y1(x) : _y1(x);
        return order < 0 && !_isnan(second) ? -second : second;
    }
    if (x == 0.0 || bessel_special(x))
    {
        first = _y0(x);
        second = ucrt ? ucrt_y1(x) : _y1(x);
        second = bessel_special_order(order, x, first, second);
        return order < 0 && (order & 1) && !_isnan(second) ? -second : second;
    }
    return __ieee754_yn(order, x);
}

double __cdecl _yn(int order, double x)
{
    return bessel_yn(order, x, 0);
}

double __cdecl ucrt_yn(int order, double x)
{
    return bessel_yn(order, x, 1);
}
