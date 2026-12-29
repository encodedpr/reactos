/*
 * PROJECT:     ReactOS CRT library
 * LICENSE:     MIT (https://spdx.org/licenses/MIT)
 * PURPOSE:     Shared special cases for the Bessel functions
 * COPYRIGHT:   Copyright 2026 Samuel Serapion <samcharly@hotmail.com>
 */

#pragma once

#include <math.h>
#include <float.h>
#include <internal/matherr.h>
#include "ieee754/ieee754.h"

#define BESSEL_TWO_OVER_PI 0x1.45f306dc9c883p-1
#define BESSEL_PI 3.14159265358979323846

static __inline int
bessel_special(double x)
{
#ifdef _M_AMD64
    /* The Windows x64 asymptotic factor sqrt(2/(pi*x)) can overflow
     * in its denominator. Keep the scaled IEEE implementation on x87. */
    if (fabs(x) > DBL_MAX / BESSEL_PI)
        return 1;
#endif
    return !_finite(x);
}

static __inline double
bessel_domain(const char *name, double x)
{
    volatile double zero = 0.0;
    return _invoke_matherr(_DOMAIN, name, x, 0.0, zero / zero);
}

static __inline double
bessel_log_zero(double x)
{
    /* The singularity is reported by the logarithm in the Y series. */
    return _invoke_matherr(_SING, "log", x, 0.0, -1.0 / fabs(x));
}

static __inline double
bessel_large(double x, int second_kind)
{
    double c, s;

    if (!_finite(x))
    {
        double invalid = x - x;
        c = _invoke_matherr(_DOMAIN, "cos", x, 0.0, invalid);
        s = _invoke_matherr(_DOMAIN, "sin", x, 0.0, invalid);
        if (_isnan(x))
            return invalid;
        return 0.0 * (second_kind ? s : c);
    }

    /* At this magnitude both x - pi/4 and x - 3*pi/4 round to x. */
    return sqrt(2.0 / (BESSEL_PI * x)) * (second_kind ? sin(x) : cos(x));
}

double __cdecl ucrt_y1(double x);
double __cdecl ucrt_yn(int order, double x);
