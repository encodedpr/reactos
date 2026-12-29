/*
 * PROJECT:     ReactOS Universal CRT
 * LICENSE:     MIT
 * PURPOSE:     Round to the nearest long with halfway cases away from zero
 * COPYRIGHT:   Copyright 2026 ReactOS contributors
 */

#include <math.h>
#include <corecrt_internal.h>

static long common_lround(double x, char* name)
{
    if (x > LONG_MIN - 0.5 && x < LONG_MAX + 0.5)
    {
        /* Adding 0.5 first can round the double just below 0.5 up to 1. */
        const long integral = static_cast<long>(x);
        const double fraction = x - integral;
        return integral + (fraction >= 0.5) - (fraction <= -0.5);
    }

    _exception error = { _DOMAIN, name, x, 0.0, 0.0 };
    if (!__acrt_invoke_user_matherr(&error))
        errno = EDOM;
    else if (error.retval >= LONG_MIN && error.retval <= LONG_MAX)
        return static_cast<long>(error.retval);

    return 0;
}

extern "C" long __cdecl lround(double x)
{
    char name[] = "lround";
    return common_lround(x, name);
}

extern "C" long __cdecl lroundf(float x)
{
    char name[] = "lroundf";
    return common_lround(x, name);
}
