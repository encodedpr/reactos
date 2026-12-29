/*
 * PROJECT:     ReactOS CRT library
 * LICENSE:     MIT (https://spdx.org/licenses/MIT)
 * PURPOSE:     Implementation of _invoke_matherr and __setusermatherr
 * COPYRIGHT:   Copyright 2021 Timo Kreuzer <timo.kreuzer@reactos.org>
 */

#include <math.h>
#include <internal/matherr.h>

/* MS headers have this in corecrt_startup.h */
typedef int (*_UserMathErrorFunctionPointer)(struct _exception *);

static _UserMathErrorFunctionPointer user_matherr = NULL;

void
__cdecl
__setusermatherr(_UserMathErrorFunctionPointer func)
{
    user_matherr = func;
}

double
__cdecl
_invoke_matherr(
    int type,
    const char *name,
    double arg1,
    double arg2,
    double retval)
{
    struct _exception excpt = { type, (char *)name, arg1, arg2, retval };

    /* Standalone math users (libcntpr and atan2) have no CRT errno. */
    if (user_matherr != NULL)
        user_matherr(&excpt);

    return excpt.retval;
}
