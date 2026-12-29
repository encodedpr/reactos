/*
 * PROJECT:     ReactOS API tests
 * LICENSE:     MIT (https://spdx.org/licenses/MIT)
 * PURPOSE:     Tests for fmod and fmodf
 * COPYRIGHT:   Copyright 2026 Samuel Serapion <samcharly@hotmail.com>
 */

#if !defined(_CRTBLD) && !defined(_M_IX86)
#define _CRTBLD
#endif
#include "math_helpers.h"
#include <errno.h>

static double (__cdecl *volatile p_fmod)(double, double) = fmod;
#ifndef _M_IX86
static float (__cdecl *volatile p_fmodf)(float, float) = fmodf;
#endif

static void test_remainders(void)
{
    static const struct
    {
        double x, y, expected;
    } cases[] =
    {
        { 5.0, 2.0, 1.0 },
        { -5.0, 2.0, -1.0 },
        { 1.5, -1.0, 0.5 },
        { -4.0, 2.0, -0.0 },
#if defined(_M_IX86) && defined(TEST_MSVCRT)
        { -0.0, -2.0, 0.0 },
        { -0.0, 2.0, 0.0 },
#else
        { -0.0, -2.0, -0.0 },
#endif
        { 0x1p120, 3.0, 1.0 }, /* Requires more than one FPREM iteration. */
        { 5.0, INFINITY, 5.0 },
        { -5.0, -INFINITY, -5.0 },
    };
    double result;
    unsigned int i;

    for (i = 0; i < _countof(cases); ++i)
    {
        errno = 99;
        result = p_fmod(cases[i].x, cases[i].y);
#if defined(_M_IX86) && defined(TEST_MSVCRT)
        if (!_finite(cases[i].y))
        {
            ok_int(errno, EDOM);
            ok(_isnan(result), "Expected i386 MSVCRT to reject an infinite divisor\n");
            continue;
        }
#endif
        ok_int(errno, 99);
        ok(dbl_to_u64(result) == dbl_to_u64(cases[i].expected),
           "fmod(%g, %g) returned %g, expected %g\n",
           cases[i].x, cases[i].y, result, cases[i].expected);
#ifndef _M_IX86
        errno = 99;
        result = p_fmodf((float)cases[i].x, (float)cases[i].y);
        ok_int(errno, 99);
        ok(dbl_to_u64(result) == dbl_to_u64(cases[i].expected),
           "fmodf(%g, %g) returned %g, expected %g\n",
           cases[i].x, cases[i].y, result, cases[i].expected);
#endif
    }
}

#if defined(_M_AMD64) && (defined(TEST_UCRTBASE) || defined(TEST_MSVCRT))
#ifdef TEST_UCRTBASE
#include <corecrt_startup.h>
#else
void __cdecl __setusermatherr(int (__cdecl *handler)(struct _exception *));
#endif

static int calls, handled;

static void test_nan_priority(void)
{
    double x = u64_to_dbl(0xfff8000000000001);
    double y = u64_to_dbl(0x7ff8000000000002);
    float xf = u32_to_flt(0xffc00001);
    float yf = u32_to_flt(0x7fc00002);

#ifdef TEST_UCRTBASE
    ok(dbl_to_u64(p_fmod(x, y)) == dbl_to_u64(y), "Expected the divisor NaN\n");
    ok(dbl_to_u64(p_fmod(INFINITY, y)) == dbl_to_u64(y), "Expected the divisor NaN\n");
#else
    ok(dbl_to_u64(p_fmod(x, y)) == dbl_to_u64(x), "Expected the dividend NaN\n");
    ok(dbl_to_u64(p_fmod(INFINITY, y)) == 0xfff8000000000000, "Expected indefinite\n");
#endif
    ok(flt_to_u32(p_fmodf(xf, yf)) == flt_to_u32(xf), "Expected the dividend NaN\n");
    ok(flt_to_u32(p_fmodf(INFINITY, yf)) == 0xffc00000, "Expected indefinite\n");
}

static int __cdecl test_matherr(struct _exception *error)
{
    ++calls;
    ok_int(error->type, _DOMAIN);
    ok(_isnan(error->retval), "Expected a NaN default remainder\n");
    error->retval = 42.25;
    return handled;
}

static void test_errors(void)
{
    double result;

    __setusermatherr(test_matherr);
    for (handled = 0; handled <= 1; ++handled)
    {
        calls = 0;
        errno = 99;
        result = p_fmod(1.0, 0.0);
        ok_int(errno, handled ? 99 : EDOM);
        ok_int(calls, 1);
        ok(result == 42.25, "fmod ignored the replacement value\n");

        calls = 0;
        errno = 99;
        result = p_fmodf(INFINITY, 1.0f);
        ok_int(errno, handled ? 99 : EDOM);
        ok_int(calls, 1);
        ok(result == 42.25, "fmodf ignored the replacement value\n");
    }

    calls = handled = 0;
    errno = 99;
    result = p_fmod(NAN, 2.0);
#ifdef TEST_UCRTBASE
    ok_int(errno, 99);
    ok_int(calls, 0);
    ok(_isnan(result), "Expected NaN for fmod(NaN, 2)\n");
#else
    ok_int(errno, EDOM);
    ok_int(calls, 1);
    ok(result == 42.25, "Expected MSVCRT to dispatch fmod(NaN, 2)\n");
#endif
    calls = 0;
    errno = 99;
    result = p_fmodf(2.0f, NAN);
#ifdef TEST_UCRTBASE
    ok_int(errno, 99);
    ok_int(calls, 0);
    ok(_isnan(result), "Expected NaN for fmodf(2, NaN)\n");
#else
    ok_int(errno, EDOM);
    ok_int(calls, 1);
    ok(result == 42.25, "Expected MSVCRT to dispatch fmodf(2, NaN)\n");
#endif
    __setusermatherr(NULL);
}
#endif

START_TEST(fmod)
{
    test_remainders();
#if defined(_M_AMD64) && (defined(TEST_UCRTBASE) || defined(TEST_MSVCRT))
    test_nan_priority();
    test_errors();
#endif
}
