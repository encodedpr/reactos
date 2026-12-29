/*
 * PROJECT:     ReactOS CRT library
 * LICENSE:     MIT (https://spdx.org/licenses/MIT)
 * PURPOSE:     i386 CRT DLL math error handling
 * COPYRIGHT:   Copyright 2026 Samuel Serapion <samcharly@hotmail.com>
 */

#include <float.h>
#include <math.h>
#include <stdint.h>
#include <string.h>
#include <internal/matherr.h>

/* Keep DLL callback and errno policy out of the shared x87 arithmetic. */
static double
nan_error(const char *name, double x, double y, double result)
{
#ifdef _UCRT
    return result;
#else
    return _invoke_matherr(_DOMAIN, name, x, y, result);
#endif
}

int __cdecl __acrt_invoke_user_matherr(struct _exception *exception);

typedef union { double value; uint64_t bits; } rounded_result;

/* Classify the rounded result without reloading a subnormal into the x87.
 * A handler may replace it before the caller ever sees a denormal operand. */
static double
range_error(const char *name, double x, double y, const rounded_result *result)
{
    uint64_t bits = result->bits;
    if ((bits << 1) >= 0xffe0000000000000ULL)
        return _invoke_matherr(_OVERFLOW, name, x, y, result->value);
    if ((bits << 1) < 0x0020000000000000ULL)
    {
        struct _exception error = { _UNDERFLOW, (char *)name, x, y, 0 };
#ifdef _UCRT
        if (!strcmp(name, "pow"))
            return _invoke_matherr(_UNDERFLOW, name, x, y, result->value);
#endif
        /* Even an exact subnormal from ldexp signals range loss on Windows. */
        volatile double small = DBL_MIN;
        volatile double underflow = small * small;
        (void)underflow;
        memcpy(&error.retval, &bits, sizeof(bits));
        __acrt_invoke_user_matherr(&error);
        return error.retval;
    }
    return result->value;
}

double __cdecl crt_asin(double x)
{
    if (_isnan(x))
        return nan_error("asin", x, 0, x + x);
    if (fabs(x) > 1.0)
        return _invoke_matherr(_DOMAIN, "asin", x, 0, sqrt(-1.0));
    return asin(x);
}

double __cdecl crt_atan(double x)
{
    if (_isnan(x))
        return nan_error("atan", x, 0, x + x);
    return atan(x);
}

double __cdecl crt_atan2(double y, double x)
{
    if (_isnan(y) || _isnan(x))
        return nan_error("atan2", y, x, y + x);
#ifndef _UCRT
    if (!_finite(y) && !_finite(x))
        return _invoke_matherr(_DOMAIN, "atan2", y, x, y / x);
#endif
    return atan2(y, x);
}

/* The x87 floor/ceil primitives clear pending exceptions. Round the
 * significand directly so a DLL call preserves the caller's status.
 * As in musl's trunc (../trunc.c), evaluate a large addition to raise
 * inexact for nonintegral inputs, but only for the legacy CRT. */
static double
round_integral(double x, int upward)
{
    union { double value; uint64_t bits; } u = { x };
    unsigned int exponent = (unsigned int)(u.bits >> 52) & 0x7ff;
    int negative = (int)(u.bits >> 63);

    if (exponent >= 1023 + 52 || (u.bits << 1) == 0)
        return x;

    if (exponent < 1023)
    {
        if (negative)
            u.value = upward ? -0.0 : -1.0;
        else
            u.value = upward ? 1.0 : 0.0;
    }
    else
    {
        uint64_t mask = (1ULL << (1023 + 52 - exponent)) - 1;
        if (!(u.bits & mask))
            return x;
        if (upward != negative)
            u.bits += mask;
        u.bits &= ~mask;
    }
#ifndef _UCRT
    {
        volatile double inexact = x + 0x1p120;
        (void)inexact;
    }
#endif
    return u.value;
}

double __cdecl crt_ceil(double x)
{
    if (_isnan(x))
        return nan_error("ceil", x, 0, x + x);
    return round_integral(x, 1);
}

double __cdecl crt_floor(double x)
{
    if (_isnan(x))
        return nan_error("floor", x, 0, x + x);
    return round_integral(x, 0);
}

double __cdecl crt_sqrt(double x)
{
    if (_isnan(x))
    {
#ifdef _UCRT
        /* The x86 UCRT still calls the handler, with no errno change. */
        return _invoke_matherr(0, "sqrt", x, 0, x + x);
#else
        return _invoke_matherr(_DOMAIN, "sqrt", x, 0, x + x);
#endif
    }
    if (x < 0)
        return _invoke_matherr(_DOMAIN, "sqrt", x, 0, sqrt(x));
    return sqrt(x);
}

double __cdecl crt_hypot(double x, double y)
{
    volatile double result;

    if (!_finite(x) || !_finite(y))
    {
#ifdef _UCRT
        if (!_finite(x) && !_isnan(x))
            return fabs(x);
        if (!_finite(y) && !_isnan(y))
            return fabs(y);
#endif
        if (_isnan(x) || _isnan(y))
            return nan_error("_hypot", x, y, x + y);
        return fabs(x) + fabs(y);
    }
    result = _hypot(x, y);
    if (!_finite(result))
        return _invoke_matherr(_OVERFLOW, "_hypot", x, y, result);
    return result;
}

double __cdecl crt_exp(double x)
{
    rounded_result result;
    if (_isnan(x))
    {
        union { double value; unsigned int words[2]; } u = { x + x };
#ifndef _UCRT
        /* The legacy x87 exp converts the low payload word as if it
         * were part of the extended significand (11 extra bits). */
        u.words[0] = (u.words[0] & 0xffe00000u) | (u.words[0] >> 11);
#endif
        return nan_error("exp", x, 0, u.value);
    }
    if (!_finite(x))
        return x < 0 ? 0.0 : x;
    result.value = exp(x);
    return range_error("exp", x, 0, &result);
}

double __cdecl crt_cosh(double x)
{
    rounded_result result;
    if (_isnan(x))
        return nan_error("cosh", x, 0, x + x);
    if (!_finite(x))
        return fabs(x);
    result.value = cosh(x);
    return range_error("cosh", x, 0, &result);
}

double __cdecl crt_sinh(double x)
{
    volatile double result;

    if (_isnan(x))
        return nan_error("sinh", x, 0, x + x);
    if (!_finite(x) || fabs(x) < 0x1p-28)
        return x;
    result = sinh(x);
    if (!_finite(result))
        return _invoke_matherr(_OVERFLOW, "sinh", x, 0, result);
    return result;
}

double __cdecl crt_tanh(double x)
{
    if (_isnan(x))
        return nan_error("tanh", x, 0, x + x);
    if (fabs(x) < 0x1p-28)
        return x;
    return tanh(x);
}

static double
log_error(const char *name, double x, double result)
{
    if (x == 0.0)
        return _invoke_matherr(_SING, name, x, 0, result);
    if (x < 0.0)
        return _invoke_matherr(_DOMAIN, name, x, 0, result);
    return result;
}

/* Legacy pow and UCRT log set precision even on some exact results. */
static void raise_inexact(void)
{
    volatile double one = 1.0;
    volatile double sum = 0x1p120 + one;
    (void)sum;
}

double __cdecl crt_log(double x)
{
#ifdef _UCRT
    raise_inexact();
#endif
    if (_isnan(x))
        return nan_error("log", x, 0, x + x);
    return log_error("log", x, log(x));
}

double __cdecl crt_log10(double x)
{
    if (_isnan(x))
        return nan_error("log10", x, 0, x + x);
    return log_error("log10", x, log10(x));
}

double __cdecl crt_logb(double x)
{
    if (_isnan(x))
        return nan_error("_logb", x, 0, x + x);
    if (!_finite(x))
        return x;
    if (x == 0)
        return _invoke_matherr(_SING, "_logb", x, 0, _logb(x));
    return _logb(x);
}

double __cdecl crt_ldexp(double x, int exponent)
{
    rounded_result result;
    if (_isnan(x))
        return nan_error("ldexp", x, exponent, x + x);
    if (!_finite(x) || x == 0)
        return x;
    result.value = ldexp(x, exponent);
    return range_error("ldexp", x, exponent, &result);
}

double __cdecl crt_pow(double x, double y)
{
    rounded_result rounded;
    int odd = 0;
    double result;

    if (_isnan(x) || _isnan(y))
    {
#ifdef _UCRT
        if (x == 1.0 || y == 0.0)
            return 1.0;
#else
        {
            volatile double zero = 0.0;
            volatile double invalid = zero / zero;
            (void)invalid;
        }
#endif
        return nan_error("pow", x, y, x + y);
    }
    if (!_finite(y))
    {
#ifndef _UCRT
        if (fabs(x) == 1.0 && y < 0.0)
            return _invoke_matherr(_DOMAIN, "pow", x, y, y - y);
#endif
        return pow(x, y);
    }
    if (x == 1.0 || y == 0.0)
        return 1.0;

    /* Determine parity without raising precision for fractional exponents. */
    if (x <= 0.0 || !_finite(x))
    {
        union { double value; uint64_t bits; } u = { y };
        int exponent = (int)((u.bits >> 52) & 0x7ff) - 1023;
        int fractional = exponent < 0 ||
            (exponent < 52 && (u.bits & ((1ULL << (52 - exponent)) - 1)));
        odd = !fractional && exponent <= 52 &&
            ((u.bits | (1ULL << 52)) & (1ULL << (52 - exponent)));
        if (!_finite(x))
        {
            result = y < 0.0 ? 0.0 : fabs(x);
            return odd ? _copysign(result, x) : result;
        }
#ifndef _UCRT
        if (fractional || odd)
            raise_inexact();
#endif
        if (x == 0.0)
        {
            result = odd ? x : 0.0;
            if (y < 0.0)
                return _invoke_matherr(_SING, "pow", x, y, 1.0 / result);
            return result;
        }
        if (fractional)
            return _invoke_matherr(_DOMAIN, "pow", x, y, sqrt(x));
    }
#ifdef _UCRT
    /* Only powers of two have an exact binary logarithm. */
    {
        union { double value; uint64_t bits; } u = { x };
        if (u.bits & 0xfffffffffffffULL)
            raise_inexact();
    }
#else
    if (fabs(x) != 1.0)
        raise_inexact();
#endif
    /* Repeated squaring can consume a denormal operand long after the
     * binary64 result has underflowed. Round a tiny value just once. */
    if ((fabs(x) <= 0.5 && y >= 1076.0) || (fabs(x) >= 2.0 && y <= -1076.0))
    {
        volatile double small = DBL_MIN;
        rounded.value = (odd ? _copysign(small, x) : small) * small;
    }
    else
        rounded.value = pow(x, y);
    return range_error("pow", x, y, &rounded);
}

#ifdef _UCRT
float __cdecl crt_powf(float x, float y)
{
    return (float)crt_pow(x, y);
}
#endif

static double
trig_error(const char *name, double x)
{
    if (_isnan(x))
        return nan_error(name, x, 0, x + x);
    return _invoke_matherr(_DOMAIN, name, x, 0, x - x);
}

double __cdecl crt_cos(double x)
{
    if (!_finite(x))
        return trig_error("cos", x);
    return cos(x);
}

double __cdecl crt_sin(double x)
{
    if (!_finite(x))
        return trig_error("sin", x);
    return sin(x);
}

double __cdecl crt_tan(double x)
{
    if (!_finite(x))
        return trig_error("tan", x);
    return tan(x);
}

double __cdecl crt_fmod(double x, double y)
{
    if (_isnan(x) || _isnan(y))
        return nan_error("fmod", x, y, x + y);
    if (!_finite(x) || y == 0)
        return _invoke_matherr(_DOMAIN, "fmod", x, y, sqrt(-1.0));
    if (!_finite(y))
    {
#ifdef _UCRT
        return x;
#else
        return _invoke_matherr(_DOMAIN, "fmod", x, y, y - y);
#endif
    }
#ifndef _UCRT
    /* Legacy x86 normalizes a zero dividend, but preserves the sign of
     * an exact remainder from a nonzero negative dividend. */
    if (x == 0.0)
        return 0.0;
#endif
    return fmod(x, y);
}
