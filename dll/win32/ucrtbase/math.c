/*
 * PROJECT:     ReactOS Universal C Runtime
 * LICENSE:     MIT
 * PURPOSE:     Real inverse hyperbolic and elementary functions
 * COPYRIGHT:   Copyright 2026 Samuel Serapion
 */

#include <errno.h>
#include <float.h>
#include <math.h>
#include <limits.h>

static double domain_error(void)
{
    volatile double zero = 0.0;
    errno = EDOM;
    return zero / zero;
}

static double pole_error(double sign)
{
    volatile double zero = 0.0;
    errno = ERANGE;
    return sign / zero;
}

static double overflow_error(void)
{
    volatile double large = DBL_MAX;
    errno = ERANGE;
    return large * large;
}

double __cdecl log1p(double x)
{
    double sum;

    if (_isnan(x) || x == 0.0)
        return x;
    if (x < -1.0)
        return domain_error();
    if (x == -1.0)
        return pole_error(-1.0);
    if (!_finite(x))
        return x;

    /* Compensate for the rounding of 1+x when x is small. */
    sum = 1.0 + x;
    if (sum == 1.0)
        return x;
    return log(sum) + (x - (sum - 1.0)) / sum;
}

double __cdecl expm1(double x)
{
    double term, sum;
    unsigned int i;

    if (_isnan(x) || x == 0.0)
        return x;
    if (x < -38.0)
        return -1.0;
    if (!_finite(x))
        return x;
    if (x > 709.78271289338397)
        return overflow_error();
    if (fabs(x) > 0.5)
        return exp(x) - 1.0;

    /* Avoid subtracting nearly equal numbers around zero. */
    term = sum = x;
    for (i = 2; i <= 16; ++i)
    {
        term *= x / i;
        sum += term;
        if (fabs(term) <= DBL_EPSILON * fabs(sum))
            break;
    }
    return sum;
}

double __cdecl acosh(double x)
{
    if (_isnan(x))
        return x;
    if (x < 1.0)
        return domain_error();
    if (x > 0x10000000)
        return log(x) + 0.69314718055994530942;
    return log1p((x - 1.0) + sqrt((x - 1.0) * (x + 1.0)));
}

double __cdecl asinh(double x)
{
    double a = fabs(x);
    if (!_finite(x) || a < 1.0e-8)
        return x;
    if (a > 0x10000000)
        return _copysign(log(a) + 0.69314718055994530942, x);
    return _copysign(log1p(a + a * a / (1.0 + sqrt(1.0 + a * a))), x);
}

double __cdecl atanh(double x)
{
    double a = fabs(x);
    if (_isnan(x) || a < 1.0e-8)
        return x;
    if (a > 1.0)
        return domain_error();
    if (a == 1.0)
        return pole_error(x);
    return _copysign(0.5 * log1p(2.0 * a / (1.0 - a)), x);
}

float __cdecl acoshf(float x) { return (float)acosh(x); }
float __cdecl asinhf(float x) { return (float)asinh(x); }
float __cdecl atanhf(float x) { return (float)atanh(x); }
float __cdecl log1pf(float x) { return (float)log1p(x); }

float __cdecl expm1f(float x)
{
    if (_finite(x) && x > 88.72283905206835)
        return (float)overflow_error();
    return (float)expm1(x);
}

#ifdef _M_IX86
static double exp2_out_of_range(double x)
{
    if (x < -0x1p64)
    {
        volatile double one = 1.0;
        volatile double inexact = x + one;
        (void)inexact;
    }
    return 0.0;
}
#endif

/* exp2 has range reporting of its own, without a matherr callback. */
double __cdecl ucrt_exp2(double x)
{
    if (_isnan(x))
        return x;
    if (!_finite(x))
        return x < 0.0 ? 0.0 : x;
    if (x >= 1024.0)
        return overflow_error();
    if (x <= -1075.0)
    {
#ifdef _M_IX86
        volatile double small = DBL_MIN;
        /* Exponents outside the x86 integer scaling range bypass ldexp. */
        if (x <= INT_MIN)
            return exp2_out_of_range(x);
        errno = ERANGE;
        return small * small;
#else
        return 0.0;
#endif
    }
    if (x == (int)x)
        return ldexp(1.0, (int)x);
    return exp2(x);
}

float __cdecl ucrt_exp2f(float x)
{
    if (_isnan(x))
        return x;
    if (!_finite(x))
        return x < 0.0f ? 0.0f : x;
    if (x >= 128.0f)
        return (float)overflow_error();
    if (x <= -150.0f)
    {
#ifdef _M_IX86
        volatile float small = FLT_MIN;
        /* Exponents outside the x86 integer scaling range bypass ldexp. */
        if (x <= INT_MIN)
            return (float)exp2_out_of_range(x);
        errno = ERANGE;
        return small * small;
#else
        return 0.0f;
#endif
    }
    return (float)ucrt_exp2(x);
}

double __cdecl ucrt_logb(double x)
{
    int exponent;
    if (!_finite(x))
        return fabs(x);
    if (x == 0.0)
        return pole_error(-1.0);
    frexp(x, &exponent);
    return (double)(exponent - 1);
}

float __cdecl ucrt_logbf(float x)
{
    return (float)ucrt_logb(x);
}

#ifdef _M_AMD64
/* The UCRT's double-precision remainder preserves a NaN payload without
 * quieting it. A non-integral quotient above one sets precision. */
double __cdecl ucrt_fmod(double x, double y)
{
    /* A compiler-generated fprem would discard a handler replacement. */
    double (__cdecl *volatile remainder_fn)(double, double) = fmod;
    double result;
    if (_isnan(y))
        return y;
    if (_isnan(x))
        return x;
    result = remainder_fn(x, y);
    if (result != 0.0 && _finite(x) && y != 0.0 && fabs(x) > fabs(y))
    {
        volatile double one = 1.0;
        volatile double inexact = 0x1p120 + one;
        (void)inexact;
    }
    return result;
}

/* The x64 UCRT reports pow errors through errno and the status word.
 * Unlike powf it does not dispatch a user callback. */
double __cdecl ucrt_pow(double x, double y)
{
    extern double __cdecl __crt_pow(double, double, unsigned int *);
    unsigned int code = 0;
    double result;
    if (_isnan(x) || _isnan(y))
        return ((!_isnan(x) && x == 1.0) || (!_isnan(y) && y == 0.0)) ? 1.0 : x + y;
    result = __crt_pow(x, y, &code);
    if (!code)
        return result;
    if (_isnan(result))
        return domain_error();
    if (!_finite(result))
    {
        if (x == 0.0)
            return pole_error(_copysign(1.0, result));
        return _copysign(overflow_error(), result);
    }
    return result;
}

float __cdecl ucrt_powf(float x, float y)
{
    if (_isnan(x) || _isnan(y))
        return ((!_isnan(x) && x == 1.0f) || (!_isnan(y) && y == 0.0f)) ? 1.0f : x + y;
    return powf(x, y);
}
#endif
