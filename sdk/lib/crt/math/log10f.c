
#include <math.h>

#ifdef _MSC_VER
#pragma function(log10f)
#endif

_Check_return_
float
__cdecl
log10f(
    _In_ float x)
{
#ifdef _M_AMD64
    /* Classify without comparing a quiet NaN or evaluating the CRT's
     * floating point infinity macro, both of which can set extra flags. */
    union { float value; unsigned int bits; } u = { x };
    unsigned int magnitude = u.bits & 0x7fffffff;
    extern float __cdecl _log10f_special(float, float, unsigned int);
    if (magnitude > 0x7f800000)
        return _log10f_special(x, x + x, 3);
    if (magnitude == 0)
    {
        u.bits = 0xff800000;
        return _log10f_special(x, u.value, 1);
    }
    if (u.bits >> 31)
    {
        u.bits = 0xffc00000;
        return _log10f_special(x, u.value, 2);
    }
#endif
    return (float)log10((double)x);
}
