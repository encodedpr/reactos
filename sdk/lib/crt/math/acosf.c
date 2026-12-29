
#include <math.h>
#include <internal/matherr.h>

#ifdef _MSC_VER
#pragma function(acosf)
#endif

_Check_return_
float
__cdecl
acosf(
    _In_ float x)
{
    if (x != x)
        return (float)_invoke_matherr(_DOMAIN, "acosf", x, 0.0, x + x);
    if (x < -1.0f || x > 1.0f)
        return (float)_invoke_matherr(_DOMAIN, "acosf", x, 0.0, sqrt(-1.0));

    return (float)acos((double)x);
}
