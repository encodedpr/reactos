//
// matherr.cpp
//
//      Copyright (c) 2024 Timo Kreuzer
//
// User math error support.
//
// SPDX-License-Identifier: MIT
//

#include <errno.h>
#include <float.h>
#include <math.h>
#include <string.h>
#include <corecrt_startup.h>
#include <corecrt_internal.h>

static __crt_state_management::dual_state_global<_UserMathErrorFunctionPointer> __acrt_global_user_matherr;

//
// Declared in corecrt_internal.h
// Called from initialize_pointers()
//
extern "C"
void __cdecl __acrt_initialize_user_matherr(void* encoded_null)
{
    __acrt_global_user_matherr.initialize(
        reinterpret_cast<_UserMathErrorFunctionPointer>(encoded_null));
}

//
// Declared in corecrt_internal.h
//
extern "C"
bool __cdecl __acrt_has_user_matherr(void)
{
    _UserMathErrorFunctionPointer user_matherr =
        __crt_fast_decode_pointer(__acrt_global_user_matherr.value());
    return user_matherr != nullptr;
}

//
// Declared in corecrt_internal.h
//
extern "C"
int  __cdecl __acrt_invoke_user_matherr(struct _exception* _Exp)
{
    _UserMathErrorFunctionPointer user_matherr =
        __crt_fast_decode_pointer(__acrt_global_user_matherr.value());
    if (user_matherr != nullptr)
    {
        return user_matherr(_Exp);
    }

    return 0;
}

//
// Declared in corecrt_startup.h
//
extern "C"
void
__cdecl
__setusermatherr(
    _UserMathErrorFunctionPointer _UserMathErrorFunction)
{
    _UserMathErrorFunctionPointer encodedPtr =
        __crt_fast_encode_pointer(_UserMathErrorFunction);

    __acrt_global_user_matherr.value() = encodedPtr;
}

//
// Match Wine's math_error semantics (Alex Henrie and Piotr Caban).
// A handler's return code controls errno independently of the replacement result.
//
extern "C"
double
__cdecl
_invoke_matherr(
    int type,
    const char* name,
    double arg1,
    double arg2,
    double retval)
{
    // Quiet NaNs propagate without reporting a domain error. The legacy
    // _logbf entry point still reports NaNs to the handler.
    if (type == _DOMAIN && (_isnan(arg1) || _isnan(arg2)) && strcmp(name, "_logbf"))
    {
        if (!strcmp(name, "fmod"))
            return _isnan(arg2) ? arg2 : arg1;
        return retval;
    }

    _exception excpt = { type, const_cast<char*>(name), arg1, arg2, retval };
    if (!__acrt_invoke_user_matherr(&excpt))
    {
        switch (type)
        {
        case _DOMAIN:
            errno = EDOM;
            break;
        case _SING:
        case _OVERFLOW:
            errno = ERANGE;
            break;
        }
    }

#ifdef _M_AMD64
    // These x64 entry points report errors but keep the computed result.
    if (!strcmp(name, "exp") || !strcmp(name, "expf") ||
        !strcmp(name, "log") || !strcmp(name, "logf") ||
        !strcmp(name, "log10") || !strcmp(name, "log10f") ||
        !strcmp(name, "sin") || !strcmp(name, "sinf") ||
        !strcmp(name, "cos") || !strcmp(name, "cosf") ||
        !strcmp(name, "tan") || !strcmp(name, "tanf") ||
        !strcmp(name, "pow") || !strcmp(name, "powf"))
        return retval;
#endif

    return excpt.retval;
}
