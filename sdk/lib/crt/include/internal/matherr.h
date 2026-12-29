/*
 * PROJECT:     ReactOS CRT library
 * LICENSE:     MIT
 * PURPOSE:     Math error dispatch shared by the CRT math implementations
 * COPYRIGHT:   Copyright 2026 Samuel Serapion <samcharly@hotmail.com>
 */

#pragma once

double __cdecl
_invoke_matherr(int type, const char *name, double arg1, double arg2, double retval);
