/*
 * PROJECT: ReactOS API tests
 * LICENSE: SPDX-License-Identifier: GPL-2.0-or-later
 * PURPOSE: Verify that rebinding a current GL context switches drawables.
 */

#include <windows.h>
#include <GL/gl.h>
#include <wine/test.h>

START_TEST(wgl_binding)
{
    PIXELFORMATDESCRIPTOR pfd = { sizeof(pfd), 1,
        PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 24 };
    HWND windows[2] = { NULL };
    HDC dc[2] = { NULL };
    HGLRC context = NULL;
    int format = 0, i;

    for (i = 0; i < 2; ++i)
    {
        windows[i] = CreateWindowA("STATIC", "WGL", WS_POPUP, 0, 0, 64, 64,
                                   NULL, NULL, NULL, NULL);
        ok(windows[i] != NULL, "CreateWindow failed: %lu\n", GetLastError());
        if (!windows[i])
            goto done;
        dc[i] = GetDC(windows[i]);
        ok(dc[i] != NULL, "GetDC failed: %lu\n", GetLastError());
        if (!dc[i])
            goto done;
        if (!i)
            format = ChoosePixelFormat(dc[i], &pfd);
        if (!format)
        {
            skip("No window OpenGL pixel format available.\n");
            goto done;
        }
        if (!SetPixelFormat(dc[i], format, &pfd))
        {
            ok(0, "SetPixelFormat failed: %lu\n", GetLastError());
            goto done;
        }
    }

    context = wglCreateContext(dc[0]);
    ok(context != NULL, "wglCreateContext failed: %lu\n", GetLastError());
    if (!context)
        goto done;

    for (i = 0; i < 3; ++i)
    {
        HDC target = dc[i % 2];
        ok(wglMakeCurrent(target, context), "Bind %d failed: %lu\n", i, GetLastError());
        ok(wglGetCurrentContext() == context, "Wrong context on bind %d\n", i);
        ok(wglGetCurrentDC() == target, "Bind %d returned DC %p, expected %p\n",
           i, wglGetCurrentDC(), target);
    }
    ok(wglMakeCurrent(NULL, NULL), "Unbind failed: %lu\n", GetLastError());
    ok(!wglGetCurrentDC(), "A drawable remained current after unbinding\n");
    ok(wglDeleteContext(context), "wglDeleteContext failed: %lu\n", GetLastError());

done:
    for (i = 0; i < 2; ++i)
    {
        if (dc[i])
            ReleaseDC(windows[i], dc[i]);
        if (windows[i])
            DestroyWindow(windows[i]);
    }
}
