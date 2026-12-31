# WinCairo MiniBrowser for i386

This optional RosApps target builds the COM browser and engine in the ReactOS
Ninja graph. It is excluded from the default build and CD images. It does
not register COM objects or change MSHTML.

Only the RosApps wrapper adds this subdirectory to the build.
The source in `dll/3rdparty/webkit` is a build subset of
[WebKit 260396@main](https://github.com/WebKit/WebKit/tree/7ca0c691aba64dd3dfba3a207f0381e13873a5cf).
The [next revision](https://github.com/WebKit/WebKit/commit/252ee7ef89ec4685d4c20b12b5f6dba0795988db)
removed the Windows WebKitLegacy port. This build selects WebKitLegacy
and its IWebView MiniBrowser, with the JSC interpreter on x86. See each
component's license and source headers for redistribution terms.

For accelerated compositing, ANGLE tries Direct3D 11 first and automatically
falls back to Direct3D 9. On ReactOS with WineD3D and Mesa Softpipe, this
path renders on the CPU.

WebKit contributors wrote the engine and MiniBrowser. Samuel Serapion
adapted the WinCairo build and integrated it into ReactOS Router in
`9cb0cb5be79` and `e52fc260865`. The authors and licenses of the
bundled components are recorded in their respective source directories.

## Build

Use a short source path without spaces. Start an x86 VS 2022 developer
shell with the Windows SDK, clang-cl, CMake, Ninja, Python 3, Perl, Ruby,
Bison and gperf on PATH. Extract
[WebKitRequirementsWin32.zip](https://github.com/WebKitForWindows/WebKitRequirements/releases/tag/v2022.12.22)
to a directory containing `include`, `lib32` and `bin32`. The archive SHA-256
is `2d71823533a58afe6cdbef4d97064a6b62316bc96044f6adadf11ee2a43632a1`.

From the ReactOS root in PowerShell, use a fresh output directory.

```powershell
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:WEBKIT_LIBRARIES = 'C:/deps/WebKitRequirements'
cmake --preset clang-cl-i386-release -B out-wk -DENABLE_ROSAPPS=ON -DENABLE_ROSAPPS_WEBKIT=ON
cmake --build out-wk --target webkit-minibrowser --parallel 8
```

The output is under `out-wk/wk/bin32`. The WinCairo dependencies and the
MSVC runtime are separate prerequisites. Building the target does not
establish that all Windows API imports are available on ReactOS.

Leave `WEBKIT_SOURCE_DIR` empty for the bundled sources. The existing
external r200381 override has its own dependencies. Use a separate build
directory for it.

## Running on i386 ReactOS under WHPX

Use a ReactOS image built with `-DDLL_EXPORT_VERSION=0x601` and loader support
for static TLS in dynamically loaded DLLs. Keep `MiniBrowserLib.dll` beside
`MiniBrowser.exe`. The launcher loads it at runtime. Include the engine DLLs,
resource directories, WinCairo dependencies and x86 VC143 runtime. The OS
provides UCRT and resolves its API sets.

The v2022.12.22 WinCairo `zlib1.dll` can select AVX instructions that the
i386 guest cannot execute. For this guest, link a portable copy from the
RosBE i386 OS build's zlib archive. From an i386 RosBE PowerShell shell, set
`$osBuild` to the OS build directory and `$app` to a separate staging
directory without a copy of `zlib1.dll`.

```powershell
gcc.exe -shared -o "$app/zlib1.dll" '-Wl,--no-insert-timestamp,--export-all-symbols,--whole-archive' `
    "$osBuild/sdk/lib/3rdparty/zlib/libzlib.a" '-Wl,--no-whole-archive' -lmsvcrt
```

Leave the SDK and system DLLs intact. Run `MiniBrowser.exe https://www.iana.org/`
in the guest. WebKit uses the guest's certificate store for HTTPS.
