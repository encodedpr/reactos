# Mesa Softpipe for ReactOS i386

This directory contains the Windows Gallium ICD build subset of
[Mesa 26.3.3](https://docs.mesa3d.org/relnotes/26.3.3.html), released 2026-12-21.
The [source archive](https://archive.mesa3d.org/mesa-26.3.3.tar.xz) has SHA-256
`36d5dd6f96244ceb3ab27e93cd20da63c8c57800151d032955d4d7adc81df025`.
Upstream files retain their original copyright and license notices. See
`licenses/` and individual files for terms.

ReactOS owns CMakeLists.txt, sources.cmake, generate.cmake, capture.py,
softpipe.inf and this guide. The upstream Meson files at the root are
references for the selected options. CMake compiles the sources directly.
The local change to src/gallium/drivers/softpipe/sp_tex_tile_cache.h
reduces the 32-bit Windows cache from 16 to 2 entries per sampler view.
This cuts preallocated tile storage from 192 to 24 MiB per GL context
at the cost of more cache misses in texture-heavy applications.
Softpipe allocates the caches together per shader stage in sp_context.c
and sp_tex_tile_cache.c. Repeated WineD3D context creation otherwise
fragments the i386 heap with hundreds of small allocations per context.

ReactOS also carries local changes in src/gallium/frontends/wgl:
- stw_context.c and stw_ext_context.c validate display-list sharing.
- stw_ext_swapinterval.c tracks the interval per window framebuffer.
- stw_pixelformat.c excludes GDI plus double buffering by default.
  The OpenGL32 dispatcher leaves the ICD's pbuffer indices available
  on display DCs. Memory DCs retain the built-in bitmap formats.

The Windows WGL target uses GDI presentation, Softpipe and the Windows 7
synchronization path. LLVM, Vulkan, EGL and hardware drivers are excluded.

## Building

Use the i386 RosBE GCC environment on Windows. The target uses its MinGW
headers and C++ runtime locally. The CPU must support SSE2. Put Python 3.10+
with Mako, packaging and PyYAML, plus win_flex and win_bison on PATH.
The tested tools were GCC 13.2, Python 3.13, Flex 2.6.4 and Bison 3.8.2.
Keep the same Python module search path for configure and build.

From the ReactOS root, use a fresh output directory.

```powershell
cmake --preset mingw-i386-release -B out-mesa -DENABLE_MESA3D=ON -DDLL_EXPORT_VERSION=0x601
cmake --build out-mesa --target mesa3d registry_inf --parallel 8
```

The DLL is in `out-mesa/dll/3rdparty/mesa/mesa3d.dll`. Building an image with
the option enabled installs it in System32 and registers the Softpipe ICD.
Fresh Windows-hosted i386 GCC builds default to ENABLE_MESA3D=ON with
DLL_EXPORT_VERSION=0x601 or higher. Existing caches keep their selection.
Use -DENABLE_MESA3D=OFF to build without the ICD and its generator tools.

An explicit OpenGL control panel choice takes precedence. Otherwise a
device ICD is preferred, followed by Softpipe on SSE2 CPUs. If no ICD
loads, the built-in Mesa 2.6 implementation remains available. Select
ReactOS Software Implementation and restart the application to force it.

## Updating

Compare the selected sources, macros, generators and their inputs with the
upstream Windows `src/gallium/targets/wgl` target. The reference configuration
uses x86 GCC, OpenGL, `platforms=windows`, `gallium-drivers=softpipe`,
`min-windows-version=7`, no Vulkan drivers, no video codecs, LLVM, GLES,
GLX, EGL, XML configuration, expat, zlib or zstd. Check the generated WGL
definition file and confirm the linked DLL exports the names requested by
`dll/opengl/opengl32/icdload.c` without stdcall suffixes. Test context
creation, renderer identity, pixel readback and buffer swapping in ReactOS.
