if(NOT EXISTS "${WEBKIT_SOURCE_DIR}/Source/cmake/OptionsWinCairo.cmake")
    message(FATAL_ERROR "WEBKIT_SOURCE_DIR must point to a WebKit checkout with the WinCairo port")
endif()

# The decoder uses C++11 library features missing from ReactOS STLport.
if(NOT MSVC)
    set(THIRDPARTY_DIR "${WEBKIT_SOURCE_DIR}/Source/ThirdParty")
    include("${WEBKIT_SOURCE_DIR}/Source/cmake/WebKitHelpers.cmake")
    add_subdirectory("${THIRDPARTY_DIR}/brotli" brotli)
    add_subdirectory("${THIRDPARTY_DIR}/woff2" woff2)
    # Keep ReactOS compiler flags in place of WebKit's Unix warning and PIC flags.
    set_target_properties(brotli woff2 PROPERTIES COMPILE_FLAGS "")
    target_compile_options(woff2 PRIVATE -include intrin.h -Wno-error=sign-compare -Wno-error=unused-but-set-variable)
    target_link_libraries(woff2 cppstl)

    add_executable(webkit-woff2 "${THIRDPARTY_DIR}/woff2/src/woff2_decompress.cc")
    target_link_libraries(webkit-woff2 woff2 cppstl)
    set_module_type(webkit-woff2 win32cui)
    add_importlibs(webkit-woff2 msvcrt kernel32)
    return()
endif()

# WinCairo uses the Windows SDK and the compiler's C++ runtime.
foreach(prop INCLUDE_DIRECTORIES COMPILE_DEFINITIONS COMPILE_OPTIONS LINK_OPTIONS)
    set_property(DIRECTORY PROPERTY ${prop} "")
endforeach()
set(CMAKE_IMPORT_LIBRARY_SUFFIX ".lib")
# WinCairo's JPEG library uses the dynamic release CRT.
set(CMAKE_MSVC_RUNTIME_LIBRARY MultiThreadedDLL)
# Keep ReactOS's language list out of the upstream Windows resource files.
set(CMAKE_RC_COMPILE_OBJECT "<CMAKE_RC_COMPILER> /nologo <INCLUDES> <FLAGS> <DEFINES> /fo <OBJECT> <SOURCE>")
foreach(lang C CXX)
    # ReactOS normally supplies these through the directory options cleared above.
    set(CMAKE_${lang}_FLAGS_RELEASE "/O2 /Ob2 /DNDEBUG")
    set(CMAKE_${lang}_STANDARD_LIBRARIES "kernel32.lib user32.lib gdi32.lib winspool.lib shell32.lib ole32.lib oleaut32.lib uuid.lib comdlg32.lib advapi32.lib")
    string(REPLACE "/out:<TARGET>" "/out:<TARGET> /implib:<TARGET_IMPLIB>"
        CMAKE_${lang}_CREATE_SHARED_LIBRARY "${CMAKE_${lang}_CREATE_SHARED_LIBRARY}")
endforeach()

set(WEBKIT_LIBRARIES_DIR "$ENV{WEBKIT_LIBRARIES}" CACHE PATH "WinCairo headers and x86 libraries")
if(NOT EXISTS "${WEBKIT_LIBRARIES_DIR}/include/zlib/zlib.h")
    message(FATAL_ERROR "Set WEBKIT_LIBRARIES_DIR to the extracted WinCairo dependencies")
endif()

# Reuse the OS source list without its DLL exports or the old WinCairo LTCG archive.
get_target_property(png_sources libpng SOURCES)
get_target_property(png_dir libpng SOURCE_DIR)
list(FILTER png_sources INCLUDE REGEX "[.]c$")
list(TRANSFORM png_sources PREPEND "${png_dir}/")
include_directories("${REACTOS_SOURCE_DIR}/sdk/include/reactos/libs/libpng")
add_library(webkit_png STATIC ${png_sources})
target_include_directories(webkit_png PRIVATE "${WEBKIT_LIBRARIES_DIR}/include/zlib")
target_link_libraries(webkit_png PRIVATE "${WEBKIT_LIBRARIES_DIR}/lib32/zdll.lib")
set(PNG_LIBRARIES webkit_png)

set(PORT WinCairo CACHE STRING "WebKit port")
add_subdirectory("${WEBKIT_SOURCE_DIR}" "${REACTOS_BINARY_DIR}/wk" EXCLUDE_FROM_ALL)
# WinCairo's stdint.h gates PTRDIFF_MAX, required by MSVC's <algorithm>.
target_compile_definitions(libGLESv2 PRIVATE __STDC_LIMIT_MACROS)
# Load WebKit at process startup so the NT 5.2 loader allocates its static TLS.
target_link_libraries(MiniBrowser MiniBrowserLib)
target_link_options(MiniBrowser PRIVATE "/INCLUDE:__imp__dllLauncherEntryPoint@16")
add_custom_target(webkit-wtf DEPENDS WTF)
add_custom_target(webkit-minibrowser DEPENDS MiniBrowser)
