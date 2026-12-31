
add_subdirectory(dxtn)
add_subdirectory(libjpeg)
add_subdirectory(libpng)
add_subdirectory(libtiff)
add_subdirectory(libtirpc)
add_subdirectory(libxslt)
add_subdirectory(mbedtls)

set(mesa3d_default OFF)
if(CMAKE_HOST_WIN32 AND ARCH STREQUAL "i386" AND CMAKE_C_COMPILER_ID STREQUAL "GNU"
   AND DLL_EXPORT_VERSION GREATER_EQUAL 0x601)
    set(mesa3d_default ON)
endif()
option(ENABLE_MESA3D "Build the Gallium Softpipe OpenGL ICD" ${mesa3d_default})
if(ENABLE_MESA3D)
    add_subdirectory(mesa)
endif()
