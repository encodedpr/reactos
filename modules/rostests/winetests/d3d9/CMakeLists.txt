remove_definitions(-DWINVER=0x502 -D_WIN32_WINNT=0x502)
add_definitions(-DWINVER=0x0602 -D_WIN32_WINNT=0x0602)

add_executable(d3d9_winetest
    d3d9ex.c
    device.c
    stateblock.c
    visual.c
    testlist.c)

add_dependencies(d3d9_winetest d3d_idl_headers)
target_compile_definitions(d3d9_winetest PRIVATE __ROS_LONG64__ USE_WINE_TODOS __WINESRC__ _USE_MATH_DEFINES)
# D3D9On12 is optional on systems predating the D3D12 runtime.
if(DLL_EXPORT_VERSION LESS 0xA00)
    target_compile_definitions(d3d9_winetest PRIVATE USE_WIN_SKIP)
endif()
set_module_type(d3d9_winetest win32cui)
add_importlibs(d3d9_winetest d3d9 user32 gdi32 msvcrt kernel32)
add_rostests_file(TARGET d3d9_winetest)
