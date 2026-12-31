# The ICD uses the i386 MinGW headers and C++ runtime supplied by RosBE.
if(NOT ARCH STREQUAL "i386" OR NOT CMAKE_C_COMPILER_ID STREQUAL "GNU")
    message(FATAL_ERROR "ENABLE_MESA3D requires the i386 GCC toolchain")
endif()
if(DLL_EXPORT_VERSION LESS 0x601)
    message(WARNING "The Mesa ICD needs Windows 7 exports. Configure with -DDLL_EXPORT_VERSION=0x601 to run it.")
endif()

foreach(prop INCLUDE_DIRECTORIES COMPILE_DEFINITIONS COMPILE_OPTIONS LINK_OPTIONS)
    set_property(DIRECTORY PROPERTY ${prop} "")
endforeach()
set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_C_FLAGS "")
set(CMAKE_CXX_FLAGS "")
set(CMAKE_MODULE_LINKER_FLAGS "-Wl,--disable-stdcall-fixup")
set(CMAKE_C_FLAGS_RELEASE "-O2 -DNDEBUG")
set(CMAKE_CXX_FLAGS_RELEASE "-O2 -DNDEBUG")

find_package(Python3 3.10 REQUIRED COMPONENTS Interpreter)
find_program(MESA_FLEX NAMES win_flex REQUIRED)
find_program(MESA_BISON NAMES win_bison REQUIRED)
execute_process(COMMAND "${Python3_EXECUTABLE}" -B -c "import mako, packaging, yaml"
                RESULT_VARIABLE missing_modules)
if(missing_modules)
    message(FATAL_ERROR "Mesa generators require Python Mako, packaging and PyYAML")
endif()

function(mesa_generate)
    cmake_parse_arguments(GEN "" "" "OUTPUT;COMMAND;DEPENDS" ${ARGN})
    foreach(output IN LISTS GEN_OUTPUT)
        get_filename_component(dir "${output}" DIRECTORY)
        file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/${dir}")
    endforeach()
    add_custom_command(OUTPUT ${GEN_OUTPUT}
        COMMAND ${CMAKE_COMMAND} -E env PYTHONDONTWRITEBYTECODE=1 ${GEN_COMMAND}
        DEPENDS ${GEN_DEPENDS}
        VERBATIM)
    set(generated ${generated} ${GEN_OUTPUT} PARENT_SCOPE)
endfunction()

set(generated)
include(generate.cmake)
add_custom_target(mesa3d_generated DEPENDS ${generated})
include(sources.cmake)

set_target_properties(mesa3d PROPERTIES PREFIX "" LINKER_LANGUAGE CXX)
target_link_options(mesa3d PRIVATE -static-libgcc -static-libstdc++ -Wl,--kill-at)
add_cd_file(TARGET mesa3d DESTINATION reactos/system32 FOR all)
add_registry_inf(softpipe.inf)
