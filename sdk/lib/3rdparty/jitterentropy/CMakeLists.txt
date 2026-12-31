add_library(jitterentropy STATIC
    arch/jitterentropy-arch-atomic.c
    arch/jitterentropy-arch-cache.c
    arch/jitterentropy-arch-fips.c
    arch/jitterentropy-arch-memory.c
    arch/jitterentropy-arch-ncpu.c
    arch/jitterentropy-arch-random.c
    arch/jitterentropy-arch-sched.c
    arch/jitterentropy-arch-timer.c
    src/jitterentropy-base.c
    src/jitterentropy-gcd.c
    src/jitterentropy-health.c
    src/jitterentropy-noise.c
    src/jitterentropy-sha3.c
    src/jitterentropy-timer.c
    src/jitterentropy-uuid.c)

# NT 5.2 has no processor groups or BCrypt. Never call the OS RNG recursively.
set_source_files_properties(
    arch/jitterentropy-arch-cache.c
    arch/jitterentropy-arch-fips.c
    arch/jitterentropy-arch-ncpu.c
    arch/jitterentropy-arch-random.c
    PROPERTIES COMPILE_DEFINITIONS JENT_BAREMETAL)

target_include_directories(jitterentropy PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}
    PRIVATE arch src)
target_compile_definitions(jitterentropy PUBLIC JENT_STATIC_LIB)
# The timing measurements require unoptimized code.
if(MSVC)
    target_compile_options(jitterentropy PRIVATE /Od)
else()
    target_compile_options(jitterentropy PRIVATE -O0 -fno-lto)
endif()
add_dependencies(jitterentropy psdk)
