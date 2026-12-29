add_executable(smb2_test smb2.c)
set_module_type(smb2_test win32cui)
target_link_libraries(smb2_test smb2)
add_importlibs(smb2_test ws2_32 msvcrt kernel32)
