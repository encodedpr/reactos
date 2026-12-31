add_executable(smbserver server.c files.c directory.c ../smbclient/session.c)
set_module_type(smbserver win32cui)
target_link_libraries(smbserver smb2)
add_importlibs(smbserver ws2_32 advapi32 ntdll msvcrt kernel32)
