add_executable(smbfs smbfs.c remote.c ../smbclient/session.c)
set_module_type(smbfs win32cui)
target_link_libraries(smbfs smb2)
add_importlibs(smbfs ws2_32 msvcrt kernel32)
