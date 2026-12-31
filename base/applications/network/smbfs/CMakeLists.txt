add_executable(smbfs smbfs.c)
set_module_type(smbfs win32cui)
add_importlibs(smbfs msvcrt kernel32)
