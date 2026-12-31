add_executable(smbfs_test smbfs_test.c)
set_module_type(smbfs_test win32cui)
add_importlibs(smbfs_test msvcrt kernel32)
