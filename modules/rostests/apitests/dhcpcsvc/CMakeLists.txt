
add_executable(dhcpcsvc_apitest client.c testlist.c)
target_link_libraries(dhcpcsvc_apitest wine)
set_module_type(dhcpcsvc_apitest win32cui)
add_importlibs(dhcpcsvc_apitest dhcpcsvc msvcrt kernel32 ntdll)
add_rostests_file(TARGET dhcpcsvc_apitest)
