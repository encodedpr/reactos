# ReactOS build integration for libsmb2 by Samuel Serapion, 2026-12-29.
add_library(smb2 STATIC
    lib/aes.c
    lib/aes_reference.c
    lib/aes128ccm.c
    lib/alloc.c
    lib/asn1-ber.c
    lib/compat.c
    lib/errors.c
    lib/hmac.c
    lib/hmac-md5.c
    lib/init.c
    lib/libsmb2.c
    lib/md4c.c
    lib/md5.c
    lib/ntlmssp.c
    lib/pdu.c
    lib/quic.c
    lib/smbdirect.c
    lib/sha1.c
    lib/sha224-256.c
    lib/sha384-512.c
    lib/smb2-cmd-cancel.c
    lib/smb2-cmd-close.c
    lib/smb2-cmd-create.c
    lib/smb2-cmd-echo.c
    lib/smb2-cmd-error.c
    lib/smb2-cmd-flush.c
    lib/smb2-cmd-ioctl.c
    lib/smb2-cmd-lock.c
    lib/smb2-cmd-logoff.c
    lib/smb2-cmd-negotiate.c
    lib/smb2-cmd-notify-change.c
    lib/smb2-cmd-oplock-break.c
    lib/smb2-cmd-query-directory.c
    lib/smb2-cmd-query-info.c
    lib/smb2-cmd-read.c
    lib/smb2-cmd-session-setup.c
    lib/smb2-cmd-set-info.c
    lib/smb2-cmd-tree-connect.c
    lib/smb2-cmd-tree-disconnect.c
    lib/smb2-cmd-write.c
    lib/smb2-data-file-info.c
    lib/smb2-data-filesystem-info.c
    lib/smb2-data-security-descriptor.c
    lib/smb2-data-reparse-point.c
    lib/smb2-share-enum.c
    lib/smb3-seal.c
    lib/smb2-signing.c
    lib/socket.c
    lib/spnego-wrapper.c
    lib/sync.c
    lib/timestamps.c
    lib/unicode.c
    lib/usha.c
    lib/aes_apple.c)

target_include_directories(smb2 PUBLIC include PRIVATE include/smb2 lib)
target_compile_definitions(smb2 PUBLIC _WINDOWS WIN32_LEAN_AND_MEAN PRIVATE
    _DLL __USE_CRTIMP
    "_U_=$<$<C_COMPILER_ID:GNU>:__attribute__((unused))>" _vscprintf_so=_vscprintf
    O_CREAT=_O_CREAT O_EXCL=_O_EXCL O_TRUNC=_O_TRUNC
    HAVE_ERRNO_H HAVE_FCNTL_H HAVE_INTTYPES_H HAVE_STDINT_H HAVE_STDIO_H
    HAVE_STDLIB_H HAVE_STRING_H HAVE_SYS_STAT_H HAVE_SYS_TYPES_H HAVE_TIME_H
    HAVE_LINGER NEED_GETLOGIN_R NEED_GETPID NEED_RANDOM NEED_SRANDOM NEED_POLL)
if(MSVC AND ARCH STREQUAL "i386")
    add_importlibs(smb2 ntdll) # 64-bit arithmetic helpers
endif()
add_dependencies(smb2 psdk)
