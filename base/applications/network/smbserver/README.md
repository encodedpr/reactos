# SMB2 foreground file server

Build the explicit `smbserver` and `smbclient` targets with `SMBCLIENT_ENABLE_SMB1=OFF`. No service starts and no share is created by installing the OS. The server uses libsmb2 7.0.0 by Ronnie Sahlberg and contributors. See the [library licenses](../../../../sdk/lib/3rdparty/libsmb2/COPYING).

Use an isolated link and a dedicated, existing directory on a fixed local disk. Only the server process should modify this tree or its ancestors. From the server console, for example,

```bat
mkdir X:\share
smbserver -i 192.168.40.1 -u lab public X:\share
```

Enter a fresh test password at the prompt. The foreground process uses this single account, independently of Windows accounts. A pipe can supply one newline-terminated password instead. Bind to one specific local IPv4 address. TCP port 445 is the default. Append `-p PORT` to use a different port. Stop the foreground process with Ctrl+C.

From the client guest with a local file named `X:\send.bin`, run

```bat
smbclient -U lab -m 2.1 shell 192.168.40.1 public
```

Enter the same password, then run these shell commands.

```text
mkdir docs
put X:\send.bin docs/file.bin
ls docs
rename docs/file.bin docs/moved.bin
get docs/moved.bin X:\back.bin
delete docs/moved.bin
rmdir docs
quit
```

## Test and limits

For regular files, SMB2 `FILE_OPEN_IF` maps to Win32 `OPEN_ALWAYS`. The
server reports whether it opened an existing file or created a new one.
Opening an existing file this way preserves its contents. A read-only
request does not grant write access to the returned handle.

Use only disposable credentials. The [ReactOS implementation of RtlGenRandom](../../../../dll/win32/advapi32/misc/sysfunc.c) warns that its output is unsuitable for cryptographic use. Successful authentication and signing here establish interoperability only.

Run `python test.py PATH_TO_SERVER_EXE PATH_TO_CLIENT_EXE` in a writable scratch directory on a fixed disk. The test binds to loopback on a temporary port, uses a random password and checks logins, listing, upload, collision handling, rename, byte-exact download and removal. It leaves the private test files for inspection.

This is a lab server for the project's sequential client. It accepts signed SMB 2.1 with NTLMv2. It provides no transport encryption, Windows account impersonation, share discovery or persistent service. One process exports one directory. A connection can have one open object. The client's wildcard directory queries, create-new uploads and non-replacing renames are supported. Keep untrusted local writers out of the share because Win32 path checks and subsequent file operations are separate. An interrupted upload may leave a partial file. Keep this prototype off public and production networks.
