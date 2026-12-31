# smbclient for ReactOS

Build with `ninja smbclient` in an i386 or amd64 GCC or MSVC build directory.
The build produces `base/applications/network/smbclient/smbclient.exe`.
It links the vendored libsmb2 library statically. BootCD installs
it in `%SystemRoot%\System32`, and LiveCD includes it in the same directory.

## Credits

Samuel Serapion contributed the smbclient shell, its NT1 and SMB2/3 backends,
and the `smb2_test` integration. The SMB2/3 backend uses libsmb2 7.0.0 by
Ronnie Sahlberg and contributors. See the [library notices](../../../../sdk/lib/3rdparty/libsmb2/COPYING)
and the individual source headers for terms and additional credits.
The library includes the RSA Data Security, Inc. MD4 Message-Digest Algorithm
and Colin Plumb's MD5 implementation with changes by Ian Jackson.

## Interactive shell

Run `smbclient -U routerqa shell 10.0.2.2 routertest` and enter the password once.
The prompt shows the current remote directory. Commands reuse the authenticated
connection to that share until `quit`, `exit` or end of input. Use `help` for syntax.

```text
pwd
ls
mkdir "test folder"
cd "test folder"
get /from-server.bin local.bin
put local.bin upload.bin
rename upload.bin "new name.bin"
ls .
get "new name.bin" verified.bin
delete "new name.bin"
cd ..
rmdir "test folder"
quit
```

Remote paths start from the current directory unless they begin with a slash.
Use `cd /` for the share root and `cd ..` for the parent. Moving above the root
is rejected. Double quotes must enclose the whole argument. Local file paths
remain relative to the directory where you launched the client.

`rename OLD NEW` does not replace an existing destination. `delete FILE` and
`rmdir DIRECTORY` remove individual remote entries without a confirmation or
local Recycle Bin. Use only on files and empty directories you intend to remove.
Change out of a directory before renaming or removing it.

When standard input is redirected, supply the password line first for `-U`,
then one newline-terminated command per line. Keep the password out of saved
scripts. A failed command stops a redirected script with exit code 1. At the
console, a failed command returns to the prompt. A failed `cd` keeps the old
directory. A dropped connection requires a new invocation.

## One-shot commands

These commands open a separate connection per invocation. Replace the lab IP,
account and paths as needed.

```bat
smbclient -U routerqa shares 10.0.2.2
smbclient -U routerqa -W WORKGROUP ls 10.0.2.2 routertest
smbclient -U routerqa mkdir 10.0.2.2 routertest incoming
smbclient -U routerqa get 10.0.2.2 routertest from-server.bin local.bin
smbclient -U routerqa put 10.0.2.2 routertest local.bin incoming/roundtrip.bin
smbclient -U routerqa ls 10.0.2.2 routertest incoming
```

- Use `-U USER` and optionally `-W DOMAIN` for NTLMSSP with mandatory signing.
  Enter the password at the hidden prompt. For unattended use, send one
  nonempty UTF-8 line terminated by LF or CRLF through standard input.
  Keep passwords off the command line and unset `NTLM_USER_FILE`.
- Use `-N` instead of `-U USER` only for a server that permits guest access.
- Omit `-m` for SMB2/3 negotiation only. Add `-m 2.1` or `-m 3.1.1` before the
  command to require that dialect. Signing does not encrypt file contents.
- `shares` uses SRVSVC on IPC$ for SMB2/3. Server policy can restrict this separately
  from access to a known share. Use share-relative remote paths with forward
  slashes. Quote arguments containing spaces. Local paths use Win32 ANSI APIs.
  Prefer ASCII for command arguments since libsmb2 expects UTF-8.
- `get` takes the remote file first and `put` takes the local file first.
  Both require a new destination. Interrupted transfers can leave a partial
  destination. Inspect it before retrying with a new name. `mkdir` creates
  one directory under an existing parent.
- Exit codes are 0 for success, 1 for connection or operation failure, and
  2 for invalid arguments or password input. `--help` prints the syntax.

## Require SMB3 encryption

Use `-e` or `--encrypt` with a named account. This applies to share enumeration,
one-shot commands and the entire interactive session. The first example offers
SMB 3.0, 3.0.2 and 3.1.1. The second requires 3.1.1.

```bat
smbclient -e -U routerqa shares 10.0.2.2
smbclient --encrypt -U routerqa -m 3.1.1 shell 10.0.2.2 routertest
```

The client requires encryption after session setup and fails if the server
cannot provide it. It rejects `-N`, SMB1 and SMB2.1 with this option. Without
the option, libsmb2 can still encrypt when the server or share requires it.

## Windows Server 2003 on an isolated network

New builds omit SMB1 by default. For an isolated legacy test, configure
with `-DSMBCLIENT_ENABLE_SMB1=ON` and rebuild `smbclient`. Select SMB1
explicitly with `-m NT1` or `-m 1.0`. The client never falls back to SMB1.
The first command below checks negotiation without credentials.

```bat
smbclient -m NT1 negotiate 10.0.2.3
smbclient -m NT1 -U labuser shares 10.0.2.3
smbclient -m NT1 -U labuser shell 10.0.2.3 routertest
smbclient -m 1.0 -U labuser ls 10.0.2.3 routertest
```

The NT1 `shares` command uses RAP NetShareEnum on IPC$ and prints one name
per line. RAP can omit names longer than 12 OEM bytes. If a server disables
RAP or a share is missing, use its known name with `shell` or `ls`. Incomplete
or fragmented RAP replies fail the command.

NT1 requires direct TCP over IPv4, Unicode, extended security and signed
NTLMv2 sessions. Files must be smaller than 4 GiB. Guest access (`-N`)
is available only with SMB2/3.

Existing builds keep their cached setting. To disable SMB1, reconfigure
with `-DSMBCLIENT_ENABLE_SMB1=OFF` and rebuild `smbclient`.

The NT1 code uses private NTLMv2 and MD5 interfaces from libsmb2 7.0.0.
Recheck these when updating the library. Samba-TNG 0.5-rc1 was a protocol
reference only.

## Integration check

On a private Samba fixture, require signing and grant a synthetic account
exclusive access to a fresh writable share. Put a known binary file there.
Run the examples in a writable guest directory for each dialect with fresh
names. Verify the directory listing and compare the source and upload hashes
on the server. Repeating either transfer with the same destination should
fail. Check that a guest connection fails and Samba logs the named account
for the successful transfers.

For the encrypted case, require encryption on the test share and run the
[SMB3 encryption examples](#require-smb3-encryption). Verify the server's
encryption policy and check for SMB3 transform headers in both directions.
A dialect of 3.1.1 alone does not demonstrate encryption.

On an isolated Windows Server 2003 fixture, create a short share name such
as `routertest`. Run `shares` with both `-m NT1` and `-m 1.0` using the same
account. Check for one signed session and one line matching `routertest`
per invocation, then run `ls` against that name. Both guest mode and a
missing username must be rejected for NT1 enumeration.
