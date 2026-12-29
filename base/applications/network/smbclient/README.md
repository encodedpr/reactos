# smbclient for ReactOS Router

Build with `ninja smbclient` in the Router i386 RosBE GCC build directory.
The build produces `base/applications/network/smbclient/smbclient.exe`.
It links the vendored libsmb2 library statically. The i386 GCC BootCD installs
it in `%SystemRoot%\System32`, and LiveCD includes it in the same directory.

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
- Omit `-m` for automatic negotiation. Add `-m 2.1` or `-m 3.1.1` before the
  command to require that dialect. Signing does not encrypt file contents.
- `shares` uses SRVSVC on IPC$. Server policy can restrict this separately
  from access to a known share. Use share-relative remote paths with forward
  slashes. Quote arguments containing spaces. Local paths use Win32 ANSI APIs.
  Prefer ASCII for command arguments since libsmb2 expects UTF-8.
- `get` takes the remote file first and `put` takes the local file first.
  Both require a new destination. Interrupted transfers can leave a partial
  destination. Inspect it before retrying with a new name. `mkdir` creates
  one directory under an existing parent.
- Exit codes are 0 for success, 1 for connection or operation failure, and
  2 for invalid arguments or password input. `--help` prints the syntax.

## Integration check

On a private Samba fixture, require signing and grant a synthetic account
exclusive access to a fresh writable share. Put a known binary file there.
Run the examples in a writable guest directory for each dialect with fresh
names. Verify the directory listing and compare the source and upload hashes
on the server. Repeating either transfer with the same destination should
fail. Check that a guest connection fails and Samba logs the named account
for the successful transfers.
