# SMBFS network drive

This opt-in prototype mounts one SMB2/3 share as Z: through RDBSS.
The user-mode worker links the vendored libsmb2 library. The driver contains
no SMB transport. Neither component is installed by default.

## Build and run

Run `ninja smbfs_driver smbfs` in the configured build directory. The outputs
are `drivers/filesystems/smbfs/smbfs.sys` and
`base/applications/network/smbfs/smbfs.exe`. A build with
`ENABLE_ROSTESTS=ON` also provides the explicit target `smbfs_test` under
`modules/rostests/tests/smbfs`.

Use a disposable ReactOS guest with an unused Z: and administrator access.
Load the driver as a demand-start filesystem driver in that guest only.
Run the worker in the foreground. For example, to require SMB3 encryption
when mounting the share `public` on `fileserver`, run

```bat
smbfs.exe -U alice -W WORKGROUP -e fileserver public
```

The syntax is `smbfs.exe -U USER [-W DOMAIN] [-e] [--write] SERVER SHARE`. Supply
a nonempty password at the hidden prompt or through one UTF-8 stdin line.
Keep passwords off the command line and unset `NTLM_USER_FILE`.
Signing is required. Omitting `-e` allows signed SMB2/3 without requiring
encryption. There is no SMB1 negotiation or guest option.

Use another console to read files, for example `dir Z:\` or
`type Z:\hello.txt`. Mounts default to read-only. To enable changes on
a dedicated share, run

```bat
smbfs.exe -U alice -W WORKGROUP -e --write fileserver scratch
```

The worker opens files with the requested sharing mode. Writes go directly
to the server, and `FlushFileBuffers` sends an SMB FLUSH. Rename and delete
use the original open handle. Rename requires a resolved target path and
refuses to replace an existing target. After an interrupted write or a
failed flush, reopen the file and check its contents before retrying.

On a read-only mount, opening a file for reading with `OPEN_ALWAYS`
opens an existing file and fails if it is missing. This lets Notepad
read files without granting permission to create them.

Ctrl+C or Ctrl+Break stops the worker. Closing the controlling handle
detaches the mapping, including when the worker dies. The driver stays
resident until the guest shuts down. Reopen the worker to mount again.

## Guest tests

With no arguments, `smbfs.exe` serves the original synthetic drive.
Run `smbfs_test.exe` against it. The [Win32 test](../../../modules/rostests/tests/smbfs/smbfs_test.c)
checks enumeration and wildcard filters, missing files, handle identity,
independent file positions, reads across block boundaries, EOF and denial of
write access.

For `smbfs_test.exe --remote`, mount a dedicated read-only test share
containing the following files. Use zero-based byte offsets.

- `hello.txt` contains the ASCII text `Hello from SMBFS!` followed by CRLF.
- `documents\example.bin` contains 65,573 bytes with value `i % 251`.
- `documents\café.dat` contains 262,181 bytes with value
  `(i * 31 + (i >> 8) + 11) & 255`. This extra file distinguishes a remote
  mount from the built-in fixture.

For `smbfs_test.exe --watch`, use a disposable share with a nonempty
`Welcome.txt` and no `watch-test.txt`. When the test prints
`SMBFS watch ready`, create `watch-test.txt` on the server within 20 seconds.
The test checks Notepad's open mode, a directory rescan and cancellation
of a second watch. Remove the test file after the run.

For `smbfs_test.exe --write`, use a disposable writable copy of the same
fixture and mount with `--write`. The test creates `smbfs-qa`, writes a
262,181-byte file and edits nine bytes starting at offset 262,141. It reads
the whole file to verify the edit across the 256 KiB boundary. It restores
the original bytes, flushes, checks a create collision, renames the file,
verifies the contents and removes the file and directory. It leaves a new
`proof.bin` in the root for server-side comparison with `documents\example.bin`.
Start each run with both test names absent.

## Limits

The [worker](../../../base/applications/network/smbfs/remote.c) holds up to
128 open files or directory snapshots. Server file IDs are separate from
per-open handles. The [buffered IOCTLs](../../../sdk/include/reactos/smbfs.h)
carry one batch at a time with up to 256 KiB per read or write. Only
write requests and successful read replies carry file data. The driver
and worker must come from the same build.

The worker submits up to four asynchronous 64 KiB SMB requests per batch,
subject to server credits and negotiated transfer sizes. A 64 KiB call normally
uses one request. The worker drains the batch before replying, so a flush
or close cannot overtake writes. A short read returns
only the contiguous prefix. A failed batch can leave some writes on the
server. Queue and reply waits each have a 30-second limit.

For nonrecursive directory watches, the worker checks one open directory
after each idle wait of 250 ms. It compares the listing with the previous
snapshot and asks the shell to rescan when names, sizes, timestamps or
attributes change. This works with servers that lack SMB2 `CHANGE_NOTIFY`.
It can miss transient changes between checks. Heavy activity or many
watches can delay updates. The driver returns a rescan indication without
individual filenames.

Use small, trusted lab shares. Directory enumeration uses a snapshot.
For a listing without delete access, the worker closes the directory
handle before collecting the snapshot. A combined list and delete open
requires the server to allow a second open for the listing.
The driver accepts at most 65,536 entries per directory.
The bridge accepts up to 511 UTF-16 path units and 255 per component.
It skips entries marked as reparse points, but server-side path resolution
can still follow links. Rely on server permissions for access control.
The prototype has synthetic volume metadata and no UNC provider, automatic
reconnect or server functionality. It does not implement supersede,
delete-on-open or setting an arbitrary end of file. The synthetic drive
always stays read-only.

## Credits

Samuel Serapion contributed the SMBFS bridge, user-mode worker, asynchronous
transfers and guest tests in 2026. In 2027 he added support for Notepad's
`OPEN_ALWAYS` requests and directory change notifications in Explorer.
He traces this effort to his earlier work on SMB support for ReactOS in 2011.

The redirector builds on ReactOS RDBSS and RxCE, whose source headers
credit the ReactOS Team and Pierre Schweitzer.

The worker links [libsmb2 7.0.0](../../../sdk/lib/3rdparty/libsmb2/COPYING)
by Ronnie Sahlberg and contributors. See the individual source headers and
[LGPL terms](../../../sdk/lib/3rdparty/libsmb2/LICENCE-LGPL-2.1.txt).
The library includes the RSA Data Security, Inc. MD4 Message-Digest Algorithm
and Colin Plumb's MD5 implementation with changes by Ian Jackson.
