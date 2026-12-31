# SMBFS read-only drive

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

The syntax is `smbfs.exe -U USER [-W DOMAIN] [-e] SERVER SHARE`. Supply
a nonempty password at the hidden prompt or through one UTF-8 stdin line.
Keep passwords off the command line and unset `NTLM_USER_FILE`.
Signing is required. Omitting `-e` allows signed SMB2/3 without requiring
encryption. There is no SMB1 negotiation or guest option.

Use another console to read files, for example `dir Z:\` or
`type Z:\hello.txt`. The worker accepts no write operations.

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

## Limits

The [worker](../../../base/applications/network/smbfs/remote.c) holds up to
128 open files or directory snapshots. Server file IDs are separate from
per-open handles. The [buffered IOCTLs](../../../sdk/include/reactos/smbfs.h)
carry one request at a time with up to 4096 bytes per read reply. Queue
and reply waits each have a 30-second limit. The driver and worker must
come from the same build.

Use small, trusted lab shares. Directory opens collect the full listing.
The driver accepts at most 65,536 entries per directory.
The bridge accepts up to 511 UTF-16 path units and 255 per component.
It skips entries marked as reparse points, but server-side path resolution
can still follow links. Rely on server permissions for access control.
The mount is read-only, uses synthetic volume metadata and has no UNC
provider, automatic reconnect or server functionality.

## Credits

Samuel Serapion contributed the SMBFS bridge, user-mode worker and guest
tests in 2026. He traces this effort to his earlier work on SMB support
for ReactOS in 2011.

The redirector builds on ReactOS RDBSS and RxCE, whose source headers
credit the ReactOS Team and Pierre Schweitzer.

The worker links [libsmb2 7.0.0](../../../sdk/lib/3rdparty/libsmb2/COPYING)
by Ronnie Sahlberg and contributors. See the individual source headers and
[LGPL terms](../../../sdk/lib/3rdparty/libsmb2/LICENCE-LGPL-2.1.txt).
The library includes the RSA Data Security, Inc. MD4 Message-Digest Algorithm
and Colin Plumb's MD5 implementation with changes by Ian Jackson.
