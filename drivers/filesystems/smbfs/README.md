# SMBFS synthetic drive

This opt-in prototype exercises a user-mode filesystem through RDBSS.
It has no network transport or credentials. It does not load at boot or install
on the normal media.

## Build and run

Run `ninja smbfs_driver smbfs` in the configured build directory. The outputs
are `drivers/filesystems/smbfs/smbfs.sys` and
`base/applications/network/smbfs/smbfs.exe`. A build with
`ENABLE_ROSTESTS=ON` also provides the explicit target `smbfs_test` under
`modules/rostests/tests/smbfs`.

Use a disposable ReactOS guest with an unused Z: and administrator access.
Load the driver as a demand-start filesystem driver in that guest only.
Start `smbfs.exe` in the foreground. From another guest console run
`smbfs_test.exe`, or try the following.

```bat
dir Z:\
type Z:\hello.txt
dir Z:\documents\*.bin
```

Ctrl+C or Ctrl+Break stops the worker. Closing the controlling handle
detaches the mapping, including when the worker dies. The driver stays
resident until the guest shuts down. Reopen the worker to mount again.

## Scope

The [worker](../../../base/applications/network/smbfs/smbfs.c) supplies
lookups, directory entries and bytes. The driver maps file IDs and a mount
generation to RDBSS opens. The [buffered IOCTLs](../../../sdk/include/reactos/smbfs.h)
carry values only. One request can be outstanding. Each data reply returns up to
4096 bytes. The queue and reply waits each have a five-second limit.

The [Win32 test](../../../modules/rostests/tests/smbfs/smbfs_test.c) checks
the remote volume, directory filtering, missing paths, independent opens,
file identity, EOF, multi-block and offset reads, and denied write access.
The root contains `hello.txt` and `documents\example.bin`. The latter contains
65,573 bytes with byte value `offset % 251`.

This is a fixed read-only test tree for one logon. There is no UNC provider,
general-purpose mount interface, persistent storage, or server. No SMB
dialect is enabled by this component. Keep it confined to disposable guests.
