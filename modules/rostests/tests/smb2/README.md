# SMB2 client test

From a RosBE i386 GCC build with `ENABLE_ROSTESTS=ON`, run
`ninja smb2_test`. The executable is under `modules/rostests/tests/smb2/`
in the build tree. Both targets are excluded from the default build and
the test is not installed on the boot media.

- `smb2_test.exe` checks the linked library version, initializes a client,
  parses an SMB 3.1.1 URL and checks that the parser rejects SMB 1.0.
  It makes no server connection.
- `smb2_test.exe --guest SERVER EXPECTED_SHARE` connects to IPC$ on an
  isolated lab server and checks for an exact UTF-8 share name in the
  level 0 enumeration. Use a disposable fixture that already permits
  anonymous enumeration. The test supplies no password and does not read
  or write files on the share.
- `smb2_test.exe --transfer 2.1 SERVER SHARE` or
  `smb2_test.exe --transfer 3.1.1 SERVER SHARE` requires that exact dialect
  for enumeration and file I/O. Use a fresh, disposable writable lab share.
  The test downloads and checks `from-server.bin`, creates and flushes
  `from-router-0210.bin` or `from-router-0311.bin`, then reopens and checks
  every byte. It refuses to overwrite an existing upload. Retain the upload
  for an independent comparison on the server.

Each fixture file contains 262181 bytes, including a short final block.
Generate the server input with seed 11 and verify the upload with seed 97.

```python
def fixture(seed):
    return bytes((i * 31 + (i >> 8) + seed) & 255 for i in range(262181))
```

Exit codes are 0 for success, 1 for test failure and 2 for invalid arguments
or an inherited `NTLM_USER_FILE`. Keep that variable unset in the test guest.
The client uses its own user-mode transport. This does not exercise a native
UNC redirector, mapped drives or the system authentication providers.
