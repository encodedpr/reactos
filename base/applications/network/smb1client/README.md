# Optional SMB1 client

Run `ninja smb1client` in the Router i386 RosBE GCC build directory.
The target is excluded from normal builds and installation media. Use it
only with an isolated legacy server. There is no SMB1 fallback in smbclient.

```text
smb1client negotiate 10.0.2.3
smb1client -U labuser ls 10.0.2.3 routertest
smb1client -U labuser get 10.0.2.3 routertest source.bin copy.bin
smb1client -U labuser put 10.0.2.3 routertest copy.bin proof.bin
```

The first command checks NT LM 0.12 without credentials. File commands
read one password line from standard input. Add `-W DOMAIN` after the
username for an explicit domain. Servers must support extended security,
Unicode and SMB signing. Use direct TCP over IPv4, normally port 445.
Paths are share-relative. Transfers require new destinations, support
files below 4 GiB and can leave a partial file on error.

Samba-TNG 0.5-rc1 served as a behavioral reference for NT1 negotiation,
directory searches, opens and transfers. The implementation uses the
existing libsmb2 7.0.0 private NTLMv2 and MD5 interfaces. Recheck the
provider integration when updating that library. No archived binary or
SMB1 provider is linked into the modern client.
