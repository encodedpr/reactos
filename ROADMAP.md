# ReactOS Router Edition

Build an opt-in IPv4 router that can serve a wired LAN and wireless clients.
The current i386 prototype connects two isolated Ethernet links in QEMU.
Keep ordinary ReactOS installations in host mode.

## What the lab has proved

The unmodified i386 Debug build at `9425bc517909` boots with two Intel
82540EM adapters. Both accept DHCP leases and answer pings to their own
addresses. The router worktree build includes `ENABLE_ROSTESTS=ON`. The
measurements below come from the host packet tests. The full guest suite
has not run.

| System in the router position | Forwarded out of 10 | Incorrect local echo replies | Interpretation |
| --- | ---: | ---: | --- |
| Stock ReactOS | 0 | 10 | Host incorrectly answers transit traffic |
| ReactOS router worktree baseline | 0 | 10 | Reproduces the stock behavior |
| ReactOS host-mode fix | 0 | 0 | Both gateways answered before and after the probes |
| ReactOS host-mode fix, delayed WAN DHCP | 0 | 0 | WAN recovered from a temporary address |
| ReactOS with IPEnableRouter = 0 | 0 | 0 | IP Helper reported host mode and 0 datagrams |
| ReactOS with IPEnableRouter = 1 | 10 | 0 | Routing enabled on the same driver |
| Minimal Debian 13, forwarding off | 0 | 0 | Host control |
| Minimal Debian 13, forwarding on | 10 | 0 | Router control |

The i386 host-mode build uses the local TCP/IP changes on top of
`9425bc517909`. Stock ReactOS also replied to all eight probes for
broadcast, multicast and external loopback destinations. The fixed build
replied to none. Both fixed runs used broadcast DHCP on LAN and unicast
DHCP on WAN. In the delayed run the WAN peer withheld replies for 25
seconds. The guest switched from `169.254.1.47` to `192.0.2.1`.

The Debian reference uses a small Debian 13.6 userspace, an installed
WSL2 Linux kernel booted directly by QEMU, static addresses and VirtIO NICs.
It validates the packet test across both forwarding states. Repeat with a
pinned Debian kernel and matching Intel NICs before comparing driver
behavior or performance.

The first two registry trials used the same i386 driver and differed by one
byte in the installation INF. Both passed five packet tests and five
read-only API checks. In router mode each link carried five ICMP requests,
one 1500-byte IPv4 datagram with DF set after ARP resolution, and two
existing UDP fragments. The probes verified Ethernet addresses, TTL,
checksums and payload. Neither mode leaked the invalid UDP probes.

The expanded suite uses scripted TCP peers and a separate mixed-MTU test.
Each configuration passed nine packet tests and five IP Helper checks.
Both links acquired leases with the correct client MAC on every DHCP
request. The capture totals below exclude locally generated ICMP errors.

| Configuration | Transit ICMP | TCP segments | UDP frames | Generated errors | IP Helper datagrams |
| --- | ---: | ---: | ---: | ---: | ---: |
| Host, two E1000 adapters | 0 | 0 | 0 | 0 | 0 |
| Router, two E1000 adapters | 10 | 18 | 6 | 4 | 34 |
| Router, E1000 LAN and RTL8139 WAN | 10 | 18 | 8 | 5 | 35 |

In the last row the router split one input datagram into two output frames.
The forwarding counter therefore reports one fewer datagram than the
number of transit frames captured.

The gateway trial installed a default route with metric 1, then two
`198.51.100.0/24` routes with metrics 15 and 9. Captures showed the
metric-9 gateway receiving the subnet traffic. Removing both specific
routes moved that traffic to the default gateway. All six probes passed
before and after deletion. Neither link attempted ARP for an off-link
destination. The router rejected a route through its own WAN address.

Debian peers on both links verified UDP exchanges and 256 KiB TCP
transfers in each direction through both the connected and gateway
configurations. In host mode both peers reached their local gateway,
attempted both protocols and received zero transit bytes.

Both Windows trials were inconclusive. Server 2003 exited before the
two-link check. Windows 7 reached the desktop and was installing drivers
when the 80-second trial ended. Both base disks remained unchanged.

## Test topology and pass criteria

```text
LAN peer             system under test                    WAN peer
192.168.50.10/24 --- 192.168.50.1 | 192.0.2.1 --- 192.0.2.10/24
                     LAN          | WAN
```

Use the same role, addresses and packet checks for each OS. Keep the two
networks isolated from physical interfaces and hypervisor NAT. Bind roles
to MAC addresses. The current test peers supply addresses to ReactOS. In
the service tests, turn off the LAN peer's DHCP server and make it a client.

1. Require a valid response from both local gateway addresses before scoring
   transit. Treat an incomplete boot, missing NIC or blocked probe as inconclusive.
2. Send five numbered ICMP requests each way. Capture traffic on both links.
   With forwarding disabled, expect zero crossings and zero local replies
   to transit requests.
3. With forwarding enabled, NAT disabled and the test traffic explicitly
   allowed, require all ten requests on the opposite links. Check the
   original IP endpoints, sequence, payload, rewritten Ethernet addresses,
   valid checksums and TTL change from 64 to 63. Reject local echo replies.
4. Start a scripted TCP exchange from each link. Require the handshake,
   request, response and orderly close. Each next segment depends on the
   preceding segment arriving on the correct interface with valid checksums,
   addresses, TTL, sequence and acknowledgment numbers.
5. Check ICMP error replies on the original link. Verify the quoted input,
   error code, checksums, source address and next-hop MTU. Reject errors in
   response to ICMP errors and non-initial fragments.
6. Use an Intel E1000 on LAN and a Realtek RTL8139 on WAN to test a smaller
   outgoing MTU. A 1,504-byte IPv4 packet with DF must elicit an MTU of
   1,500. Without DF, require payloads of 1,480 and 4 bytes, fragment
   offsets 0 and 185, and one TTL decrement in both fragments.
7. Use `route add` to install a default route through `192.0.2.10` and
   competing routes to `198.51.100.0/24` through `.10` and `.20`. Check the
   active table on COM2, the Ethernet next hop and the unchanged IP endpoints.
   Check return traffic and TTL errors via each gateway. Remove the specific
   routes and repeat through the default. Reject a gateway set to the
   router's own WAN address.
8. With the Debian socket peers enabled, send UDP requests and responses
   and transfer 256 KiB of TCP data each way. Discard one TCP data segment
   per direction, observe the retransmission and check the SHA-256 digest.
   In host mode require both local gateway pings and zero transit deliveries.

### Reference systems

- **ReactOS** is the development target. Run the stock control and candidate
  on the same virtual hardware after each networking change.
- **Minimal Debian** is the primary reference. Keep one image with selectable
  forwarding off and on. Use separate disposable instances for LAN and WAN
  clients when testing real applications, leases and sustained traffic.
- **Windows Server 2003 and Windows 7 x86** are brief compatibility checks.
  Give each the router position with two private NICs and a disposable disk
  overlay. Record observed addresses, forwarding state and packet behavior
  when accessible. Stop at setup, driver or boot blockers. Neither system
  gates ReactOS development.

## Implementation milestones

### 1. Correct local delivery

- [x] Classify local unicast, broadcast, multicast and transit traffic in
  [IPv4 receive](drivers/network/tcpip/ip/network/receive.c) before local
  fragment reassembly. Preserve DHCP, loopback and legitimate local delivery.
- [x] Verify that [ICMP](drivers/network/tcpip/ip/network/icmp.c) sends
  no local echo replies for the remote peers, group addresses or a
  loopback destination arriving over Ethernet.
- [x] Pass the forwarding-off control and keep both interfaces reachable.
- [x] Recover a unicast WAN lease after automatic address assignment.
- [x] Keep DHCP client broadcasts on the interface matching the request's
  hardware address. Check both the Ethernet source and DHCP client address.
- [ ] Exercise TCP and UDP listeners on ReactOS itself and test internal loopback.

### 2. Route IPv4 across connected networks and gateways

- [x] Read the existing [IPEnableRouter setting](media/inf/nettcpip.inf)
  at TCP/IP startup. Only a DWORD of 1 enables forwarding. Leave the
  installation default at 0. The key is
  `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`.
- [x] Select the longest matching prefix and then the lowest route metric.
  Drop ties, same-link traffic and sources without a unique return path
  through the ingress interface. This excludes asymmetric routes.
  Resolve the Ethernet next hop separately from the IPv4 destination.
- [x] Report forwarding state through `GetIpStatistics` and
  `GetNetworkParams`. The datagram count measures handoffs to the LAN
  driver. Use captures to verify delivery.
- [x] Send rate-limited ICMP errors for expired TTL, no route and
  oversized packets with Don't Fragment. Check the next-hop MTU according
  to [RFC 1191](https://www.rfc-editor.org/rfc/rfc1191.html).
- [x] Fragment IPv4 packets at the outgoing MTU and forward existing
  fragments without reassembly. Count the incoming datagram once.
- [x] Exercise scripted TCP peers in both directions, including payloads
  and teardown. The peers do not run an operating system TCP stack.
- [x] Verify real TCP and UDP listeners on both Debian peers and retransmission
  after deliberate loss.
- [x] Verify overlapping routes, metric ordering, default gateway fallback
  after deletion, invalid gateway rejection and the ICMP return path.
- [x] Disconnect the WAN cable through QMP, renew the LAN lease during the
  outage and restore forwarding with a fresh WAN lease.
- [x] Install, renew, replace, withdraw and reacquire a DHCP option 3 default
  route. Verify the next-hop MAC and require network unreachable after withdrawal.
- [x] Expire an unresolved ARP queue, discard its old packet and forward a
  fresh one. Follow a gateway MAC announcement and reject an all-zero MAC.
- [x] Exercise the learned-neighbor timeout handler for 909 simulated ticks.
- [x] Exercise four concurrent TCP streams alongside bidirectional UDP.
  Verify data integrity, loss, delivered rates and guest memory readings.
- [ ] Test refragmentation of non-initial fragments.
- [ ] Handle IPv4 options. The prototype currently drops packets with options.
- [ ] Test actual PCI device removal under load, DHCP lease expiry without a
  server, long idle periods and repeated cable changes. Use
  [RFC 1812](https://www.rfc-editor.org/rfc/rfc1812.html) for expected behavior.

Keep forwarding confined to the isolated lab. Both directions are open.
The simulated upstream gateways have no outside connectivity. There is
no firewall or NAT.

### 3. Serve a wired LAN, then enforce gateway policy

#### 3a. Preserve Windows client behavior

Target NT 5.2 on i386 first. Keep the existing [DHCP and Dnscache service
registrations](media/inf/nettcpip.inf) and their startup accounts. Neither
client requires a server role. Installing either server must leave
`IPEnableRouter`, the WAN lease and the host resolver configuration alone.

| Role | Owner | Regression checks |
| --- | --- | --- |
| WAN DHCP client | [dhcpcsvc.dll](base/services/dhcpcsvc) | Initialize and clean up twice, check client structure layout, renew and rebind during LAN requests |
| Host DNS client | [dnsrslvr.dll](base/services/dnsrslvr) through DNSAPI | Literal IPv4, hosts and cache-only queries, caller-owned result cleanup, no packets on a cache miss |
| LAN DHCPv4 server | Optional `dhcpd.exe` service | Scope, lease ownership and persistence, UDP/67 on the selected link |
| LAN DNS server | Optional `dnsd.exe` service | Lease A/PTR records, UDP and TCP/53, bounded forwarding |

- [x] Compare i386 export names and ordinal indexes, generated definitions,
  specs, client headers, service registrations and both client RPC definitions.
  Check DHCP option structure layout at compile time.
- [ ] Check undocumented behavior with the same binaries on Server 2003
  and ReactOS. Exercise WAN renewal while serving LAN requests.
- [ ] Run the existing Winsock broadcast and DNSAPI local controls alongside
  the new tests. Record the OS, build, service configuration and upstream
  identity. Distinguish a missing test dependency from a failed assertion.

#### 3b. Native DHCPv4 server

Start with one explicitly enabled static LAN adapter selected by name and
one scope. Require a unique live binding and validated subnet, range,
exclusions, reservations, lease duration, router, DNS servers and domain.
Reject invalid or ambiguous configuration. Stop serving on address loss.
Use the bound UDP/67 socket for unicast replies and for limited broadcasts
on ReactOS. On Server 2003, check that the subnet broadcast route selects
the configured LAN interface. Use a privileged raw socket for this route
and retain 255.255.255.255 as the IPv4 destination with TTL 1. Clients
without a lease may ignore a subnet-directed broadcast. Never fall back
to broadcasting on all adapters. Verify the ingress link even when a packet
arriving on WAN targets the LAN address.

- [x] Match DISCOVER, OFFER, REQUEST and ACK or NAK to the correct client.
  Use option 61 when present and hardware type and address otherwise. The
  transaction ID identifies an exchange. Test two clients sharing an ID,
  a renewal with a new ID and a client selecting another server.
- [x] Check lease renewal at T1, rebinding at T2, release and reuse,
  a delayed release from the previous owner and exhaustion through renewal.
- [ ] Complete coverage of INIT-REBOOT, INFORM without allocation,
  RELEASE, DECLINE and address quarantine. Test pool exhaustion, duplicate
  requests, truncated options and invalid client identities. Keep reserved
  addresses out of the dynamic pool. Check broadcast and unicast replies,
  options 1, 3, 6, 15, 51, 53, 54, 58, 59 and 61 where applicable.
- [x] Write a replacement snapshot before ACK. Check reload, expiry and
  visibility of committed names to DNS.
- [ ] Interrupt a renewal during a guest restart. Verify recovery on FAT32
  and confirm a failed write prevents an ACK on the wire.
- [x] Run simultaneous LAN discovery and WAN renewal in the isolated lab.
  Require no LAN server replies on WAN and no offers or ACKs on LAN for
  the router's WAN hardware address, even if the upstream server wins.
  Test with a delayed upstream offer. Leave relay, PXE, multiple scopes
  and DHCPv6 for later milestones.

Use [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131),
[RFC 2132](https://www.rfc-editor.org/rfc/rfc2132) and
[RFC 6842](https://www.rfc-editor.org/rfc/rfc6842) for the wire contract.
Compare dnsmasq on Debian. Reuse existing packet definitions where suitable.
The separate [rosapps server](modules/rosapps/applications/net/dhcpd)
now checks client and address, accepts a new transaction ID on renewal and
reads option 50 from the request. The new service uses its own lease engine.

#### 3c. Native DNS forwarder with selected Unbound routines

Serve the selected LAN on UDP and TCP port 53. Use an explicit numeric
upstream address and port, separate from the listener. Adapt only the
wire name walker and record length checks from Unbound 1.26.3. Keep
recursion, validation and caching on the upstream resolver. Never resolve through the
host's configured DNS chain as a fallback. Reject self-referential targets.
Keep local records usable during upstream outages.

- [ ] Reconcile forward and reverse lease records at startup and on changes.
  Validate host labels, handle duplicates deterministically and cap TTL at
  remaining lease lifetime. Remove records on release, decline and expiry.
  Answer local misses locally, including the configured reverse zone.
- [ ] Verify arbitrary record types, EDNS, TCP framing, truncation and TCP
  retry, mismatched replies, bounded outstanding queries, timeout and
  SERVFAIL. Validate the upstream endpoint, ID and question before replying.
  Require silence on WAN including requests for the LAN address.
- [x] Test against an isolated DNS peer with fixture zones and no external
  resolution. Keep Unbound's service, event loop and WSAPoll dependency
  out of the image. Preserve the source and binary redistribution notices.

Follow [RFC 5625](https://www.rfc-editor.org/rfc/rfc5625),
[RFC 7766](https://www.rfc-editor.org/rfc/rfc7766) and
[RFC 8375](https://www.rfc-editor.org/rfc/rfc8375). Keep server-specific
tests separate from the public DHCP client and DNSAPI tests.

##### Build and test the prototype

In an i386 RosBE build configured with `ENABLE_ROSTESTS=ON`, build
`ninja dhcpd dnsd tcpip dhcpcsvc dnsrslvr dnsapi dhcpd_apitest dnsd_apitest dhcpcsvc_apitest dnsapi_apitest`.
The five native cases are `dhcpd_apitest Lease`, `dnsd_apitest Wire`,
`dnsd_apitest Forward`, `dhcpcsvc_apitest client` and `dnsapi_apitest DnsQueryLocal`.
Forward uses two loopback listeners on temporary ports. The client tests
exercise the DLLs of the OS running them.

The five cases passed 284 checks on an i386 build run on Windows. A separate loopback
fixture linked the service objects with a simulated adapter and SCM, wrote
and reloaded leases, and checked local A/PTR, upstream reply matching, TCP
retry and timeout recovery.

The i386 services also started under the Service Control Manager on both
ReactOS and Windows Server 2003. Use separate private LAN and WAN links,
an upstream DNS and HTTP peer with a return route, and no Internet access.
Check the DHCP ACK, gateway ping, DNS A response and routed HTTP request
against both client logs and packet captures. The UDP regression requires
a separate client. A listener bound to the LAN address must send its
unicast response to the next hop's MAC while keeping the bound source IP.
Loopback alone missed this failure.

ReactOS, Server 2003, Windows 7 and minimal Debian 13.6 clients passed
these checks with each router OS. The original Server 2003 runs also
sent 13 duplicate DHCP broadcasts on WAN. After the egress fix the
Server 2003 rerun recorded 14 broadcasts and one unicast on LAN. No
DHCP replies appeared on the WAN adapter or at the upstream guest.
Check both captures for every run, including traffic before login.
Require a successful upstream DNS query so an idle WAN cannot pass.

The two-link ReactOS fixture also checked WAN DHCP and DNS request
rejection, including requests to the LAN address. Stopping both services
silenced the listeners. Restarting them restored the committed lease and
its DNS name. The LAN and WAN recovered after separate cable changes.
Persist the static IPAddress and SubnetMask multi-strings as NetCfg does
before testing reconnect. A live address alone is lost on disconnect.
The WAN client acquired a new lease while LAN discovery and local DNS
remained available. A local copy of a DHCP broadcast must use the sending
address or, before assignment, the client adapter's hardware address.

Test upstream timeout and recovery, repeated queries, UDP truncation and
TCP retry against the isolated peer. Check that repeated external questions
reach the upstream resolver, which owns the cache. Keep packet loss and
retry counts separate from successful responses in mixed-client runs.

Build `ws2_32_apitest` and run `udpqueue` for the loopback burst and
post-drain checks. Also run three LAN clients issuing six simultaneous
queries per batch, half local and half forwarded. Before serialization
per UDP endpoint, TCP/IP dropped ten datagrams during AFD receive reposts.
Their transaction IDs matched the missing replies. With the fix, two
65-second runs answered 1,848 and 2,016 timed queries without retries.
Both runs renewed nine leases, reassigned the expired fourth address
and left service handle counts unchanged. These runs exercise recovery
and burst delivery at about 30 queries per second, not maximum throughput.

The forwarder handles one query at a time and one
question per TCP connection. ReactOS uses a predictable
`RtlGenRandom` implementation for the upstream transaction ID. Keep this
build on isolated networks until the randomness source is qualified.

##### Configure a disposable ReactOS guest

Set `ENABLE_ROUTER_SERVICES=ON` in the image build to include both binaries.
The default is off. Registration and startup are manual. Use the matching
`tcpip.sys`. Under `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\RouterLan`
set the following values. Use canonical dotted decimal for IPv4 addresses.

| Service | REG_SZ values | REG_DWORD values |
| --- | --- | --- |
| Both | `Adapter` from `GetAdaptersInfo().AdapterName`, unique static LAN `Address`, `Domain` such as `home.arpa` | None |
| DhcpServer | `PoolStart`, `PoolEnd`, `Router`, `Dns` | `LeaseSeconds` from 8 through 4294967294 |
| DNS | `Upstream` for the isolated resolver | `UpstreamPort` from 1 through 65535 |

Keep the 1–256 address pool on the LAN subnet and exclude the server and
router. Set `Dns` to the LAN address to advertise DNSD. Under the optional
`Reservations` subkey, use pool addresses as value names and six MAC bytes
as REG_BINARY data. Six FF bytes exclude an address. The upstream endpoint
must differ from the LAN listener. DNSD has no fallback to the host resolver.

Reboot after setting or changing `Address`. At startup TCP/IP reads that value
and drops packets to it arriving on a different non-loopback interface,
before reassembly. This applies to all protocols for that address, even
while the services are stopped. Leave the key absent for normal host mode.
In a fresh guest with neither server role registered, run once as administrator

```bat
sc.exe create DhcpServer binPath= "%SystemRoot%\system32\dhcpd.exe" start= demand
sc.exe create DNS binPath= "%SystemRoot%\system32\dnsd.exe" start= demand
sc.exe start DhcpServer
sc.exe start DNS
```

DHCPD owns `%SystemRoot%\System32\drivers\etc\router.leases`. DNSD reads
this versioned snapshot on local queries. DHCPD ignores expired leases and
pending offers on restart. It refuses an invalid snapshot, a changed pool
or a changed reservation for a live entry. Preserve the original snapshot
and restore the matching configuration before retrying.

#### 3d. Gateway policy and administration

- [ ] Evaluate [NPF](https://github.com/rmind/npf) for stateful filtering
  and NAT. Compare [Espressif NAPT](https://github.com/espressif/esp-lwip/blob/2.2.0-esp/src/core/ipv4/ip4_napt.c)
  and [FreeBSD libalias](https://github.com/freebsd/freebsd-src/tree/main/sys/netinet/libalias)
  as translation alternatives. Choose one implementation after packet tests.
- [ ] Reject unsolicited WAN traffic by default. Verify return traffic,
  concurrent mappings, timeouts, port forwards and behavior after link loss.
  Test filtering separately from translation.
- [ ] Qualify [wolfSSHD](https://github.com/wolfSSL/wolfssh) for LAN-only
  administration with per-install host keys and public-key login. Retain
  console recovery. Test time sync, event logs and service restart.
- [ ] Pin package source revisions, licenses, hashes, build recipes and
  patches. Check imports, installation, reboot persistence and recovery
  before including a package in the image.

### 4. Qualify wired LAN and wireless LAN independently

| Target | Test | Evidence required |
| --- | --- | --- |
| Wired LAN | Two e1000 adapters first, then PCnet, RTL8139 or VirtIO | Correct roles after reboot and cable changes, loss, throughput, latency and memory under sustained load |
| WLAN through a bridge | Real Wi-Fi client on an isolated AP connected to the LAN, with AP DHCP and NAT off | Association, lease, DNS, routed traffic, policy enforcement and reconnect after radio loss |
| Native WLAN client | One supported radio and driver, with a compatible supplicant | Scan, secure association, address acquisition, reconnect and route recovery |
| Native WLAN access point | AP-capable driver, firmware and authentication backend | WPA2 or WPA3, multiple clients, key renewal, client isolation and recovery |

An Ethernet-backed bridge demonstrates wireless client service. Native
Wi-Fi requires evidence from the radio and driver. Record results separately.

### 5. Long-term hardware target — GL.iNet GL-X3000

First use an isolated GL-X3000 as a reference router and then as a bridged
AP for the ReactOS LAN. Measure wired and wireless performance separately.
Keep the current firmware recoverable and the lab away from production links.

Running ReactOS directly on this board is a separate ARM64 port. The i386
ISO cannot boot on the MediaTek MT7981 platform. Consult the OpenWrt
[board definition](https://github.com/openwrt/openwrt/blob/main/target/linux/mediatek/dts/mt7981a-glinet-gl-x3000.dts)
and [bootloader configuration](https://github.com/openwrt/openwrt/blob/main/package/boot/uboot-mediatek/Makefile).

1. Confirm the exact board revision, boot chain, memory map, serial console,
   storage layout and recovery procedure on a spare unit.
2. Demonstrate a reversible RAM boot, serial diagnostics, interrupts, timers
   and memory management before considering persistent storage changes.
3. Bring up Ethernet MACs and PHYs, then repeat the wired acceptance tests.
   Qualify radio firmware and native WLAN separately. Defer cellular and
   multi-WAN testing until the wired and wireless baselines are stable.

### ARM64 cross-build status

At `9425bc517909`, MSVC 19.44 produced ARM64 PE files for `route`,
`ipconfig`, `ping`, `notepad` and `dnsapi`. This checks compilation and
linking only. The DNS API and DHCP client are separate from the planned
router services.

The first network build exposed three porting tasks before board testing.

- Add and test ARM64 byte-order handling in
  [tcpip.h](drivers/network/tcpip/include/tcpip.h) for `tcpip`.
- Implement ARM64 aliases in [alias.inc](sdk/include/asm/alias.inc) for
  the `oldnames` library used by `dhcpcsvc`.
- Provide an ARM64 [HAL](hal/CMakeLists.txt) and its import library.
  Both `ndis` and `e1000` stopped at the link step on missing `libhal.lib`.
  The emulated E1000 and the MT7981 Ethernet hardware need separate drivers.

From an x64-hosted ARM64 MSVC shell with Ninja, Bison, Flex and CMake
with `cmcldeps.exe`, repeat the passing build and the separate network probe.

```cmd
cmake --preset msvc-arm64-debug -DENABLE_ROSTESTS:BOOL=ON -DENABLE_ROSAPPS:BOOL=ON
cmake --build output-VS-arm64 --target route ipconfig ping notepad dnsapi
cmake --build output-VS-arm64 --target ndis tcpip e1000 dhcpcsvc -- -k 0
```

## Reproduction and evidence

Build `bootcd` from an independent i386 Debug build directory. In the sibling
`ros-vm-tests` repository, run only the dedicated ReactOS test module.

```powershell
$env:VMTEST_TARGETS = 'targets-router.toml'
foreach ($mode in 'router', 'forwarding', 'gateway', 'mtu') {
    $env:VMTEST_TARGET = $mode
    python -m pytest -v -s tests/test_router.py
    if ($LASTEXITCODE) { break }
}
```

The `router` target boots the original image. The `forwarding` target changes
one digit of the TCP/IP service INF in a private image under ignored
`results/`. The `mtu` target uses that same change with an RTL8139 WAN.
The `gateway` target adds temporary routes through the English LiveCD's
Run dialog and reads the table from COM2. All four use the same driver.
The `stock` target runs the separate
unmodified build and is expected to fail echo suppression checks.
Run `iphlpapi_apitest GetIpStatistics` in the guest for the read-only API
check when the image includes ReactOS tests.

For real socket tests set `$env:VMTEST_ROUTER_SOCKETS = '1'` before running
`router`, `forwarding` or `gateway`. The optional test uses an existing
Debian WSL2 installation with Python 3, `unshare`, `ip`, `ping` and TAP support.
Allow a slot for WSL2 alongside QEMU. Each peer starts in its own temporary
network namespace, verifies that only loopback exists, then creates one TAP.
In `gateway` mode the WAN peer listens at `198.51.100.20` behind `192.0.2.20`.
No test software is installed on ReactOS. Remove the variable with
`Remove-Item Env:VMTEST_ROUTER_SOCKETS` for the packet-only tests.

### Recovery and traffic tests

Use the same isolated targets file as above. With WSL2 running, reserve
both lab slots for the load and speed tests. The two Debian endpoints share one WSL2
instance and use separate network namespaces.

```powershell
$env:VMTEST_TARGETS = 'targets-router.toml'
$env:VMTEST_TARGET = 'recovery'
python -B -m pytest -p no:cacheprovider -q -s tests/test_router_recovery.py
$env:VMTEST_TARGET = 'load'
python -B -m pytest -p no:cacheprovider -q -s tests/test_router.py
$env:VMTEST_TARGET = 'speed'
python -B -m pytest -p no:cacheprovider -q -s tests/test_router.py
```

The recovery test supplies short renewal timers on the isolated DHCP
servers. The LAN renews every five seconds. WAN renewals keep gateway
`192.0.2.30`, replace it with `192.0.2.31`, withdraw option 3 and offer
`192.0.2.32` for the ARP tests. The WAN cable then stays disconnected for
ten seconds. The test requires a new WAN ACK and successful transit via
`192.0.2.31` after reconnect. No manual network reset is performed.

The load test uses two paced TCP streams and 20 numbered UDP datagrams
per second in each direction for 32 seconds. It checks both stream
digests, at least 0.5 Mbit/s of TCP delivery per direction, at most six
missing datagrams out of 640 per direction and zero duplicates. The
built-in ReactOS `memory` command reports free physical RAM over COM2.
The test allows at most 10 MiB of net free RAM reduction as a smoke check.
Use the same number of samples in a quiet guest for comparison.

The speed target sends exactly 100 decimal megabits (12,500,000 bytes)
over TCP from LAN to WAN, then from WAN to LAN. It disables deliberate
loss and pacing. Each timer starts after TCP connection setup and stops
when the sender receives the receiver's SHA-256 digest. The sender and
receiver check length and integrity. The result includes the cost of the
WSL2 packet relay and QEMU emulation.

### Recovery build results

The i386 Debug build in `output-MinGW-i386/forwarding-04/` uses the
Windows-compatible `IPEnableRouter` switch and keeps the installation
default at zero. The base boot CD SHA-256 is
`e39b2a5cc6c1760903cac1fc4aca50e60277075d99c1f7c92bf34c0328d7f811`.
See `provenance.json` there for source patches, tool versions, component
hashes, capture hashes and exact local result paths.

- The previous build failed the withdrawal and MAC change probes in
  `20261227-001008-y2meb1_e-recovery`. The new build passed all six
  recovery tests in `20261227-001638-iw4p0owt-recovery`.
- The LAN and WAN peers sent 16 and 6 DHCP ACKs respectively. During the
  ten-second disconnect all eight LAN pings succeeded, LAN DHCP renewed
  and no transit packet crossed. After reconnect the test verified a new
  lease, a WAN ping and a forwarded packet within 12.35 seconds, including
  the test's two seconds of observation time.
- The three-tick unresolved queue timeout ran in the VM. The local
  `recovery-unit.py` harness calls the driver timer routine with mocked
  dependencies. It checks solicitation at ticks 900, 903 and 906, learned
  entry expiry at 909 and retention of a permanent entry.
- Four TCP streams delivered 4 MiB per direction at 1.032 Mbit/s per
  direction over a 32.5 second observation window. Both sides received
  640 of 640 UDP datagrams without duplicates. Across six samples, free
  guest RAM declined by 304 KiB under load and 200 KiB at idle. A single
  pair of short runs cannot establish long-term memory stability.

The unpaced transfer in `20261227-002513-gta5o9zv-speed` used the same
forwarding image. Each payload contained exactly 12,500,000 bytes.
The local `verify-egress.py` script reassembled the outgoing packets for
each stream. Both SHA-256 digests matched the sender and receiver.
Each capture contained 8,633 TCP data segments with no repeated starting
sequence numbers for the measured transfer.

| Direction | Seconds | Application throughput |
| --- | ---: | ---: |
| LAN to WAN | 1.520 | 65.77 Mbit/s |
| WAN to LAN | 1.530 | 65.38 Mbit/s |

These rates include the WSL2 relay and QEMU TCG with packet capture.
They describe one transfer per direction on the test host.

### Earlier reference runs

The earlier reference trials used the same numbered transit probes. The
local `ros-vm-tests-router/results/reference-17bf253e/` directory contains
the Debian image recipe, reference runner, logs and captures.

Retain the OS and harness revisions, local changes, image and kernel hashes,
NIC models, forwarding and firewall settings, serial logs, both captures and
test results for each run. The baseline harness was based on `17bf253e2798`
with local router tests. The ReactOS baseline ISO SHA-256 is
`da8864d9745847fe6c57f46338b9c78e4a8cd7a6639f8fb179ff330eac0c5ce3`.

The baseline copy is in `output-MinGW-i386/baseline-da8864d97458/`.
The earlier host-mode ISO SHA-256 is
`87ff49263282f261ad2668cc1104d0346295a33aefb384b8f27db9cbea990a12`.
See `output-MinGW-i386/host-mode-02/` for the source patch, build record
and delayed DHCP runner. The harness retains the matched stock, host-mode
and delayed captures under `results/20261226-221941-stock/`,
`results/20261226-222647-router/` and `results/20261226-222746-router/`.

The gateway build and its matching local patches are recorded in
`output-MinGW-i386/forwarding-03/provenance.json`. The i386 Debug boot CD
SHA-256 is `7fb65f80f6a7ec7fab7045ee17098aacd7719bef17f9beeaba1e99f65b42576a`.
The four configurations passed all 40 applicable checks. The mixed-MTU
run used only packet probes. Each other run included the socket peers.

| Target | Passed | Local result directory in `ros-vm-tests/results/` |
| --- | ---: | --- |
| Default host | 10 | `20261227-000153-ubsj304p-router` |
| Connected router | 10 | `20261227-000241-iqugapho-forwarding` |
| Static and default gateways | 11 | `20261226-235855-zvv2_msr-gateway` |
| Mixed MTU | 9 | `20261227-000323-eelg9p8n-mtu` |

The matched stock control `20261227-000429-z1p9c0ce-stock` passed six
of nine applicable checks. It sent one DHCP request on the wrong link,
answered all ten transit echoes locally and replied to all eight group
or external loopback probes. The candidate host produced zero of each.

The earlier build in `20261226-234958-d05q0evf-gateway` passed all nine
connected-link checks. It installed neither gateway route and delivered
none of the six off-link probes. The local `forwarding-03/best-route-test.py`
checks the IP Helper selection function against a simulated route table.

The first forwarding build record and local patches are under
`output-MinGW-i386/forwarding-01/`. The matching runs in `ros-vm-tests`
are `results/20261226-232506-router/` and
`results/20261226-232355-forwarding/`. The API output is in
`iphlpapi.txt` alongside each packet result.

The expanded suite uses the build recorded in
`output-MinGW-i386/forwarding-02/provenance.json`. From `ros-vm-tests`,
use the target variables above with
`python -B ../reactos-router/output-MinGW-i386/forwarding-02/api-check.py`
to include the local COM2 API check. The harness stores the matching
results under `results/` in these directories.

- `20261226-234003-45ombyd3-router` for host mode
- `20261226-233900-mue9m3e0-forwarding` for both Intel interfaces
- `20261226-233754-hue3_fpj-mtu` for the mixed-MTU case
- `20261226-234105-zxbz7rck-stock` for the separate stock control. It
  passed six of nine tests. One DHCP request used the wrong link, and
  both echo suppression tests failed.

The previous build failed the error and fragmentation checks in
`20261226-233105-a8clyi8r-mtu`. Its captures also show seven DHCP
requests with a client MAC different from the transmitting interface.
The local `forwarding-02/buffer-test.py` checks multi-buffer payload
copies with a mock NDIS chain and the actual driver copy routines.
