# samesbond

A Linux command-line tool that bonds 2 to 8 bandwidth-limited ethernet
interfaces into a single local SOCKS5 proxy by round-robin striping every
TCP connection's bytes across N independent SSH connections to a remote
`samesbond-server` that reassembles the streams and acts as the egress.

```bash
sudo samesbond --ifaces eth0,eth1 --ssh you@server.example.com
```

There is no virtual network interface, no TUN, no iptables, and no NAT.
The client just speaks SOCKS5 on `127.0.0.1:8080` (by default) and the
server opens the real upstream TCP socket on behalf of each accepted
connection.

The SSH user on the server is **not** required to be root — any normal
unprivileged shell account works. On the client, `sudo` is only needed
because the default `--pin-routes` mode calls `ip route add` to pin
`<server-ip>/32` via each bonded NIC; with `--no-pin-routes` (e.g. if
you already use source-policy routing) `samesbond` can run as a normal
user too.

## Build

```bash
make
```

Produces two binaries:

- `samesbond` — the client.
- `samesbond-server` — uploaded by the client and run on the remote.

No external dependencies beyond `gcc`, `make`, and (at runtime, optionally,
for host-route pinning) `ip`.

## Topology

```
   ┌──────────────────────────┐                ┌──────────────────────────┐
   │       client host        │                │       server host        │
   │                          │                │                          │
   │   app ──► SOCKS5 :8080   │                │                          │
   │            │             │                │                          │
   │            ▼             │                │                          │
   │       client mux         │                │      server mux          │
   │  (conn table + reorder)  │                │   (conn table + reorder) │
   │      │   │    │          │                │      │   │   │           │
   │     ssh ssh  ssh ..      │                │     sshd children        │
   │   ┌──┴┐┌─┴─┐┌─┴─┐        │                │      │   │   │           │
   │   │if0││if1││ifN│        │                │   coord-elected primary  │
   │   └─┬─┘└─┬─┘└─┬─┘        │                │      │                   │
   │     │    │    │          │                │      ▼                   │
   └─────┼────┼────┼──────────┘                │  upstream TCP socket(s)  │
         │    │    │                           │  (one per SOCKS conn)    │
         └────┴────┴── N ssh connections ─────►└──────────────────────────┘
                     (2..8) to port 22 (or :port)
```

Each SSH connection carries `1/N` of the round-robin striped frames. A
short Unix-socket handshake on the server keyed by a per-run `bond-id`
lets exactly one of the N server processes own the conn table and act as
the SOCKS-egress dispatcher (primary), while the remaining N-1 just
relay their stdio to/from the primary (secondaries).

## Usage

On the client:

```bash
# 2-link bond over two independent gateways (sudo needed for route pinning)
sudo samesbond --ifaces eth0,eth1 --ssh you@server.example.com

# Two separate mobile USB tethering connections on different carriers
sudo samesbond --ifaces usb0,usb1 --ssh you@server.example.com

# 4-link bond, custom listener, non-default sshd port, no route pinning
samesbond --no-pin-routes \
          --ifaces eth0,eth1,eth2,eth3 \
          --ssh you@server.example.com:2222 \
          --listen 0.0.0.0:8080
```

Then point apps at the SOCKS proxy:

```bash
curl --socks5-hostname 127.0.0.1:8080 https://ifconfig.me
git -c http.proxy=socks5h://127.0.0.1:8080 clone https://github.com/...
```

DNS for `--socks5-hostname` / `socks5h` is resolved on the server, so
DNS leaks do not occur and there is no need for any host-side default
route changes.

### Options

| Option | Default | Meaning |
|--------|---------|---------|
| `--ifaces LIST` | required | Comma-separated list of 2..8 physical interfaces. |
| `--ssh TARGET` | required | SSH target `user@host` or `user@host:port`. |
| `--listen ADDR[:PORT]` | `127.0.0.1:8080` | SOCKS5 listener bind. |
| `--ssh-opt "<opt>"` | — | Extra option passed through to `ssh` (repeatable). |
| `--win N` | `1024` | Reorder window in slots. |
| `--timeout-ms N` | `30` | Reorder timeout per missing seq. |
| `--no-pin-routes` | not set | Skip adding `<server-ip>/32` host routes via each bonded iface (default: do add them; requires `CAP_NET_ADMIN`/`sudo` for the `ip route add`). |

By default the client installs a per-source policy-routing rule and a
dedicated routing table entry per bonded interface, so each SSH connection
leaves through its own NIC regardless of whether the interfaces share one
gateway or use totally independent ones. That requires `CAP_NET_ADMIN`
(run with `sudo`). Pass `--no-pin-routes` if you have already set up
source-policy routing yourself — then `samesbond` needs no special
privileges on the client either.

## How it works

1. The client locates its co-built `samesbond-server` binary, computes its
   SHA-256 and probes the remote for `/tmp/samesbond-server.<hash>` via a
   short SSH connection. If absent, it streams the binary over SSH and
   `chmod 0755`s it.
2. The client generates a random 64-bit `bond-id`, spawns N SSH children
   (one per bonded interface) with
   `ssh -b <iface-ip> ... samesbond-server --bond-id <id> --n-links N`,
   wires each child's stdio into a sb-stream, and starts the local
   SOCKS5 listener.
3. On the server, the N `samesbond-server` instances race to `bind()`
   `/tmp/samesbond.<bond-id>.sock`. The winner becomes **primary** and
   accepts N-1 secondary connections; the N-1 losers become
   **secondaries** that just relay their stdin↔socket and
   socket↔stdout to the primary. The primary then owns the server-side
   mux.
4. Each accepted SOCKS5 CONNECT becomes a logical mux conn with a
   client-allocated `conn_id`. Bytes for that conn are split into
   ≤2033-byte chunks, each wrapped in a 10-byte samesbond header
   (`magic 0x5B5B, ver 2, flags, seq:32, len:16`) + a 5-byte mux header
   (`type:1, conn_id:4`), strict 1/N-alternated across the N SSH
   streams, and reordered on receive using the existing ring-buffer
   reorder window. The server's mux dispatcher opens the real
   upstream TCP socket, sends `CONNECT_OK` (or `CONNECT_FAIL`) back,
   then pumps bytes in both directions until either side closes.
5. On shutdown (client exit, SIGINT, etc.), SSH connections drop, the
   server processes notice EOF on their streams, all mux conns close
   their upstream sockets, and the primary removes the coord socket.

## Wire format

```
samesbond:  magic=0x5B5B  ver=2  flags  seq(4)  len(2)        (10 bytes)
mux:        type(1)       conn_id(4)                          ( 5 bytes)
payload:    type-dependent body (up to 2033 bytes for DATA)
```

| type | name           | body                                                          |
|------|----------------|---------------------------------------------------------------|
| 0x01 | `CONNECT`      | `atyp:1` + (`4` IPv4 \| `1` `dl` + `dl` domain) + `port_be:2` |
| 0x02 | `CONNECT_OK`   | (empty)                                                       |
| 0x03 | `CONNECT_FAIL` | `socks_rep:1`                                                 |
| 0x04 | `DATA`         | raw bytes (large reads chunked across several frames)         |
| 0x05 | `CLOSE`        | (empty)                                                       |
| 0x06 | `PING`         | (empty, optional keepalive)                                   |

Streams are reliable byte streams (SSH-over-TCP), so framing is just
length-prefix with a magic re-sync path if header parsing ever fails.

## Requirements

- Linux on client and server.
- `ssh` client on the local machine (any OpenSSH 5.4+ for `-b`).

### Server side: no root needed

`samesbond-server` does **not** need root, `sudo`, `iptables`,
`CAP_NET_ADMIN`, or any other elevated privilege. Any normal
unprivileged SSH user account is sufficient. Specifically, the
server-side binary only needs to:

- be `exec`-able by the SSH user (the client uploads it to
  `/tmp/samesbond-server.<sha256>` and `chmod 0755`s it),
- `bind()` a Unix socket at `/tmp/samesbond.<bond-id>.sock` for the
  primary/secondary rendezvous (any writer to `/tmp` works),
- open outbound TCP sockets (`socket()` + `connect()`) and resolve
  hostnames with `getaddrinfo()`.

There is no TUN device, no `iptables` invocation, no
`net.ipv4.ip_forward` change. The previous design did require root
for those; the redesign explicitly does not.

### Client side: `sudo` is required by default

By default, for each bonded interface samesbond installs a per-source
policy-routing rule and a dedicated routing table entry so that each SSH
child is forced out through its own NIC — even when multiple interfaces
share the same default gateway **or** use completely independent gateways
(e.g. two separate mobile USB tethering connections):

```
ip route replace <server-ip> via <iface-gw> dev <iface> table <N>
ip rule  add from <iface-ip>/32 to <server-ip>/32 lookup <N>
```

Both commands require `CAP_NET_ADMIN`, which is why the default examples
use `sudo`. The rules and routes are cleaned up automatically on exit.

#### Alternatives to running samesbond as root

**Option A — keep `sudo` for samesbond only (recommended)**

```bash
sudo samesbond --ifaces eth0,eth1 --ssh you@server.example.com
```

This is the safest option: elevated privilege is held only for the
duration of the samesbond process.

**Option B — grant `CAP_NET_ADMIN` to the `ip` binary**

```bash
sudo setcap cap_net_admin+ep "$(command -v ip)"
./samesbond --ifaces eth0,eth1 --ssh you@server.example.com   # no sudo
```

Warning: this capability is stored permanently on the `ip` binary and
applies to every user who can execute it until you revoke it:

```bash
sudo setcap -r "$(command -v ip)"   # revoke
```

File capabilities are also silently lost if the `ip` package is updated.

**Option C — pre-configure routing yourself and use `--no-pin-routes`**

Set up the rules/routes once as root (e.g. in a NetworkManager script or
`/etc/network/interfaces` hook), then run samesbond without privileges:

```bash
samesbond --no-pin-routes --ifaces eth0,eth1 --ssh you@server.example.com
```

Pass `--no-pin-routes` to skip that step entirely. You are then
responsible for arranging per-iface egress yourself. The `ip` binary is
not invoked at all when `--no-pin-routes` is set.

## Caveats / out of scope

- **TCP-over-TCP.** Data flows over SSH (TCP), so a loss on one
  underlay triggers HoL blocking for that slice of the bond until SSH
  recovers. Best used over reasonably reliable underlays.
- **No weighted aggregation.** Strict 1/N alternation across the N
  links; N is capped at 8 (`SB_MAX_LINKS`). On lossy underlays you may
  want to raise `--win` and `--timeout-ms` proportionally to N.
- **TCP CONNECT only.** SOCKS5 `CMD=UDP` (UDP ASSOCIATE) and
  `CMD=BIND` are rejected with `CMDNOTSUP`. IPv6 destinations
  (`ATYP=0x04`) are rejected with `ATYPNOTSUP`.
- **IPv4 only.** IPv6 between the client and the server is not
  supported.
- **Single peer.** The bond is point-to-point client↔server.
- **No reconnect.** If any SSH child dies, the tool exits.
- **Half-close not preserved.** `CLOSE` on the mux fully tears down
  the conn on both sides; protocols that rely on
  `shutdown(SHUT_WR)`-style half-close mid-stream (some SSH/scp uses)
  will see the other direction torn down as well.
- **Slow recipients can stall the reorder window.** Inbound writes to
  a local socket happen on the reorder thread; a very slow SOCKS
  client can backpressure deliveries for all conns.

## Files

- [Makefile](Makefile) — builds both binaries.
- [src/common.h](src/common.h) — shared constants and mux opcodes.
- [src/proto.c](src/proto.c) / [src/proto.h](src/proto.h) — header pack/unpack.
- [src/streamlink.c](src/streamlink.c) / [src/streamlink.h](src/streamlink.h) — length-prefixed framed reads/writes over fds.
- [src/reorder.c](src/reorder.c) / [src/reorder.h](src/reorder.h) — reorder ring buffer with deliver-callback.
- [src/mux.c](src/mux.c) / [src/mux.h](src/mux.h) — conn-multiplexer: tx striping, rx threads, dispatcher, per-conn pumps, server-side `connect()` of real upstreams.
- [src/iface.c](src/iface.c) / [src/iface.h](src/iface.h) — iface IPv4, DNS resolution, default-route lookup, host-route helpers.
- [src/main.c](src/main.c) — client entrypoint (CLI + SSH spawn + mux + SOCKS5).
- [src/sshproc.c](src/sshproc.c) / [src/sshproc.h](src/sshproc.h) — SSH child spawn with per-iface binding.
- [src/upload.c](src/upload.c) / [src/upload.h](src/upload.h) — SHA-256 + binary upload over SSH.
- [src/socks.c](src/socks.c) / [src/socks.h](src/socks.h) — local SOCKS5 listener that hands each accepted CONNECT to the mux.
- [src/server_main.c](src/server_main.c) — server entrypoint.
- [src/coord.c](src/coord.c) / [src/coord.h](src/coord.h) — primary/secondary rendezvous.
