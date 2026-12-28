# go-conntrack-tui

Real-time, event-driven connection monitor for Linux. It follows the kernel's
conntrack events over netlink and shows, for each target IP, how many
connections are in each state, sorted by the total or any other column. Press
`t` to see which IPs have the most traffic instead.

![Connections per target IP and state](docs/screenshot.png)

![Traffic per target IP](docs/traffic.png)

## Requirements

- Linux with conntrack active. The kernel only tracks connections when
  something needs it, such as a stateful firewall rule or NAT.
- Root, or the `CAP_NET_ADMIN` capability.

## Download

Each [release](https://github.com/MortyTech/go-conntrack-tui/releases/latest)
has a static binary, built by GitHub Actions, for these processors: `amd64`,
`386`, `arm64`, `armv7`, `armv6`, `riscv64`, `ppc64le` and `s390x`. For example,
for a common 64-bit Intel or AMD server:

```bash
curl -fLo goconntrack https://github.com/MortyTech/go-conntrack-tui/releases/latest/download/goconntrack-linux-amd64
chmod +x goconntrack
```

`SHA256SUMS` in the release has the checksums.

## Build from source

Go 1.25 or later is required.

```bash
git clone https://github.com/MortyTech/go-conntrack-tui.git
cd go-conntrack-tui
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o goconntrack .
```

The result is a single static binary that you can copy to other servers with
the same CPU architecture. To build for ARM servers, add `GOARCH=arm64` before
`go build`.

## Usage

```
Usage of ./goconntrack:
  -targets string
    	Comma-separated target IPs or subnets
```

One subnet:

```bash
sudo ./goconntrack --targets 172.26.0.0/14
```

One IP:

```bash
sudo ./goconntrack --targets 1.1.1.1
```

Subnets and IPs mixed:

```bash
sudo ./goconntrack --targets 9.9.9.9,1.1.1.1,172.16.0.0/16,10.0.0.0/8
```

To run it without root, grant the capabilities to the binary once. The last two
are only needed for the traffic view, and `cap_bpf` needs Linux 5.8 or later:

```bash
sudo setcap cap_net_admin,cap_net_raw,cap_bpf+ep ./goconntrack
```

| Key | Action |
| --- | --- |
| Up and down | Move through the list |
| `t` | Switch between connections and traffic |
| Left and right | Choose the column to sort by, marked with `▼` or `▲` |
| `r` | Reverse the order |
| `/` | Filter the list by part of an IP (`172.16.`) or a subnet (`172.16.0.0/16`) |
| `Enter` | Close the filter line and keep the filter |
| `Esc` | Remove the filter |
| `q` or `Ctrl+C` | Quit |

## Notes

- A connection counts for every target IP it involves, so one between two
  targets appears in both rows.
- The full table is reloaded every 2 seconds, or less often when it is so large
  that reading it takes long. Events alone are not enough: the kernel sends none
  for connections opened before the program started, and reports expired ones
  late.
- The size of the table does not matter much: with 250,000 connections it is
  read in about a second, and memory use depends only on the connections that
  match the targets.
- When connections change faster than the program can follow, such as during an
  attack, the title shows `table only` and the counts come from reading the
  table alone. Following live is tried again after 10 to 60 seconds.
- Traffic is counted in the kernel by a small eBPF program, which is loaded only
  while the traffic view is open. It works for all traffic that passes the
  server, also without conntrack. It adds work for each packet, so under a flood
  of small packets that already keeps the CPU busy, switch back to connections
  when you have seen enough.
- `SENT` and `RECEIVED` are from the point of view of the IP in that row. When
  its traffic passes several interfaces, such as a bond and its members, the
  busiest one is shown.
