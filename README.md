# go-conntrack-tui

Real-time, event-driven connection monitor for Linux, for when a server is under
attack or suspiciously busy. It follows the kernel's conntrack events over
netlink and shows how many connections each IP has in each state, and how full
the conntrack table is. Press `t` to see the traffic instead, and `p` to see
processes instead of IPs.

![Connections per target IP and state](docs/screenshot.png)

![Traffic per target IP](docs/traffic.png)

![Connections per process and state](docs/processes.png)

## Requirements

- Linux with conntrack active. The kernel only tracks connections when
  something needs it, such as a stateful firewall rule or NAT.
- Root. For the views by IP, some capabilities are enough (see below).
- For traffic by process, Linux 5.5 or later with BTF, which common
  distributions have, and a processor for which the kernel supports BPF
  trampolines, such as `amd64` or `arm64` (Linux 6.0 or later).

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

Show all IPs:

```bash
sudo ./goconntrack
```

Only some IPs or subnets:

```bash
sudo ./goconntrack --targets 9.9.9.9,1.1.1.1,172.16.0.0/16,10.0.0.0/8
```

Print the top 20 as text and exit, for example for a script or a log:

```bash
sudo ./goconntrack --once
```

| Option | Meaning |
| --- | --- |
| `--targets` | Comma-separated IPs or subnets to show, all by default |
| `--traffic` | Start with traffic instead of connections |
| `--processes` | Start with processes instead of IPs |
| `--once` | Print one table as text and exit. Works with the options above |
| `--top` | Number of rows that `--once` prints, 20 by default |
| `--version` | Print the version and exit |

To use the views by IP without root, grant the capabilities to the binary once.
The last two are only needed for traffic, and `cap_bpf` needs Linux 5.8 or later:

```bash
sudo setcap cap_net_admin,cap_net_raw,cap_bpf+ep ./goconntrack
```

| Key | Action |
| --- | --- |
| Up and down | Move through the list |
| `t` | Switch between connections and traffic |
| `p` | Switch between IPs and processes |
| `Enter` | Show the connections of the selected IP or process: from where, to which address and port. `Esc` goes back |
| Left and right | Choose the column to sort by, marked with `▼` or `▲` |
| `r` | Reverse the order |
| `/` | Filter by part of an IP (`172.16.`), a subnet (`172.16.0.0/16`) or part of a process name. `Enter` keeps the filter |
| `Esc` | Remove the filter |
| `q` or `Ctrl+C` | Quit |

## Processes

- These views cover the connections and traffic of programs on this server, also
  of those in containers. Traffic that the server only forwards has no process.
- Connections come from the kernel's list of sockets, so the numbers can differ
  from conntrack, which also remembers recently closed ones.
- A connection that no process has any more, or that is not accepted yet, counts
  for the process that listens on its port, or else for `(no process)`.
- Traffic is the data that programs send and receive, without packet headers.
  `--targets` does not apply to it.
- Measuring traffic by process adds a little work to every send and receive. In a
  test with nothing but tiny messages, programs became about 10% slower while
  the view was open.
- Run the program on the server itself, not in a container.
- With many containers, reading all their sockets can take around a second. The
  list is then refreshed less often. This happens only while the view is open.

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

## License

[MIT](LICENSE)
