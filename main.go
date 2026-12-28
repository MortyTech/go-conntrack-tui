package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
)

var tcpStates = map[uint8]string{
	0: "NONE", 1: "SYN_SENT", 2: "SYN_RECV", 3: "ESTABLISHED",
	4: "FIN_WAIT", 5: "CLOSE_WAIT", 6: "LAST_ACK", 7: "TIME_WAIT",
	8: "CLOSE", 9: "LISTEN",
}

// everything is the default for --targets.
const everything = "0.0.0.0/0,::/0"

// version is set when a release is built.
var version = "development"

type TargetMatcher struct {
	ips     []netip.Addr
	subnets []netip.Prefix
	all     bool // every address matches
}

func main() {
	targets := flag.String("targets", everything, "comma-separated IPs or subnets to show")
	traffic := flag.Bool("traffic", false, "start with traffic instead of connections")
	processes := flag.Bool("processes", false, "start with processes instead of IPs")
	once := flag.Bool("once", false, "print one table as text and exit")
	top := flag.Int("top", 20, "number of rows to print with --once")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}
	if flag.NArg() > 0 {
		log.Fatalf("Unexpected argument: %s", flag.Arg(0))
	}
	matcher, err := parseTargets(*targets)
	if err != nil {
		log.Fatalf("Failed to parse targets: %v", err)
	}
	matcher.all = *targets == everything
	mon := newMonitor(matcher)
	view := mode{traffic: *traffic, processes: *processes}

	if *once {
		if err := printOnce(os.Stdout, mon, view, max(0, *top)); err != nil {
			log.Fatalf("Failed (root may be required): %v", err)
		}
		return
	}

	// Connect before the TUI takes over the terminal, so that startup errors
	// (usually missing privileges) are printed normally.
	sess, err := mon.start()
	if err != nil {
		log.Fatalf("Failed to start conntrack monitoring (root or CAP_NET_ADMIN is required): %v", err)
	}

	screen := newUI(mon, view)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go screen.update(ctx)
	go mon.run(ctx, sess)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		cancel()
		screen.app.Stop()
	}()

	if err := screen.run(); err != nil {
		log.Fatalf("Error running TUI application: %v", err)
	}
}

func parseTargets(input string) (TargetMatcher, error) {
	var matcher TargetMatcher
	for _, token := range strings.Split(input, ",") {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		if strings.Contains(token, "/") {
			prefix, err := netip.ParsePrefix(token)
			if err != nil {
				return matcher, err
			}
			matcher.subnets = append(matcher.subnets, prefix)
		} else {
			addr, err := netip.ParseAddr(token)
			if err != nil {
				return matcher, err
			}
			matcher.ips = append(matcher.ips, addr)
		}
	}
	if len(matcher.ips) == 0 && len(matcher.subnets) == 0 {
		return matcher, errors.New("no IP address or subnet given")
	}
	return matcher, nil
}

// match returns the different addresses in ips that are targets.
func (tm *TargetMatcher) match(ips [4]netip.Addr) []netip.Addr {
	var matches []netip.Addr
	for _, ip := range ips {
		if ip.IsValid() && !slices.Contains(matches, ip) && tm.contains(ip) {
			matches = append(matches, ip)
		}
	}
	return matches
}

func (tm *TargetMatcher) contains(ip netip.Addr) bool {
	return tm.all || slices.Contains(tm.ips, ip) ||
		slices.ContainsFunc(tm.subnets, func(p netip.Prefix) bool { return p.Contains(ip) })
}

func (f *flowInfo) stateName() string {
	if f.isTCP {
		if name, ok := tcpStates[f.tcpState]; ok {
			return name
		}
		return "TCP_UNKNOWN"
	}
	switch f.proto {
	case 17:
		return "UDP"
	case 1:
		return "ICMP"
	default:
		return fmt.Sprintf("PROTO_%d", f.proto)
	}
}
