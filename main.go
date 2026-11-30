package main

import (
	"context"
	dnsServer "dns2mdns/dns"
	"dns2mdns/mdns"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"codeberg.org/miekg/dns/dnsutil"
	"github.com/lmittmann/tint"
	"golang.org/x/term"
)

var (
	disableCache   = flag.Bool("no-cache", false, "disable the dns cache")
	interfaces     = flag.String("i", "", "comma separated list of interfaces to send mdns probes on, defaults to all")
	requestTimeout = flag.Duration("timeout", time.Second, "timeout for each request")
	listenAddr     = flag.String("listen", "0.0.0.0", "address to listen on for incoming DNS queries")
	listenPort     = flag.String("port", "53", "port to listen on for incoming DNS queries")
	zoneFlag       = flag.String("zone", "local", "zone to relay to mdns")
	verbose        = flag.Bool("verbose", false, "enable verbose logs")
	version        = flag.Bool("version", false, "show version")
)

func buildInfo() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "(unknown build)"
	}
	var vcs, rev, buildTime string
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs":
			vcs = s.Value
		case "vcs.revision":
			rev = s.Value
		case "vcs.time":
			buildTime = s.Value
		}
	}
	if len(vcs)+len(rev)+len(buildTime) == 0 {
		return "(unknown build)"
	}
	return fmt.Sprintf("%s %s %s", vcs, rev, buildTime)
}

// getInterfaces returns a list of interfaces from the flags, if none are provided the list is nil
func getInterfaces(interfaces string) ([]net.Interface, error) {
	if len(interfaces) == 0 {
		return nil, nil
	}
	names := strings.Split(interfaces, ",")
	out := make([]net.Interface, 0, 1)
	for _, name := range names {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			return nil, fmt.Errorf("interface %s: %s", name, err)
		}
		out = append(out, *iface)
	}

	return out, nil
}

func makeLogger(tty bool, verbose bool) *slog.Logger {
	var logger *slog.Logger
	level := slog.LevelInfo
	if verbose {
		level = slog.LevelDebug
	}
	if tty {
		opts := tint.Options{Level: level}
		logger = slog.New(tint.NewTextHandler(os.Stdout, &opts))
	} else {
		opts := slog.HandlerOptions{Level: level}
		logger = slog.New(slog.NewJSONHandler(os.Stdout, &opts))
	}
	return logger
}

func main() {
	var err error

	flag.Parse()
	tty := term.IsTerminal(int(os.Stdout.Fd()))
	slog.SetDefault(makeLogger(tty, *verbose))

	slog.Info("dns2mdns", slog.String("buildInfo", buildInfo()))
	if *version {
		os.Exit(0)
	}

	zone := strings.ToLower(strings.TrimSuffix(dnsutil.Fqdn(*zoneFlag), "."))
	slog.Info("starting dns -> mdns bridge", slog.String("zone", zone))

	ifs, err := getInterfaces(*interfaces)
	if err != nil {
		slog.Error("getInterfaces", slog.Any("error", err))
		os.Exit(1)
	}

	mdnsResolver := mdns.NewMiekgMdnsResolver(ifs)
	// mdnsResolver := mdns.NewPionMdnsResolver(ifs)

	err = dnsServer.StartServer(context.Background(), mdnsResolver,
		*listenAddr, *listenPort, zone, *requestTimeout, *disableCache)
	if err != nil {
		slog.Error("dns server", slog.Any("error", err))
		os.Exit(1)
	}

	slog.Debug("exiting")
}
