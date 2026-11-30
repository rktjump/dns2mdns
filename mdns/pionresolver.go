package mdns

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"time"

	"codeberg.org/miekg/dns"
	"github.com/pion/mdns/v2"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

type PionMdnsResolver struct {
	ipv4Resolver *mdns.Conn
	ipv6Resolver *mdns.Conn
}

type mdnsUseIPVersion int

const (
	mdnsUseIPv4 mdnsUseIPVersion = 1 << iota
	mdnsUseIPv6
)

func (v mdnsUseIPVersion) String() string {
	return []string{"", "ipv4", "ipv6"}[v]
}

func Must[T any](obj T, err error) T {
	if err != nil {
		panic(err)
	}
	return obj
}

func NewPionMdnsResolver(interfaces []net.Interface) MdnsResolver {
	slog.Info("using pion mdns resolver")
	return PionMdnsResolver{
		ipv4Resolver: initializeMdns(mdnsUseIPv4, interfaces),
		ipv6Resolver: initializeMdns(mdnsUseIPv6, interfaces),
	}
}

func initializeMdns(version mdnsUseIPVersion, interfaces []net.Interface) *mdns.Conn {
	if len(interfaces) > 0 {
		ifNames := []string{}
		for _, i := range interfaces {
			ifNames = append(ifNames, i.Name)
		}
		slog.Debug("init mdns",
			slog.String("version", version.String()),
			slog.Any("interfaces", ifNames))
	} else {
		slog.Debug("init mdns on all interfaces",
			slog.String("version", version.String()))
	}
	var packetConnV4 *ipv4.PacketConn
	if version|mdnsUseIPv4 != 0 {
		addr4 := Must(net.ResolveUDPAddr("udp4", mdns.DefaultAddressIPv4))
		l4 := Must(net.ListenUDP("udp4", addr4))
		packetConnV4 = ipv4.NewPacketConn(l4)
	}

	var packetConnV6 *ipv6.PacketConn
	if version|mdnsUseIPv6 != 0 {
		addr6 := Must(net.ResolveUDPAddr("udp6", mdns.DefaultAddressIPv6))
		l6 := Must(net.ListenUDP("udp6", addr6))
		packetConnV6 = ipv6.NewPacketConn(l6)
	}
	var rtypes mdns.ServerOption
	switch version {
	default:
		fallthrough
	case mdnsUseIPv4 & mdnsUseIPv6:
		rtypes = mdns.WithRecordTypes(dnsmessage.TypeA, dnsmessage.TypeAAAA)
	case mdnsUseIPv4:
		rtypes = mdns.WithRecordTypes(dnsmessage.TypeA)
	case mdnsUseIPv6:
		rtypes = mdns.WithRecordTypes(dnsmessage.TypeAAAA)
	}

	slog.Debug("will resolve types",
		slog.Any("types", rtypes))
	server := Must(mdns.NewServer(packetConnV4, packetConnV6,
		rtypes, mdns.WithInterfaces(interfaces...)))
	return server
}

func (r PionMdnsResolver) Lookup(name string, qType uint16, timeout time.Duration) ([]netip.Addr, error) {
	qTypeStr := dns.TypeToString[qType]
	slog.Debug("performing mDNS lookup",
		slog.String("type", qTypeStr),
		slog.String("name", name))
	var mdnsConn *mdns.Conn
	switch qType {
	default:
		fallthrough
	case dns.TypeA:
		slog.Debug("resolving for ipv4")
		mdnsConn = r.ipv4Resolver
	case dns.TypeAAAA:
		slog.Debug("resolving for ipv6")
		mdnsConn = r.ipv6Resolver
	}

	mdnsCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	// trim trailing dot before querying
	answer, src, err := mdnsConn.QueryAddr(mdnsCtx, strings.TrimSuffix(name, "."))
	if err != nil {
		return nil, err
	}
	slog.Debug("recieved mDNS response",
		slog.String("type", qTypeStr),
		slog.String("name", name),
		slog.Any("answer", answer),
		slog.Any("src", src))

	replyMatchesResponse := (qType == dns.TypeA && src.Is4()) || (qType == dns.TypeAAAA && src.Is6())
	if !replyMatchesResponse {
		var got string
		if src.Is4() {
			got = "ipv4"
		} else {
			got = "ipv6"
		}
		return nil, fmt.Errorf("mismatch: asked for %v but got %v", qTypeStr, got)
	}

	return []netip.Addr{src}, nil
}
