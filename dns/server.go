package dnsServer

import (
	"context"
	"io"

	"log/slog"
	"net"
	"net/netip"
	"strings"
	"time"

	"dns2mdns/cache"
	"dns2mdns/mdns"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"

	"golang.org/x/sync/errgroup"
)

// TODO set the correct TTL for each response, needs support from the mdns library
const defaultTTL = 60

type handler struct {
	mdns           mdns.MdnsResolver
	zone           string
	requestTimeout time.Duration
	disableCache   bool
	dnsCache       cache.Cache
}

func StartServer(ctx context.Context, mdnsResolver mdns.MdnsResolver,
	addr string, port string, zone string,
	timeout time.Duration, disableCache bool) error {

	var g errgroup.Group

	listen := net.JoinHostPort(addr, port)
	slog.Info("starting DNS server", slog.String("address", listen))
	h := &handler{
		// ctx: ctx,
		mdns: mdnsResolver, zone: zone,
		requestTimeout: timeout, disableCache: disableCache, dnsCache: &cache.DnsCache{}}

	// start udp dns server
	g.Go(func() error {
		srv := &dns.Server{Addr: listen, Handler: h, Net: "udp"}
		return srv.ListenAndServe()
	})

	// start tcp dns server
	g.Go(func() error {
		srv := &dns.Server{Addr: listen, Handler: h, Net: "tcp"}
		return srv.ListenAndServe()
	})

	return g.Wait()
}

func makeRejectReply(rq *dns.Msg, rcode uint16) *dns.Msg {
	re := dns.Msg{}
	dnsutil.SetReply(&re, rq)
	re.Rcode = rcode
	return &re
}

func rrToTypeString(rr *dns.RR) string {
	return dns.TypeToString[dns.RRToType(*rr)]
}

func (h *handler) ServeDNS(ctx context.Context, w dns.ResponseWriter, request *dns.Msg) {
	clientIP, _, err := net.SplitHostPort(w.RemoteAddr().String())
	if err != nil {
		slog.Debug("error: unable to get client IP", slog.String("remoteAddr", w.RemoteAddr().String()))
	}
	slog.Debug("DNS query",
		slog.String("clientIP", clientIP),
		slog.String("request", request.String()))

	if len(request.Question) > 1 {
		slog.Info("warning: DNS query sent multiple questions (will only answer first)",
			slog.String("clientIP", clientIP),
			slog.String("request", request.String()))
	}

	var reply *dns.Msg

	rcode, reject := h.shouldReject(request, w)
	if reject {
		reply = makeRejectReply(request, rcode)

	} else {
		switch dns.RRToType(request.Question[0]) {
		case dns.TypeA, dns.TypeAAAA:
			reply = h.handleQuestionAorAAAA(request, w)

		case dns.TypeSOA:
			reply = h.handleQuestionSOA(request)

		default:
			slog.Debug("unsupported question: %q type %s",
				slog.String("clientIP", clientIP),
				slog.String("name", request.Question[0].Header().Name),
				slog.String("type", rrToTypeString(&request.Question[0])))
			reply = makeRejectReply(request, dns.RcodeNotImplemented)
		}
	}

	if reply == nil {
		slog.Debug("no reply for request",
			slog.String("clientIP", clientIP),
			slog.String("request", request.String()))
	} else {
		slog.Debug("DNS reply",
			slog.String("clientIP", clientIP),
			slog.String("reply", reply.String()))
		_, err = io.Copy(w, reply)
		if err != nil {
			slog.Debug("error on WriteMsg", slog.Any("error", err))
		}
	}
}

func (h *handler) handleQuestionSOA(request *dns.Msg) *dns.Msg {
	domain := strings.ToLower(request.Question[0].Header().Name)
	if domain != dnsutil.Fqdn(h.zone) {
		return makeRejectReply(request, dns.RcodeNameError)
	}
	reply := &dns.Msg{}
	reply.Authoritative = true
	reply.Answer = append(reply.Answer, &dns.SOA{
		Hdr:     dns.Header{Name: domain, Class: dns.ClassINET, TTL: defaultTTL},
		Ns:      "localhost.localdomain.",
		Mbox:    "root.localhost.localdomain.",
		Serial:  uint32(time.Now().Unix()),
		Refresh: 60 * 60, // 1 hour
		Retry:   60 * 60, // 1 hour
		Expire:  60 * 60, // 1 hour
		Minttl:  defaultTTL,
	})
	return reply
}

func (h *handler) shouldReject(request *dns.Msg, w dns.ResponseWriter) (uint16, bool) {
	domain := strings.ToLower(request.Question[0].Header().Name)
	labels := dnsutil.Split(domain)
	if len(labels) == 0 {
		slog.Info("rejecting empty zone",
			slog.Any("remote", w.RemoteAddr()))
		return dns.RcodeRefused, true
	}

	if len(labels) < 2 {
		slog.Info("rejecting query with less than 2 labels",
			slog.Any("remote", w.RemoteAddr()),
			slog.String("domain", domain))
		return dns.RcodeRefused, true
	}

	qZone := strings.Join(labels[1:], ".")
	if qZone != h.zone {
		slog.Info("non-authoritative question, rejecting zone",
			slog.Any("remote", w.RemoteAddr()),
			slog.String("zone", qZone))

		return dns.RcodeRefused, true
	}
	return 0, false
}

func (h *handler) handleQuestionAorAAAA(request *dns.Msg, w dns.ResponseWriter) *dns.Msg {
	var reply dns.Msg

	domain := strings.ToLower(request.Question[0].Header().Name)
	clientIP := w.RemoteAddr().String()

	if !h.disableCache {
		reply, found := h.dnsCache.Get(request)
		if found {
			return reply
		}
	}

	// cache lookup yielded nothing, query mdns
	mdnsDomain := strings.TrimSuffix(domain, h.zone+".") + "local"
	ips, err := h.mdns.Lookup(mdnsDomain, dns.RRToType(request.Question[0]), h.requestTimeout)
	if err != nil {
		slog.Info("error on mdns.Lookup",
			slog.String("clientIP", clientIP),
			slog.String("domain", domain),
			slog.Any("error", err))
		return makeRejectReply(request, dns.RcodeNameError)
	}

	if len(ips) == 0 {
		slog.Info("no mDNS results found",
			slog.String("clientIP", clientIP),
			slog.String("domain", domain))
		return makeRejectReply(request, dns.RcodeNameError)
	}

	reply.Authoritative = true
	dnsutil.SetReply(&reply, request)
	reply.Answer = buildAnswerFromIPs(ips, domain)

	if !h.disableCache {
		h.dnsCache.Set(&reply)
	}
	return &reply
}

func buildAnswerFromIPs(ips []netip.Addr, domain string) []dns.RR {
	ans := make([]dns.RR, len(ips))

	for n, ip := range ips {
		if ip.Is4() {
			ans[n] = &dns.A{
				Hdr: dns.Header{Name: domain, Class: dns.ClassINET, TTL: defaultTTL},
				A:   rdata.A{Addr: ip},
			}
		} else if ip.Is6() {
			ans[n] = &dns.AAAA{
				Hdr:  dns.Header{Name: domain, Class: dns.ClassINET, TTL: defaultTTL},
				AAAA: rdata.AAAA{Addr: ip},
			}
		}
	}
	return ans
}
