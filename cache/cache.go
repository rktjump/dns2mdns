// Package cache implements a dns cache that keeps records in memory for their TTL duration
// this is based on the cache implementation from https://github.com/AdguardTeam/AdGuardDNS
package cache

import (
	"encoding/binary"
	"log/slog"
	"math"
	"strings"
	"sync"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"github.com/bluele/gcache"
)

const defaultCacheSize = 1000 // in number of elements

type item struct {
	m    *dns.Msg  // dns message
	when time.Time // time when m was cached
}

type Cache interface {
	Get(request *dns.Msg) (*dns.Msg, bool)
	Set(m *dns.Msg)
}

// Cache holds the cache objects in memory
type DnsCache struct {
	items        gcache.Cache // cache
	cacheSize    int          // cache size
	sync.RWMutex              // lock
}

// Get returns the dns response for the provided request if found
func (c *DnsCache) Get(request *dns.Msg) (*dns.Msg, bool) {
	if request == nil {
		return nil, false
	}
	// create key for request
	ok, key := key(request)
	if !ok {
		slog.Debug("key returned !ok")
		return nil, false
	}
	c.Lock()
	if c.items == nil {
		c.Unlock()
		return nil, false
	}
	c.Unlock()
	rawValue, err := c.items.Get(key)
	if err == gcache.KeyNotFoundError {
		// not a real error, just no key found
		return nil, false
	}

	if err != nil {
		// real error
		slog.Debug("can't get response from cache: %s",
			slog.String("name", request.Question[0].Header().Name),
			slog.Any("error", err))
		return nil, false
	}

	cachedValue, ok := rawValue.(item)
	if !ok {
		slog.Debug("entry with invalid type in cache",
			slog.String("name", request.Question[0].Header().Name))
		return nil, false
	}

	response := cachedValue.fromItem(request)
	return response, true
}

// Set saves a new dns message (question/answer) into the cache
func (c *DnsCache) Set(m *dns.Msg) {
	if m == nil {
		return // no-op
	}
	if !isCacheable(m) {
		return
	}
	ok, key := key(m)
	if !ok {
		return
	}
	i := toItem(m)

	c.Lock()
	// lazy initialization for cache
	if c.items == nil {
		size := defaultCacheSize
		if c.cacheSize > 0 {
			size = c.cacheSize
		}
		c.items = gcache.New(size).LRU().Build()
	}
	c.Unlock()

	// set ttl as expiration time for item
	ttl := time.Duration(findLowestTTL(m)) * time.Second
	err := c.items.SetWithExpire(key, i, ttl)
	if err != nil {
		slog.Debug("Couldn't set cache item")
	}
}

// check if message is cacheable
func isCacheable(m *dns.Msg) bool {
	// truncated messages aren't valid
	if m.Truncated {
		slog.Debug("Refusing to cache truncated message")
		return false
	}

	// if has wrong number of questions, also don't cache
	if len(m.Question) != 1 {
		slog.Debug("Refusing to cache message with wrong number of questions")
		return false
	}

	qName := m.Question[0].Header().Name
	qType := dns.RRToType(m.Question[0])

	ttl := findLowestTTL(m)
	if ttl == 0 {
		return false
	}

	if m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError {
		slog.Debug("refusing to cache message with response type %s",
			slog.String("name", qName),
			slog.String("responseType", dns.RcodeToString[m.Rcode]))
		return false
	}

	if m.Rcode == dns.RcodeSuccess && (qType == dns.TypeA || qType == dns.TypeAAAA) {
		// Now verify that it contains at least one A or AAAA record
		if len(m.Answer) == 0 {
			slog.Debug("refusing to cache a NOERROR response with no answers",
				slog.String("name", qName))
			return false
		}

		found := false
		for _, rr := range m.Answer {
			if dns.RRToType(rr) == dns.TypeA || dns.RRToType(rr) == dns.TypeAAAA {
				found = true
				break
			}
		}

		if !found {
			slog.Debug("refusing to cache a response with no A and AAAA answers",
				slog.String("name", qName))
			return false
		}
	}

	return true
}

func findLowestTTL(m *dns.Msg) uint32 {
	var ttl uint32 = math.MaxUint32

	if m.Answer != nil {
		for _, r := range m.Answer {
			ttl = getTTLIfLower(r.Header(), ttl)
		}
	}

	if m.Ns != nil {
		for _, r := range m.Ns {
			ttl = getTTLIfLower(r.Header(), ttl)
		}
	}

	if m.Extra != nil {
		for _, r := range m.Extra {
			ttl = getTTLIfLower(r.Header(), ttl)
		}
	}

	if ttl == math.MaxUint32 {
		return 0
	}

	return ttl
}

func getTTLIfLower(h *dns.Header, ttl uint32) uint32 {
	if dns.RRToType(h) == dns.TypeOPT {
		return ttl
	}
	if h.TTL < ttl {
		return h.TTL
	}
	return ttl
}

// key is binary little endian in sequence:
// uint8(do)
// uint16(qtype)
// uint16(qclass)
// name
func key(m *dns.Msg) (bool, string) {
	if len(m.Question) != 1 {
		slog.Debug("got msg with len(m.Question) != 1",
			slog.Int("length", len(m.Question)))
		return false, ""
	}

	q := m.Question[0]
	b := make([]byte, 1+2+2+len(q.Header().Name))

	// put do
	isEdns0 := len(m.Pseudo) > 0 // is edns0
	do := false
	if isEdns0 {
		do = m.Security

	}
	if do {
		b[0] = 1
	} else {
		b[0] = 0
	}

	// put qtype, qclass, name
	binary.BigEndian.PutUint16(b[1:], dns.RRToType(q))
	binary.BigEndian.PutUint16(b[3:], q.Header().Class)
	name := strings.ToLower(q.Header().Name)
	copy(b[5:], name)
	return true, string(b)
}

func toItem(m *dns.Msg) item {
	return item{
		m:    m,
		when: time.Now(),
	}
}

func (i *item) fromItem(request *dns.Msg) *dns.Msg {
	response := &dns.Msg{}
	dnsutil.SetReply(response, request)

	response.Authoritative = false
	response.AuthenticatedData = i.m.AuthenticatedData
	response.RecursionAvailable = i.m.RecursionAvailable
	response.Rcode = i.m.Rcode

	ttl := findLowestTTL(i.m)
	timeleft := math.Round(float64(ttl) - time.Since(i.when).Seconds())
	var newttl uint32
	if timeleft > 0 {
		newttl = uint32(timeleft)
	}
	for _, r := range i.m.Answer {
		answer := r.Clone()
		answer.Header().TTL = newttl
		response.Answer = append(response.Answer, answer)
	}
	for _, r := range i.m.Ns {
		ns := r.Clone()
		ns.Header().TTL = newttl
		response.Ns = append(response.Ns, ns)
	}
	for _, r := range i.m.Extra {
		// don't return OPT records as these are hop-by-hop
		if dns.RRToType(r) == dns.TypeOPT {
			continue
		}
		extra := r.Clone()
		extra.Header().TTL = newttl
		response.Extra = append(response.Extra, extra)
	}
	return response
}

var _ Cache = &DnsCache{}
