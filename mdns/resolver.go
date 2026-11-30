package mdns

import (
	"net/netip"
	"time"
)

type MdnsResolver interface {
	Lookup(name string, qType uint16, timeout time.Duration) ([]netip.Addr, error)
}
