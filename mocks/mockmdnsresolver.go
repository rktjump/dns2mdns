package mocks

import (
	"dns2mdns/mdns"
	"net/netip"
	"time"

	"github.com/stretchr/testify/mock"
)

type MockMdnsResolver struct {
	mock.Mock
}

func (mdns *MockMdnsResolver) Lookup(name string, qType uint16, timeout time.Duration) ([]netip.Addr, error) {
	mdns.Called(name, qType, timeout)
	return nil, nil
}

var _ mdns.MdnsResolver = &MockMdnsResolver{}
