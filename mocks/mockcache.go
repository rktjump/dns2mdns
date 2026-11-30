package mocks

import (
	"dns2mdns/cache"

	"codeberg.org/miekg/dns"
	"github.com/stretchr/testify/mock"
)

type MockCache struct {
	mock.Mock
}

// Get implements [cache.Cache].
func (mc *MockCache) Get(request *dns.Msg) (*dns.Msg, bool) {
	ret := mc.Called(request)
	return ret[0].(*dns.Msg), ret[1].(bool)
}

// Set implements [cache.Cache].
func (mc *MockCache) Set(m *dns.Msg) {
	mc.Called()
}

var _ cache.Cache = &MockCache{}
