package dnsServer

import (
	"context"
	mocks "dns2mdns/mocks"
	"encoding/binary"
	"net"
	"testing"

	"codeberg.org/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/suite"
)

type ServerTestSuite struct {
	suite.Suite
	// mocks
	mockDnsResponseWriter *mocks.MockDnsResponseWriter
	mockMdnsResolver      *mocks.MockMdnsResolver
	// captures
	capturedDnsResponse    *dns.Msg
	capturedMdnsLookupName *string
}

func (s *ServerTestSuite) setUpMockResponseWriter() {
	mrw := new(mocks.MockDnsResponseWriter)
	mrw.On("RemoteAddr").Return(&net.UDPAddr{
		Port: 1234, IP: net.IPv4(127, 0, 0, 1)})

	_, client := net.Pipe()
	mrw.On("Conn").Return(client)

	var datalen uint16
	mrw.On("Write", mock.AnythingOfType("[]uint8")).Run(
		func(args mock.Arguments) {
			data := args.Get(0).([]byte)
			datalen = binary.BigEndian.Uint16(data[:2])
			data = data[2:]
			assert.EqualValues(s.T(), datalen, len(data))
			msg := dns.Msg{Data: data}
			err := msg.Unpack()
			assert.NoError(s.T(), err)
			s.capturedDnsResponse = &msg
		}).Return(int(datalen), nil)

	s.mockDnsResponseWriter = mrw
}

func (s *ServerTestSuite) setupMockMdnsResolver() {
	mdns := new(mocks.MockMdnsResolver)
	mdns.On("Lookup",
		mock.AnythingOfType("string"),        // name
		mock.AnythingOfType("uint16"),        // qType
		mock.AnythingOfType("time.Duration"), // duration
	).Run(func(args mock.Arguments) {
		lookupName := args.String(0)
		s.capturedMdnsLookupName = &lookupName
	}).Return(nil, nil)

	s.mockMdnsResolver = mdns
}

func (s *ServerTestSuite) SetupSuite() {
	s.setUpMockResponseWriter()
	s.setupMockMdnsResolver()
}

func (s *ServerTestSuite) SetupSubTest() {
	s.capturedDnsResponse = nil
	s.capturedMdnsLookupName = nil
}

func makeQuestion(qtype uint16, name string) []dns.RR {
	rr := dns.TypeToRR[qtype]()
	rr.Header().Name = name
	return []dns.RR{rr}
}

func (s *ServerTestSuite) TestRefusals() {
	testCases := []struct {
		question []dns.RR
		name     string
	}{
		{question: makeQuestion(dns.TypeA, ""), name: "empty zone"},
		{question: makeQuestion(dns.TypeA, "hostname."), name: "less than 2 labels"},
		{question: makeQuestion(dns.TypeA, "hostname.global"), name: "wrong zone"},
	}

	for _, tt := range testCases {
		s.T().Run(tt.name, func(t *testing.T) {
			h := handler{zone: "local"}
			h.ServeDNS(context.TODO(), s.mockDnsResponseWriter, &dns.Msg{Question: tt.question})
			assert.NotNil(s.T(), s.capturedDnsResponse)
			assert.EqualValues(s.T(), dns.RcodeRefused, s.capturedDnsResponse.Rcode)
		})
	}
}

func (s *ServerTestSuite) TestZones() {
	testCases := []struct {
		zone             string
		name             string
		qType            uint16
		expectedMdnsName string
	}{
		{"global", "hostname.global.", dns.TypeA, "hostname.local"},
		{"global.zone", "hostname.global.zone.", dns.TypeA, "hostname.local"},
	}

	for _, tt := range testCases {
		s.T().Run(tt.zone+","+tt.name, func(t *testing.T) {
			h := handler{zone: tt.zone, mdns: s.mockMdnsResolver, disableCache: true}
			h.ServeDNS(context.TODO(), s.mockDnsResponseWriter,
				&dns.Msg{Question: makeQuestion(tt.qType, tt.name)})
			assert.Equal(s.T(), tt.expectedMdnsName, *s.capturedMdnsLookupName)
		})
	}
}

func makeMockCache() *mocks.MockCache {
	mc := mocks.MockCache{}
	mc.On("Get", mock.AnythingOfType("*dns.Msg")).Return((*dns.Msg)(nil), false)
	mc.On("Set").Return()
	return &mc
}
func (s *ServerTestSuite) TestCaching() {
	msg := &dns.Msg{Question: makeQuestion(dns.TypeA, "hostname.local")}

	cachingHandler := handler{zone: "local", mdns: s.mockMdnsResolver,
		disableCache: false, dnsCache: makeMockCache()}
	nonCachingHandler := handler{zone: "local", mdns: s.mockMdnsResolver,
		disableCache: true, dnsCache: makeMockCache()}

	cachingHandler.ServeDNS(context.TODO(), s.mockDnsResponseWriter, msg)
	cachingHandler.dnsCache.(*mocks.MockCache).AssertCalled(s.T(), "Get", msg)

	nonCachingHandler.ServeDNS(context.TODO(), s.mockDnsResponseWriter, msg)
	nonCachingHandler.dnsCache.(*mocks.MockCache).AssertNotCalled(s.T(), "Get", msg)
}

func TestServer(t *testing.T) {
	suite.Run(t, new(ServerTestSuite))
}
