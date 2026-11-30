package mdns

import (
	"net"
	"net/netip"
	"testing"

	"codeberg.org/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/suite"
)

type MdnsResolverSuite struct {
	suite.Suite
}

func (s *MdnsResolverSuite) TestHandleMdnsAnswer() {

	hdr := dns.Header{Name: "host.local"}
	v4 := netip.AddrFrom4([4]byte{192, 168, 0, 1})
	v6 := netip.AddrFrom16([16]byte{0xfe, 0x80, 0, 0})

	answerA := &dns.A{Hdr: hdr, Addr: v4}
	answerAAAA := &dns.AAAA{Hdr: hdr, Addr: v6}
	fromAddr := net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}

	testSuites := []struct {
		testName    string
		qType       uint16
		answer      dns.RR
		expectError bool
		errString   string
	}{
		{"ipv4", dns.TypeA, answerA, false, ""},
		{"ipv6", dns.TypeAAAA, answerAAAA, false, ""},
		{"AAAA-to-ipv4", dns.TypeA, answerAAAA, true, "mismatch - asked A got AAAA"},
		{"A-to-ipv6", dns.TypeAAAA, answerA, true, "mismatch - asked AAAA got A"},
	}

	for _, tt := range testSuites {
		s.Run(tt.testName, func() {
			ret, err := handleMdnsAnswer(tt.answer, tt.qType, &fromAddr)

			if tt.expectError {
				assert.Error(s.T(), err)
			} else {
				switch tt.qType {
				case dns.TypeA:
					assert.IsType(s.T(), &dns.A{}, tt.answer)
					ans := tt.answer.(*dns.A)
					assert.Equal(s.T(), ans.Addr, *ret)
				case dns.TypeAAAA:
					assert.IsType(s.T(), &dns.AAAA{}, tt.answer)
					ans := tt.answer.(*dns.AAAA)
					assert.Equal(s.T(), ans.Addr, *ret)
				}
			}
		})
	}
}

func TestResolver(t *testing.T) {
	suite.Run(t, new(MdnsResolverSuite))
}
