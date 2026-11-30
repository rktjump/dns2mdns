package mocks

import (
	"net"

	"codeberg.org/miekg/dns"
	"github.com/stretchr/testify/mock"
)

// mock up a dns response writer
type MockDnsResponseWriter struct {
	mock.Mock
}

// Conn implements [dns.ResponseWriter].
func (mrw *MockDnsResponseWriter) Conn() net.Conn {
	ret := mrw.Called()
	return ret.Get(0).(net.Conn)
}

// Session implements [dns.ResponseWriter].
func (mrw *MockDnsResponseWriter) Session() *dns.Session {
	panic("unimplemented")
}

// Close implements [dns.ResponseWriter].
func (mrw *MockDnsResponseWriter) Close() error {
	panic("unimplemented")
}

// Hijack implements [dns.ResponseWriter].
func (mrw *MockDnsResponseWriter) Hijack() {
	panic("unimplemented")
}

// LocalAddr implements [dns.ResponseWriter].
func (mrw *MockDnsResponseWriter) LocalAddr() net.Addr {
	panic("unimplemented")
}

// RemoteAddr implements [dns.ResponseWriter].
func (mrw *MockDnsResponseWriter) RemoteAddr() net.Addr {
	ret := mrw.Called()
	return ret.Get(0).(net.Addr)
}

// TsigStatus implements [dns.ResponseWriter].
func (mrw *MockDnsResponseWriter) TsigStatus() error {
	panic("unimplemented")
}

// TsigTimersOnly implements [dns.ResponseWriter].
func (mrw *MockDnsResponseWriter) TsigTimersOnly(bool) {
	panic("unimplemented")
}

// Write implements [dns.ResponseWriter].
func (mrw *MockDnsResponseWriter) Write(data []byte) (int, error) {
	ret := mrw.Called(data)
	return ret.Get(0).(int), ret.Error(1)
}

// WriteMsg implements [dns.ResponseWriter].
func (mrw *MockDnsResponseWriter) WriteMsg(msg *dns.Msg) error {
	mrw.Called(msg)
	return nil
}

var _ dns.ResponseWriter = &MockDnsResponseWriter{}
