package mdns

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"codeberg.org/miekg/dns"
	"golang.org/x/sys/unix"
)

type MiekgMdnsResolver struct {
	interfaces []net.Interface
}

func NewMiekgMdnsResolver(interfaces []net.Interface) MdnsResolver {
	slog.Info("using miekg mdns resolver")
	return MiekgMdnsResolver{interfaces: interfaces}
}

func makeMdnsMsg(name string, queryType uint16) (*dns.Msg, error) {
	msg := dns.NewMsg(name, queryType)
	// RFC6762: want unicast reply so set 15th bit
	// msg.Question[0].Header().Class |= 1 << 15
	msg.RecursionDesired = false
	err := msg.Pack()
	if err != nil {
		return nil, err
	}
	return msg, nil
}

func sendMdnsMsg(udpconn *net.UDPConn, msg *dns.Msg) error {
	mdnsAddr := &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}
	written, err := udpconn.WriteTo(msg.Data, mdnsAddr)
	if err != nil {
		return err
	}
	if written != msg.Len() {
		return fmt.Errorf("wrote only %d bytes of %d", written, msg.Len())
	}
	return nil
}

func handleMdnsAnswer(answer dns.RR, queryType uint16, from net.Addr) (*netip.Addr, error) {
	if dns.RRToType(answer) != queryType {
		return nil, fmt.Errorf("mismatch - asked %s got %s",
			dns.TypeToString[queryType], dns.TypeToString[dns.RRToType(answer)])
	}
	if aRecord, ok := answer.(*dns.A); ok {
		slog.Debug("mdns got A reply",
			slog.Any("from", from),
			slog.String("name", aRecord.Hdr.Name),
			slog.Any("A", aRecord.A))
		return &aRecord.Addr, nil
	}
	if aRecord, ok := answer.(*dns.AAAA); ok {
		slog.Debug("mdns got AAAA reply",
			slog.Any("from", from),
			slog.String("name", aRecord.Hdr.Name),
			slog.Any("AAAA", aRecord.AAAA))

		return &aRecord.Addr, nil
	}
	return nil, errors.New("no suitable record in answer")
}

func readMdnsResponses(
	udpconn *net.UDPConn, timeout time.Duration, queryType uint16, c chan netip.Addr) {

	err := udpconn.SetReadDeadline(time.Now().Add(timeout))
	if err != nil {
		slog.Error("can't set read deadline",
			slog.Any("udpconn", udpconn), slog.Any("error", err))
		return
	}

	readBuf := make([]byte, 1500)
	for {
		n, from, err := udpconn.ReadFrom(readBuf)
		if err != nil {
			slog.Debug("timeout waiting for mdns responses", slog.Duration("timeout", timeout))
			break
		}

		resp := new(dns.Msg)
		resp.Data = readBuf[:n]

		if err := resp.Unpack(); err == nil {
			for _, answer := range resp.Answer {
				addr, err := handleMdnsAnswer(answer, queryType, from)
				if err != nil {
					slog.Debug(err.Error())
				} else {
					c <- *addr
				}
			}
		}
	}
}

func (m MiekgMdnsResolver) Lookup(
	name string, queryType uint16, timeout time.Duration) ([]netip.Addr, error) {

	if !strings.HasSuffix(name, ".") {
		name += "."
	}

	conns, err := makeConns(m.interfaces)
	if err != nil {
		return nil, err
	}
	defer closeConns(conns)

	msg, err := makeMdnsMsg(name, queryType)
	if err != nil {
		return nil, err
	} else {
		slog.Debug("mdns message", slog.Any("msg", msg))
	}

	for _, udpconn := range conns {
		err = sendMdnsMsg(udpconn, msg)
		if err != nil {
			return nil, err
		}
	}

	var ret []netip.Addr
	var wg sync.WaitGroup

	c := make(chan netip.Addr, 4)
	for _, udpconn := range conns {
		wg.Go(func() {
			readMdnsResponses(udpconn, timeout, queryType, c)
		})
	}
	go func() { wg.Wait(); close(c) }()

	for addr := range c {
		ret = append(ret, addr)
	}
	return ret, nil
}

func bindToInterface(conn *net.UDPConn, iface *net.Interface) error {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	err = rawConn.Control(func(fd uintptr) {
		sockErr = unix.BindToDevice(int(fd), iface.Name)
	})
	if err != nil {
		return err
	}
	if sockErr != nil {
		return sockErr
	}
	return nil
}

func listenUDPOnInterface(network string, laddr *net.UDPAddr, iface *net.Interface) (*net.UDPConn, error) {
	conn, err := net.ListenUDP(network, laddr)
	if err != nil {
		return nil, err
	}
	err = bindToInterface(conn, iface)
	if err != nil {
		return nil, err
	}
	slog.Debug("conn bound to interface",
		slog.Any("conn", conn),
		slog.String("iface", iface.Name))
	return conn, nil
}

func closeConns(conns []*net.UDPConn) {
	for _, c := range conns {
		if c != nil {
			c.Close()
		}
	}
}

func makeConns(ifaces []net.Interface) ([]*net.UDPConn, error) {
	var ret []*net.UDPConn
	if len(ifaces) == 0 {
		// special case: listen on all interfaces
		conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		if err != nil {
			closeConns(ret)
			return nil, err
		}
		ret = append(ret, conn)
	} else {
		for _, iface := range ifaces {
			conn, err := listenUDPOnInterface("udp",
				&net.UDPAddr{IP: net.IPv4zero, Port: 0}, &iface)
			if err != nil {
				closeConns(ret)
				return nil, err
			}
			ret = append(ret, conn)
		}
	}
	return ret, nil

}

var _ MdnsResolver = MiekgMdnsResolver{}
