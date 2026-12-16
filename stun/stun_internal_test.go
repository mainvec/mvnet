package stun

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestQuerySTUNAddrsFallback(t *testing.T) {
	// Start a working IPv4 mock STUN server as the fallback address.
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen mock STUN: %v", err)
	}
	defer srv.Close()

	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < STUN_HEADER_SIZE {
				continue
			}
			var tid [12]byte
			copy(tid[:], buf[8:20])
			pkt := make([]byte, STUN_HEADER_SIZE+12)
			binary.BigEndian.PutUint16(pkt[0:2], STUN_BINDING_RESPONSE)
			binary.BigEndian.PutUint16(pkt[2:4], 12)
			binary.BigEndian.PutUint32(pkt[4:8], STUN_MAGIC_COOKIE)
			copy(pkt[8:20], tid[:])
			binary.BigEndian.PutUint16(pkt[20:22], STUN_ATTR_XOR_MAPPED_ADDRESS)
			binary.BigEndian.PutUint16(pkt[22:24], 8)
			binary.BigEndian.PutUint16(pkt[24:26], 0x0001)
			binary.BigEndian.PutUint16(pkt[26:28], uint16(44444)^uint16(STUN_MAGIC_COOKIE>>16))
			xorIP := binary.BigEndian.Uint32(net.ParseIP("203.0.113.77").To4()) ^ STUN_MAGIC_COOKIE
			binary.BigEndian.PutUint32(pkt[28:32], xorIP)
			_, _ = srv.WriteToUDP(pkt, from)
		}
	}()

	// First address has an invalid/unroutable port 0 so send fails immediately,
	// forcing fallback to the second working address.
	badAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0}
	goodAddr := srv.LocalAddr().(*net.UDPAddr)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	res, err := querySTUNAddrs(ctx, []*net.UDPAddr{badAddr, goodAddr})
	if err != nil {
		t.Fatalf("querySTUNAddrs fallback failed: %v", err)
	}
	if !res.Valid || !res.IP.Equal(net.ParseIP("203.0.113.77")) || res.Port != 44444 {
		t.Fatalf("got %+v, want 203.0.113.77:44444", res)
	}
}
