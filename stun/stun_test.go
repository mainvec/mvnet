package stun_test

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/mainvec/mvnet/stun"
)

func buildXorMappedAttr(ip net.IP, port int, transID [12]byte) []byte {
	if ip4 := ip.To4(); ip4 != nil {
		attr := make([]byte, 12)
		binary.BigEndian.PutUint16(attr[0:2], stun.STUN_ATTR_XOR_MAPPED_ADDRESS)
		binary.BigEndian.PutUint16(attr[2:4], 8)
		binary.BigEndian.PutUint16(attr[4:6], 0x0001) // IPv4
		binary.BigEndian.PutUint16(attr[6:8], uint16(port)^uint16(stun.STUN_MAGIC_COOKIE>>16))
		ipInt := binary.BigEndian.Uint32(ip4) ^ stun.STUN_MAGIC_COOKIE
		binary.BigEndian.PutUint32(attr[8:12], ipInt)
		return attr
	}

	ip16 := ip.To16()
	attr := make([]byte, 24)
	binary.BigEndian.PutUint16(attr[0:2], stun.STUN_ATTR_XOR_MAPPED_ADDRESS)
	binary.BigEndian.PutUint16(attr[2:4], 20)
	binary.BigEndian.PutUint16(attr[4:6], 0x0002) // IPv6
	binary.BigEndian.PutUint16(attr[6:8], uint16(port)^uint16(stun.STUN_MAGIC_COOKIE>>16))
	var xorKey [16]byte
	binary.BigEndian.PutUint32(xorKey[0:4], stun.STUN_MAGIC_COOKIE)
	copy(xorKey[4:16], transID[:])
	for i := 0; i < 16; i++ {
		attr[8+i] = ip16[i] ^ xorKey[i]
	}
	return attr
}

func buildMappedAttr(ip net.IP, port int) []byte {
	ip4 := ip.To4()
	attr := make([]byte, 12)
	binary.BigEndian.PutUint16(attr[0:2], stun.STUN_ATTR_MAPPED_ADDRESS)
	binary.BigEndian.PutUint16(attr[2:4], 8)
	binary.BigEndian.PutUint16(attr[4:6], 0x0001)
	binary.BigEndian.PutUint16(attr[6:8], uint16(port))
	copy(attr[8:12], ip4)
	return attr
}

func buildSTUNResponse(transID [12]byte, attrs ...[]byte) []byte {
	attrLen := 0
	for _, a := range attrs {
		attrLen += len(a)
	}
	pkt := make([]byte, stun.STUN_HEADER_SIZE+attrLen)
	binary.BigEndian.PutUint16(pkt[0:2], stun.STUN_BINDING_RESPONSE)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(attrLen))
	binary.BigEndian.PutUint32(pkt[4:8], stun.STUN_MAGIC_COOKIE)
	copy(pkt[8:20], transID[:])
	off := stun.STUN_HEADER_SIZE
	for _, a := range attrs {
		copy(pkt[off:], a)
		off += len(a)
	}
	return pkt
}

func startMockSTUNServer(t *testing.T, handler func(conn *net.UDPConn, req []byte, from *net.UDPAddr)) string {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen mock STUN server: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			reqCopy := append([]byte(nil), buf[:n]...)
			handler(conn, reqCopy, from)
		}
	}()

	return conn.LocalAddr().String()
}

func TestParseBindingResponse(t *testing.T) {
	var tid [12]byte
	for i := range tid {
		tid[i] = byte(i + 1)
	}

	t.Run("IPv4 XOR-MAPPED-ADDRESS preferred over MAPPED-ADDRESS", func(t *testing.T) {
		resp := buildSTUNResponse(
			tid,
			buildMappedAttr(net.ParseIP("10.0.0.1"), 1111),
			buildXorMappedAttr(net.ParseIP("203.0.113.5"), 54321, tid),
		)
		got, err := stun.ParseBindingResponse(resp, tid)
		if err != nil {
			t.Fatalf("ParseBindingResponse: %v", err)
		}
		if !got.Valid || !got.IP.Equal(net.ParseIP("203.0.113.5")) || got.Port != 54321 {
			t.Fatalf("got %+v, want 203.0.113.5:54321", got)
		}
	})

	t.Run("IPv4 MAPPED-ADDRESS fallback", func(t *testing.T) {
		resp := buildSTUNResponse(tid, buildMappedAttr(net.ParseIP("198.51.100.7"), 40000))
		got, err := stun.ParseBindingResponse(resp, tid)
		if err != nil {
			t.Fatalf("ParseBindingResponse: %v", err)
		}
		if !got.Valid || !got.IP.Equal(net.ParseIP("198.51.100.7")) || got.Port != 40000 {
			t.Fatalf("got %+v, want 198.51.100.7:40000", got)
		}
	})

	t.Run("IPv6 XOR-MAPPED-ADDRESS", func(t *testing.T) {
		wantIP := net.ParseIP("2001:db8::42")
		resp := buildSTUNResponse(tid, buildXorMappedAttr(wantIP, 61234, tid))
		got, err := stun.ParseBindingResponse(resp, tid)
		if err != nil {
			t.Fatalf("ParseBindingResponse: %v", err)
		}
		if !got.Valid || !got.IP.Equal(wantIP) || got.Port != 61234 {
			t.Fatalf("got %+v, want [%s]:61234", got, wantIP)
		}
	})

	t.Run("Transaction ID mismatch rejected", func(t *testing.T) {
		otherTID := tid
		otherTID[0] ^= 0xFF
		resp := buildSTUNResponse(otherTID, buildXorMappedAttr(net.ParseIP("203.0.113.5"), 54321, otherTID))
		if _, err := stun.ParseBindingResponse(resp, tid); err == nil {
			t.Fatal("expected error for mismatched transaction ID")
		}
	})
}

func TestQuerySTUNServer(t *testing.T) {
	validServer := startMockSTUNServer(t, func(conn *net.UDPConn, req []byte, from *net.UDPAddr) {
		if len(req) < stun.STUN_HEADER_SIZE {
			return
		}
		var tid [12]byte
		copy(tid[:], req[8:20])
		resp := buildSTUNResponse(tid, buildXorMappedAttr(from.IP, from.Port, tid))
		_, _ = conn.WriteToUDP(resp, from)
	})

	nonSTUNServer := startMockSTUNServer(t, func(conn *net.UDPConn, _ []byte, from *net.UDPAddr) {
		_, _ = conn.WriteToUDP([]byte("not a stun packet"), from)
	})

	tests := []struct {
		name       string
		serverAddr string
		timeout    time.Duration
		wantValid  bool
		wantErr    bool
	}{
		{
			name:       "Valid Mock STUN Server",
			serverAddr: validServer,
			timeout:    2 * time.Second,
			wantValid:  true,
			wantErr:    false,
		},
		{
			name:       "Empty STUN Server",
			serverAddr: "",
			timeout:    200 * time.Millisecond,
			wantValid:  false,
			wantErr:    true,
		},
		{
			name:       "Non-STUN Server",
			serverAddr: nonSTUNServer,
			timeout:    200 * time.Millisecond,
			wantValid:  false,
			wantErr:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), tt.timeout)
			defer cancel()
			result, err := stun.QuerySTUNServerContext(ctx, tt.serverAddr)
			if (err != nil) != tt.wantErr {
				t.Fatalf("QuerySTUNServerContext() error = %v, wantErr %v", err, tt.wantErr)
			}
			if result.Valid != tt.wantValid {
				t.Errorf("got Valid=%v, want %v", result.Valid, tt.wantValid)
			}
			if tt.wantValid && (result.IP == nil || result.Port == 0) {
				t.Errorf("expected non-empty IP and port, got %+v", result)
			}
		})
	}
}

func TestQuerySTUNServerWithConn_IgnoresMismatchedTransactionID(t *testing.T) {
	server := startMockSTUNServer(t, func(conn *net.UDPConn, req []byte, from *net.UDPAddr) {
		if len(req) < stun.STUN_HEADER_SIZE {
			return
		}
		var tid [12]byte
		copy(tid[:], req[8:20])

		// First send a stale response with a wrong Transaction ID.
		wrongTID := tid
		wrongTID[0] ^= 0xAA
		stale := buildSTUNResponse(wrongTID, buildXorMappedAttr(net.ParseIP("198.51.100.99"), 9999, wrongTID))
		_, _ = conn.WriteToUDP(stale, from)

		// Then send the real matching response.
		good := buildSTUNResponse(tid, buildXorMappedAttr(net.ParseIP("203.0.113.10"), 41234, tid))
		_, _ = conn.WriteToUDP(good, from)
	})

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	res, err := stun.QuerySTUNServerWithConnContext(ctx, conn, server)
	if err != nil {
		t.Fatalf("QuerySTUNServerWithConnContext: %v", err)
	}
	if !res.IP.Equal(net.ParseIP("203.0.113.10")) || res.Port != 41234 {
		t.Fatalf("got %s:%d, want 203.0.113.10:41234", res.IP, res.Port)
	}
}

func TestQuerySTUNServerWithConn_ContextCancel(t *testing.T) {
	silentServer := startMockSTUNServer(t, func(_ *net.UDPConn, _ []byte, _ *net.UDPAddr) {
		// Intentionally drop all packets.
	})

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err = stun.QuerySTUNServerWithConnContext(ctx, conn, silentServer)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected error when context expires")
	}
	if elapsed > 500*time.Millisecond {
		t.Errorf("context cancellation took too long: %v", elapsed)
	}
}
