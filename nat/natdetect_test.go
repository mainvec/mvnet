package nat

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/mainvec/mvnet/stun"
)

func buildXorMappedResponse(tid [12]byte, ip net.IP, port int) []byte {
	ip4 := ip.To4()
	pkt := make([]byte, stun.STUN_HEADER_SIZE+12)
	binary.BigEndian.PutUint16(pkt[0:2], stun.STUN_BINDING_RESPONSE)
	binary.BigEndian.PutUint16(pkt[2:4], 12)
	binary.BigEndian.PutUint32(pkt[4:8], stun.STUN_MAGIC_COOKIE)
	copy(pkt[8:20], tid[:])

	binary.BigEndian.PutUint16(pkt[20:22], stun.STUN_ATTR_XOR_MAPPED_ADDRESS)
	binary.BigEndian.PutUint16(pkt[22:24], 8)
	binary.BigEndian.PutUint16(pkt[24:26], 0x0001)
	binary.BigEndian.PutUint16(pkt[26:28], uint16(port)^uint16(stun.STUN_MAGIC_COOKIE>>16))
	xorIP := binary.BigEndian.Uint32(ip4) ^ stun.STUN_MAGIC_COOKIE
	binary.BigEndian.PutUint32(pkt[28:32], xorIP)
	return pkt
}

func startMockSTUN(t *testing.T, reply func(from *net.UDPAddr, tid [12]byte) ([]byte, time.Duration)) string {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen mock STUN: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < stun.STUN_HEADER_SIZE {
				continue
			}
			var tid [12]byte
			copy(tid[:], buf[8:20])
			pkt, delay := reply(from, tid)
			if pkt == nil {
				continue
			}
			if delay > 0 {
				go func(dst *net.UDPAddr, data []byte, d time.Duration) {
					time.Sleep(d)
					_, _ = conn.WriteToUDP(data, dst)
				}(from, pkt, delay)
				continue
			}
			_, _ = conn.WriteToUDP(pkt, from)
		}
	}()

	return conn.LocalAddr().String()
}

func TestDetectNATType_OpenWildcardBind(t *testing.T) {
	// Echoes the real local IP:Port (127.0.0.1:localPort), simulating no NAT.
	echo := func(from *net.UDPAddr, tid [12]byte) ([]byte, time.Duration) {
		return buildXorMappedResponse(tid, from.IP, from.Port), 0
	}
	s1 := startMockSTUN(t, echo)
	s2 := startMockSTUN(t, echo)

	// Bind to wildcard 0.0.0.0:0 (nil localAddr) to verify NATTypeOpen detection works.
	det, err := NewNATDetector(nil, []string{s1, s2})
	if err != nil {
		t.Fatalf("NewNATDetector: %v", err)
	}
	defer det.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	natType, results, err := det.DetectNATType(ctx)
	if err != nil {
		t.Fatalf("DetectNATType: %v", err)
	}
	if natType != NATTypeOpen {
		t.Fatalf("got %s, want %s (results=%+v)", natType, NATTypeOpen, results)
	}
}

func TestDetectNATType_EasyNAT(t *testing.T) {
	// All STUN servers observe the exact same public IP and mapped port.
	fixed := func(_ *net.UDPAddr, tid [12]byte) ([]byte, time.Duration) {
		return buildXorMappedResponse(tid, net.ParseIP("203.0.113.10"), 45000), 0
	}
	s1 := startMockSTUN(t, fixed)
	s2 := startMockSTUN(t, fixed)
	s3 := startMockSTUN(t, fixed)

	det, err := NewNATDetector(nil, []string{s1, s2, s3})
	if err != nil {
		t.Fatalf("NewNATDetector: %v", err)
	}
	defer det.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	natType, results, err := det.DetectNATType(ctx)
	if err != nil {
		t.Fatalf("DetectNATType: %v", err)
	}
	if natType != NATTypeEasyNAT {
		t.Fatalf("got %s, want %s (results=%+v)", natType, NATTypeEasyNAT, results)
	}
}

func TestDetectNATType_SymmetricNAT_SingleIP(t *testing.T) {
	// Same public IP, different mapped port per destination, with staggered delays
	// to also prove Transaction ID demuxing maps each response to its own server.
	s1 := startMockSTUN(t, func(_ *net.UDPAddr, tid [12]byte) ([]byte, time.Duration) {
		return buildXorMappedResponse(tid, net.ParseIP("203.0.113.10"), 51001), 40 * time.Millisecond
	})
	s2 := startMockSTUN(t, func(_ *net.UDPAddr, tid [12]byte) ([]byte, time.Duration) {
		return buildXorMappedResponse(tid, net.ParseIP("203.0.113.10"), 51002), 10 * time.Millisecond
	})
	s3 := startMockSTUN(t, func(_ *net.UDPAddr, tid [12]byte) ([]byte, time.Duration) {
		return buildXorMappedResponse(tid, net.ParseIP("203.0.113.10"), 51003), 0
	})

	det, err := NewNATDetector(nil, []string{s1, s2, s3})
	if err != nil {
		t.Fatalf("NewNATDetector: %v", err)
	}
	defer det.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	natType, results, err := det.DetectNATType(ctx)
	if err != nil {
		t.Fatalf("DetectNATType: %v", err)
	}
	if natType != NATTypeSymmetricNAT {
		t.Fatalf("got %s, want %s", natType, NATTypeSymmetricNAT)
	}

	wantPorts := []int{51001, 51002, 51003}
	for i, wantPort := range wantPorts {
		if !results[i].Success || results[i].MappedAddr == nil {
			t.Fatalf("result[%d] failed: %+v", i, results[i])
		}
		if results[i].MappedAddr.Port != wantPort {
			t.Errorf("result[%d] (server %s) got port %d, want %d (Transaction ID mismatch)",
				i, results[i].Server, results[i].MappedAddr.Port, wantPort)
		}
	}
}

func TestDetectNATType_SymmetricNAT_MultiIP(t *testing.T) {
	s1 := startMockSTUN(t, func(_ *net.UDPAddr, tid [12]byte) ([]byte, time.Duration) {
		return buildXorMappedResponse(tid, net.ParseIP("203.0.113.10"), 52001), 0
	})
	s2 := startMockSTUN(t, func(_ *net.UDPAddr, tid [12]byte) ([]byte, time.Duration) {
		return buildXorMappedResponse(tid, net.ParseIP("198.51.100.20"), 52002), 0
	})

	det, err := NewNATDetector(nil, []string{s1, s2})
	if err != nil {
		t.Fatalf("NewNATDetector: %v", err)
	}
	defer det.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	natType, _, err := det.DetectNATType(ctx)
	if err != nil {
		t.Fatalf("DetectNATType: %v", err)
	}
	if natType != NATTypeSymmetricNAT {
		t.Fatalf("got %s, want %s", natType, NATTypeSymmetricNAT)
	}
}

func TestDetectNATType_BlockedAndContextCancel(t *testing.T) {
	drop := func(_ *net.UDPAddr, _ [12]byte) ([]byte, time.Duration) {
		return nil, 0
	}
	s1 := startMockSTUN(t, drop)
	s2 := startMockSTUN(t, drop)

	det, err := NewNATDetector(nil, []string{s1, s2})
	if err != nil {
		t.Fatalf("NewNATDetector: %v", err)
	}
	defer det.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	start := time.Now()
	natType, _, err := det.DetectNATType(ctx)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("DetectNATType: %v", err)
	}
	if natType != NATTypeBlocked {
		t.Fatalf("got %s, want %s", natType, NATTypeBlocked)
	}
	if elapsed > 600*time.Millisecond {
		t.Errorf("DetectNATType did not respect context timeout: took %v", elapsed)
	}
}

func TestDetectNATType_NoStdoutOutput(t *testing.T) {
	// Single server returning incrementing ports triggers testSymmetricNATBehavior.
	port := 40000
	s1 := startMockSTUN(t, func(_ *net.UDPAddr, tid [12]byte) ([]byte, time.Duration) {
		port++
		return buildXorMappedResponse(tid, net.ParseIP("203.0.113.50"), port), 0
	})

	det, err := NewNATDetector(nil, []string{s1})
	if err != nil {
		t.Fatalf("NewNATDetector: %v", err)
	}
	defer det.Close()

	oldStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	natType, _, detErr := det.DetectNATType(ctx)

	_ = w.Close()
	os.Stdout = oldStdout

	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()

	if detErr != nil {
		t.Fatalf("DetectNATType: %v", detErr)
	}
	if natType != NATTypeSymmetricNAT {
		t.Fatalf("got %s, want %s", natType, NATTypeSymmetricNAT)
	}
	if buf.Len() > 0 {
		t.Errorf("DetectNATType wrote unexpected stdout output: %q", buf.String())
	}
}

func TestDetectNATType_DeadServerDoesNotStall(t *testing.T) {
	fixed := func(_ *net.UDPAddr, tid [12]byte) ([]byte, time.Duration) {
		return buildXorMappedResponse(tid, net.ParseIP("203.0.113.10"), 46000), 0
	}
	drop := func(_ *net.UDPAddr, _ [12]byte) ([]byte, time.Duration) {
		return nil, 0
	}

	s1 := startMockSTUN(t, fixed)
	s2 := startMockSTUN(t, fixed)
	dead := startMockSTUN(t, drop)

	det, err := NewNATDetector(nil, []string{s1, s2, dead})
	if err != nil {
		t.Fatalf("NewNATDetector: %v", err)
	}
	defer det.Close()

	// Default timeout is 5s; grace timer after >=2 responses must finish well under 1.5s.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	start := time.Now()
	natType, _, err := det.DetectNATType(ctx)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("DetectNATType: %v", err)
	}
	if natType != NATTypeEasyNAT {
		t.Fatalf("got %s, want %s", natType, NATTypeEasyNAT)
	}
	if elapsed > 1500*time.Millisecond {
		t.Errorf("DetectNATType stalled for %v on 1 dead STUN server (expected < 1.5s)", elapsed)
	}
}
