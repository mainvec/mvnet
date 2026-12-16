package stun

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"
)

const (
	// STUN message types
	STUN_BINDING_REQUEST  = 0x0001
	STUN_BINDING_RESPONSE = 0x0101

	// STUN attribute types
	STUN_ATTR_MAPPED_ADDRESS     = 0x0001
	STUN_ATTR_XOR_MAPPED_ADDRESS = 0x0020

	// STUN message header size
	STUN_HEADER_SIZE = 20

	// STUN magic cookie
	STUN_MAGIC_COOKIE = 0x2112A442

	defaultQueryTimeout = 2 * time.Second
)

var ZERO_STUNQueryResult = STUNQueryResult{
	IP:    nil,
	Port:  0,
	Valid: false,
}

var PUBLIC_STUN_SERVERS = []string{
	"stun.l.google.com:19302",
	"stun1.l.google.com:19302",
	"stun2.l.google.com:19302",
	"stun.stunprotocol.org:3478",
	"stun.cloudflare.com:3478",
}

type STUNMessage struct {
	MessageType   uint16
	MessageLength uint16
	MagicCookie   uint32
	TransactionID [12]byte
	Attributes    []byte
}

type STUNQueryResult struct {
	IP    net.IP
	Port  int
	Valid bool
}

func generateTransactionID() [12]byte {
	var id [12]byte
	_, _ = rand.Read(id[:])
	return id
}

// NewBindingRequest builds a 20-byte RFC 5389 STUN Binding Request packet
// and returns both the wire bytes and its 12-byte transaction ID.
func NewBindingRequest() ([]byte, [12]byte) {
	transID := generateTransactionID()
	packet := make([]byte, STUN_HEADER_SIZE)
	binary.BigEndian.PutUint16(packet[0:2], STUN_BINDING_REQUEST)
	binary.BigEndian.PutUint16(packet[2:4], 0) // No attributes for basic request
	binary.BigEndian.PutUint32(packet[4:8], STUN_MAGIC_COOKIE)
	copy(packet[8:20], transID[:])
	return packet, transID
}

func createBindingRequest() []byte {
	packet, _ := NewBindingRequest()
	return packet
}

// ParseBindingResponse parses a STUN Binding Response. If expectedTransID is
// non-zero, the response's transaction ID must match it.
func ParseBindingResponse(response []byte, expectedTransID [12]byte) (STUNQueryResult, error) {
	if len(response) < STUN_HEADER_SIZE {
		return ZERO_STUNQueryResult, fmt.Errorf("response too short")
	}

	messageType := binary.BigEndian.Uint16(response[0:2])
	messageLength := binary.BigEndian.Uint16(response[2:4])
	magicCookie := binary.BigEndian.Uint32(response[4:8])

	if messageType != STUN_BINDING_RESPONSE {
		return ZERO_STUNQueryResult, fmt.Errorf("unexpected message type: %x", messageType)
	}

	if magicCookie != STUN_MAGIC_COOKIE {
		return ZERO_STUNQueryResult, fmt.Errorf("invalid magic cookie")
	}

	var zeroID [12]byte
	if expectedTransID != zeroID && !bytes.Equal(response[8:20], expectedTransID[:]) {
		return ZERO_STUNQueryResult, fmt.Errorf("transaction ID mismatch")
	}

	if len(response) < STUN_HEADER_SIZE+int(messageLength) {
		return ZERO_STUNQueryResult, fmt.Errorf("message length mismatch")
	}
	attributeData := response[STUN_HEADER_SIZE : STUN_HEADER_SIZE+int(messageLength)]

	return parseAttributes(attributeData, response[8:20])
}

func parseSTUNResponse(response []byte) (STUNQueryResult, error) {
	return ParseBindingResponse(response, [12]byte{})
}

func parseAttributes(data []byte, transactionID []byte) (STUNQueryResult, error) {
	offset := 0
	var mappedFallback STUNQueryResult

	for offset < len(data) {
		if offset+4 > len(data) {
			break
		}

		attrType := binary.BigEndian.Uint16(data[offset : offset+2])
		attrLength := binary.BigEndian.Uint16(data[offset+2 : offset+4])

		if offset+4+int(attrLength) > len(data) {
			break
		}

		attrValue := data[offset+4 : offset+4+int(attrLength)]

		switch attrType {
		case STUN_ATTR_MAPPED_ADDRESS:
			if !mappedFallback.Valid && len(attrValue) >= 8 {
				family := binary.BigEndian.Uint16(attrValue[0:2])
				port := binary.BigEndian.Uint16(attrValue[2:4])

				if family == 0x01 { // IPv4
					ip := net.IPv4(attrValue[4], attrValue[5], attrValue[6], attrValue[7])
					mappedFallback = STUNQueryResult{IP: ip, Port: int(port), Valid: true}
				} else if family == 0x02 && len(attrValue) >= 20 { // IPv6
					ipBytes := make([]byte, 16)
					copy(ipBytes, attrValue[4:20])
					mappedFallback = STUNQueryResult{IP: net.IP(ipBytes), Port: int(port), Valid: true}
				}
			}

		case STUN_ATTR_XOR_MAPPED_ADDRESS:
			if len(attrValue) >= 8 {
				family := binary.BigEndian.Uint16(attrValue[0:2])
				xorPort := binary.BigEndian.Uint16(attrValue[2:4])

				if family == 0x01 { // IPv4
					port := xorPort ^ uint16(STUN_MAGIC_COOKIE>>16)
					xorIP := binary.BigEndian.Uint32(attrValue[4:8])
					realIP := xorIP ^ STUN_MAGIC_COOKIE

					ip := net.IPv4(
						byte(realIP>>24),
						byte(realIP>>16),
						byte(realIP>>8),
						byte(realIP),
					)
					return STUNQueryResult{IP: ip, Port: int(port), Valid: true}, nil
				} else if family == 0x02 && len(attrValue) >= 20 { // IPv6
					port := xorPort ^ uint16(STUN_MAGIC_COOKIE>>16)

					xorKey := make([]byte, 16)
					binary.BigEndian.PutUint32(xorKey[0:4], STUN_MAGIC_COOKIE)
					copy(xorKey[4:16], transactionID)

					ipBytes := make([]byte, 16)
					for i := 0; i < 16; i++ {
						ipBytes[i] = attrValue[4+i] ^ xorKey[i]
					}

					return STUNQueryResult{IP: net.IP(ipBytes), Port: int(port), Valid: true}, nil
				}
			}
		}

		// Move to next attribute (with padding to 4-byte boundary)
		offset += 4 + int(attrLength)
		if offset%4 != 0 {
			offset += 4 - (offset % 4)
		}
	}

	if mappedFallback.Valid {
		return mappedFallback, nil
	}

	return ZERO_STUNQueryResult, fmt.Errorf("no mapped address found")
}

// ResolveUDPAddrContext resolves serverAddr using the given IP lookup network
// ("ip", "ip4", or "ip6") while respecting ctx cancellation. When ipNetwork is
// "ip" (or empty), IPv4 addresses are preferred over IPv6 if both are returned.
func ResolveUDPAddrContext(ctx context.Context, ipNetwork, serverAddr string) (*net.UDPAddr, error) {
	addrs, err := resolveUDPAddrsContext(ctx, ipNetwork, serverAddr)
	if err != nil {
		return nil, err
	}
	return addrs[0], nil
}

// resolveUDPAddrsContext resolves serverAddr and returns candidate UDP addresses
// ordered with IPv4 before IPv6 when ipNetwork is "ip" (at most one per family).
func resolveUDPAddrsContext(ctx context.Context, ipNetwork, serverAddr string) ([]*net.UDPAddr, error) {
	if serverAddr == "" {
		return nil, fmt.Errorf("empty server address")
	}
	host, portStr, err := net.SplitHostPort(serverAddr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}

	if ip := net.ParseIP(host); ip != nil {
		if ipNetwork == "ip4" && ip.To4() == nil {
			return nil, fmt.Errorf("address %s is not IPv4", host)
		}
		if ipNetwork == "ip6" && ip.To4() != nil {
			return nil, fmt.Errorf("address %s is not IPv6", host)
		}
		return []*net.UDPAddr{{IP: ip, Port: port}}, nil
	}

	if ipNetwork == "" {
		ipNetwork = "ip"
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, ipNetwork, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no addresses found for %s", host)
	}

	var v4Addr, v6Addr *net.UDPAddr
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil {
			if v4Addr == nil {
				v4Addr = &net.UDPAddr{IP: ip4, Port: port}
			}
		} else if ip16 := ip.To16(); ip16 != nil {
			if v6Addr == nil {
				v6Addr = &net.UDPAddr{IP: ip16, Port: port}
			}
		}
	}

	var out []*net.UDPAddr
	if v4Addr != nil {
		out = append(out, v4Addr)
	}
	if v6Addr != nil {
		out = append(out, v6Addr)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no usable addresses found for %s", host)
	}
	return out, nil
}

func ipNetworkForConn(conn *net.UDPConn) string {
	if conn == nil {
		return "ip"
	}
	localAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || localAddr == nil || localAddr.IP == nil {
		return "ip"
	}
	if localAddr.IP.To4() != nil {
		return "ip4"
	}
	if !localAddr.IP.IsUnspecified() {
		return "ip6"
	}
	return "ip"
}

func QuerySTUNServer(serverAddr string) (STUNQueryResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultQueryTimeout)
	defer cancel()
	return QuerySTUNServerContext(ctx, serverAddr)
}

// QuerySTUNServerContext queries a STUN server using a temporary UDP socket,
// respecting ctx cancellation and deadline. If DNS returns both IPv4 and IPv6
// addresses, it prefers IPv4 and falls back to the alternate address family if
// opening or sending on the first family fails.
func QuerySTUNServerContext(ctx context.Context, serverAddr string) (STUNQueryResult, error) {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultQueryTimeout)
		defer cancel()
	}

	addrs, err := resolveUDPAddrsContext(ctx, "ip", serverAddr)
	if err != nil {
		return ZERO_STUNQueryResult, fmt.Errorf("failed to resolve %s: %w", serverAddr, err)
	}

	return querySTUNAddrs(ctx, addrs)
}

func querySTUNAddrs(ctx context.Context, addrs []*net.UDPAddr) (STUNQueryResult, error) {
	var lastErr error
	for _, addr := range addrs {
		if ctx.Err() != nil {
			return ZERO_STUNQueryResult, ctx.Err()
		}

		network := "udp4"
		localIP := net.IPv4zero
		if addr.IP.To4() == nil {
			network = "udp6"
			localIP = net.IPv6zero
		}

		conn, err := net.ListenUDP(network, &net.UDPAddr{IP: localIP, Port: 0})
		if err != nil {
			lastErr = fmt.Errorf("failed to create UDP connection: %w", err)
			continue
		}

		res, err := querySTUNAddrWithConn(ctx, conn, addr)
		_ = conn.Close()
		if err == nil {
			return res, nil
		}
		lastErr = err
	}
	return ZERO_STUNQueryResult, lastErr
}

func QuerySTUNServerWithConn(conn *net.UDPConn, serverAddr string) (STUNQueryResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultQueryTimeout)
	defer cancel()
	return QuerySTUNServerWithConnContext(ctx, conn, serverAddr)
}

// QuerySTUNServerWithConnContext queries serverAddr using an existing UDP socket,
// strictly validating the STUN Transaction ID and respecting ctx cancellation.
func QuerySTUNServerWithConnContext(ctx context.Context, conn *net.UDPConn, serverAddr string) (STUNQueryResult, error) {
	if conn == nil {
		return ZERO_STUNQueryResult, errors.New("nil UDP connection")
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultQueryTimeout)
		defer cancel()
	}

	ipNet := ipNetworkForConn(conn)
	addr, err := ResolveUDPAddrContext(ctx, ipNet, serverAddr)
	if err != nil {
		return ZERO_STUNQueryResult, fmt.Errorf("failed to resolve %s: %w", serverAddr, err)
	}

	return querySTUNAddrWithConn(ctx, conn, addr)
}

func querySTUNAddrWithConn(ctx context.Context, conn *net.UDPConn, addr *net.UDPAddr) (STUNQueryResult, error) {
	if err := ctx.Err(); err != nil {
		return ZERO_STUNQueryResult, err
	}

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(defaultQueryTimeout)
	}

	// Unblock ReadFromUDP immediately when ctx is cancelled.
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer func() {
		stopCancel()
		_ = conn.SetDeadline(time.Time{})
	}()

	if err := conn.SetDeadline(deadline); err != nil {
		return ZERO_STUNQueryResult, fmt.Errorf("failed to set deadline: %w", err)
	}

	request, transID := NewBindingRequest()
	if _, err := conn.WriteToUDP(request, addr); err != nil {
		if ctx.Err() != nil {
			return ZERO_STUNQueryResult, ctx.Err()
		}
		return ZERO_STUNQueryResult, fmt.Errorf("failed to send request: %w", err)
	}

	response := make([]byte, 1500)
	for {
		n, _, err := conn.ReadFromUDP(response)
		if err != nil {
			if ctx.Err() != nil {
				return ZERO_STUNQueryResult, ctx.Err()
			}
			return ZERO_STUNQueryResult, fmt.Errorf("failed to read response: %w", err)
		}

		res, parseErr := ParseBindingResponse(response[:n], transID)
		if parseErr == nil {
			return res, nil
		}
		// Ignore stale/unrelated packets (e.g., mismatched Transaction ID) until deadline.
	}
}
