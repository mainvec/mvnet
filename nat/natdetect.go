package nat

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mainvec/mvnet/stun"
)

// NATType represents the different types of NAT behavior.
type NATType int

const (
	NATTypeUnknown      NATType = iota
	NATTypeOpen                 // No NAT (direct internet connection)
	NATTypeEasyNAT              // Endpoint-Independent Mapping (EIM)
	NATTypeHardNAT              // Endpoint-Dependent Mapping (EDM)
	NATTypeSymmetricNAT         // Symmetric NAT (Endpoint-Dependent Mapping)
	NATTypeBlocked              // UDP blocked or very restrictive firewall
)

var (
	DEFAULT_STUN_SERVERS = []string{
		"stun.l.google.com:19302",
		"stun1.l.google.com:19302",
		"stun2.l.google.com:19302",
		"stun.cloudflare.com:3478",
		"stun.stunprotocol.org:3478",
	}
)

func (n NATType) String() string {
	switch n {
	case NATTypeOpen:
		return "Open (No NAT)"
	case NATTypeEasyNAT:
		return "Easy NAT (Endpoint-Independent)"
	case NATTypeHardNAT:
		return "Hard NAT (Endpoint-Dependent)"
	case NATTypeSymmetricNAT:
		return "Symmetric NAT"
	case NATTypeBlocked:
		return "Blocked/Firewall"
	default:
		return "Unknown"
	}
}

// STUNResult contains the result of a STUN query.
type STUNResult struct {
	Server       string
	LocalAddr    *net.UDPAddr
	MappedAddr   *net.UDPAddr
	Success      bool
	Error        error
	ResponseTime time.Duration
}

// NATDetector detects NAT type using multiple STUN servers over a shared local UDP socket.
type NATDetector struct {
	udpConn     *net.UDPConn
	stunServers []string
	timeout     time.Duration
	singleUse   bool // Whether NATDetector owns udpConn
}

// NewNATDetector creates a new NAT detector bound to localAddr (or 0.0.0.0:0 if nil).
func NewNATDetector(localAddr *net.UDPAddr, stunServers []string) (*NATDetector, error) {
	if localAddr == nil {
		localAddr = &net.UDPAddr{
			IP:   net.ParseIP("0.0.0.0"),
			Port: 0,
		}
	}

	conn, err := net.ListenUDP("udp", localAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to create UDP connection: %w", err)
	}

	natDetector, err := NewNATDetectorWithConn(conn, stunServers)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("failed to create NAT detector: %w", err)
	}
	natDetector.singleUse = true
	return natDetector, nil
}

// NewNATDetectorWithConn creates a new NAT detector using an existing UDP connection.
func NewNATDetectorWithConn(conn *net.UDPConn, stunServers []string) (*NATDetector, error) {
	if conn == nil {
		return nil, errors.New("invalid udp conn")
	}

	if len(stunServers) == 0 {
		stunServers = DEFAULT_STUN_SERVERS
	}

	return &NATDetector{
		udpConn:     conn,
		stunServers: stunServers,
		timeout:     5 * time.Second,
	}, nil
}

// DetectNATType performs comprehensive NAT type detection.
func (n *NATDetector) DetectNATType(ctx context.Context) (NATType, []STUNResult, error) {
	slog.Debug("Starting NAT type detection")
	slog.Debug("Local socket", "addr", n.udpConn.LocalAddr())

	// Phase 1: Query multiple STUN servers concurrently on the same local socket.
	results := n.queryMultipleSTUNServers(ctx)

	// Phase 2: Analyze results to determine NAT type.
	natType := n.analyzeSTUNResults(results)

	// Phase 3: Additional tests for edge cases (e.g., only 1 server responded).
	if natType == NATTypeUnknown && len(results) > 0 && ctx.Err() == nil {
		natType = n.performAdditionalTests(ctx, results)
	}

	return natType, results, nil
}

const (
	// batchGracePeriod caps how long queryMultipleSTUNServers waits for slow or
	// unreachable STUN servers once at least two servers have already responded.
	batchGracePeriod = 500 * time.Millisecond
)

// queryMultipleSTUNServers queries all configured STUN servers concurrently over
// n.udpConn using a single reader goroutine that demultiplexes responses by STUN
// Transaction ID.
func (n *NATDetector) queryMultipleSTUNServers(ctx context.Context) []STUNResult {
	results := make([]STUNResult, len(n.stunServers))
	if len(n.stunServers) == 0 {
		return results
	}

	batchCtx := ctx
	var batchCancel context.CancelFunc
	if n.timeout > 0 {
		batchCtx, batchCancel = context.WithTimeout(ctx, n.timeout)
	} else {
		batchCtx, batchCancel = context.WithCancel(ctx)
	}
	defer batchCancel()

	readerCtx, readerCancel := context.WithCancel(batchCtx)
	defer readerCancel()

	var (
		mu           sync.Mutex
		pending      = make(map[[12]byte]chan stun.STUNQueryResult, len(n.stunServers))
		readerWg     sync.WaitGroup
		successCount atomic.Int32
		graceMu      sync.Mutex
		graceTimer   *time.Timer
	)
	defer func() {
		graceMu.Lock()
		if graceTimer != nil {
			graceTimer.Stop()
		}
		graceMu.Unlock()
	}()

	stopCancel := context.AfterFunc(readerCtx, func() {
		_ = n.udpConn.SetReadDeadline(time.Now())
	})
	defer func() {
		stopCancel()
		_ = n.udpConn.SetDeadline(time.Time{})
	}()

	// Single reader loop demultiplexing STUN responses by Transaction ID.
	readerWg.Add(1)
	go func() {
		defer readerWg.Done()
		buf := make([]byte, 1500)
		for {
			if readerCtx.Err() != nil {
				return
			}
			_ = n.udpConn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
			bytesRead, _, err := n.udpConn.ReadFromUDP(buf)
			if err != nil {
				if readerCtx.Err() != nil {
					return
				}
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				return
			}
			if bytesRead < stun.STUN_HEADER_SIZE {
				continue
			}

			var tid [12]byte
			copy(tid[:], buf[8:20])

			mu.Lock()
			ch, ok := pending[tid]
			if ok {
				delete(pending, tid)
			}
			mu.Unlock()

			if !ok {
				continue
			}

			parsed, err := stun.ParseBindingResponse(buf[:bytesRead], tid)
			if err != nil || !parsed.Valid {
				// Re-register if packet wasn't a valid binding response.
				mu.Lock()
				pending[tid] = ch
				mu.Unlock()
				continue
			}

			select {
			case ch <- parsed:
			default:
			}
		}
	}()

	localAddr, _ := n.udpConn.LocalAddr().(*net.UDPAddr)
	ipNet := "ip"
	if localAddr != nil && localAddr.IP != nil {
		if localAddr.IP.To4() != nil {
			ipNet = "ip4"
		} else if !localAddr.IP.IsUnspecified() {
			ipNet = "ip6"
		}
	}

	var wg sync.WaitGroup
	for i, server := range n.stunServers {
		wg.Add(1)
		go func(index int, serverAddr string) {
			defer wg.Done()

			start := time.Now()
			result := STUNResult{
				Server:    serverAddr,
				LocalAddr: localAddr,
			}

			remoteAddr, err := stun.ResolveUDPAddrContext(batchCtx, ipNet, serverAddr)
			if err != nil {
				result.ResponseTime = time.Since(start)
				result.Error = fmt.Errorf("failed to resolve STUN server %s: %w", serverAddr, err)
				results[index] = result
				return
			}

			reqPacket, tid := stun.NewBindingRequest()
			respCh := make(chan stun.STUNQueryResult, 1)

			mu.Lock()
			pending[tid] = respCh
			mu.Unlock()
			defer func() {
				mu.Lock()
				delete(pending, tid)
				mu.Unlock()
			}()

			// Send initial request, then retransmit with short backoff in case of UDP loss.
			if _, err := n.udpConn.WriteToUDP(reqPacket, remoteAddr); err != nil {
				result.ResponseTime = time.Since(start)
				result.Error = fmt.Errorf("failed to send STUN request to %s: %w", serverAddr, err)
				results[index] = result
				return
			}

			retransmitDelays := []time.Duration{300 * time.Millisecond, 600 * time.Millisecond}
			retryIdx := 0
			timer := time.NewTimer(retransmitDelays[0])
			defer timer.Stop()

			for {
				select {
				case stunRes := <-respCh:
					result.ResponseTime = time.Since(start)
					result.MappedAddr = &net.UDPAddr{
						IP:   stunRes.IP,
						Port: stunRes.Port,
					}
					result.Success = true
					results[index] = result
					if len(n.stunServers) > 2 && successCount.Add(1) == 2 {
						graceMu.Lock()
						graceTimer = time.AfterFunc(batchGracePeriod, batchCancel)
						graceMu.Unlock()
					}
					return

				case <-timer.C:
					if retryIdx < len(retransmitDelays) {
						_, _ = n.udpConn.WriteToUDP(reqPacket, remoteAddr)
						retryIdx++
						if retryIdx < len(retransmitDelays) {
							timer.Reset(retransmitDelays[retryIdx])
						}
					}

				case <-batchCtx.Done():
					result.ResponseTime = time.Since(start)
					result.Error = fmt.Errorf("STUN query to %s timed out: %w", serverAddr, batchCtx.Err())
					results[index] = result
					return
				}
			}
		}(i, server)
	}

	wg.Wait()
	readerCancel()
	_ = n.udpConn.SetReadDeadline(time.Now())
	readerWg.Wait()

	return results
}

// querySTUNServer queries a single STUN server sequentially using n.udpConn.
func (n *NATDetector) querySTUNServer(ctx context.Context, serverAddr string) (*net.UDPAddr, error) {
	qCtx := ctx
	var cancel context.CancelFunc
	if n.timeout > 0 {
		qCtx, cancel = context.WithTimeout(ctx, n.timeout)
		defer cancel()
	}

	stunResult, err := stun.QuerySTUNServerWithConnContext(qCtx, n.udpConn, serverAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to query STUN server %s: %w", serverAddr, err)
	}
	if !stunResult.Valid {
		return nil, fmt.Errorf("STUN server %s returned invalid response", serverAddr)
	}
	return &net.UDPAddr{
		IP:   stunResult.IP,
		Port: stunResult.Port,
	}, nil
}

// isLocalAddrMatch returns true if mapped matches our local UDP socket's port and
// either its bound IP or (for wildcard binds 0.0.0.0 / ::) any local host interface IP.
func (n *NATDetector) isLocalAddrMatch(mapped *net.UDPAddr) bool {
	if mapped == nil || mapped.IP == nil {
		return false
	}
	localAddr, ok := n.udpConn.LocalAddr().(*net.UDPAddr)
	if !ok || localAddr == nil || mapped.Port != localAddr.Port {
		return false
	}

	if localAddr.IP != nil && !localAddr.IP.IsUnspecified() {
		return mapped.IP.Equal(localAddr.IP)
	}

	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, addr := range addrs {
			if ipNet, ok := addr.(*net.IPNet); ok && ipNet.IP.Equal(mapped.IP) {
				return true
			}
		}
	}

	// Fallback for restricted environments (e.g., Android) where net.InterfaceAddrs fails.
	network := "udp4"
	probeTarget := &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}
	if mapped.IP.To4() == nil {
		network = "udp6"
		probeTarget = &net.UDPAddr{IP: net.ParseIP("2001:4860:4860::8888"), Port: 53}
	}
	if probe, err := net.DialUDP(network, nil, probeTarget); err == nil {
		defer probe.Close()
		if pAddr, ok := probe.LocalAddr().(*net.UDPAddr); ok && pAddr.IP.Equal(mapped.IP) {
			return true
		}
	}

	return false
}

// analyzeSTUNResults analyzes STUN results to determine NAT type.
func (n *NATDetector) analyzeSTUNResults(results []STUNResult) NATType {
	var successfulResults []STUNResult
	for _, result := range results {
		if result.Success && result.MappedAddr != nil {
			successfulResults = append(successfulResults, result)
		}
	}

	if len(successfulResults) == 0 {
		return NATTypeBlocked
	}

	// Check if all successful responses match our direct local IP and port (no NAT).
	allMatchLocal := true
	for _, res := range successfulResults {
		if !n.isLocalAddrMatch(res.MappedAddr) {
			allMatchLocal = false
			break
		}
	}
	if allMatchLocal {
		return NATTypeOpen
	}

	return n.analyzePortConsistency(successfulResults)
}

// analyzePortConsistency determines NAT type based on external mapping consistency
// across multiple STUN destinations from the same local UDP socket.
func (n *NATDetector) analyzePortConsistency(results []STUNResult) NATType {
	if len(results) < 2 {
		return NATTypeUnknown
	}

	firstIP := results[0].MappedAddr.IP
	firstPort := results[0].MappedAddr.Port

	sameIP := true
	samePort := true
	for _, result := range results[1:] {
		if !result.MappedAddr.IP.Equal(firstIP) {
			sameIP = false
		}
		if result.MappedAddr.Port != firstPort {
			samePort = false
		}
	}

	if sameIP && samePort {
		slog.Debug("Consistent mapping across STUN servers (EIM)", "ip", firstIP, "port", firstPort)
		return NATTypeEasyNAT
	}

	// Different mapped ports (even with a single public IP) or different mapped
	// public IPs for different STUN destinations from the same local socket
	// indicates Endpoint-Dependent Mapping (Symmetric NAT).
	slog.Debug("Inconsistent mapping across STUN servers (EDM/Symmetric NAT)",
		"sameIP", sameIP, "samePort", samePort)
	return NATTypeSymmetricNAT
}

// performAdditionalTests performs additional tests for edge cases (e.g., only 1 STUN server responded).
func (n *NATDetector) performAdditionalTests(ctx context.Context, initialResults []STUNResult) NATType {
	var firstServer string
	for _, res := range initialResults {
		if res.Success {
			firstServer = res.Server
			break
		}
	}
	if firstServer == "" {
		return NATTypeUnknown
	}

	stabilityResult := n.testPortStabilityOverTime(ctx, firstServer)
	if stabilityResult == NATTypeHardNAT {
		symmetricResult := n.testSymmetricNATBehavior(ctx, firstServer)
		if symmetricResult == NATTypeSymmetricNAT {
			return NATTypeSymmetricNAT
		}
	}

	return stabilityResult
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// testSymmetricNATBehavior performs additional port allocation analysis on a single server.
func (n *NATDetector) testSymmetricNATBehavior(ctx context.Context, server string) NATType {
	slog.Debug("Testing for Symmetric NAT behavior", "server", server)

	var ports []int
	for i := 0; i < 5; i++ {
		if ctx.Err() != nil {
			return NATTypeUnknown
		}
		if mappedAddr, err := n.querySTUNServer(ctx, server); err == nil {
			ports = append(ports, mappedAddr.Port)
			slog.Debug("Symmetric NAT probe response", "query", i+1, "port", mappedAddr.Port)
		}
		if !sleepWithContext(ctx, 100*time.Millisecond) {
			return NATTypeUnknown
		}
	}

	if len(ports) < 3 {
		slog.Debug("Insufficient data for symmetric NAT detection", "samples", len(ports))
		return NATTypeUnknown
	}

	isSequential := n.isSequentialPortAllocation(ports)
	isRandom := n.isRandomPortAllocation(ports)
	allDifferent := n.areAllPortsDifferent(ports)

	slog.Debug("Port allocation analysis",
		"sequential", isSequential, "random", isRandom, "allDifferent", allDifferent)

	if allDifferent && (isSequential || isRandom) {
		slog.Debug("Symmetric NAT detected via port allocation analysis")
		return NATTypeSymmetricNAT
	}

	return NATTypeHardNAT
}

// isSequentialPortAllocation checks if ports follow a sequential pattern.
func (n *NATDetector) isSequentialPortAllocation(ports []int) bool {
	if len(ports) < 3 {
		return false
	}

	sequential := true
	for i := 1; i < len(ports); i++ {
		if ports[i] != ports[i-1]+1 {
			sequential = false
			break
		}
	}
	if sequential {
		return true
	}

	increment := ports[1] - ports[0]
	if increment > 0 && increment <= 10 {
		consistent := true
		for i := 2; i < len(ports); i++ {
			if ports[i]-ports[i-1] != increment {
				consistent = false
				break
			}
		}
		if consistent {
			return true
		}
	}

	return false
}

// isRandomPortAllocation checks if ports appear to be randomly allocated.
func (n *NATDetector) isRandomPortAllocation(ports []int) bool {
	if len(ports) < 3 {
		return false
	}

	differences := make([]int, 0, len(ports)-1)
	for i := 1; i < len(ports); i++ {
		diff := ports[i] - ports[i-1]
		if diff < 0 {
			diff = -diff
		}
		differences = append(differences, diff)
	}

	if len(differences) >= 2 {
		minDiff := differences[0]
		maxDiff := differences[0]
		for _, diff := range differences[1:] {
			if diff < minDiff {
				minDiff = diff
			}
			if diff > maxDiff {
				maxDiff = diff
			}
		}
		return maxDiff-minDiff > 1000
	}

	return false
}

// areAllPortsDifferent checks if all ports are different.
func (n *NATDetector) areAllPortsDifferent(ports []int) bool {
	seen := make(map[int]bool)
	for _, port := range ports {
		if seen[port] {
			return false
		}
		seen[port] = true
	}
	return len(seen) == len(ports)
}

// testPortStabilityOverTime tests if the same server gives consistent results over time.
func (n *NATDetector) testPortStabilityOverTime(ctx context.Context, server string) NATType {
	slog.Debug("Testing port stability", "server", server)
	var ports []int
	for i := 0; i < 3; i++ {
		if ctx.Err() != nil {
			return NATTypeUnknown
		}
		if mappedAddr, err := n.querySTUNServer(ctx, server); err == nil {
			ports = append(ports, mappedAddr.Port)
		}
		if !sleepWithContext(ctx, 100*time.Millisecond) {
			return NATTypeUnknown
		}
	}

	if len(ports) < 2 {
		return NATTypeUnknown
	}

	firstPort := ports[0]
	for _, port := range ports[1:] {
		if port != firstPort {
			return NATTypeHardNAT
		}
	}

	return NATTypeEasyNAT
}

// PrintDetailedResults prints detailed analysis of the results.
func (n *NATDetector) PrintDetailedResults(natType NATType, results []STUNResult) {
	fmt.Println("\n" + strings.Repeat("=", 60))
	fmt.Println("DETAILED NAT DETECTION RESULTS")
	fmt.Println(strings.Repeat("=", 60))

	fmt.Printf("🔍 NAT Type: %s\n", natType)
	fmt.Printf("📍 Local Address: %s\n", n.udpConn.LocalAddr())
	fmt.Printf("📊 Total STUN Queries: %d\n", len(results))

	successCount := 0
	for _, result := range results {
		if result.Success {
			successCount++
		}
	}
	fmt.Printf("✅ Successful Queries: %d\n", successCount)

	fmt.Println("\nSTUN Server Results:")
	fmt.Println("-------------------")

	for i, result := range results {
		fmt.Printf("%d. %s\n", i+1, result.Server)
		if result.Success {
			fmt.Printf("   ✅ Success: %s (%.2fms)\n",
				result.MappedAddr, float64(result.ResponseTime.Nanoseconds())/1_000_000)
		} else {
			fmt.Printf("   ❌ Failed: %v\n", result.Error)
		}
	}

	fmt.Println("\nAnalysis & Recommendations:")
	fmt.Println("---------------------------")

	switch natType {
	case NATTypeOpen:
		fmt.Println("🎉 No NAT detected - direct internet connection")
		fmt.Println("   • P2P connections should work easily")
		fmt.Println("   • No special NAT traversal needed")

	case NATTypeEasyNAT:
		fmt.Println("✅ Easy NAT (Endpoint-Independent Mapping)")
		fmt.Println("   • Same port used for all destinations")
		fmt.Println("   • STUN-based NAT traversal should work")
		fmt.Println("   • Good success rate for P2P connections")

	case NATTypeHardNAT:
		fmt.Println("⚠️  Hard NAT (Endpoint-Dependent Mapping)")
		fmt.Println("   • Different ports for different destinations")
		fmt.Println("   • STUN alone is insufficient")
		fmt.Println("   • Need advanced techniques (ICE, birthday paradox)")
		fmt.Println("   • Consider using relay servers as fallback")

	case NATTypeSymmetricNAT:
		fmt.Println("🔴 Symmetric NAT")
		fmt.Println("   • Very difficult to traverse")
		fmt.Println("   • Relay servers strongly recommended")
		fmt.Println("   • Limited P2P connectivity options")

	case NATTypeBlocked:
		fmt.Println("🚫 UDP Blocked or Firewall")
		fmt.Println("   • UDP traffic may be blocked")
		fmt.Println("   • Consider TCP-based alternatives")
		fmt.Println("   • Relay servers via HTTP/HTTPS")

	default:
		fmt.Println("❓ Unknown NAT behavior")
		fmt.Println("   • Unable to determine NAT type")
		fmt.Println("   • Try additional diagnostic tools")
	}
}

// GetNATTraversalStrategy returns recommended strategies based on NAT type.
func (n *NATDetector) GetNATTraversalStrategy(natType NATType) []string {
	switch natType {
	case NATTypeOpen:
		return []string{"Direct connection", "No NAT traversal needed"}

	case NATTypeEasyNAT:
		return []string{
			"STUN-based discovery",
			"Simple hole punching",
			"UPnP port mapping (if available)",
		}

	case NATTypeHardNAT:
		return []string{
			"ICE with multiple candidates",
			"Birthday paradox port scanning",
			"TURN relay as fallback",
			"UPnP port mapping (if available)",
		}

	case NATTypeSymmetricNAT:
		return []string{
			"TURN relay servers",
			"HTTP/HTTPS tunneling",
			"Avoid direct P2P if possible",
		}

	case NATTypeBlocked:
		return []string{
			"TCP-based protocols",
			"HTTP/HTTPS tunneling",
			"WebSocket connections",
		}

	default:
		return []string{"Further analysis needed"}
	}
}

// Close closes the UDP connection if owned by NATDetector.
func (n *NATDetector) Close() error {
	if n.udpConn == nil {
		return nil
	}
	if n.singleUse {
		return n.udpConn.Close()
	}
	return nil
}

// NATBehaviorAnalyzer provides additional diagnostic utilities.
type NATBehaviorAnalyzer struct {
	detector *NATDetector
}

func NewNATBehaviorAnalyzer(detector *NATDetector) *NATBehaviorAnalyzer {
	return &NATBehaviorAnalyzer{detector: detector}
}

// TestPortAllocation tests how ports are allocated for different destinations.
func (n *NATBehaviorAnalyzer) TestPortAllocation(ctx context.Context) {
	fmt.Println("\nTesting Port Allocation Behavior:")
	fmt.Println("=================================")

	servers := []string{
		"stun.l.google.com:19302",
		"stun.cloudflare.com:3478",
	}

	for i, server := range servers {
		fmt.Printf("Test %d - Server: %s\n", i+1, server)

		for j := 0; j < 3; j++ {
			if mappedAddr, err := n.detector.querySTUNServer(ctx, server); err == nil {
				fmt.Printf("  Query %d: %s\n", j+1, mappedAddr)
			} else {
				fmt.Printf("  Query %d: Failed - %v\n", j+1, err)
			}
			if !sleepWithContext(ctx, 100*time.Millisecond) {
				return
			}
		}
		fmt.Println()
	}
}

// TestFirewallBehavior tests firewall filtering behavior.
func (n *NATBehaviorAnalyzer) TestFirewallBehavior(ctx context.Context) {
	fmt.Println("Testing Firewall Behavior:")
	fmt.Println("==========================")
	fmt.Println("Note: Comprehensive firewall testing requires specialized test servers")
}
