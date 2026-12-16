package ice

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mainvec/mvnet/stun"
)

// Config holds ICE agent configuration.
type Config struct {
	STUNServers              []string      // STUN servers for server-reflexive candidate discovery.
	CheckTimeout             time.Duration // Per-check response timeout (default 1.5s).
	NominationTimeout        time.Duration // How long controlled agent waits for nomination (default 10s).
	MaxChecks                int           // Maximum candidate pairs to check (default 64).
	ExcludeSubnets           []*net.IPNet  // Subnets to exclude from host candidates (e.g., TUN/overlay).
	AllowUnauthenticatedSTUN bool          // If true, accept STUN checks without USERNAME/MESSAGE-INTEGRITY (v0.4.1 compat).
}

const (
	defaultMaxChecks = 64
)

// DefaultConfig returns a Config with sensible defaults.
func DefaultConfig() Config {
	return Config{
		STUNServers:       stun.PUBLIC_STUN_SERVERS,
		CheckTimeout:      1500 * time.Millisecond,
		NominationTimeout: 10 * time.Second,
		MaxChecks:         defaultMaxChecks,
	}
}

// Agent manages ICE candidate gathering, connectivity checking, and nomination.
//
// Usage:
//
//	agent := ice.NewAgent(ice.DefaultConfig(), ice.RoleControlling)
//	agent.GatherCandidates(ctx)
//	// Exchange candidates/credentials via signaling...
//	agent.SetRemoteCredentials(remoteUfrag, remotePwd)
//	agent.AddRemoteCandidates(remoteCandidates)
//	pair, err := agent.RunChecks(ctx)
//	if pair != nil {
//	    conn := pair.Local.Conn  // UDP socket ready for QUIC
//	    agent.CloseUnselected()
//	}
type Agent struct {
	config         Config
	role           AgentRole
	tieBreaker     uint64
	localUfrag     string
	localPassword  string
	remoteUfrag    string
	remotePassword string

	localCandidates  []*Candidate
	remoteCandidates []*Candidate
	checklist        []*CandidatePair
	validPairs       []*CandidatePair
	selectedPair     *CandidatePair

	readers      map[*net.UDPConn]*socketReader
	readersWg    sync.WaitGroup
	triggeredWg  sync.WaitGroup
	triggered    map[pairKey]bool
	validPairCh  chan *CandidatePair
	nominationCh chan *CandidatePair
	mu           sync.RWMutex
	logMu        sync.RWMutex
	logf         func(format string, args ...any)
}

// NewAgent creates a new ICE agent with the given configuration and role.
func NewAgent(config Config, role AgentRole) *Agent {
	var tieBreaker uint64
	_ = binary.Read(rand.Reader, binary.BigEndian, &tieBreaker)

	return &Agent{
		config:        config,
		role:          role,
		tieBreaker:    tieBreaker,
		localUfrag:    generateCredential(8),
		localPassword: generateCredential(24),
		readers:       make(map[*net.UDPConn]*socketReader),
		triggered:     make(map[pairKey]bool),
		validPairCh:   make(chan *CandidatePair, 32),
		nominationCh:  make(chan *CandidatePair, 1),
		logf:          func(format string, args ...any) { log.Printf("[ice] "+format, args...) },
	}
}

// SetLogger sets the logging function. Signature matches log.Printf.
func (a *Agent) SetLogger(f func(format string, args ...any)) {
	a.logMu.Lock()
	a.logf = f
	a.logMu.Unlock()
}

func (a *Agent) debugf(format string, args ...any) {
	a.logMu.RLock()
	fn := a.logf
	a.logMu.RUnlock()
	if fn != nil {
		fn(format, args...)
	}
}

// GetLocalCredentials returns the local ICE ufrag and password for signaling.
func (a *Agent) GetLocalCredentials() (ufrag, password string) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.localUfrag, a.localPassword
}

// SetRemoteCredentials sets the remote peer's ICE credentials from signaling.
func (a *Agent) SetRemoteCredentials(ufrag, password string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.remoteUfrag = ufrag
	a.remotePassword = password
}

// GetLocalCandidates returns gathered local candidates for signaling exchange.
// Candidates are returned as copies (safe for JSON marshaling).
func (a *Agent) GetLocalCandidates() []Candidate {
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := make([]Candidate, len(a.localCandidates))
	for i, c := range a.localCandidates {
		out[i] = *c
	}
	return out
}

// AddRemoteCandidates adds remote candidates received via signaling.
// Must be called before RunChecks.
func (a *Agent) AddRemoteCandidates(candidates []Candidate) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := range candidates {
		c := candidates[i] // copy
		a.remoteCandidates = append(a.remoteCandidates, &c)
	}
}

// SelectedPair returns the nominated candidate pair, or nil if none selected.
func (a *Agent) SelectedPair() *CandidatePair {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.selectedPair
}

// ---------- Candidate Gathering ----------

// GatherCandidates discovers host and server-reflexive candidates.
// Call this before exchanging candidates via signaling.
func (a *Agent) GatherCandidates(ctx context.Context) error {
	if err := a.gatherHostCandidates(); err != nil {
		return fmt.Errorf("host candidates: %w", err)
	}

	a.gatherServerReflexiveCandidates(ctx)

	// Sort by priority (highest first).
	a.mu.Lock()
	sort.Slice(a.localCandidates, func(i, j int) bool {
		return a.localCandidates[i].Priority > a.localCandidates[j].Priority
	})
	a.mu.Unlock()

	return nil
}

func (a *Agent) gatherHostCandidates() error {
	interfaces, err := net.Interfaces()
	if err != nil {
		// On Android, net.Interfaces() fails with "netlinkrib: permission denied"
		// because apps can't access raw netlink sockets. Fall back to binding
		// 0.0.0.0 and letting the OS route through the correct interface.
		a.logf("list interfaces failed (expected on Android): %v; using wildcard bind", err)
		return a.gatherHostCandidateWildcard()
	}

	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet.IP.To4() == nil || ipNet.IP.IsLinkLocalUnicast() {
				continue
			}

			// Skip CGNAT range (100.64.0.0/10) — used by Tailscale and
			// similar overlays. These addresses never work for direct NAT
			// traversal and STUN queries through them add seconds of delay.
			if isCGNAT(ipNet.IP) {
				a.logf("skipping CGNAT address %s on %s", ipNet.IP, iface.Name)
				continue
			}

			// Skip addresses in explicitly excluded subnets (e.g., TUN/overlay
			// interfaces). Gathering candidates on these creates non-functional
			// "direct" paths that route through the overlay itself.
			if a.isExcludedSubnet(ipNet.IP) {
				a.logf("skipping excluded subnet address %s on %s", ipNet.IP, iface.Name)
				continue
			}

			conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ipNet.IP, Port: 0})
			if err != nil {
				a.logf("bind %s failed: %v", ipNet.IP, err)
				continue
			}

			actualAddr := conn.LocalAddr().(*net.UDPAddr)
			c := &Candidate{
				Type:       CandidateHost,
				Foundation: fmt.Sprintf("host_%s", ipNet.IP),
				Component:  1,
				Address:    ipNet.IP,
				Port:       actualAddr.Port,
				Conn:       conn,
			}
			c.calculatePriority()

			a.mu.Lock()
			a.localCandidates = append(a.localCandidates, c)
			a.mu.Unlock()

			a.logf("host candidate: %s", c.String())
		}
	}
	return nil
}

// gatherHostCandidateWildcard creates a single host candidate bound to 0.0.0.0.
// Used as a fallback on platforms where net.Interfaces() is unavailable (Android).
func (a *Agent) gatherHostCandidateWildcard() error {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return fmt.Errorf("wildcard bind failed: %w", err)
	}

	actualAddr := conn.LocalAddr().(*net.UDPAddr)

	// On Android, LocalAddr() returns 0.0.0.0 which remote peers can't
	// route to. Discover the real outbound IP by connecting a throwaway
	// UDP socket — the kernel fills in the interface IP without sending.
	candidateIP := actualAddr.IP
	if candidateIP.IsUnspecified() {
		probe, dialErr := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53})
		if dialErr == nil {
			if localAddr, ok := probe.LocalAddr().(*net.UDPAddr); ok && !localAddr.IP.IsUnspecified() {
				candidateIP = localAddr.IP
			}
			probe.Close()
		}
	}

	c := &Candidate{
		Type:       CandidateHost,
		Foundation: "host_wildcard",
		Component:  1,
		Address:    candidateIP,
		Port:       actualAddr.Port,
		Conn:       conn,
	}
	c.calculatePriority()

	a.mu.Lock()
	a.localCandidates = append(a.localCandidates, c)
	a.mu.Unlock()

	a.logf("host candidate (wildcard): %s", c.String())
	return nil
}

// isCGNAT returns true if ip is in the CGNAT / shared address range
// 100.64.0.0/10 (RFC 6598). Tailscale, carrier NAT, and similar overlays
// use this range; these addresses never work for ICE hole punching.
func isCGNAT(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	// 100.64.0.0/10 → first octet 100, second octet 64–127
	return ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127
}

// isExcludedSubnet checks whether ip falls within any of the configured
// ExcludeSubnets (e.g., TUN/overlay networks).
func (a *Agent) isExcludedSubnet(ip net.IP) bool {
	for _, subnet := range a.config.ExcludeSubnets {
		if subnet.Contains(ip) {
			return true
		}
	}
	return false
}

func (a *Agent) gatherServerReflexiveCandidates(ctx context.Context) {
	a.mu.RLock()
	hosts := make([]*Candidate, 0, len(a.localCandidates))
	for _, c := range a.localCandidates {
		if c.Type == CandidateHost && c.Conn != nil {
			hosts = append(hosts, c)
		}
	}
	a.mu.RUnlock()

	if len(hosts) == 0 || len(a.config.STUNServers) == 0 {
		return
	}

	// Query all host candidates in parallel to avoid sequential STUN
	// timeouts on unreachable interfaces (VPN, VM) eating into the
	// overall hole-punch deadline.
	type srflxResult struct {
		host   *Candidate
		result stun.STUNQueryResult
		server string
	}
	resultCh := make(chan srflxResult, len(hosts))
	var wg sync.WaitGroup

	for _, hc := range hosts {
		wg.Add(1)
		go func(hc *Candidate) {
			defer wg.Done()
			for _, server := range a.config.STUNServers {
				if ctx.Err() != nil {
					return
				}
				result, err := stun.QuerySTUNServerWithConn(hc.Conn, server)
				// Reset deadline set by stun package.
				hc.Conn.SetDeadline(time.Time{})
				if err != nil {
					a.logf("STUN %s via %s failed: %v", server, hc.Address, err)
					continue
				}
				resultCh <- srflxResult{host: hc, result: result, server: server}
				return // One srflx per host candidate.
			}
		}(hc)
	}

	// Close channel once all goroutines are done.
	go func() {
		wg.Wait()
		close(resultCh)
	}()

	for r := range resultCh {
		c := &Candidate{
			Type:        CandidateServerReflexive,
			Foundation:  fmt.Sprintf("srflx_%s_%d", r.result.IP, r.result.Port),
			Component:   1,
			Address:     r.result.IP,
			Port:        r.result.Port,
			RelatedIP:   r.host.Address,
			RelatedPort: r.host.Port,
			Conn:        r.host.Conn, // Share the host candidate's socket.
		}
		c.calculatePriority()

		a.mu.Lock()
		a.localCandidates = append(a.localCandidates, c)
		a.mu.Unlock()

		a.logf("srflx candidate: %s (via %s)", c.String(), r.server)
	}
}

// ---------- Connectivity Checks ----------

// RunChecks performs ICE connectivity checks and nomination.
// Both remote candidates and credentials must be set before calling.
// Returns the nominated CandidatePair with a usable Local.Conn, or an error.
//
// Checks run in parallel with 20ms pacing to avoid UDP bursts.
// A host-host success triggers early termination of remaining checks.
func (a *Agent) RunChecks(ctx context.Context) (*CandidatePair, error) {
	a.formCandidatePairs()
	if len(a.checklist) == 0 {
		return nil, fmt.Errorf("no candidate pairs to check")
	}

	// Start socket readers for all local candidate sockets.
	a.startReaders(ctx)
	defer a.stopReaders()

	maxChecks := a.config.MaxChecks
	if maxChecks <= 0 {
		maxChecks = defaultMaxChecks
	}
	pairs := selectCheckPairs(a.checklist, maxChecks)

	a.debugf("checking %d candidate pairs in parallel (role=%s)", len(pairs), a.role)

	// Launch all checks with 20ms pacing.
	checkCtx, checkCancel := context.WithCancel(ctx)
	var checkWg sync.WaitGroup
	// LIFO defer order: cancel checks -> wait for check goroutines -> stopReaders.
	defer checkWg.Wait()
	defer checkCancel()

	type checkResult struct {
		pair    *CandidatePair
		success bool
	}
	resultCh := make(chan checkResult, len(pairs))

	for i, pair := range pairs {
		delay := time.Duration(i) * 20 * time.Millisecond
		checkWg.Add(1)
		go func(p *CandidatePair, d time.Duration) {
			defer checkWg.Done()
			if d > 0 {
				t := time.NewTimer(d)
				select {
				case <-t.C:
				case <-checkCtx.Done():
					t.Stop()
					resultCh <- checkResult{p, false}
					return
				}
			}
			success := a.performConnectivityCheck(checkCtx, p, false)
			resultCh <- checkResult{p, success}
		}(pair, delay)
	}

	// Collect results; break early on host-host success.
	foundHostHost := false
	succeeded := 0
	failed := 0
	for i := 0; i < len(pairs) && !foundHostHost; i++ {
		select {
		case r := <-resultCh:
			if r.success {
				succeeded++
				a.mu.Lock()
				r.pair.State = PairStateSucceeded
				r.pair.Valid = true
				a.validPairs = append(a.validPairs, r.pair)
				pairStr := r.pair.String()
				isHostHost := r.pair.Local.Type == CandidateHost && r.pair.Remote.Type == CandidateHost
				a.mu.Unlock()
				a.logf("valid pair: %s", pairStr)

				if isHostHost {
					a.logf("host-host pair found, cancelling remaining checks")
					checkCancel()
					foundHostHost = true
				}
			} else {
				failed++
				a.mu.Lock()
				r.pair.State = PairStateFailed
				a.mu.Unlock()
			}
		case <-ctx.Done():
			a.logf("context expired during checks (%d succeeded, %d failed, %d pending)",
				succeeded, failed, len(pairs)-i)
			return nil, ctx.Err()
		}
	}

	a.logf("connectivity checks done: %d succeeded, %d failed out of %d pairs",
		succeeded, failed, len(pairs))

	// Nomination phase.
	if a.role == RoleControlling {
		return a.nominate(ctx)
	}
	return a.waitForNomination(ctx)
}

type pairKey struct {
	conn       *net.UDPConn
	remoteIP   netip.Addr
	remotePort int
}

func canonicalAddr(ip net.IP) (netip.Addr, bool) {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func isHostHostPair(p *CandidatePair) bool {
	return p.Local.Type == CandidateHost && p.Remote.Type == CandidateHost
}

// selectCheckPairs enforces maxChecks without allowing unreachable host-host
// pairs on multi-interface hosts to starve srflx/non-host pairs, and interleaves
// non-host pairs early into the check schedule.
func selectCheckPairs(checklist []*CandidatePair, maxChecks int) []*CandidatePair {
	if maxChecks <= 0 || len(checklist) == 0 {
		return nil
	}

	var hostHost, nonHost []*CandidatePair
	for _, p := range checklist {
		if isHostHostPair(p) {
			hostHost = append(hostHost, p)
		} else {
			nonHost = append(nonHost, p)
		}
	}

	if len(hostHost)+len(nonHost) > maxChecks {
		// Reserve up to half of maxChecks (or all needed slots if fewer) for non-host pairs.
		nonHostLimit := len(nonHost)
		if nonHostLimit > maxChecks/2 && len(hostHost) > 0 {
			half := maxChecks / 2
			if half == 0 {
				half = 1
			}
			if len(hostHost) < maxChecks-half {
				nonHostLimit = maxChecks - len(hostHost)
			} else {
				nonHostLimit = half
			}
		}
		if nonHostLimit > maxChecks {
			nonHostLimit = maxChecks
		}
		hostHostLimit := maxChecks - nonHostLimit
		if hostHostLimit > len(hostHost) {
			hostHostLimit = len(hostHost)
		}
		hostHost = hostHost[:hostHostLimit]
		nonHost = nonHost[:nonHostLimit]
	}

	// Interleave host-host and non-host pairs so WAN checks start promptly
	// alongside LAN checks while keeping highest-priority host-host first.
	selected := make([]*CandidatePair, 0, len(hostHost)+len(nonHost))
	hi, ni := 0, 0
	for hi < len(hostHost) || ni < len(nonHost) {
		if hi < len(hostHost) {
			selected = append(selected, hostHost[hi])
			hi++
		}
		if ni < len(nonHost) {
			selected = append(selected, nonHost[ni])
			ni++
		}
	}
	return selected
}

func (a *Agent) formCandidatePairs() {
	a.mu.Lock()
	defer a.mu.Unlock()

	var raw []*CandidatePair
	for _, local := range a.localCandidates {
		if local.Conn == nil {
			continue
		}
		localAddr, ok := canonicalAddr(local.Address)
		if !ok {
			continue
		}
		for _, remote := range a.remoteCandidates {
			remoteAddr, ok := canonicalAddr(remote.Address)
			if !ok {
				continue
			}
			// Never pair mismatched address families (IPv4 vs IPv6).
			if localAddr.Is4() != remoteAddr.Is4() {
				continue
			}
			pair := &CandidatePair{
				Local:      local,
				Remote:     remote,
				State:      PairStateWaiting,
				Foundation: local.Foundation + "_" + remote.Foundation,
			}
			pair.calculatePriority(a.role == RoleControlling)
			raw = append(raw, pair)
		}
	}

	sort.SliceStable(raw, func(i, j int) bool {
		if raw[i].Priority != raw[j].Priority {
			return raw[i].Priority > raw[j].Priority
		}
		// Prefer base host candidate on priority ties.
		return raw[i].Local.Type == CandidateHost && raw[j].Local.Type != CandidateHost
	})

	// Prune duplicate (local.Conn, remoteIP, remotePort) pairs per RFC 8445 §5.7.3.
	seen := make(map[pairKey]bool, len(raw))
	a.checklist = make([]*CandidatePair, 0, len(raw))
	for _, pair := range raw {
		remoteAddr, _ := canonicalAddr(pair.Remote.Address)
		key := pairKey{
			conn:       pair.Local.Conn,
			remoteIP:   remoteAddr,
			remotePort: pair.Remote.Port,
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		a.checklist = append(a.checklist, pair)
	}

	a.debugf("formed %d candidate pairs (pruned %d duplicates)", len(a.checklist), len(raw)-len(a.checklist))
}

func (a *Agent) performConnectivityCheck(ctx context.Context, pair *CandidatePair, useCandidate bool) bool {
	reader := a.getReader(pair.Local.Conn)
	if reader == nil {
		return false
	}

	req := a.createICEBindingRequest(pair, useCandidate)
	respCh := reader.registerPending(req.transID)
	defer reader.unregisterPending(req.transID)

	a.mu.RLock()
	remotePwd := a.remotePassword
	a.mu.RUnlock()

	remoteAddr := pair.Remote.addr()
	var reqData []byte
	if remotePwd != "" {
		reqData = req.marshalSigned(remotePwd)
	} else {
		reqData = req.marshal()
	}

	// Send initial request.
	if _, err := pair.Local.Conn.WriteToUDP(reqData, remoteAddr); err != nil {
		a.logf("send check to %s failed: %v", remoteAddr, err)
		return false
	}

	// Retransmit every 500ms until timeout (handles startup race where
	// the remote agent's readers aren't running yet).
	retransmit := time.NewTicker(500 * time.Millisecond)
	defer retransmit.Stop()
	deadline := time.After(a.config.CheckTimeout)

	for {
		select {
		case resp := <-respCh:
			return resp != nil && resp.msgType == stunBindingResponse
		case <-retransmit.C:
			pair.Local.Conn.WriteToUDP(reqData, remoteAddr) // retry, ignore error
		case <-deadline:
			return false
		case <-ctx.Done():
			return false
		}
	}
}

// ---------- Nomination ----------

func (a *Agent) nominate(ctx context.Context) (*CandidatePair, error) {
	a.mu.RLock()
	if len(a.validPairs) == 0 {
		a.mu.RUnlock()
		return nil, fmt.Errorf("no valid pairs for nomination")
	}
	best := a.validPairs[0]
	for _, p := range a.validPairs[1:] {
		if p.Priority > best.Priority {
			best = p
		}
	}
	bestStr := best.String()
	a.mu.RUnlock()

	a.logf("nominating: %s", bestStr)

	// Send USE-CANDIDATE check.
	if !a.performConnectivityCheck(ctx, best, true) {
		return nil, fmt.Errorf("nomination check failed for %s", bestStr)
	}

	a.mu.Lock()
	best.Nominated = true
	a.selectedPair = best
	selectedStr := best.String()
	a.mu.Unlock()

	a.logf("nominated: %s", selectedStr)
	return best, nil
}

func (a *Agent) waitForNomination(ctx context.Context) (*CandidatePair, error) {
	a.logf("waiting for nomination (timeout=%s)", a.config.NominationTimeout)

	select {
	case pair := <-a.nominationCh:
		// Format under a.mu: handleNomination may still write pair.Nominated
		// when the controlling agent retransmits USE-CANDIDATE.
		a.mu.RLock()
		pairStr := pair.String()
		a.mu.RUnlock()
		a.logf("received nomination: %s", pairStr)
		return pair, nil
	case <-time.After(a.config.NominationTimeout):
		// Fallback: pick best valid pair if nomination signal was missed.
		a.mu.Lock()
		defer a.mu.Unlock()
		if len(a.validPairs) > 0 {
			best := a.validPairs[0]
			for _, p := range a.validPairs[1:] {
				if p.Priority > best.Priority {
					best = p
				}
			}
			best.Nominated = true
			a.selectedPair = best
			a.logf("nomination timeout, using best valid pair: %s", best.String())
			return best, nil
		}
		return nil, fmt.Errorf("nomination timeout, no valid pairs")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// ---------- Socket Readers ----------

// socketReader manages incoming STUN messages on a UDP socket, demuxing
// binding responses to pending checks by transaction ID.
type socketReader struct {
	conn    *net.UDPConn
	agent   *Agent
	pending map[[12]byte]chan *stunMessage
	mu      sync.Mutex
	stopCh  chan struct{}
}

func (a *Agent) startReaders(ctx context.Context) {
	a.mu.Lock()
	defer a.mu.Unlock()

	seen := make(map[*net.UDPConn]bool)
	for _, c := range a.localCandidates {
		if c.Conn == nil || seen[c.Conn] {
			continue
		}
		seen[c.Conn] = true

		sr := &socketReader{
			conn:    c.Conn,
			agent:   a,
			pending: make(map[[12]byte]chan *stunMessage),
			stopCh:  make(chan struct{}),
		}
		a.readers[c.Conn] = sr
		a.readersWg.Add(1)
		go func() {
			defer a.readersWg.Done()
			sr.readLoop(ctx)
		}()
	}
}

func (a *Agent) stopReaders() {
	a.mu.Lock()
	for _, sr := range a.readers {
		close(sr.stopCh)
	}
	// Force blocking reads to unblock immediately.
	for conn := range a.readers {
		conn.SetReadDeadline(time.Now())
	}
	a.mu.Unlock()

	// Wait for all reader and triggered-check goroutines to exit.
	a.readersWg.Wait()
	a.triggeredWg.Wait()

	// Reset deadlines so sockets are clean for post-ICE use.
	a.mu.Lock()
	for conn := range a.readers {
		conn.SetReadDeadline(time.Time{})
	}
	a.readers = make(map[*net.UDPConn]*socketReader)
	a.triggered = make(map[pairKey]bool)
	a.mu.Unlock()
}

func (a *Agent) getReader(conn *net.UDPConn) *socketReader {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.readers[conn]
}

func (sr *socketReader) readLoop(ctx context.Context) {
	buf := make([]byte, 1500)
	for {
		select {
		case <-sr.stopCh:
			return
		case <-ctx.Done():
			return
		default:
		}

		sr.conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, remoteAddr, err := sr.conn.ReadFromUDP(buf)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}
			return // Socket closed or fatal error.
		}

		msg, err := parseSTUNMessage(buf[:n])
		if err != nil {
			continue
		}

		switch msg.msgType {
		case stunBindingRequest:
			sr.agent.handleBindingRequest(ctx, sr.conn, msg, remoteAddr)
		case stunBindingResponse:
			sr.agent.mu.RLock()
			allowUnauth := sr.agent.config.AllowUnauthenticatedSTUN
			remotePwd := sr.agent.remotePassword
			sr.agent.mu.RUnlock()
			if !allowUnauth && !msg.verifyIntegrity(remotePwd) {
				sr.agent.debugf("dropped unauthenticated binding response from %s", remoteAddr)
				continue
			}

			sr.mu.Lock()
			if ch, ok := sr.pending[msg.transID]; ok {
				select {
				case ch <- msg:
				default:
				}
				delete(sr.pending, msg.transID)
			}
			sr.mu.Unlock()
		}
	}
}

func (sr *socketReader) registerPending(transID [12]byte) chan *stunMessage {
	ch := make(chan *stunMessage, 1)
	sr.mu.Lock()
	sr.pending[transID] = ch
	sr.mu.Unlock()
	return ch
}

func (sr *socketReader) unregisterPending(transID [12]byte) {
	sr.mu.Lock()
	delete(sr.pending, transID)
	sr.mu.Unlock()
}

// handleBindingRequest authenticates an incoming STUN binding request, sends a
// signed binding response, learns peer-reflexive (prflx) candidates, schedules
// triggered checks, and handles USE-CANDIDATE nominations.
func (a *Agent) handleBindingRequest(ctx context.Context, conn *net.UDPConn, req *stunMessage, remoteAddr *net.UDPAddr) {
	a.mu.RLock()
	allowUnauth := a.config.AllowUnauthenticatedSTUN
	localUfrag := a.localUfrag
	localPwd := a.localPassword
	remoteUfrag := a.remoteUfrag
	remotePwd := a.remotePassword
	role := a.role
	a.mu.RUnlock()

	if !allowUnauth {
		username, hasUser := req.getUsername()
		if !hasUser {
			a.debugf("rejected STUN binding request from %s: missing USERNAME", remoteAddr)
			return
		}
		if remoteUfrag != "" {
			expected := localUfrag + ":" + remoteUfrag
			if username != expected {
				a.debugf("rejected STUN binding request from %s: invalid USERNAME %q", remoteAddr, username)
				return
			}
		} else if !strings.HasPrefix(username, localUfrag+":") {
			a.debugf("rejected STUN binding request from %s: unexpected USERNAME prefix %q", remoteAddr, username)
			return
		}
		if !req.verifyIntegrity(localPwd) {
			a.debugf("rejected STUN binding request from %s: invalid MESSAGE-INTEGRITY", remoteAddr)
			return
		}
	}

	// Build response with XOR-MAPPED-ADDRESS and sign with our local password.
	resp := &stunMessage{
		msgType: stunBindingResponse,
		cookie:  stunMagicCookie,
		transID: req.transID,
	}
	resp.attributes = append(resp.attributes, createXorMappedAddressAttribute(remoteAddr, req.transID))

	var respBytes []byte
	if localPwd != "" {
		respBytes = resp.marshalSigned(localPwd)
	} else {
		respBytes = resp.marshal()
	}

	if _, err := conn.WriteToUDP(respBytes, remoteAddr); err != nil {
		a.debugf("send binding response failed: %v", err)
		return
	}

	// Learn peer-reflexive (prflx) candidate if this authenticated request came
	// from an endpoint not present in signaled remote candidates.
	remoteCand := a.learnOrFindRemoteCandidate(remoteAddr, req)

	// Schedule a triggered connectivity check back to remoteAddr (RFC 8445 §7.3.1.4).
	if remoteCand != nil && remotePwd != "" {
		a.scheduleTriggeredCheck(ctx, conn, remoteCand)
	}

	// Handle USE-CANDIDATE (nomination from controlling agent).
	if req.hasAttribute(stunAttrUseCandidate) && role == RoleControlled {
		a.handleNomination(conn, remoteAddr)
	}
}

// learnOrFindRemoteCandidate looks up remoteAddr in remoteCandidates; if absent,
// it creates and records a CandidatePeerReflexive remote candidate.
func (a *Agent) learnOrFindRemoteCandidate(remoteAddr *net.UDPAddr, req *stunMessage) *Candidate {
	rAddr, ok := canonicalAddr(remoteAddr.IP)
	if !ok {
		return nil
	}

	a.mu.Lock()
	for _, rc := range a.remoteCandidates {
		rcAddr, rcOK := canonicalAddr(rc.Address)
		if rcOK && rcAddr == rAddr && rc.Port == remoteAddr.Port {
			a.mu.Unlock()
			return rc
		}
	}

	ipCopy := make(net.IP, len(remoteAddr.IP))
	copy(ipCopy, remoteAddr.IP)
	prflx := &Candidate{
		Type:       CandidatePeerReflexive,
		Foundation: fmt.Sprintf("prflx_%s_%d", ipCopy.String(), remoteAddr.Port),
		Component:  1,
		Address:    ipCopy,
		Port:       remoteAddr.Port,
	}
	if prio, hasPrio := req.getPriority(); hasPrio && prio > 0 {
		prflx.Priority = prio
	} else {
		prflx.calculatePriority()
	}

	a.remoteCandidates = append(a.remoteCandidates, prflx)
	a.mu.Unlock()
	a.debugf("learned peer-reflexive candidate: %s", prflx.String())
	return prflx
}

// scheduleTriggeredCheck triggers an immediate connectivity check back to remoteCand
// on conn if one has not already been triggered or succeeded for this tuple.
func (a *Agent) scheduleTriggeredCheck(ctx context.Context, conn *net.UDPConn, remoteCand *Candidate) {
	rAddr, ok := canonicalAddr(remoteCand.Address)
	if !ok {
		return
	}
	key := pairKey{conn: conn, remoteIP: rAddr, remotePort: remoteCand.Port}

	a.mu.Lock()
	sr, readerActive := a.readers[conn]
	if !readerActive {
		a.mu.Unlock()
		return
	}
	select {
	case <-sr.stopCh:
		a.mu.Unlock()
		return
	default:
	}

	if a.triggered[key] {
		a.mu.Unlock()
		return
	}
	for _, vp := range a.validPairs {
		vpAddr, vpOK := canonicalAddr(vp.Remote.Address)
		if vp.Local.Conn == conn && vpOK && vpAddr == rAddr && vp.Remote.Port == remoteCand.Port {
			a.triggered[key] = true
			a.mu.Unlock()
			return
		}
	}

	var localCand *Candidate
	for _, lc := range a.localCandidates {
		if lc.Conn == conn {
			localCand = lc
			if lc.Type == CandidateHost {
				break
			}
		}
	}
	if localCand == nil {
		a.mu.Unlock()
		return
	}

	a.triggered[key] = true
	pair := &CandidatePair{
		Local:      localCand,
		Remote:     remoteCand,
		State:      PairStateInProgress,
		Foundation: localCand.Foundation + "_" + remoteCand.Foundation,
	}
	pair.calculatePriority(a.role == RoleControlling)
	a.triggeredWg.Add(1)
	a.mu.Unlock()

	go func() {
		defer a.triggeredWg.Done()
		trigCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		go func() {
			select {
			case <-sr.stopCh:
				cancel()
			case <-trigCtx.Done():
			}
		}()

		if a.performConnectivityCheck(trigCtx, pair, false) {
			a.mu.Lock()
			pair.State = PairStateSucceeded
			pair.Valid = true
			a.validPairs = append(a.validPairs, pair)
			pairStr := pair.String()
			a.mu.Unlock()
			a.debugf("triggered check succeeded: %s", pairStr)
			select {
			case a.validPairCh <- pair:
			default:
			}
		} else {
			a.mu.Lock()
			pair.State = PairStateFailed
			a.mu.Unlock()
		}
	}()
}

// handleNomination processes a USE-CANDIDATE from the controlling agent.
func (a *Agent) handleNomination(conn *net.UDPConn, remoteAddr *net.UDPAddr) {
	rAddr, ok := canonicalAddr(remoteAddr.IP)
	if !ok {
		return
	}

	a.mu.Lock()

	for _, pair := range a.validPairs {
		pAddr, pOK := canonicalAddr(pair.Remote.Address)
		if pair.Local.Conn == conn && pOK && pAddr == rAddr && pair.Remote.Port == remoteAddr.Port {
			pair.Nominated = true
			a.selectedPair = pair
			pairStr := pair.String()
			a.mu.Unlock()
			a.debugf("nominated by controlling: %s", pairStr)
			select {
			case a.nominationCh <- pair:
			default:
			}
			return
		}
	}

	var localCand *Candidate
	for _, lc := range a.localCandidates {
		if lc.Conn == conn {
			localCand = lc
			if lc.Type == CandidateHost {
				break
			}
		}
	}

	if localCand != nil {
		for _, rc := range a.remoteCandidates {
			rcAddr, rcOK := canonicalAddr(rc.Address)
			if rcOK && rcAddr == rAddr && rc.Port == remoteAddr.Port {
				pair := &CandidatePair{
					Local:      localCand,
					Remote:     rc,
					State:      PairStateSucceeded,
					Nominated:  true,
					Valid:      true,
					Foundation: localCand.Foundation + "_" + rc.Foundation,
				}
				pair.calculatePriority(false)
				a.selectedPair = pair
				a.validPairs = append(a.validPairs, pair)
				pairStr := pair.String()
				a.mu.Unlock()
				a.debugf("nominated (triggered/prflx): %s", pairStr)
				select {
				case a.nominationCh <- pair:
				default:
				}
				return
			}
		}
	}

	a.mu.Unlock()
	a.debugf("nomination for unknown pair from %s", remoteAddr)
}

// ---------- Cleanup ----------

// CloseUnselected closes all candidate sockets except the selected pair's socket.
// Call after RunChecks succeeds to free unused sockets.
func (a *Agent) CloseUnselected() error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.selectedPair == nil {
		return fmt.Errorf("no selected pair")
	}

	selectedConn := a.selectedPair.Local.Conn
	closed := make(map[*net.UDPConn]bool)
	for _, c := range a.localCandidates {
		if c.Conn != nil && c.Conn != selectedConn && !closed[c.Conn] {
			c.Conn.Close()
			closed[c.Conn] = true
		}
	}
	return nil
}

// Close closes all candidate sockets including the selected pair's.
func (a *Agent) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()

	closed := make(map[*net.UDPConn]bool)
	for _, c := range a.localCandidates {
		if c.Conn != nil && !closed[c.Conn] {
			c.Conn.Close()
			closed[c.Conn] = true
		}
	}
	return nil
}
