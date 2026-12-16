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
	NominationGracePeriod    time.Duration // Grace window after first non-host valid pair for host-host pairs (default 250ms).
	STUNGatherTimeout        time.Duration // Overall cap for STUN srflx gathering (default 1.5s).
	STUNGracePeriod          time.Duration // Extra wait after first srflx candidate before cancelling slow interfaces (default 300ms).
	MaxChecks                int           // Maximum candidate pairs to check (default 64).
	ExcludeSubnets           []*net.IPNet  // Subnets to exclude from host candidates (e.g., TUN/overlay).
	AllowUnauthenticatedSTUN bool          // If true, accept STUN checks without USERNAME/MESSAGE-INTEGRITY (v0.4.1 compat).
}

const (
	defaultCheckTimeout          = 1500 * time.Millisecond
	defaultNominationTimeout     = 10 * time.Second
	defaultNominationGracePeriod = 250 * time.Millisecond
	defaultSTUNGatherTimeout     = 1500 * time.Millisecond
	defaultSTUNGracePeriod       = 300 * time.Millisecond
	defaultMaxChecks             = 64
)

// DefaultConfig returns a Config with sensible defaults.
func DefaultConfig() Config {
	return Config{
		STUNServers:           stun.PUBLIC_STUN_SERVERS,
		CheckTimeout:          defaultCheckTimeout,
		NominationTimeout:     defaultNominationTimeout,
		NominationGracePeriod: defaultNominationGracePeriod,
		STUNGatherTimeout:     defaultSTUNGatherTimeout,
		STUNGracePeriod:       defaultSTUNGracePeriod,
		MaxChecks:             defaultMaxChecks,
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

	readers       map[*net.UDPConn]*socketReader
	readersCancel context.CancelFunc
	readersWg     sync.WaitGroup
	triggeredWg   sync.WaitGroup
	triggered     map[pairKey]bool
	validPairCh   chan *CandidatePair
	nominationCh  chan *CandidatePair
	mu            sync.RWMutex
	logMu         sync.RWMutex
	logf          func(format string, args ...any)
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
		// wildcard sockets and letting the OS route through the correct interface.
		a.debugf("list interfaces failed (expected on Android): %v; using wildcard bind", err)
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
			if !ok || ipNet.IP == nil {
				continue
			}
			ip := ipNet.IP
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
				continue
			}

			var (
				network string
				bindIP  net.IP
			)
			if ip4 := ip.To4(); ip4 != nil {
				// Skip CGNAT range (100.64.0.0/10) — used by Tailscale and
				// similar overlays. These addresses never work for direct NAT
				// traversal and STUN queries through them add seconds of delay.
				if isCGNAT(ip4) {
					a.debugf("skipping CGNAT address %s on %s", ip4, iface.Name)
					continue
				}
				network = "udp4"
				bindIP = ip4
			} else if ip16 := ip.To16(); ip16 != nil {
				// Only gather globally routable IPv6 addresses; skip ULA (fc00::/7)
				// and non-global addresses which commonly belong to local overlays/Docker/Thread.
				if !ip16.IsGlobalUnicast() || ip16.IsPrivate() {
					a.debugf("skipping non-global/ULA IPv6 address %s on %s", ip16, iface.Name)
					continue
				}
				network = "udp6"
				bindIP = ip16
			} else {
				continue
			}

			// Skip addresses in explicitly excluded subnets (e.g., TUN/overlay
			// interfaces). Gathering candidates on these creates non-functional
			// "direct" paths that route through the overlay itself.
			if a.isExcludedSubnet(bindIP) {
				a.debugf("skipping excluded subnet address %s on %s", bindIP, iface.Name)
				continue
			}

			conn, err := net.ListenUDP(network, &net.UDPAddr{IP: bindIP, Port: 0})
			if err != nil {
				a.debugf("bind %s (%s) failed: %v", bindIP, network, err)
				continue
			}

			actualAddr := conn.LocalAddr().(*net.UDPAddr)
			c := &Candidate{
				Type:       CandidateHost,
				Foundation: fmt.Sprintf("host_%s", bindIP),
				Component:  1,
				Address:    bindIP,
				Port:       actualAddr.Port,
				Conn:       conn,
			}
			c.calculatePriority()

			a.mu.Lock()
			a.localCandidates = append(a.localCandidates, c)
			a.mu.Unlock()

			a.debugf("host candidate: %s", c.String())
		}
	}
	return nil
}

// gatherHostCandidateWildcard creates wildcard host candidates (IPv4 and best-effort IPv6).
// Used as a fallback on platforms where net.Interfaces() is unavailable (Android).
func (a *Agent) gatherHostCandidateWildcard() error {
	var added int

	// IPv4 wildcard bind.
	if conn4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0}); err == nil {
		actualAddr := conn4.LocalAddr().(*net.UDPAddr)
		candidateIP := actualAddr.IP
		if candidateIP.IsUnspecified() {
			if probe, dialErr := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}); dialErr == nil {
				if localAddr, ok := probe.LocalAddr().(*net.UDPAddr); ok && !localAddr.IP.IsUnspecified() {
					candidateIP = localAddr.IP
				}
				_ = probe.Close()
			}
		}
		c := &Candidate{
			Type:       CandidateHost,
			Foundation: "host_wildcard_v4",
			Component:  1,
			Address:    candidateIP,
			Port:       actualAddr.Port,
			Conn:       conn4,
		}
		c.calculatePriority()

		a.mu.Lock()
		a.localCandidates = append(a.localCandidates, c)
		a.mu.Unlock()
		a.debugf("host candidate (wildcard v4): %s", c.String())
		added++
	}

	// Best-effort IPv6 wildcard bind (only if globally routable IPv6 is available).
	if probe6, dialErr := net.DialUDP("udp6", nil, &net.UDPAddr{IP: net.ParseIP("2001:4860:4860::8888"), Port: 53}); dialErr == nil {
		var ip6 net.IP
		if localAddr, ok := probe6.LocalAddr().(*net.UDPAddr); ok && localAddr.IP != nil {
			if localAddr.IP.To4() == nil && localAddr.IP.IsGlobalUnicast() && !localAddr.IP.IsPrivate() {
				ip6 = localAddr.IP
			}
		}
		_ = probe6.Close()

		if ip6 != nil && !a.isExcludedSubnet(ip6) {
			if conn6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6zero, Port: 0}); err == nil {
				actualAddr := conn6.LocalAddr().(*net.UDPAddr)
				c := &Candidate{
					Type:       CandidateHost,
					Foundation: "host_wildcard_v6",
					Component:  1,
					Address:    ip6,
					Port:       actualAddr.Port,
					Conn:       conn6,
				}
				c.calculatePriority()

				a.mu.Lock()
				a.localCandidates = append(a.localCandidates, c)
				a.mu.Unlock()
				a.debugf("host candidate (wildcard v6): %s", c.String())
				added++
			}
		}
	}

	if added == 0 {
		return fmt.Errorf("wildcard bind failed for both IPv4 and IPv6")
	}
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
	servers := append([]string(nil), a.config.STUNServers...)
	gatherTimeout := a.config.STUNGatherTimeout
	if gatherTimeout <= 0 {
		gatherTimeout = defaultSTUNGatherTimeout
	}
	gracePeriod := a.config.STUNGracePeriod
	if gracePeriod <= 0 {
		gracePeriod = defaultSTUNGracePeriod
	}
	a.mu.RUnlock()

	if len(hosts) == 0 || len(servers) == 0 {
		return
	}

	gatherCtx, gatherCancel := context.WithTimeout(ctx, gatherTimeout)
	defer gatherCancel()

	// Use separate per-family contexts and grace timers so a fast response on
	// one family (e.g., global IPv6) cannot prematurely cancel the other family
	// (e.g., IPv4 staggered/retransmitted STUN probes).
	v4Ctx, v4Cancel := context.WithCancel(gatherCtx)
	defer v4Cancel()
	v6Ctx, v6Cancel := context.WithCancel(gatherCtx)
	defer v6Cancel()

	type srflxResult struct {
		host   *Candidate
		isV4   bool
		result stun.STUNQueryResult
		server string
	}
	resultCh := make(chan srflxResult, len(hosts))
	var wg sync.WaitGroup

	for _, hc := range hosts {
		isV4 := hc.Address != nil && hc.Address.To4() != nil
		familyCtx := v6Ctx
		if isV4 {
			familyCtx = v4Ctx
		}
		wg.Add(1)
		go func(hc *Candidate, fCtx context.Context, v4 bool) {
			defer wg.Done()
			res, server, ok := a.querySTUNForHost(fCtx, hc, servers)
			if ok {
				resultCh <- srflxResult{host: hc, isV4: v4, result: res, server: server}
			}
		}(hc, familyCtx, isV4)
	}

	go func() {
		wg.Wait()
		close(resultCh)
	}()

	var v4GraceTimer, v6GraceTimer *time.Timer
	defer func() {
		if v4GraceTimer != nil {
			v4GraceTimer.Stop()
		}
		if v6GraceTimer != nil {
			v6GraceTimer.Stop()
		}
	}()

	for r := range resultCh {
		// Once the first STUN response arrives for an address family, cap
		// remaining slow/unreachable interfaces of that same family to STUNGracePeriod.
		if r.isV4 {
			if v4GraceTimer == nil {
				v4GraceTimer = time.AfterFunc(gracePeriod, v4Cancel)
			}
		} else {
			if v6GraceTimer == nil {
				v6GraceTimer = time.AfterFunc(gracePeriod, v6Cancel)
			}
		}

		// Skip redundant srflx candidate when mapped address equals host address (Open NAT / global IPv6).
		if r.result.IP.Equal(r.host.Address) && r.result.Port == r.host.Port {
			a.debugf("srflx matches host %s (via %s), skipping duplicate", r.host.String(), r.server)
			continue
		}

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

		a.debugf("srflx candidate: %s (via %s)", c.String(), r.server)
	}
}

// querySTUNForHost races STUN queries across servers on hc.Conn with short
// staggering and strict Transaction ID matching, returning the first response.
func (a *Agent) querySTUNForHost(ctx context.Context, hc *Candidate, servers []string) (stun.STUNQueryResult, string, bool) {
	if ctx.Err() != nil {
		return stun.ZERO_STUNQueryResult, "", false
	}

	ipNet := "ip4"
	if hc.Address != nil && hc.Address.To4() == nil {
		ipNet = "ip6"
	}

	hcCtx, hcCancel := context.WithCancel(ctx)
	defer hcCancel()

	stopUnblock := context.AfterFunc(hcCtx, func() {
		_ = hc.Conn.SetDeadline(time.Now())
	})
	defer func() {
		stopUnblock()
		_ = hc.Conn.SetDeadline(time.Time{})
	}()

	var (
		mu      sync.Mutex
		pending = make(map[[12]byte]string, len(servers))
		sendWg  sync.WaitGroup
	)

	// Stagger probes across STUN servers (0ms, 150ms, 300ms, ...) so a dead
	// primary server does not stall discovery by 2s per server.
	for i, srv := range servers {
		delay := time.Duration(i) * 150 * time.Millisecond
		sendWg.Add(1)
		go func(serverAddr string, d time.Duration) {
			defer sendWg.Done()
			if d > 0 {
				t := time.NewTimer(d)
				select {
				case <-t.C:
				case <-hcCtx.Done():
					t.Stop()
					return
				}
			}

			addr, err := stun.ResolveUDPAddrContext(hcCtx, ipNet, serverAddr)
			if err != nil {
				a.debugf("STUN resolve %s via %s failed: %v", serverAddr, hc.Address, err)
				return
			}

			pkt, tid := stun.NewBindingRequest()
			mu.Lock()
			pending[tid] = serverAddr
			mu.Unlock()

			if _, err := hc.Conn.WriteToUDP(pkt, addr); err != nil {
				a.debugf("STUN send %s via %s failed: %v", serverAddr, hc.Address, err)
				return
			}

			// Single retransmit after 350ms in case of packet loss.
			t := time.NewTimer(350 * time.Millisecond)
			select {
			case <-t.C:
				_, _ = hc.Conn.WriteToUDP(pkt, addr)
			case <-hcCtx.Done():
				t.Stop()
			}
		}(srv, delay)
	}

	buf := make([]byte, 1500)
	if deadline, ok := hcCtx.Deadline(); ok {
		_ = hc.Conn.SetReadDeadline(deadline)
	}

	var (
		foundRes stun.STUNQueryResult
		foundSrv string
		foundOK  bool
	)

	for hcCtx.Err() == nil {
		n, _, err := hc.Conn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		if n < stun.STUN_HEADER_SIZE {
			continue
		}
		var tid [12]byte
		copy(tid[:], buf[8:20])

		mu.Lock()
		srv, ok := pending[tid]
		mu.Unlock()
		if !ok {
			continue
		}

		res, parseErr := stun.ParseBindingResponse(buf[:n], tid)
		if parseErr != nil || !res.Valid {
			continue
		}
		foundRes = res
		foundSrv = srv
		foundOK = true
		break
	}

	hcCancel()
	sendWg.Wait()
	return foundRes, foundSrv, foundOK
}

// StartListening starts socket readers on all currently gathered local candidate
// sockets. Call this before sending an ICE offer/answer over signaling so the
// agent can immediately respond to incoming STUN probes without a startup race.
//
// Note: ctx must remain alive through the subsequent RunChecks call because
// RunChecks reuses already-live readers started here; cancelling ctx early will
// stop those readers mid-check. StartListening is idempotent, and readers are
// automatically cleaned up by RunChecks or Close.
func (a *Agent) StartListening(ctx context.Context) {
	a.startReaders(ctx)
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

	// Start socket readers for all local candidate sockets (idempotent if StartListening was called).
	a.startReaders(ctx)
	defer a.stopReaders()

	maxChecks := a.config.MaxChecks
	if maxChecks <= 0 {
		maxChecks = defaultMaxChecks
	}
	gracePeriod := a.config.NominationGracePeriod
	if gracePeriod <= 0 {
		gracePeriod = defaultNominationGracePeriod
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
	pendingPairs := make(map[*CandidatePair]bool, len(pairs))

	for i, pair := range pairs {
		pendingPairs[pair] = true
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

	hasHigherPending := func(bestPrio uint64) bool {
		for p := range pendingPairs {
			if p.Priority > bestPrio {
				return true
			}
		}
		return false
	}

	var (
		bestValid       *CandidatePair
		graceTimer      *time.Timer
		graceCh         <-chan time.Time
		nominatedEarly  *CandidatePair
		nominationWatch <-chan *CandidatePair
		succeeded       int
		failed          int
		doneCollecting  bool
	)
	if a.role == RoleControlled {
		nominationWatch = a.nominationCh
	}
	defer func() {
		if graceTimer != nil {
			graceTimer.Stop()
		}
	}()

	onValidPair := func(p *CandidatePair) {
		if bestValid == nil || p.Priority > bestValid.Priority {
			bestValid = p
		}
		if isHostHostPair(p) {
			a.debugf("host-host pair found, cancelling remaining checks")
			checkCancel()
			doneCollecting = true
			return
		}
		if !hasHigherPending(bestValid.Priority) {
			a.debugf("best possible pair succeeded, cancelling remaining checks")
			checkCancel()
			doneCollecting = true
			return
		}
		if graceTimer == nil {
			a.debugf("valid non-host pair found, starting %s grace window for higher-priority pairs", gracePeriod)
			graceTimer = time.NewTimer(gracePeriod)
			graceCh = graceTimer.C
		}
	}

	for len(pendingPairs) > 0 && !doneCollecting {
		select {
		case r := <-resultCh:
			delete(pendingPairs, r.pair)
			if r.success {
				succeeded++
				a.mu.Lock()
				r.pair.State = PairStateSucceeded
				r.pair.Valid = true
				a.validPairs = append(a.validPairs, r.pair)
				pairStr := r.pair.String()
				a.mu.Unlock()
				a.debugf("valid pair: %s", pairStr)
				onValidPair(r.pair)
			} else {
				failed++
				a.mu.Lock()
				r.pair.State = PairStateFailed
				a.mu.Unlock()
				if bestValid != nil && !hasHigherPending(bestValid.Priority) {
					a.debugf("no higher-priority pairs remaining, cancelling remaining checks")
					checkCancel()
					doneCollecting = true
				}
			}
		case tp := <-a.validPairCh:
			succeeded++
			onValidPair(tp)
		case pair := <-nominationWatch:
			a.mu.RLock()
			pairStr := pair.String()
			a.mu.RUnlock()
			a.debugf("received early nomination during checks: %s", pairStr)
			nominatedEarly = pair
			checkCancel()
			doneCollecting = true
		case <-graceCh:
			a.debugf("nomination grace period elapsed, cancelling remaining checks")
			checkCancel()
			doneCollecting = true
		case <-ctx.Done():
			a.debugf("context expired during checks (%d succeeded, %d failed, %d pending)",
				succeeded, failed, len(pendingPairs))
			return nil, ctx.Err()
		}
	}

	// Ensure all check goroutines exit before proceeding to nomination or returning.
	checkCancel()
	checkWg.Wait()

	a.debugf("connectivity checks done: %d succeeded, %d failed out of %d pairs",
		succeeded, failed, len(pairs))

	if nominatedEarly != nil {
		return nominatedEarly, nil
	}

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
		a.debugf("send check to %s failed: %v", remoteAddr, err)
		return false
	}

	checkTimeout := a.config.CheckTimeout
	if checkTimeout <= 0 {
		checkTimeout = defaultCheckTimeout
	}

	// Exponential retransmit backoff: 50ms -> 100ms -> 200ms -> 400ms -> 500ms (cap).
	backoff := 50 * time.Millisecond
	const maxBackoff = 500 * time.Millisecond
	retransmit := time.NewTimer(backoff)
	defer retransmit.Stop()

	deadline := time.NewTimer(checkTimeout)
	defer deadline.Stop()

	for {
		select {
		case resp := <-respCh:
			return resp != nil && resp.msgType == stunBindingResponse
		case <-retransmit.C:
			_, _ = pair.Local.Conn.WriteToUDP(reqData, remoteAddr)
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			retransmit.Reset(backoff)
		case <-deadline.C:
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

	a.debugf("nominating: %s", bestStr)

	// Send USE-CANDIDATE check.
	if !a.performConnectivityCheck(ctx, best, true) {
		return nil, fmt.Errorf("nomination check failed for %s", bestStr)
	}

	a.mu.Lock()
	best.Nominated = true
	a.selectedPair = best
	selectedStr := best.String()
	a.mu.Unlock()

	a.debugf("nominated: %s", selectedStr)
	return best, nil
}

func (a *Agent) waitForNomination(ctx context.Context) (*CandidatePair, error) {
	nomTimeout := a.config.NominationTimeout
	if nomTimeout <= 0 {
		nomTimeout = defaultNominationTimeout
	}
	a.debugf("waiting for nomination (timeout=%s)", nomTimeout)

	timer := time.NewTimer(nomTimeout)
	defer timer.Stop()

	select {
	case pair := <-a.nominationCh:
		// Format under a.mu: handleNomination may still write pair.Nominated
		// when the controlling agent retransmits USE-CANDIDATE.
		a.mu.RLock()
		pairStr := pair.String()
		a.mu.RUnlock()
		a.debugf("received nomination: %s", pairStr)
		return pair, nil
	case <-timer.C:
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
			bestStr := best.String()
			a.mu.Unlock()
			a.debugf("nomination timeout, using best valid pair: %s", bestStr)
			a.mu.Lock()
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
	doneCh  chan struct{}
}

func (a *Agent) startReaders(ctx context.Context) {
	a.mu.Lock()
	defer a.mu.Unlock()

	readerCtx, cancel := context.WithCancel(ctx)
	prevCancel := a.readersCancel
	a.readersCancel = func() {
		cancel()
		if prevCancel != nil {
			prevCancel()
		}
	}

	seen := make(map[*net.UDPConn]bool)
	for _, c := range a.localCandidates {
		if c.Conn == nil || seen[c.Conn] {
			continue
		}
		seen[c.Conn] = true

		// Skip sockets that already have a live reader (idempotent with StartListening).
		if existing, ok := a.readers[c.Conn]; ok {
			select {
			case <-existing.doneCh:
				// Previous reader exited; replace it.
			default:
				continue
			}
		}

		sr := &socketReader{
			conn:    c.Conn,
			agent:   a,
			pending: make(map[[12]byte]chan *stunMessage),
			stopCh:  make(chan struct{}),
			doneCh:  make(chan struct{}),
		}
		a.readers[c.Conn] = sr
		a.readersWg.Add(1)
		go func(r *socketReader) {
			defer a.readersWg.Done()
			defer close(r.doneCh)
			r.readLoop(readerCtx)
		}(sr)
	}
}

func (a *Agent) stopReaders() {
	a.mu.Lock()
	if len(a.readers) == 0 && a.readersCancel == nil {
		a.mu.Unlock()
		return
	}
	if a.readersCancel != nil {
		a.readersCancel()
		a.readersCancel = nil
	}
	for _, sr := range a.readers {
		select {
		case <-sr.stopCh:
		default:
			close(sr.stopCh)
		}
	}
	// Force blocking reads to unblock immediately.
	for conn := range a.readers {
		_ = conn.SetReadDeadline(time.Now())
	}
	a.mu.Unlock()

	// Wait for all reader and triggered-check goroutines to exit.
	a.readersWg.Wait()
	a.triggeredWg.Wait()

	// Reset deadlines so sockets are clean for post-ICE use.
	a.mu.Lock()
	for conn := range a.readers {
		_ = conn.SetReadDeadline(time.Time{})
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

	// Always validate USERNAME (sent by both current and v0.4.1 peers).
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

	integrityOK := req.verifyIntegrity(localPwd)
	if !allowUnauth && !integrityOK {
		a.debugf("rejected STUN binding request from %s: invalid MESSAGE-INTEGRITY", remoteAddr)
		return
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

	// Look up remoteAddr in signaled remote candidates; only learn a new
	// peer-reflexive (prflx) candidate when MESSAGE-INTEGRITY actually verified.
	remoteCand := a.learnOrFindRemoteCandidate(remoteAddr, req, integrityOK)

	// Schedule a triggered connectivity check back to remoteAddr (RFC 8445 §7.3.1.4).
	if remoteCand != nil && remotePwd != "" {
		a.scheduleTriggeredCheck(ctx, conn, remoteCand)
	}

	// Handle USE-CANDIDATE (nomination from controlling agent).
	if remoteCand != nil && req.hasAttribute(stunAttrUseCandidate) && role == RoleControlled {
		a.handleNomination(conn, remoteAddr)
	}
}

// learnOrFindRemoteCandidate looks up remoteAddr in remoteCandidates; if absent
// and allowLearn is true, it creates and records a CandidatePeerReflexive remote candidate.
func (a *Agent) learnOrFindRemoteCandidate(remoteAddr *net.UDPAddr, req *stunMessage, allowLearn bool) *Candidate {
	rAddr, ok := canonicalAddr(remoteAddr.IP)
	if !ok {
		return nil
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	for _, rc := range a.remoteCandidates {
		rcAddr, rcOK := canonicalAddr(rc.Address)
		if rcOK && rcAddr == rAddr && rc.Port == remoteAddr.Port {
			return rc
		}
	}

	if !allowLearn {
		a.debugf("ignoring unauthenticated unknown endpoint %s (prflx learning requires MESSAGE-INTEGRITY)", remoteAddr)
		return nil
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
	// Skip if reader is already shutting down.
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

	// Skip if already validated or already triggered.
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

	// Look for the matching pair in the valid list first.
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

	// Triggered/prflx scenario: pair not yet validated from our side.
	// Prefer base host local candidate sharing conn.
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

// Close stops any active listeners and closes all candidate sockets including the selected pair's.
func (a *Agent) Close() error {
	a.stopReaders()

	a.mu.Lock()
	defer a.mu.Unlock()

	closed := make(map[*net.UDPConn]bool)
	for _, c := range a.localCandidates {
		if c.Conn != nil && !closed[c.Conn] {
			_ = c.Conn.Close()
			closed[c.Conn] = true
		}
	}
	return nil
}
