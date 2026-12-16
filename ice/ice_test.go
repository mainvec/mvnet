package ice

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/mainvec/mvnet/stun"
)

func TestCandidatePriority(t *testing.T) {
	c := &Candidate{Type: CandidateHost, Component: 1}
	c.calculatePriority()
	if c.Priority == 0 {
		t.Fatal("host priority should not be zero")
	}

	s := &Candidate{Type: CandidateServerReflexive, Component: 1}
	s.calculatePriority()
	if s.Priority >= c.Priority {
		t.Fatalf("srflx priority %d should be less than host priority %d", s.Priority, c.Priority)
	}
}

func TestCandidateJSON(t *testing.T) {
	c := Candidate{
		Type:       CandidateHost,
		Foundation: "host_192.168.1.10",
		Component:  1,
		Priority:   2130706175,
		Address:    net.ParseIP("192.168.1.10"),
		Port:       12345,
	}

	data, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var decoded Candidate
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if decoded.Type != c.Type {
		t.Errorf("type: got %v want %v", decoded.Type, c.Type)
	}
	if !decoded.Address.Equal(c.Address) {
		t.Errorf("address: got %v want %v", decoded.Address, c.Address)
	}
	if decoded.Port != c.Port {
		t.Errorf("port: got %d want %d", decoded.Port, c.Port)
	}
	if decoded.Priority != c.Priority {
		t.Errorf("priority: got %d want %d", decoded.Priority, c.Priority)
	}
	if decoded.Foundation != c.Foundation {
		t.Errorf("foundation: got %s want %s", decoded.Foundation, c.Foundation)
	}
}

func TestCandidateJSONWithRelated(t *testing.T) {
	c := Candidate{
		Type:        CandidateServerReflexive,
		Foundation:  "srflx_1.2.3.4_5678",
		Component:   1,
		Priority:    1694498815,
		Address:     net.ParseIP("1.2.3.4"),
		Port:        5678,
		RelatedIP:   net.ParseIP("192.168.1.10"),
		RelatedPort: 12345,
	}

	data, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var decoded Candidate
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if !decoded.RelatedIP.Equal(c.RelatedIP) {
		t.Errorf("relatedIP: got %v want %v", decoded.RelatedIP, c.RelatedIP)
	}
	if decoded.RelatedPort != c.RelatedPort {
		t.Errorf("relatedPort: got %d want %d", decoded.RelatedPort, c.RelatedPort)
	}
}

func TestPairPriority(t *testing.T) {
	local := &Candidate{Priority: 2130706175}
	remote := &Candidate{Priority: 1694498815}

	pair := &CandidatePair{Local: local, Remote: remote}
	pair.calculatePriority(true)
	if pair.Priority == 0 {
		t.Fatal("pair priority should not be zero")
	}

	// Same pair from controlled side should have the same priority.
	pair2 := &CandidatePair{Local: remote, Remote: local}
	pair2.calculatePriority(false)
	if pair.Priority != pair2.Priority {
		t.Errorf("pair priorities should match: controlling=%d controlled=%d", pair.Priority, pair2.Priority)
	}
}

func TestSTUNMarshalParse(t *testing.T) {
	msg := &stunMessage{
		msgType: stunBindingRequest,
		cookie:  stunMagicCookie,
		transID: generateTransactionID(),
	}
	msg.attributes = append(msg.attributes, stunAttribute{
		attrType: stunAttrUsername,
		length:   5,
		value:    []byte("hello"),
	})

	data := msg.marshal()
	parsed, err := parseSTUNMessage(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	if parsed.msgType != msg.msgType {
		t.Errorf("type: got %x want %x", parsed.msgType, msg.msgType)
	}
	if parsed.transID != msg.transID {
		t.Error("transaction ID mismatch")
	}
	if len(parsed.attributes) != 1 {
		t.Fatalf("attributes: got %d want 1", len(parsed.attributes))
	}
	if string(parsed.attributes[0].value) != "hello" {
		t.Errorf("attr value: got %q want %q", parsed.attributes[0].value, "hello")
	}
}

func TestSTUNHasAttribute(t *testing.T) {
	msg := &stunMessage{
		attributes: []stunAttribute{
			{attrType: stunAttrUseCandidate, length: 0},
			{attrType: stunAttrPriority, length: 4, value: []byte{0, 0, 0, 1}},
		},
	}

	if !msg.hasAttribute(stunAttrUseCandidate) {
		t.Error("should have USE-CANDIDATE")
	}
	if msg.hasAttribute(stunAttrUsername) {
		t.Error("should not have USERNAME")
	}
}

func TestXorMappedAddress(t *testing.T) {
	addr := &net.UDPAddr{
		IP:   net.ParseIP("192.168.1.100"),
		Port: 54321,
	}
	transID := generateTransactionID()

	attr := createXorMappedAddressAttribute(addr, transID)
	if attr.attrType != stunAttrXorMappedAddr {
		t.Errorf("attr type: got %x want %x", attr.attrType, stunAttrXorMappedAddr)
	}
	if attr.length != 8 {
		t.Errorf("attr length: got %d want 8", attr.length)
	}
}

func TestAgentCredentials(t *testing.T) {
	agent := NewAgent(DefaultConfig(), RoleControlling)

	ufrag, pwd := agent.GetLocalCredentials()
	if len(ufrag) != 8 {
		t.Errorf("ufrag length: got %d want 8", len(ufrag))
	}
	if len(pwd) != 24 {
		t.Errorf("password length: got %d want 24", len(pwd))
	}

	agent.SetRemoteCredentials("remoteUfrag", "remotePassword")
	if agent.remoteUfrag != "remoteUfrag" {
		t.Error("remote ufrag not set")
	}
}

func TestGatherHostCandidates(t *testing.T) {
	agent := NewAgent(DefaultConfig(), RoleControlling)
	defer agent.Close()

	err := agent.gatherHostCandidates()
	if err != nil {
		t.Fatalf("gather host: %v", err)
	}

	candidates := agent.GetLocalCandidates()
	if len(candidates) == 0 {
		t.Fatal("expected at least one host candidate")
	}

	for _, c := range candidates {
		if c.Type != CandidateHost {
			t.Errorf("expected host type, got %s", c.Type)
		}
		if c.Port == 0 {
			t.Error("candidate port should not be 0")
		}
		if c.Priority == 0 {
			t.Error("candidate priority should not be 0")
		}
	}
}

func TestFormCandidatePairs(t *testing.T) {
	agentA := NewAgent(DefaultConfig(), RoleControlling)
	defer agentA.Close()
	agentB := NewAgent(DefaultConfig(), RoleControlled)
	defer agentB.Close()

	if err := agentA.gatherHostCandidates(); err != nil {
		t.Fatalf("gather A: %v", err)
	}
	if err := agentB.gatherHostCandidates(); err != nil {
		t.Fatalf("gather B: %v", err)
	}

	candA := agentA.GetLocalCandidates()
	candB := agentB.GetLocalCandidates()

	ufragA, pwdA := agentA.GetLocalCredentials()
	ufragB, pwdB := agentB.GetLocalCredentials()

	agentA.SetRemoteCredentials(ufragB, pwdB)
	agentA.AddRemoteCandidates(candB)
	agentB.SetRemoteCredentials(ufragA, pwdA)
	agentB.AddRemoteCandidates(candA)

	agentA.formCandidatePairs()
	agentB.formCandidatePairs()

	if len(agentA.checklist) == 0 {
		t.Fatal("agent A should have candidate pairs")
	}
	if len(agentB.checklist) == 0 {
		t.Fatal("agent B should have candidate pairs")
	}

	expected := len(candA) * len(candB)
	if len(agentA.checklist) != expected {
		t.Errorf("agent A pairs: got %d want %d", len(agentA.checklist), expected)
	}
}

// TestLocalICE runs a full ICE exchange between two agents on the same machine.
// This validates that same-LAN connectivity works with host candidates only.
func TestLocalICE(t *testing.T) {
	cfg := Config{
		STUNServers:       nil, // No STUN — host candidates only.
		CheckTimeout:      2 * time.Second,
		NominationTimeout: 5 * time.Second,
		MaxChecks:         20,
	}

	agentA := NewAgent(cfg, RoleControlling)
	defer agentA.Close()
	agentB := NewAgent(cfg, RoleControlled)
	defer agentB.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Gather host candidates only.
	if err := agentA.GatherCandidates(ctx); err != nil {
		t.Fatalf("gather A: %v", err)
	}
	if err := agentB.GatherCandidates(ctx); err != nil {
		t.Fatalf("gather B: %v", err)
	}

	candA := agentA.GetLocalCandidates()
	candB := agentB.GetLocalCandidates()
	t.Logf("Agent A: %d candidates, Agent B: %d candidates", len(candA), len(candB))

	if len(candA) == 0 || len(candB) == 0 {
		t.Fatal("both agents need at least one candidate")
	}

	// Exchange credentials and candidates.
	ufragA, pwdA := agentA.GetLocalCredentials()
	ufragB, pwdB := agentB.GetLocalCredentials()

	agentA.SetRemoteCredentials(ufragB, pwdB)
	agentA.AddRemoteCandidates(candB)
	agentB.SetRemoteCredentials(ufragA, pwdA)
	agentB.AddRemoteCandidates(candA)

	// Run checks concurrently.
	type result struct {
		pair *CandidatePair
		err  error
	}

	chA := make(chan result, 1)
	chB := make(chan result, 1)

	go func() {
		p, err := agentA.RunChecks(ctx)
		chA <- result{p, err}
	}()
	go func() {
		p, err := agentB.RunChecks(ctx)
		chB <- result{p, err}
	}()

	resA := <-chA
	resB := <-chB

	if resA.err != nil {
		t.Fatalf("agent A RunChecks: %v", resA.err)
	}
	if resB.err != nil {
		t.Fatalf("agent B RunChecks: %v", resB.err)
	}

	if resA.pair == nil {
		t.Fatal("agent A should have selected pair")
	}
	if resB.pair == nil {
		t.Fatal("agent B should have selected pair")
	}

	t.Logf("Agent A selected: %s", resA.pair.String())
	t.Logf("Agent B selected: %s", resB.pair.String())

	if !resA.pair.Nominated {
		t.Error("agent A pair should be nominated")
	}
	if !resB.pair.Nominated {
		t.Error("agent B pair should be nominated")
	}

	// Verify the selected sockets can exchange data.
	if resA.pair.Local.Conn == nil || resB.pair.Local.Conn == nil {
		t.Fatal("selected pair sockets should not be nil")
	}

	testMsg := []byte("ice-test-payload")
	remoteB := resB.pair.Local.addr()
	if _, err := resA.pair.Local.Conn.WriteToUDP(testMsg, remoteB); err != nil {
		t.Fatalf("send test message: %v", err)
	}

	buf := make([]byte, 1500)
	resB.pair.Local.Conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := resB.pair.Local.Conn.ReadFromUDP(buf)
	resB.pair.Local.Conn.SetReadDeadline(time.Time{})
	if err != nil {
		t.Fatalf("receive test message: %v", err)
	}
	if string(buf[:n]) != string(testMsg) {
		t.Errorf("received %q want %q", buf[:n], testMsg)
	}

	t.Log("ICE connectivity verified — direct data exchange works")
}

func TestCloseUnselected(t *testing.T) {
	agent := NewAgent(DefaultConfig(), RoleControlling)

	conn1, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	conn2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}

	c1 := &Candidate{Conn: conn1, Address: net.ParseIP("127.0.0.1"), Port: conn1.LocalAddr().(*net.UDPAddr).Port}
	c2 := &Candidate{Conn: conn2, Address: net.ParseIP("127.0.0.1"), Port: conn2.LocalAddr().(*net.UDPAddr).Port}

	agent.localCandidates = []*Candidate{c1, c2}
	agent.selectedPair = &CandidatePair{Local: c1, Remote: &Candidate{}}

	if err := agent.CloseUnselected(); err != nil {
		t.Fatalf("CloseUnselected: %v", err)
	}

	// conn2 should be closed.
	_, err = conn2.WriteToUDP([]byte("test"), &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1})
	if err == nil {
		t.Error("conn2 should be closed")
	}

	conn1.Close() // clean up
}

func TestCandidateTypeString(t *testing.T) {
	tests := []struct {
		ct   CandidateType
		want string
	}{
		{CandidateHost, "host"},
		{CandidateServerReflexive, "srflx"},
		{CandidatePeerReflexive, "prflx"},
		{CandidateRelay, "relay"},
		{CandidateType(99), "unknown"},
	}
	for _, tt := range tests {
		if got := tt.ct.String(); got != tt.want {
			t.Errorf("%d.String() = %q want %q", tt.ct, got, tt.want)
		}
	}
}

func TestParseCandidateType(t *testing.T) {
	tests := []struct {
		s    string
		want CandidateType
	}{
		{"host", CandidateHost},
		{"srflx", CandidateServerReflexive},
		{"prflx", CandidatePeerReflexive},
		{"relay", CandidateRelay},
		{"unknown", CandidateHost},
	}
	for _, tt := range tests {
		if got := parseCandidateType(tt.s); got != tt.want {
			t.Errorf("parseCandidateType(%q) = %v want %v", tt.s, got, tt.want)
		}
	}
}

// TestNominationNoRace ensures repeated USE-CANDIDATE nominations (the
// controlling agent retransmits them) don't race with the controlled agent
// formatting the nominated pair. Run with -race.
func TestNominationNoRace(t *testing.T) {
	agent := NewAgent(DefaultConfig(), RoleControlled)
	agent.SetLogger(func(string, ...any) {})

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	remote := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 40000}
	local := &Candidate{Conn: conn, Address: net.ParseIP("127.0.0.1"), Port: conn.LocalAddr().(*net.UDPAddr).Port}
	pair := &CandidatePair{
		Local:  local,
		Remote: &Candidate{Address: remote.IP, Port: remote.Port},
		State:  PairStateSucceeded,
		Valid:  true,
	}
	agent.validPairs = []*CandidatePair{pair}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 100; i++ {
			agent.handleNomination(conn, remote)
		}
	}()

	got, err := agent.waitForNomination(context.Background())
	if err != nil {
		t.Fatalf("waitForNomination: %v", err)
	}
	<-done
	if got != pair {
		t.Fatal("unexpected nominated pair")
	}
	if !got.Nominated {
		t.Error("pair should be nominated")
	}
}

// ---------- Issue #10: Pair Pruning & MaxChecks ----------

func TestPruneDuplicateLocalBasePairs(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	port := conn.LocalAddr().(*net.UDPAddr).Port

	hostCand := &Candidate{
		Type: CandidateHost, Foundation: "host_1", Component: 1,
		Address: net.ParseIP("192.168.1.10"), Port: port, Conn: conn,
	}
	hostCand.calculatePriority()

	srflxCand := &Candidate{
		Type: CandidateServerReflexive, Foundation: "srflx_1", Component: 1,
		Address: net.ParseIP("203.0.113.10"), Port: 50000,
		RelatedIP: hostCand.Address, RelatedPort: port, Conn: conn, // shares host socket
	}
	srflxCand.calculatePriority()

	remoteHost := Candidate{
		Type: CandidateHost, Foundation: "rhost_1", Component: 1,
		Address: net.ParseIP("192.168.2.20"), Port: 40001,
	}
	remoteHost.calculatePriority()

	remoteSrflx := Candidate{
		Type: CandidateServerReflexive, Foundation: "rsrflx_1", Component: 1,
		Address: net.ParseIP("198.51.100.20"), Port: 50001,
	}
	remoteSrflx.calculatePriority()

	agent := NewAgent(DefaultConfig(), RoleControlling)
	agent.localCandidates = []*Candidate{hostCand, srflxCand}
	agent.AddRemoteCandidates([]Candidate{remoteHost, remoteSrflx})

	agent.formCandidatePairs()

	// 2 local (sharing 1 socket) × 2 remote = 4 raw pairs, pruned to 2 unique (conn, remoteIP, remotePort).
	if len(agent.checklist) != 2 {
		t.Fatalf("expected 2 pruned pairs, got %d", len(agent.checklist))
	}
	for _, p := range agent.checklist {
		if p.Local.Type != CandidateHost {
			t.Errorf("expected base host local candidate after pruning, got %s", p.Local.Type)
		}
	}
}

func TestMultiInterfaceSrflxNotTruncated(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxChecks = 20 // Tight cap where 6×6=36 host-host pairs would starve srflx without reservation.

	agent := NewAgent(cfg, RoleControlling)
	defer agent.Close()

	// 6 local host interfaces + 1 local srflx sharing socket 0.
	for i := 0; i < 6; i++ {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		port := conn.LocalAddr().(*net.UDPAddr).Port
		hc := &Candidate{
			Type: CandidateHost, Foundation: fmt.Sprintf("host_%d", i), Component: 1,
			Address: net.IPv4(10, 0, byte(i), 10), Port: port, Conn: conn,
		}
		hc.calculatePriority()
		agent.localCandidates = append(agent.localCandidates, hc)
	}
	localSrflx := &Candidate{
		Type: CandidateServerReflexive, Foundation: "srflx_local", Component: 1,
		Address: net.ParseIP("203.0.113.1"), Port: 55000,
		RelatedIP: agent.localCandidates[0].Address, RelatedPort: agent.localCandidates[0].Port,
		Conn: agent.localCandidates[0].Conn,
	}
	localSrflx.calculatePriority()
	agent.localCandidates = append(agent.localCandidates, localSrflx)

	// 6 remote host interfaces + 1 remote srflx.
	var remotes []Candidate
	for i := 0; i < 6; i++ {
		rc := Candidate{
			Type: CandidateHost, Foundation: fmt.Sprintf("rhost_%d", i), Component: 1,
			Address: net.IPv4(172, 16, byte(i), 20), Port: 41000 + i,
		}
		rc.calculatePriority()
		remotes = append(remotes, rc)
	}
	remoteSrflx := Candidate{
		Type: CandidateServerReflexive, Foundation: "rsrflx_1", Component: 1,
		Address: net.ParseIP("198.51.100.50"), Port: 55001,
	}
	remoteSrflx.calculatePriority()
	remotes = append(remotes, remoteSrflx)

	agent.AddRemoteCandidates(remotes)
	agent.formCandidatePairs()

	// After pruning local srflx duplicate: 6 sockets × 7 remotes = 42 unique pairs.
	if len(agent.checklist) != 42 {
		t.Fatalf("checklist len = %d, want 42", len(agent.checklist))
	}

	selected := selectCheckPairs(agent.checklist, cfg.MaxChecks)
	if len(selected) != cfg.MaxChecks {
		t.Fatalf("selected len = %d, want %d", len(selected), cfg.MaxChecks)
	}

	srflxCount := 0
	for _, p := range selected {
		if p.Remote.Type == CandidateServerReflexive {
			srflxCount++
		}
	}
	if srflxCount != 6 {
		t.Fatalf("expected all 6 remote srflx pairs to be preserved within MaxChecks=20, got %d", srflxCount)
	}
}

// ---------- Issue #12: STUN Auth & prflx Learning ----------

func TestSTUNIntegrityAndFingerprint(t *testing.T) {
	msg := &stunMessage{
		msgType: stunBindingRequest,
		cookie:  stunMagicCookie,
		transID: generateTransactionID(),
		attributes: []stunAttribute{
			{attrType: stunAttrUsername, length: 9, value: []byte("aaaa:bbbb")},
			{attrType: stunAttrUseCandidate, length: 0},
		},
	}

	signed := msg.marshalSigned("super-secret-ice-password")
	parsed, err := parseSTUNMessage(signed)
	if err != nil {
		t.Fatalf("parseSTUNMessage: %v", err)
	}

	if !parsed.verifyIntegrity("super-secret-ice-password") {
		t.Fatal("verifyIntegrity should succeed with matching password")
	}
	if parsed.verifyIntegrity("wrong-password") {
		t.Fatal("verifyIntegrity should fail with wrong password")
	}

	// Tamper with a byte in the USERNAME value.
	tampered := append([]byte(nil), signed...)
	tampered[24] ^= 0x01
	parsedTampered, err := parseSTUNMessage(tampered)
	if err != nil {
		t.Fatalf("parseSTUNMessage(tampered): %v", err)
	}
	if parsedTampered.verifyIntegrity("super-secret-ice-password") {
		t.Fatal("verifyIntegrity should fail on tampered message")
	}

	// Unsigned message must fail verifyIntegrity.
	unsigned := msg.marshal()
	parsedUnsigned, err := parseSTUNMessage(unsigned)
	if err != nil {
		t.Fatalf("parseSTUNMessage(unsigned): %v", err)
	}
	if parsedUnsigned.verifyIntegrity("super-secret-ice-password") {
		t.Fatal("verifyIntegrity should fail when MESSAGE-INTEGRITY is missing")
	}
}

func TestRejectUnauthenticatedBindingRequest(t *testing.T) {
	connB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	addrB := connB.LocalAddr().(*net.UDPAddr)

	agentB := NewAgent(DefaultConfig(), RoleControlled)
	defer agentB.Close()

	candB := &Candidate{
		Type: CandidateHost, Foundation: "host_b", Component: 1,
		Address: net.ParseIP("127.0.0.1"), Port: addrB.Port, Conn: connB,
	}
	candB.calculatePriority()
	agentB.localCandidates = []*Candidate{candB}
	agentB.SetRemoteCredentials("peerUfrag", "peerPass")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	agentB.StartListening(ctx)

	attacker, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer attacker.Close()

	ufragB, _ := agentB.GetLocalCredentials()

	// 1. Unsigned USE-CANDIDATE request with valid USERNAME.
	unsignedReq := &stunMessage{
		msgType: stunBindingRequest,
		cookie:  stunMagicCookie,
		transID: generateTransactionID(),
		attributes: []stunAttribute{
			{attrType: stunAttrUsername, length: uint16(len(ufragB + ":peerUfrag")), value: []byte(ufragB + ":peerUfrag")},
			{attrType: stunAttrUseCandidate, length: 0},
		},
	}
	_, _ = attacker.WriteToUDP(unsignedReq.marshal(), addrB)

	// 2. Signed with wrong password.
	_, _ = attacker.WriteToUDP(unsignedReq.marshalSigned("wrong-password"), addrB)

	// 3. Wrong USERNAME even with right password.
	_, pwdB := agentB.GetLocalCredentials()
	badUserReq := &stunMessage{
		msgType: stunBindingRequest,
		cookie:  stunMagicCookie,
		transID: generateTransactionID(),
		attributes: []stunAttribute{
			{attrType: stunAttrUsername, length: 11, value: []byte("wrong:ufrag")},
			{attrType: stunAttrUseCandidate, length: 0},
		},
	}
	_, _ = attacker.WriteToUDP(badUserReq.marshalSigned(pwdB), addrB)

	// Attacker should receive no response.
	buf := make([]byte, 1500)
	_ = attacker.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if n, _, err := attacker.ReadFromUDP(buf); err == nil {
		t.Fatalf("expected no response to unauthenticated STUN probes, got %d bytes", n)
	}

	if agentB.SelectedPair() != nil {
		t.Fatalf("unauthenticated probe must not nominate a pair: %v", agentB.SelectedPair())
	}
	agentB.mu.RLock()
	numRemotes := len(agentB.remoteCandidates)
	agentB.mu.RUnlock()
	if numRemotes != 0 {
		t.Fatalf("unauthenticated probe must not learn prflx candidates, got %d", numRemotes)
	}
}

func TestSymmetricToEasyPrflxNomination(t *testing.T) {
	// Controlling Agent A sits behind a simulated port-rewriting Symmetric NAT proxy:
	// - Agent A sends packets via proxyIn -> proxyOut (Port_X) -> Agent B.
	// - Agent A's signaled srflx advertises a different port (Port_STUN != Port_X),
	//   forcing Agent B to learn Port_X as a peer-reflexive (prflx) candidate.
	connA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	connB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		connA.Close()
		t.Fatal(err)
	}
	proxyOut, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		connA.Close()
		connB.Close()
		t.Fatal(err)
	}
	defer proxyOut.Close()

	addrA := connA.LocalAddr().(*net.UDPAddr)
	addrB := connB.LocalAddr().(*net.UDPAddr)
	proxyOutAddr := proxyOut.LocalAddr().(*net.UDPAddr)

	// Forward A -> proxyOut -> B and B -> proxyOut -> A.
	// Agent A targets proxyIn, which forwards via proxyOut (a distinct UDP port) to addrB.
	proxyIn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		connA.Close()
		connB.Close()
		t.Fatal(err)
	}
	defer proxyIn.Close()
	proxyInAddr := proxyIn.LocalAddr().(*net.UDPAddr)

	go func() {
		buf := make([]byte, 1500)
		for {
			n, _, err := proxyIn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = proxyOut.WriteToUDP(buf[:n], addrB)
		}
	}()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, _, err := proxyOut.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = proxyIn.WriteToUDP(buf[:n], addrA)
		}
	}()

	cfg := DefaultConfig()
	cfg.STUNServers = nil
	cfg.CheckTimeout = 2 * time.Second
	cfg.NominationTimeout = 3 * time.Second
	cfg.NominationGracePeriod = 150 * time.Millisecond

	agentA := NewAgent(cfg, RoleControlling)
	defer agentA.Close()
	agentB := NewAgent(cfg, RoleControlled)
	defer agentB.Close()

	candA := &Candidate{
		Type: CandidateHost, Foundation: "host_a", Component: 1,
		Address: net.ParseIP("127.0.0.1"), Port: addrA.Port, Conn: connA,
	}
	candA.calculatePriority()
	agentA.localCandidates = []*Candidate{candA}

	candB := &Candidate{
		Type: CandidateHost, Foundation: "host_b", Component: 1,
		Address: net.ParseIP("127.0.0.1"), Port: addrB.Port, Conn: connB,
	}
	candB.calculatePriority()
	agentB.localCandidates = []*Candidate{candB}

	ufragA, pwdA := agentA.GetLocalCredentials()
	ufragB, pwdB := agentB.GetLocalCredentials()
	agentA.SetRemoteCredentials(ufragB, pwdB)
	agentB.SetRemoteCredentials(ufragA, pwdA)

	// Agent A targets proxyIn (which NAT-rewrites source port to proxyOutAddr.Port toward B).
	remoteBForA := Candidate{
		Type: CandidateServerReflexive, Foundation: "srflx_b", Component: 1,
		Address: net.ParseIP("127.0.0.1"), Port: proxyInAddr.Port,
	}
	remoteBForA.calculatePriority()
	agentA.AddRemoteCandidates([]Candidate{remoteBForA})

	// Agent B only receives Agent A's stale STUN-mapped port (unreachable port 1),
	// NOT proxyOutAddr.Port — so Agent B must learn proxyOutAddr as prflx.
	staleRemoteA := Candidate{
		Type: CandidateServerReflexive, Foundation: "srflx_a_stale", Component: 1,
		Address: net.ParseIP("127.0.0.1"), Port: 1,
	}
	staleRemoteA.calculatePriority()
	agentB.AddRemoteCandidates([]Candidate{staleRemoteA})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	type res struct {
		pair *CandidatePair
		err  error
	}
	chA := make(chan res, 1)
	chB := make(chan res, 1)

	agentB.StartListening(ctx)
	go func() {
		p, err := agentA.RunChecks(ctx)
		chA <- res{p, err}
	}()
	go func() {
		p, err := agentB.RunChecks(ctx)
		chB <- res{p, err}
	}()

	resA := <-chA
	resB := <-chB
	if resA.err != nil {
		t.Fatalf("agent A RunChecks: %v", resA.err)
	}
	if resB.err != nil {
		t.Fatalf("agent B RunChecks: %v", resB.err)
	}
	if resB.pair.Remote.Type != CandidatePeerReflexive {
		t.Errorf("agent B remote type = %s, want prflx", resB.pair.Remote.Type)
	}
	if resB.pair.Remote.Port != proxyOutAddr.Port {
		t.Errorf("agent B remote port = %d, want proxyOut port %d", resB.pair.Remote.Port, proxyOutAddr.Port)
	}

	// Verify application data flows bidirectionally through the nominated prflx path.
	payload := []byte("prflx-data-ok")
	if _, err := resB.pair.Local.Conn.WriteToUDP(payload, resB.pair.Remote.addr()); err != nil {
		t.Fatalf("B send: %v", err)
	}
	buf := make([]byte, 1500)
	_ = resA.pair.Local.Conn.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := resA.pair.Local.Conn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("A recv: %v", err)
	}
	if string(buf[:n]) != string(payload) {
		t.Errorf("got %q want %q", buf[:n], payload)
	}
}

// ---------- Issue #11: Fast WAN Nomination, Bounded STUN Gather, Pre-Answer Readers ----------

func TestFastWANNomination(t *testing.T) {
	connA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	connB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		connA.Close()
		t.Fatal(err)
	}
	// Blackhole socket that never responds, simulating unreachable LAN host candidates.
	blackhole, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		connA.Close()
		connB.Close()
		t.Fatal(err)
	}
	defer blackhole.Close()

	addrA := connA.LocalAddr().(*net.UDPAddr)
	addrB := connB.LocalAddr().(*net.UDPAddr)
	deadPort := blackhole.LocalAddr().(*net.UDPAddr).Port

	cfg := DefaultConfig()
	cfg.STUNServers = nil
	cfg.CheckTimeout = 3 * time.Second // Long timeout that must NOT be waited out.
	cfg.NominationTimeout = 5 * time.Second
	cfg.NominationGracePeriod = 150 * time.Millisecond

	agentA := NewAgent(cfg, RoleControlling)
	defer agentA.Close()
	agentB := NewAgent(cfg, RoleControlled)
	defer agentB.Close()

	candA := &Candidate{
		Type: CandidateHost, Foundation: "host_a", Component: 1,
		Address: net.ParseIP("127.0.0.1"), Port: addrA.Port, Conn: connA,
	}
	candA.calculatePriority()
	agentA.localCandidates = []*Candidate{candA}

	candB := &Candidate{
		Type: CandidateHost, Foundation: "host_b", Component: 1,
		Address: net.ParseIP("127.0.0.1"), Port: addrB.Port, Conn: connB,
	}
	candB.calculatePriority()
	agentB.localCandidates = []*Candidate{candB}

	ufragA, pwdA := agentA.GetLocalCredentials()
	ufragB, pwdB := agentB.GetLocalCredentials()
	agentA.SetRemoteCredentials(ufragB, pwdB)
	agentB.SetRemoteCredentials(ufragA, pwdA)

	// Each peer gets an unreachable higher-priority host candidate + a working srflx candidate.
	deadHost := Candidate{
		Type: CandidateHost, Foundation: "dead_host", Component: 1,
		Address: net.ParseIP("127.0.0.1"), Port: deadPort,
	}
	deadHost.calculatePriority()

	srflxB := Candidate{
		Type: CandidateServerReflexive, Foundation: "srflx_b", Component: 1,
		Address: net.ParseIP("127.0.0.1"), Port: addrB.Port,
	}
	srflxB.calculatePriority()

	srflxA := Candidate{
		Type: CandidateServerReflexive, Foundation: "srflx_a", Component: 1,
		Address: net.ParseIP("127.0.0.1"), Port: addrA.Port,
	}
	srflxA.calculatePriority()

	agentA.AddRemoteCandidates([]Candidate{deadHost, srflxB})
	agentB.AddRemoteCandidates([]Candidate{deadHost, srflxA})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	type res struct {
		pair *CandidatePair
		err  error
	}
	chA := make(chan res, 1)
	chB := make(chan res, 1)

	start := time.Now()
	go func() {
		p, err := agentA.RunChecks(ctx)
		chA <- res{p, err}
	}()
	go func() {
		p, err := agentB.RunChecks(ctx)
		chB <- res{p, err}
	}()

	resA := <-chA
	resB := <-chB
	elapsed := time.Since(start)

	if resA.err != nil {
		t.Fatalf("agent A RunChecks: %v", resA.err)
	}
	if resB.err != nil {
		t.Fatalf("agent B RunChecks: %v", resB.err)
	}
	// Must nominate in ~NominationGracePeriod (~150ms), far below CheckTimeout (3s).
	if elapsed > 1200*time.Millisecond {
		t.Errorf("WAN nomination took %v (expected < 1.2s with 150ms grace window and 3s CheckTimeout)", elapsed)
	}
}

func TestBoundedSTUNGatherTimeout(t *testing.T) {
	// Start one responsive mock STUN server and one blackhole server.
	goodSTUN, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer goodSTUN.Close()

	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := goodSTUN.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < stun.STUN_HEADER_SIZE {
				continue
			}
			var tid [12]byte
			copy(tid[:], buf[8:20])
			pkt := make([]byte, stun.STUN_HEADER_SIZE+12)
			binary.BigEndian.PutUint16(pkt[0:2], stun.STUN_BINDING_RESPONSE)
			binary.BigEndian.PutUint16(pkt[2:4], 12)
			binary.BigEndian.PutUint32(pkt[4:8], stun.STUN_MAGIC_COOKIE)
			copy(pkt[8:20], tid[:])
			binary.BigEndian.PutUint16(pkt[20:22], stun.STUN_ATTR_XOR_MAPPED_ADDRESS)
			binary.BigEndian.PutUint16(pkt[22:24], 8)
			binary.BigEndian.PutUint16(pkt[24:26], 0x0001)
			binary.BigEndian.PutUint16(pkt[26:28], uint16(54321)^uint16(stun.STUN_MAGIC_COOKIE>>16))
			xorIP := binary.BigEndian.Uint32(net.ParseIP("203.0.113.99").To4()) ^ stun.STUN_MAGIC_COOKIE
			binary.BigEndian.PutUint32(pkt[28:32], xorIP)
			_, _ = goodSTUN.WriteToUDP(pkt, from)
		}
	}()

	deadSTUN, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer deadSTUN.Close()

	// Test 1: Dead first STUN server + working second STUN server succeeds fast via staggering.
	cfg := DefaultConfig()
	cfg.STUNServers = []string{deadSTUN.LocalAddr().String(), goodSTUN.LocalAddr().String()}
	cfg.STUNGatherTimeout = 800 * time.Millisecond
	cfg.STUNGracePeriod = 150 * time.Millisecond

	agent := NewAgent(cfg, RoleControlling)
	defer agent.Close()

	conn1, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	c1 := &Candidate{
		Type: CandidateHost, Foundation: "h1", Component: 1,
		Address: net.ParseIP("127.0.0.1"), Port: conn1.LocalAddr().(*net.UDPAddr).Port, Conn: conn1,
	}
	c1.calculatePriority()
	agent.localCandidates = []*Candidate{c1}

	start := time.Now()
	agent.gatherServerReflexiveCandidates(context.Background())
	elapsed := time.Since(start)

	if elapsed > 700*time.Millisecond {
		t.Errorf("STUN gather with dead primary server took %v, expected < 700ms", elapsed)
	}

	foundSrflx := false
	for _, c := range agent.GetLocalCandidates() {
		if c.Type == CandidateServerReflexive && c.Address.Equal(net.ParseIP("203.0.113.99")) && c.Port == 54321 {
			foundSrflx = true
		}
	}
	if !foundSrflx {
		t.Fatal("expected srflx candidate from backup STUN server")
	}

	// Test 2: All STUN servers dead -> bounded by STUNGatherTimeout.
	cfg2 := DefaultConfig()
	cfg2.STUNServers = []string{deadSTUN.LocalAddr().String()}
	cfg2.STUNGatherTimeout = 250 * time.Millisecond
	agent2 := NewAgent(cfg2, RoleControlling)
	defer agent2.Close()

	conn2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	c2 := &Candidate{
		Type: CandidateHost, Foundation: "h2", Component: 1,
		Address: net.ParseIP("127.0.0.1"), Port: conn2.LocalAddr().(*net.UDPAddr).Port, Conn: conn2,
	}
	c2.calculatePriority()
	agent2.localCandidates = []*Candidate{c2}

	start2 := time.Now()
	agent2.gatherServerReflexiveCandidates(context.Background())
	if elapsed2 := time.Since(start2); elapsed2 > 600*time.Millisecond {
		t.Errorf("all-dead STUN gather took %v, expected <= 600ms (cap 250ms)", elapsed2)
	}
}

func TestPreAnswerStartListening(t *testing.T) {
	connA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	connB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		connA.Close()
		t.Fatal(err)
	}

	cfg := DefaultConfig()
	cfg.STUNServers = nil
	cfg.CheckTimeout = 2 * time.Second
	cfg.NominationTimeout = 3 * time.Second

	agentA := NewAgent(cfg, RoleControlling)
	defer agentA.Close()
	agentB := NewAgent(cfg, RoleControlled)
	defer agentB.Close()

	cA := &Candidate{
		Type: CandidateHost, Foundation: "a", Component: 1,
		Address: net.ParseIP("127.0.0.1"), Port: connA.LocalAddr().(*net.UDPAddr).Port, Conn: connA,
	}
	cA.calculatePriority()
	cB := &Candidate{
		Type: CandidateHost, Foundation: "b", Component: 1,
		Address: net.ParseIP("127.0.0.1"), Port: connB.LocalAddr().(*net.UDPAddr).Port, Conn: connB,
	}
	cB.calculatePriority()

	agentA.localCandidates = []*Candidate{cA}
	agentB.localCandidates = []*Candidate{cB}

	ufragA, pwdA := agentA.GetLocalCredentials()
	ufragB, pwdB := agentB.GetLocalCredentials()
	agentA.SetRemoteCredentials(ufragB, pwdB)
	agentA.AddRemoteCandidates(agentB.GetLocalCandidates())

	// Controlled agent starts listening BEFORE setting remote credentials or calling RunChecks.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	agentB.StartListening(ctx)

	chA := make(chan error, 1)
	go func() {
		_, err := agentA.RunChecks(ctx)
		chA <- err
	}()

	// Simulate signaling delay before controlled peer finishes setting remote info and calls RunChecks.
	time.Sleep(80 * time.Millisecond)
	agentB.SetRemoteCredentials(ufragA, pwdA)
	agentB.AddRemoteCandidates(agentA.GetLocalCandidates())

	pairB, errB := agentB.RunChecks(ctx)
	errA := <-chA
	if errA != nil {
		t.Fatalf("agent A RunChecks: %v", errA)
	}
	if errB != nil {
		t.Fatalf("agent B RunChecks: %v", errB)
	}
	if pairB == nil || !pairB.Nominated {
		t.Fatalf("expected nominated pair on controlled agent, got %v", pairB)
	}
}

// ---------- Issue #14: IPv6 Candidate Gathering & STUN ----------

func TestXorMappedAddressIPv4AndIPv6RoundTrip(t *testing.T) {
	transID := generateTransactionID()

	cases := []struct {
		name string
		addr *net.UDPAddr
	}{
		{"IPv4", &net.UDPAddr{IP: net.ParseIP("203.0.113.42"), Port: 54321}},
		{"IPv6", &net.UDPAddr{IP: net.ParseIP("2001:db8:85a3::8a2e:370:7334"), Port: 61234}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			attr := createXorMappedAddressAttribute(tc.addr, transID)
			got, err := parseXorMappedAddressAttribute(attr, transID)
			if err != nil {
				t.Fatalf("parseXorMappedAddressAttribute: %v", err)
			}
			if !got.IP.Equal(tc.addr.IP) || got.Port != tc.addr.Port {
				t.Fatalf("got %s, want %s", got, tc.addr)
			}
		})
	}
}

func TestCrossFamilyPairsExcluded(t *testing.T) {
	conn4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer conn4.Close()

	conn6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP("::1"), Port: 0})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer conn6.Close()

	c4 := &Candidate{
		Type: CandidateHost, Foundation: "v4", Component: 1,
		Address: net.ParseIP("192.168.1.10"), Port: conn4.LocalAddr().(*net.UDPAddr).Port, Conn: conn4,
	}
	c4.calculatePriority()
	c6 := &Candidate{
		Type: CandidateHost, Foundation: "v6", Component: 1,
		Address: net.ParseIP("2001:db8::1"), Port: conn6.LocalAddr().(*net.UDPAddr).Port, Conn: conn6,
	}
	c6.calculatePriority()

	r4 := Candidate{Type: CandidateHost, Foundation: "rv4", Component: 1, Address: net.ParseIP("192.168.1.20"), Port: 40000}
	r4.calculatePriority()
	r6 := Candidate{Type: CandidateHost, Foundation: "rv6", Component: 1, Address: net.ParseIP("2001:db8::2"), Port: 40001}
	r6.calculatePriority()

	agent := NewAgent(DefaultConfig(), RoleControlling)
	agent.localCandidates = []*Candidate{c4, c6}
	agent.AddRemoteCandidates([]Candidate{r4, r6})
	agent.formCandidatePairs()

	// Only 2 matching-family pairs (v4->v4, v6->v6), never 4.
	if len(agent.checklist) != 2 {
		t.Fatalf("expected 2 same-family pairs, got %d", len(agent.checklist))
	}
	for _, p := range agent.checklist {
		if (p.Local.Address.To4() != nil) != (p.Remote.Address.To4() != nil) {
			t.Errorf("mismatched IP family pair: %s", p.String())
		}
	}
}

func TestCandidateStringIPv6(t *testing.T) {
	c := &Candidate{
		Type:     CandidateHost,
		Address:  net.ParseIP("2001:db8::1"),
		Port:     12345,
		Priority: 100,
	}
	got := c.String()
	if !strings.Contains(got, "[2001:db8::1]:12345") {
		t.Errorf("Candidate.String() = %q, want bracketed IPv6 host:port", got)
	}
}

func TestLocalIPv6ICE(t *testing.T) {
	connA, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP("::1"), Port: 0})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	connB, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP("::1"), Port: 0})
	if err != nil {
		connA.Close()
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}

	cfg := DefaultConfig()
	cfg.STUNServers = nil
	cfg.CheckTimeout = 2 * time.Second
	cfg.NominationTimeout = 5 * time.Second

	agentA := NewAgent(cfg, RoleControlling)
	defer agentA.Close()
	agentB := NewAgent(cfg, RoleControlled)
	defer agentB.Close()

	cA := &Candidate{
		Type: CandidateHost, Foundation: "v6_a", Component: 1,
		Address: net.ParseIP("::1"), Port: connA.LocalAddr().(*net.UDPAddr).Port, Conn: connA,
	}
	cA.calculatePriority()
	cB := &Candidate{
		Type: CandidateHost, Foundation: "v6_b", Component: 1,
		Address: net.ParseIP("::1"), Port: connB.LocalAddr().(*net.UDPAddr).Port, Conn: connB,
	}
	cB.calculatePriority()

	agentA.localCandidates = []*Candidate{cA}
	agentB.localCandidates = []*Candidate{cB}

	ufragA, pwdA := agentA.GetLocalCredentials()
	ufragB, pwdB := agentB.GetLocalCredentials()
	agentA.SetRemoteCredentials(ufragB, pwdB)
	agentA.AddRemoteCandidates(agentB.GetLocalCandidates())
	agentB.SetRemoteCredentials(ufragA, pwdA)
	agentB.AddRemoteCandidates(agentA.GetLocalCandidates())

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	type res struct {
		pair *CandidatePair
		err  error
	}
	chA := make(chan res, 1)
	chB := make(chan res, 1)

	go func() {
		p, err := agentA.RunChecks(ctx)
		chA <- res{p, err}
	}()
	go func() {
		p, err := agentB.RunChecks(ctx)
		chB <- res{p, err}
	}()

	resA := <-chA
	resB := <-chB
	if resA.err != nil {
		t.Fatalf("agent A IPv6 RunChecks: %v", resA.err)
	}
	if resB.err != nil {
		t.Fatalf("agent B IPv6 RunChecks: %v", resB.err)
	}

	msg := []byte("ipv6-ice-ok")
	if _, err := resA.pair.Local.Conn.WriteToUDP(msg, resA.pair.Remote.addr()); err != nil {
		t.Fatalf("send IPv6 payload: %v", err)
	}
	buf := make([]byte, 1500)
	_ = resB.pair.Local.Conn.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := resB.pair.Local.Conn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("recv IPv6 payload: %v", err)
	}
	if string(buf[:n]) != string(msg) {
		t.Errorf("received %q want %q", buf[:n], msg)
	}
}

// ---------- Review Follow-Up Tests ----------

func TestSTUNIntegrityRejectsTrailingAndDuplicateAttributes(t *testing.T) {
	const pwd = "super-secret-ice-password"

	msg := &stunMessage{
		msgType: stunBindingRequest,
		cookie:  stunMagicCookie,
		transID: generateTransactionID(),
		attributes: []stunAttribute{
			{attrType: stunAttrUsername, length: 9, value: []byte("aaaa:bbbb")},
		},
	}

	signed := msg.marshalSigned(pwd)
	// Strip the 8-byte FINGERPRINT so we have [header + USERNAME + MESSAGE-INTEGRITY].
	withoutFP := append([]byte(nil), signed[:len(signed)-8]...)

	// 1. Append a forged USE-CANDIDATE after MESSAGE-INTEGRITY and recompute FINGERPRINT.
	forged := append([]byte(nil), withoutFP...)
	forged = append(forged, 0x00, 0x25, 0x00, 0x00) // USE-CANDIDATE (4 bytes)
	binary.BigEndian.PutUint16(forged[2:4], uint16(len(forged)-20+8))
	crc := crc32.ChecksumIEEE(forged) ^ stunFingerprintXOR
	var fp [8]byte
	binary.BigEndian.PutUint16(fp[0:2], stunAttrFingerprint)
	binary.BigEndian.PutUint16(fp[2:4], 4)
	binary.BigEndian.PutUint32(fp[4:8], crc)
	forged = append(forged, fp[:]...)

	parsedForged, err := parseSTUNMessage(forged)
	if err != nil {
		t.Fatalf("parseSTUNMessage(forged): %v", err)
	}
	if parsedForged.verifyIntegrity(pwd) {
		t.Fatal("verifyIntegrity must reject non-FINGERPRINT attribute after MESSAGE-INTEGRITY")
	}

	// 2. Append a duplicate MESSAGE-INTEGRITY attribute.
	miBytes := withoutFP[len(withoutFP)-24:]
	dup := append([]byte(nil), withoutFP...)
	dup = append(dup, miBytes...)
	binary.BigEndian.PutUint16(dup[2:4], uint16(len(dup)-20))

	parsedDup, err := parseSTUNMessage(dup)
	if err != nil {
		t.Fatalf("parseSTUNMessage(dup): %v", err)
	}
	if parsedDup.verifyIntegrity(pwd) {
		t.Fatal("verifyIntegrity must reject duplicate MESSAGE-INTEGRITY attributes")
	}
}

func TestXorMappedAddressNilSafe(t *testing.T) {
	tid := generateTransactionID()
	attr1 := createXorMappedAddressAttribute(nil, tid)
	if attr1.attrType != stunAttrXorMappedAddr || attr1.length != 8 {
		t.Errorf("unexpected attr for nil addr: %+v", attr1)
	}
	attr2 := createXorMappedAddressAttribute(&net.UDPAddr{}, tid)
	if attr2.attrType != stunAttrXorMappedAddr || attr2.length != 8 {
		t.Errorf("unexpected attr for nil IP: %+v", attr2)
	}
}

func TestBindingRequestUsesPrflxPriority(t *testing.T) {
	agent := NewAgent(DefaultConfig(), RoleControlling)
	agent.SetRemoteCredentials("rufrag", "rpwd")

	local := &Candidate{Type: CandidateHost, Component: 1}
	local.calculatePriority()
	remote := &Candidate{Type: CandidateHost, Component: 1}
	remote.calculatePriority()

	req := agent.createICEBindingRequest(&CandidatePair{Local: local, Remote: remote}, false)
	prio, ok := req.getPriority()
	if !ok {
		t.Fatal("expected PRIORITY attribute on binding request")
	}
	wantPrflx := candidatePriority(CandidatePeerReflexive, 1)
	if prio != wantPrflx {
		t.Fatalf("binding request PRIORITY = %d, want prflx priority %d (host=%d)", prio, wantPrflx, local.Priority)
	}
	if prio >= local.Priority {
		t.Fatalf("prflx priority %d must be strictly less than host priority %d", prio, local.Priority)
	}
}

func TestAllowUnauthenticatedSTUNCompatMode(t *testing.T) {
	connB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	addrB := connB.LocalAddr().(*net.UDPAddr)

	cfg := DefaultConfig()
	cfg.AllowUnauthenticatedSTUN = true
	agentB := NewAgent(cfg, RoleControlled)
	defer agentB.Close()

	candB := &Candidate{
		Type: CandidateHost, Foundation: "host_b", Component: 1,
		Address: net.ParseIP("127.0.0.1"), Port: addrB.Port, Conn: connB,
	}
	candB.calculatePriority()
	agentB.localCandidates = []*Candidate{candB}
	agentB.SetRemoteCredentials("peerUfrag", "peerPass")

	// Known signaled v0.4.1 peer socket.
	knownPeer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer knownPeer.Close()
	knownAddr := knownPeer.LocalAddr().(*net.UDPAddr)
	knownCand := Candidate{
		Type: CandidateHost, Foundation: "known_peer", Component: 1,
		Address: net.ParseIP("127.0.0.1"), Port: knownAddr.Port,
	}
	knownCand.calculatePriority()
	agentB.AddRemoteCandidates([]Candidate{knownCand})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	agentB.StartListening(ctx)

	ufragB, _ := agentB.GetLocalCredentials()
	unknownPeer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer unknownPeer.Close()

	// 1. Unsigned request with wrong USERNAME must be rejected even in compat mode.
	badUserReq := &stunMessage{
		msgType: stunBindingRequest,
		cookie:  stunMagicCookie,
		transID: generateTransactionID(),
		attributes: []stunAttribute{
			{attrType: stunAttrUsername, length: 9, value: []byte("bad:ufrag")},
			{attrType: stunAttrUseCandidate, length: 0},
		},
	}
	_, _ = unknownPeer.WriteToUDP(badUserReq.marshal(), addrB)
	buf := make([]byte, 1500)
	_ = unknownPeer.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
	if n, _, err := unknownPeer.ReadFromUDP(buf); err == nil {
		t.Fatalf("expected wrong USERNAME to be rejected in compat mode, got %d bytes", n)
	}

	// 2. Unsigned request with valid USERNAME from unknown endpoint must NOT learn prflx or nominate.
	validUser := ufragB + ":peerUfrag"
	unsignedUnknown := &stunMessage{
		msgType: stunBindingRequest,
		cookie:  stunMagicCookie,
		transID: generateTransactionID(),
		attributes: []stunAttribute{
			{attrType: stunAttrUsername, length: uint16(len(validUser)), value: []byte(validUser)},
			{attrType: stunAttrUseCandidate, length: 0},
		},
	}
	_, _ = unknownPeer.WriteToUDP(unsignedUnknown.marshal(), addrB)
	time.Sleep(80 * time.Millisecond)

	if agentB.SelectedPair() != nil {
		t.Fatalf("unsigned unknown endpoint must not nominate in compat mode: %v", agentB.SelectedPair())
	}
	agentB.mu.RLock()
	remoteCount := len(agentB.remoteCandidates)
	agentB.mu.RUnlock()
	if remoteCount != 1 {
		t.Fatalf("unsigned unknown endpoint must not learn prflx candidate (remoteCount=%d, want 1)", remoteCount)
	}

	// 3. Unsigned request with valid USERNAME from known signaled peer succeeds and nominates (v0.4.1 interop).
	unsignedKnown := &stunMessage{
		msgType: stunBindingRequest,
		cookie:  stunMagicCookie,
		transID: generateTransactionID(),
		attributes: []stunAttribute{
			{attrType: stunAttrUsername, length: uint16(len(validUser)), value: []byte(validUser)},
			{attrType: stunAttrUseCandidate, length: 0},
		},
	}
	_, _ = knownPeer.WriteToUDP(unsignedKnown.marshal(), addrB)

	nomPair, err := agentB.waitForNomination(ctx)
	if err != nil {
		t.Fatalf("expected known v0.4.1 peer nomination in compat mode: %v", err)
	}
	if nomPair.Remote.Port != knownAddr.Port {
		t.Errorf("nominated remote port = %d, want %d", nomPair.Remote.Port, knownAddr.Port)
	}
}

func TestDualStackSTUNGatherPerFamilyGrace(t *testing.T) {
	// Fast IPv6 mock STUN server (replies immediately).
	stunV6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP("::1"), Port: 0})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer stunV6.Close()

	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := stunV6.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < stun.STUN_HEADER_SIZE {
				continue
			}
			var tid [12]byte
			copy(tid[:], buf[8:20])
			resp := &stunMessage{
				msgType:    stunBindingResponse,
				cookie:     stunMagicCookie,
				transID:    tid,
				attributes: []stunAttribute{createXorMappedAddressAttribute(from, tid)},
			}
			_, _ = stunV6.WriteToUDP(resp.marshal(), from)
		}
	}()

	// Slower IPv4 mock STUN server (replies after 150ms > STUNGracePeriod 50ms).
	stunV4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer stunV4.Close()

	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := stunV4.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < stun.STUN_HEADER_SIZE {
				continue
			}
			var tid [12]byte
			copy(tid[:], buf[8:20])
			go func(dst *net.UDPAddr, id [12]byte) {
				time.Sleep(150 * time.Millisecond)
				mapped := &net.UDPAddr{IP: net.ParseIP("203.0.113.88"), Port: 55555}
				resp := &stunMessage{
					msgType:    stunBindingResponse,
					cookie:     stunMagicCookie,
					transID:    id,
					attributes: []stunAttribute{createXorMappedAddressAttribute(mapped, id)},
				}
				_, _ = stunV4.WriteToUDP(resp.marshal(), dst)
			}(from, tid)
		}
	}()

	conn4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	conn6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP("::1"), Port: 0})
	if err != nil {
		conn4.Close()
		t.Fatal(err)
	}

	cfg := DefaultConfig()
	cfg.STUNServers = []string{stunV6.LocalAddr().String(), stunV4.LocalAddr().String()}
	cfg.STUNGatherTimeout = 1 * time.Second
	cfg.STUNGracePeriod = 50 * time.Millisecond // Shorter than IPv4's 150ms reply!

	agent := NewAgent(cfg, RoleControlling)
	defer agent.Close()

	c4 := &Candidate{
		Type: CandidateHost, Foundation: "h4", Component: 1,
		Address: net.ParseIP("127.0.0.1"), Port: conn4.LocalAddr().(*net.UDPAddr).Port, Conn: conn4,
	}
	c4.calculatePriority()
	c6 := &Candidate{
		Type: CandidateHost, Foundation: "h6", Component: 1,
		Address: net.ParseIP("::1"), Port: conn6.LocalAddr().(*net.UDPAddr).Port, Conn: conn6,
	}
	c6.calculatePriority()
	agent.localCandidates = []*Candidate{c4, c6}

	agent.gatherServerReflexiveCandidates(context.Background())

	foundV4Srflx := false
	for _, c := range agent.GetLocalCandidates() {
		if c.Type == CandidateServerReflexive && c.Address.Equal(net.ParseIP("203.0.113.88")) && c.Port == 55555 {
			foundV4Srflx = true
		}
	}
	if !foundV4Srflx {
		t.Fatal("IPv4 srflx candidate was cancelled prematurely by fast IPv6 STUN response")
	}
}
