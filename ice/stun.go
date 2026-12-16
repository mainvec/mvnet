package ice

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"net"
)

// STUN message types.
const (
	stunBindingRequest  uint16 = 0x0001
	stunBindingResponse uint16 = 0x0101
)

// STUN attribute types used in ICE connectivity checks.
const (
	stunAttrUsername         uint16 = 0x0006
	stunAttrMessageIntegrity uint16 = 0x0008
	stunAttrXorMappedAddr    uint16 = 0x0020
	stunAttrPriority         uint16 = 0x0024
	stunAttrUseCandidate     uint16 = 0x0025
	stunAttrFingerprint      uint16 = 0x8028
	stunAttrIceControlled    uint16 = 0x8029
	stunAttrIceControlling   uint16 = 0x802A
)

const (
	stunMagicCookie    uint32 = 0x2112A442
	stunFingerprintXOR uint32 = 0x5354554e
)

// stunMessage represents a STUN message with ICE attributes.
type stunMessage struct {
	msgType    uint16
	length     uint16
	cookie     uint32
	transID    [12]byte
	attributes []stunAttribute
	raw        []byte // Raw wire bytes when parsed (used for integrity/fingerprint verification).
}

// stunAttribute represents a single STUN attribute.
type stunAttribute struct {
	attrType uint16
	length   uint16
	value    []byte
	offset   int // Byte offset of this attribute header in raw message when parsed.
}

func generateTransactionID() [12]byte {
	var id [12]byte
	_, _ = rand.Read(id[:])
	return id
}

// generateCredential creates a random alphanumeric string of length n.
func generateCredential(n int) string {
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	result := make([]byte, n)
	randomBytes := make([]byte, n)
	if _, err := rand.Read(randomBytes); err != nil {
		for i := range result {
			result[i] = chars[i%len(chars)]
		}
		return string(result)
	}
	for i := range result {
		result[i] = chars[int(randomBytes[i])%len(chars)]
	}
	return string(result)
}

// createICEBindingRequest creates a STUN binding request with ICE attributes.
func (a *Agent) createICEBindingRequest(pair *CandidatePair, useCandidate bool) *stunMessage {
	a.mu.RLock()
	remoteUfrag := a.remoteUfrag
	localUfrag := a.localUfrag
	role := a.role
	tieBreaker := a.tieBreaker
	a.mu.RUnlock()

	msg := &stunMessage{
		msgType: stunBindingRequest,
		cookie:  stunMagicCookie,
		transID: generateTransactionID(),
	}

	// USERNAME: remoteUfrag:localUfrag
	username := remoteUfrag + ":" + localUfrag
	msg.attributes = append(msg.attributes, stunAttribute{
		attrType: stunAttrUsername,
		length:   uint16(len(username)),
		value:    []byte(username),
	})

	// PRIORITY: per RFC 8445 §7.1.1, connectivity checks MUST advertise the
	// peer-reflexive candidate priority (typePref = 110), not host priority (126).
	priorityBytes := make([]byte, 4)
	prflxPriority := candidatePriority(CandidatePeerReflexive, pair.Local.Component)
	binary.BigEndian.PutUint32(priorityBytes, prflxPriority)
	msg.attributes = append(msg.attributes, stunAttribute{
		attrType: stunAttrPriority,
		length:   4,
		value:    priorityBytes,
	})

	// ICE-CONTROLLING or ICE-CONTROLLED with tie-breaker
	tieBreakerBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(tieBreakerBytes, tieBreaker)

	if role == RoleControlling {
		msg.attributes = append(msg.attributes, stunAttribute{
			attrType: stunAttrIceControlling,
			length:   8,
			value:    tieBreakerBytes,
		})
		if useCandidate {
			msg.attributes = append(msg.attributes, stunAttribute{
				attrType: stunAttrUseCandidate,
				length:   0,
				value:    []byte{},
			})
		}
	} else {
		msg.attributes = append(msg.attributes, stunAttribute{
			attrType: stunAttrIceControlled,
			length:   8,
			value:    tieBreakerBytes,
		})
	}

	return msg
}

// marshal serializes a STUN message to bytes without MESSAGE-INTEGRITY or FINGERPRINT.
func (msg *stunMessage) marshal() []byte {
	totalAttrLen := 0
	for _, attr := range msg.attributes {
		totalAttrLen += 4 + int(attr.length)
		if attr.length%4 != 0 {
			totalAttrLen += 4 - int(attr.length%4)
		}
	}
	msg.length = uint16(totalAttrLen)

	buf := make([]byte, 20+totalAttrLen)
	binary.BigEndian.PutUint16(buf[0:2], msg.msgType)
	binary.BigEndian.PutUint16(buf[2:4], msg.length)
	binary.BigEndian.PutUint32(buf[4:8], msg.cookie)
	copy(buf[8:20], msg.transID[:])

	offset := 20
	for _, attr := range msg.attributes {
		binary.BigEndian.PutUint16(buf[offset:offset+2], attr.attrType)
		binary.BigEndian.PutUint16(buf[offset+2:offset+4], attr.length)
		copy(buf[offset+4:offset+4+int(attr.length)], attr.value)
		offset += 4 + int(attr.length)
		if attr.length%4 != 0 {
			offset += 4 - int(attr.length%4)
		}
	}
	return buf
}

// marshalSigned serializes a STUN message with RFC 5389 MESSAGE-INTEGRITY
// (HMAC-SHA1 keyed with password, when non-empty) and FINGERPRINT (CRC-32).
func (msg *stunMessage) marshalSigned(password string) []byte {
	base := msg.marshal()
	bodyLen := len(base) - 20

	buf := make([]byte, len(base), len(base)+24+8)
	copy(buf, base)

	if password != "" {
		// RFC 5389 §15.4: Message Length in header covers through MESSAGE-INTEGRITY (24 bytes).
		miHeaderLen := uint16(bodyLen + 24)
		binary.BigEndian.PutUint16(buf[2:4], miHeaderLen)

		mac := hmac.New(sha1.New, []byte(password))
		mac.Write(buf)
		sum := mac.Sum(nil) // 20 bytes

		var miHdr [4]byte
		binary.BigEndian.PutUint16(miHdr[0:2], stunAttrMessageIntegrity)
		binary.BigEndian.PutUint16(miHdr[2:4], 20)
		buf = append(buf, miHdr[:]...)
		buf = append(buf, sum...)
		bodyLen += 24
	}

	// RFC 5389 §15.5: Message Length in header covers through FINGERPRINT (8 bytes).
	fpHeaderLen := uint16(bodyLen + 8)
	binary.BigEndian.PutUint16(buf[2:4], fpHeaderLen)

	crc := crc32.ChecksumIEEE(buf) ^ stunFingerprintXOR
	var fp [8]byte
	binary.BigEndian.PutUint16(fp[0:2], stunAttrFingerprint)
	binary.BigEndian.PutUint16(fp[2:4], 4)
	binary.BigEndian.PutUint32(fp[4:8], crc)
	buf = append(buf, fp[:]...)

	msg.length = fpHeaderLen
	return buf
}

// parseSTUNMessage parses a STUN message from raw bytes.
func parseSTUNMessage(data []byte) (*stunMessage, error) {
	if len(data) < 20 {
		return nil, fmt.Errorf("STUN message too short: %d bytes", len(data))
	}

	cookie := binary.BigEndian.Uint32(data[4:8])
	if cookie != stunMagicCookie {
		return nil, fmt.Errorf("invalid STUN magic cookie: %#x", cookie)
	}

	msgLen := binary.BigEndian.Uint16(data[2:4])
	if msgLen%4 != 0 || 20+int(msgLen) > len(data) {
		return nil, fmt.Errorf("invalid STUN message length: %d (packet %d bytes)", msgLen, len(data))
	}

	raw := make([]byte, 20+int(msgLen))
	copy(raw, data[:20+int(msgLen)])

	msg := &stunMessage{
		msgType: binary.BigEndian.Uint16(raw[0:2]),
		length:  msgLen,
		cookie:  cookie,
		raw:     raw,
	}
	copy(msg.transID[:], raw[8:20])

	offset := 20
	end := 20 + int(msgLen)
	for offset < end {
		if offset+4 > end {
			return nil, fmt.Errorf("truncated STUN attribute header at offset %d", offset)
		}
		attrLen := binary.BigEndian.Uint16(raw[offset+2 : offset+4])
		if offset+4+int(attrLen) > end {
			return nil, fmt.Errorf("truncated STUN attribute value at offset %d", offset)
		}
		attr := stunAttribute{
			attrType: binary.BigEndian.Uint16(raw[offset : offset+2]),
			length:   attrLen,
			value:    make([]byte, attrLen),
			offset:   offset,
		}
		copy(attr.value, raw[offset+4:offset+4+int(attrLen)])
		msg.attributes = append(msg.attributes, attr)

		offset += 4 + int(attrLen)
		if attrLen%4 != 0 {
			offset += 4 - int(attrLen%4)
		}
	}

	return msg, nil
}

// verifyIntegrity verifies STUN FINGERPRINT (if present) and MESSAGE-INTEGRITY
// (HMAC-SHA1 keyed with password) per RFC 5389 §15.4–15.5.
// Rejects duplicate MESSAGE-INTEGRITY attributes and any non-FINGERPRINT
// attribute appearing after MESSAGE-INTEGRITY.
func (msg *stunMessage) verifyIntegrity(password string) bool {
	if len(msg.raw) < 20 || password == "" {
		return false
	}

	var (
		miAttr *stunAttribute
		sawMI  bool
		sawFP  bool
	)
	for i := range msg.attributes {
		attr := &msg.attributes[i]
		if sawFP {
			// RFC 5389 §15.5: FINGERPRINT must be the final attribute.
			return false
		}
		if sawMI && attr.attrType != stunAttrFingerprint {
			// RFC 5389 §15.4: no non-FINGERPRINT attributes may follow MESSAGE-INTEGRITY.
			return false
		}
		switch attr.attrType {
		case stunAttrFingerprint:
			if attr.length != 4 || attr.offset+8 != len(msg.raw) {
				return false
			}
			expected := crc32.ChecksumIEEE(msg.raw[:attr.offset]) ^ stunFingerprintXOR
			got := binary.BigEndian.Uint32(attr.value)
			if got != expected {
				return false
			}
			sawFP = true
		case stunAttrMessageIntegrity:
			if sawMI || attr.length != 20 {
				return false
			}
			miAttr = attr
			sawMI = true
		}
	}

	if miAttr == nil {
		return false
	}

	// Adjust STUN header length to end right after MESSAGE-INTEGRITY.
	var hdr [20]byte
	copy(hdr[:], msg.raw[:20])
	adjustedLen := uint16((miAttr.offset - 20) + 24)
	binary.BigEndian.PutUint16(hdr[2:4], adjustedLen)

	mac := hmac.New(sha1.New, []byte(password))
	mac.Write(hdr[:])
	mac.Write(msg.raw[20:miAttr.offset])
	expected := mac.Sum(nil)

	return hmac.Equal(expected, miAttr.value)
}

// hasAttribute checks if a STUN message contains an attribute of the given type.
func (msg *stunMessage) hasAttribute(attrType uint16) bool {
	_, ok := msg.getAttribute(attrType)
	return ok
}

// getAttribute returns the first attribute's value for attrType.
func (msg *stunMessage) getAttribute(attrType uint16) ([]byte, bool) {
	for _, attr := range msg.attributes {
		if attr.attrType == attrType {
			return attr.value, true
		}
	}
	return nil, false
}

// getUsername returns the STUN USERNAME attribute string if present.
func (msg *stunMessage) getUsername() (string, bool) {
	v, ok := msg.getAttribute(stunAttrUsername)
	if !ok {
		return "", false
	}
	return string(v), true
}

// getPriority returns the STUN PRIORITY attribute value if present and valid.
func (msg *stunMessage) getPriority() (uint32, bool) {
	v, ok := msg.getAttribute(stunAttrPriority)
	if !ok || len(v) < 4 {
		return 0, false
	}
	return binary.BigEndian.Uint32(v[:4]), true
}

// createXorMappedAddressAttribute creates an XOR-MAPPED-ADDRESS STUN attribute
// for a binding response (supports both IPv4 and IPv6 per RFC 5389 §15.2).
func createXorMappedAddressAttribute(addr *net.UDPAddr, transID [12]byte) stunAttribute {
	if addr == nil || addr.IP == nil {
		return stunAttribute{
			attrType: stunAttrXorMappedAddr,
			length:   8,
			value:    make([]byte, 8),
		}
	}

	if ip4 := addr.IP.To4(); ip4 != nil {
		value := make([]byte, 8)
		binary.BigEndian.PutUint16(value[0:2], 0x0001) // IPv4 family
		binary.BigEndian.PutUint16(value[2:4], uint16(addr.Port)^uint16(stunMagicCookie>>16))

		cookie := []byte{0x21, 0x12, 0xA4, 0x42}
		for i := 0; i < 4; i++ {
			value[4+i] = ip4[i] ^ cookie[i]
		}
		return stunAttribute{
			attrType: stunAttrXorMappedAddr,
			length:   8,
			value:    value,
		}
	}

	ip16 := addr.IP.To16()
	if ip16 == nil {
		return stunAttribute{
			attrType: stunAttrXorMappedAddr,
			length:   8,
			value:    make([]byte, 8),
		}
	}
	value := make([]byte, 20)
	binary.BigEndian.PutUint16(value[0:2], 0x0002) // IPv6 family
	binary.BigEndian.PutUint16(value[2:4], uint16(addr.Port)^uint16(stunMagicCookie>>16))

	var xorKey [16]byte
	binary.BigEndian.PutUint32(xorKey[0:4], stunMagicCookie)
	copy(xorKey[4:16], transID[:])
	for i := 0; i < 16; i++ {
		value[4+i] = ip16[i] ^ xorKey[i]
	}
	return stunAttribute{
		attrType: stunAttrXorMappedAddr,
		length:   20,
		value:    value,
	}
}

// parseXorMappedAddressAttribute decodes an XOR-MAPPED-ADDRESS attribute into a *net.UDPAddr.
func parseXorMappedAddressAttribute(attr stunAttribute, transID [12]byte) (*net.UDPAddr, error) {
	if len(attr.value) < 8 {
		return nil, fmt.Errorf("XOR-MAPPED-ADDRESS too short: %d", len(attr.value))
	}
	family := binary.BigEndian.Uint16(attr.value[0:2])
	port := int(binary.BigEndian.Uint16(attr.value[2:4]) ^ uint16(stunMagicCookie>>16))

	switch family {
	case 0x0001: // IPv4
		cookie := []byte{0x21, 0x12, 0xA4, 0x42}
		ip := make(net.IP, 4)
		for i := 0; i < 4; i++ {
			ip[i] = attr.value[4+i] ^ cookie[i]
		}
		return &net.UDPAddr{IP: ip, Port: port}, nil
	case 0x0002: // IPv6
		if len(attr.value) < 20 {
			return nil, fmt.Errorf("IPv6 XOR-MAPPED-ADDRESS too short: %d", len(attr.value))
		}
		var xorKey [16]byte
		binary.BigEndian.PutUint32(xorKey[0:4], stunMagicCookie)
		copy(xorKey[4:16], transID[:])
		ip := make(net.IP, 16)
		for i := 0; i < 16; i++ {
			ip[i] = attr.value[4+i] ^ xorKey[i]
		}
		return &net.UDPAddr{IP: ip, Port: port}, nil
	default:
		return nil, fmt.Errorf("unsupported XOR-MAPPED-ADDRESS family: %#x", family)
	}
}
