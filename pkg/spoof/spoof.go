package spoof

import (
	"crypto/rand"
	"encoding/binary"
)

// GenerateFakeClientHello constructs a forged TLS Client Hello packet with the given SNI.
func GenerateFakeClientHello(sni string) ([]byte, error) {
	// 16 03 01 (TLS Record Layer)
	// 02 00 (Length) - will update at the end
	// 01 (Handshake Type: Client Hello)
	// 00 01 fc (Length) - will update
	// 03 03 (Version: TLS 1.2)
	prefix := []byte{0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03}

	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}

	sessionIDLen := byte(0x20)
	sessionID := make([]byte, 32)
	if _, err := rand.Read(sessionID); err != nil {
		return nil, err
	}

	// SNI Extension construction
	sniBytes := []byte(sni)
	sniLen := uint16(len(sniBytes))
	
	ext := make([]byte, 0)
	ext = append(ext, 0x00, 0x00) // Type: SNI
	
	extLen := make([]byte, 2)
	binary.BigEndian.PutUint16(extLen, sniLen+5)
	ext = append(ext, extLen...)
	
	listLen := make([]byte, 2)
	binary.BigEndian.PutUint16(listLen, sniLen+3)
	ext = append(ext, listLen...)
	
	ext = append(ext, 0x00) // Name Type: host_name
	
	nameLen := make([]byte, 2)
	binary.BigEndian.PutUint16(nameLen, sniLen)
	ext = append(ext, nameLen...)
	ext = append(ext, sniBytes...)

	payload := append(prefix, random...)
	payload = append(payload, sessionIDLen)
	payload = append(payload, sessionID...)
	payload = append(payload, ext...)

	// Padding to reach fixed size if necessary (optional in plan, but good for consistency)
	// For now, we just return the payload as constructed.
	
	// Update lengths in the header
	totalLen := uint16(len(payload) - 5)
	binary.BigEndian.PutUint16(payload[3:5], totalLen)
	
	handshakeLen := uint32(len(payload) - 9)
	handshakeLenBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(handshakeLenBytes, handshakeLen)
	copy(payload[6:9], handshakeLenBytes[1:4])

	return payload, nil
}
