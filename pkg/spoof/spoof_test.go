package spoof

import (
	"bytes"
	"testing"
)

func TestGenerateFakeClientHello(t *testing.T) {
	sni := "example.com"
	payload, err := GenerateFakeClientHello(sni)
	if err != nil {
		t.Fatalf("Failed to generate fake Client Hello: %v", err)
	}

	// Basic checks
	if len(payload) < 43 { // Min size with random and session ID
		t.Errorf("Payload too short: %d", len(payload))
	}

	// Record Layer Header
	if payload[0] != 0x16 {
		t.Errorf("Expected Handshake type (0x16), got 0x%02x", payload[0])
	}
	if payload[1] != 0x03 || payload[2] != 0x01 {
		t.Errorf("Expected TLS 1.0 record version (0x0301), got 0x%02x%02x", payload[1], payload[2])
	}

	// Handshake Header
	if payload[5] != 0x01 {
		t.Errorf("Expected Client Hello (0x01), got 0x%02x", payload[5])
	}

	// Check if SNI is present in payload
	if !bytes.Contains(payload, []byte(sni)) {
		t.Errorf("SNI '%s' not found in payload", sni)
	}
}
