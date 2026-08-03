package vowifi

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestBasicAKAProviderSelectsUSIMAndParsesAKA(t *testing.T) {
	var commands []string
	provider, err := NewBasicAKAProvider(
		"234150123456789",
		"A0000000871002FF49FF01",
		func(command string) (string, error) {
			commands = append(commands, command)
			if strings.HasPrefix(command, "00A40404") {
				return "9000", nil
			}
			// DB: RES(8), CK(16), IK(16), followed by 9000.
			return "DB2B08112233445566778810000102030405060708090A0B0C0D0E0F10101112131415161718191A1B1C1D1E1F9000", nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	rand16, _ := hex.DecodeString("00112233445566778899AABBCCDDEEFF")
	autn16, _ := hex.DecodeString("FFEEDDCCBBAA99887766554433221100")
	result, err := provider.CalculateAKA(rand16, autn16)
	if err != nil {
		t.Fatalf("CalculateAKA: %v", err)
	}
	if len(result.RES) != 8 || len(result.CK) != 16 || len(result.IK) != 16 {
		t.Fatalf("unexpected AKA lengths: RES=%d CK=%d IK=%d", len(result.RES), len(result.CK), len(result.IK))
	}
	if len(commands) != 2 || !strings.HasPrefix(commands[0], "00A40404") || !strings.HasPrefix(commands[1], "00880081") {
		t.Fatalf("commands=%v", commands)
	}
}

func TestBasicAKAProviderRejectsShortAID(t *testing.T) {
	if _, err := NewBasicAKAProvider("234150123456789", "A0000000871002", func(string) (string, error) { return "9000", nil }); err == nil {
		t.Fatal("short USIM AID was accepted")
	}
}
