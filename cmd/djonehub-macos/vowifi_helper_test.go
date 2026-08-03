package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/jane-rui/vowifi-go/runtimehost/voiceclient"
)

func TestBuildMacIMSSecurityScriptsExpandsSHA1IK(t *testing.T) {
	request := voiceclient.IMSSecurityAssociationInstallRequest{
		Plan: voiceclient.IMSSecurityAssociationPlan{
			Protocol:            voiceclient.DefaultSecurityProtocol,
			Mode:                "trans",
			Algorithm:           voiceclient.DefaultSecurityAlgorithm,
			EncryptionAlgorithm: voiceclient.DefaultSecurityEAlg,
			SPIClient:           0x10001,
			SPIServer:           0x10002,
			PortClient:          5062,
			PortServer:          5063,
			Inbound:             voiceclient.IMSSecurityAssociationDirection{Direction: "in", LocalPort: 5062, RemotePort: 5063, SPI: 0x10001},
			Outbound:            voiceclient.IMSSecurityAssociationDirection{Direction: "out", LocalPort: 5062, RemotePort: 5063, SPI: 0x10002},
		},
		Agreement: voiceclient.SecurityAgreement{
			Protocol:            voiceclient.DefaultSecurityProtocol,
			Algorithm:           voiceclient.DefaultSecurityAlgorithm,
			EncryptionAlgorithm: voiceclient.DefaultSecurityEAlg,
			SPIClient:           0x10001,
			SPIServer:           0x10002,
			PortClient:          5062,
			PortServer:          5063,
			Parameters:          map[string]string{"prot": "esp", "mod": "trans"},
		},
		AKA: voiceclient.IMSSecurityAKAKeys{
			CK: bytes.Repeat([]byte{0x11}, 16),
			IK: bytes.Repeat([]byte{0x22}, 16),
		},
		LocalEndpoint:  voiceclient.IMSSecurityAssociationEndpoint{Address: "10.10.0.2", Port: 5062},
		RemoteEndpoint: voiceclient.IMSSecurityAssociationEndpoint{Address: "10.10.0.1", Port: 5063},
	}
	install, cleanup, err := buildMacIMSSecurityScripts(request)
	if err != nil {
		t.Fatalf("buildMacIMSSecurityScripts() error = %v", err)
	}
	wantIK := "0x" + strings.Repeat("22", 16) + "00000000"
	for _, fragment := range []string{
		"add -n 10.10.0.2 10.10.0.1 esp 0x00010002",
		"add -n 10.10.0.1 10.10.0.2 esp 0x00010001",
		"-E null \"\" -A hmac-sha1 " + wantIK,
		"spdadd -n 10.10.0.2/32[5062] 10.10.0.1/32[5063] udp -P out",
	} {
		if !strings.Contains(install, fragment) {
			t.Fatalf("install script missing %q:\n%s", fragment, install)
		}
	}
	if !strings.Contains(cleanup, "spddelete -n 10.10.0.1/32[5063] 10.10.0.2/32[5062] udp -P in") {
		t.Fatalf("cleanup script has wrong inbound selector:\n%s", cleanup)
	}
}

func TestValidVoWiFiUTUNName(t *testing.T) {
	for _, value := range []string{"utun0", "utun17", "utun9999"} {
		if !validVoWiFiUTUNName(value) {
			t.Fatalf("validVoWiFiUTUNName(%q) = false", value)
		}
	}
	for _, value := range []string{"en0", "utun", "utun1;id", "utun10000"} {
		if validVoWiFiUTUNName(value) {
			t.Fatalf("validVoWiFiUTUNName(%q) = true", value)
		}
	}
}
