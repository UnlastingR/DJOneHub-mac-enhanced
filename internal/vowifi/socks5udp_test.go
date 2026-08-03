package vowifi

import (
	"bytes"
	"testing"
)

func TestSOCKS5UDPDatagramDomainRoundTrip(t *testing.T) {
	payload := []byte{0, 0, 0, 0, 1, 2, 3, 4}
	wire, err := encodeSOCKS5UDPDatagram("epdg.epc.mnc015.mcc234.pub.3gppnetwork.org:4500", payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(wire) < len(payload)+8 || wire[3] != socksAddressDomain {
		t.Fatalf("unexpected SOCKS5 UDP wire: % X", wire)
	}
	decoded, err := decodeSOCKS5UDPDatagram(wire)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded, payload) {
		t.Fatalf("decoded=% X want=% X", decoded, payload)
	}
}

func TestSOCKS5UDPDatagramDecodesResponseSource(t *testing.T) {
	payload := []byte{1, 2, 3, 4}
	wire, err := encodeSOCKS5UDPDatagram("88.82.11.221:500", payload)
	if err != nil {
		t.Fatal(err)
	}
	source, decoded, err := decodeSOCKS5UDPDatagramFrom(wire)
	if err != nil {
		t.Fatal(err)
	}
	if source != "88.82.11.221:500" {
		t.Fatalf("source=%q", source)
	}
	if !bytes.Equal(decoded, payload) {
		t.Fatalf("decoded=% X want=% X", decoded, payload)
	}
}

func TestSOCKS5UDPDatagramExposesEncodedTargetPortBytes(t *testing.T) {
	for _, target := range []string{
		"epdg.epc.mnc015.mcc234.pub.3gppnetwork.org:4500",
		"88.82.11.221:4500",
		"[2001:db8::1]:4500",
	} {
		wire, err := encodeSOCKS5UDPDatagram(target, []byte{1, 2, 3, 4})
		if err != nil {
			t.Fatal(err)
		}
		portBytes, err := socks5UDPPortBytes(wire)
		if err != nil {
			t.Fatal(err)
		}
		if portBytes != [2]byte{0x11, 0x94} {
			t.Fatalf("target=%s encoded port=%x, want 1194", target, portBytes)
		}
	}
}

func TestSOCKS5UDPDatagramRejectsFragments(t *testing.T) {
	if _, err := decodeSOCKS5UDPDatagram([]byte{0, 0, 1, 1, 127, 0, 0, 1, 0, 53}); err == nil {
		t.Fatal("fragmented datagram was accepted")
	}
}

func TestIKEUsesNonESPMarkerOnlyOnNATTPort(t *testing.T) {
	if !ikeUsesNonESPMarker("epdg.example:4500") {
		t.Fatal("expected non-ESP marker on UDP 4500")
	}
	if ikeUsesNonESPMarker("epdg.example:500") {
		t.Fatal("did not expect non-ESP marker on UDP 500")
	}
}

func TestEnableNATTraversalSwitchesTargetAndMarker(t *testing.T) {
	dataplane := &SOCKS5UDPDataplane{target: "epdg.example:500"}
	if err := dataplane.EnableNATTraversal(); err != nil {
		t.Fatal(err)
	}
	target, marker := dataplane.ikeEndpoint()
	if target != "epdg.example:4500" || !marker {
		t.Fatalf("endpoint=%q marker=%t", target, marker)
	}
	if err := dataplane.EnableNATTraversal(); err != nil {
		t.Fatalf("second transition: %v", err)
	}
}

func TestEnableNATTraversalPreservesIPv6Host(t *testing.T) {
	dataplane := &SOCKS5UDPDataplane{target: "[2001:db8::1]:500"}
	if err := dataplane.EnableNATTraversal(); err != nil {
		t.Fatal(err)
	}
	target, marker := dataplane.ikeEndpoint()
	if target != "[2001:db8::1]:4500" || !marker {
		t.Fatalf("endpoint=%q marker=%t", target, marker)
	}
}

func TestResponsePinsHostnameAcrossNATTraversal(t *testing.T) {
	dataplane := &SOCKS5UDPDataplane{target: "epdg.epc.mnc015.mcc234.pub.3gppnetwork.org:500"}
	if !dataplane.pinTargetFromResponse("88.82.11.221:500") {
		t.Fatal("expected response to pin target")
	}
	if err := dataplane.EnableNATTraversal(); err != nil {
		t.Fatal(err)
	}
	target, marker := dataplane.ikeEndpoint()
	if target != "88.82.11.221:4500" || !marker {
		t.Fatalf("endpoint=%q marker=%t", target, marker)
	}
}

func TestResponseDoesNotReplacePinnedTarget(t *testing.T) {
	dataplane := &SOCKS5UDPDataplane{target: "88.82.11.221:500"}
	if dataplane.pinTargetFromResponse("148.252.188.96:500") {
		t.Fatal("already pinned target was replaced")
	}
	target, _ := dataplane.ikeEndpoint()
	if target != "88.82.11.221:500" {
		t.Fatalf("endpoint=%q", target)
	}
}

func TestResponseDoesNotPinMismatchedPort(t *testing.T) {
	dataplane := &SOCKS5UDPDataplane{target: "epdg.example:500"}
	if dataplane.pinTargetFromResponse("88.82.11.221:4500") {
		t.Fatal("mismatched response port pinned target")
	}
}
