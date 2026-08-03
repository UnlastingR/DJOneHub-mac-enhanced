package swu

import (
	"bytes"
	"context"
	"net"
	"testing"

	"github.com/jane-rui/vowifi-go/engine/swu/ikev2"
)

type transitionCaptureTransport struct {
	enabled bool
}

func (*transitionCaptureTransport) ExchangeIKE(context.Context, []byte) ([]byte, error) {
	return nil, nil
}

func (t *transitionCaptureTransport) EnableNATTraversal() error {
	t.enabled = true
	return nil
}

func TestIKEPacketTunnelManagerTransitionsBeforeAuth(t *testing.T) {
	transport := &transitionCaptureTransport{}
	espTransport := &captureESPPacketTransport{}
	childSPI := []byte{0xca, 0xfe, 0xba, 0xbe}
	childOffer := ikev2.SecurityAssociation{Proposals: []ikev2.Proposal{{
		Number:     1,
		ProtocolID: ikev2.ProtocolESP,
		Transforms: []ikev2.Transform{
			{Type: ikev2.TransformENCR, ID: ikev2.ENCR_AES_CBC, Attributes: []ikev2.TransformAttribute{ikev2.KeyLengthAttribute(128)}},
			{Type: ikev2.TransformINTEG, ID: ikev2.INTEG_HMAC_SHA1_96},
			{Type: ikev2.TransformESN, ID: ikev2.ESNNo},
		},
	}}}
	var gotESPConfig ESPTransportConfig
	manager := NewIKEPacketTunnelManager(IKEPacketTunnelManagerConfig{
		SIM:               ikeTunnelAKAProvider{},
		Transport:         transport,
		RemoteIP:          net.IPv4(198, 51, 100, 7),
		RemotePort:        500,
		ForceNATTraversal: true,
		ChildSPI:          childSPI,
		ChildSA:           childOffer,
		ESPTransportFactory: func(_ TunnelConfig, config ESPTransportConfig) (ESPPacketTransport, error) {
			gotESPConfig = config
			return espTransport, nil
		},
		InitRunner: func(_ context.Context, config ikev2.InitConfig) (ikev2.InitResult, error) {
			if config.RemotePort != 500 || !config.AssumeNAT {
				t.Fatalf("init config port/NAT=%d/%t", config.RemotePort, config.AssumeNAT)
			}
			return ikev2.InitResult{}, nil
		},
		AuthRunner: func(_ context.Context, config ikev2.FullAuthConfig) (ikev2.FullAuthResult, error) {
			if !transport.enabled {
				t.Fatal("NAT traversal was not enabled before IKE_AUTH")
			}
			if len(config.ChildSA.Proposals) != 1 || !bytes.Equal(config.ChildSA.Proposals[0].SPI, childSPI) {
				t.Fatalf("child offer SPI=%x", config.ChildSA.Proposals[0].SPI)
			}
			child := packetChildSA(true)
			child.LocalSPI = append([]byte(nil), childSPI...)
			child.Configuration = &ikev2.Configuration{
				Type:       ikev2.CFGReply,
				Attributes: []ikev2.ConfigurationAttribute{{Type: ikev2.ConfigInternalIPv4Address, Value: []byte{10, 0, 0, 2}}},
			}
			return ikev2.FullAuthResult{ChildSA: &child, NextMessageID: 2}, nil
		},
	})

	session, err := manager.EstablishTunnel(context.Background(), TunnelConfig{
		DeviceID:     "dev-nat",
		Mode:         DataplaneModeUserspace,
		EPDGAddress:  "epdg.example",
		OuterLocalIP: "192.0.2.10",
		IMSI:         "234150000000001",
		MCC:          "234",
		MNC:          "015",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close(context.Background())
	if gotESPConfig.RemoteAddr != "epdg.example:4500" {
		t.Fatalf("ESP remote=%q", gotESPConfig.RemoteAddr)
	}
}

func TestEAPIdentityPrefersPermanentNAIOverIMPI(t *testing.T) {
	config := TunnelConfig{
		IMSI:     "234150123456789",
		MCC:      "234",
		MNC:      "15",
		Identity: IMSIdentity{IMPI: "234150123456789@ims.mnc015.mcc234.3gppnetwork.org"},
	}
	identity, err := eapIdentityForTunnel(config, "")
	if err != nil {
		t.Fatal(err)
	}
	want := "0234150123456789@nai.epc.mnc015.mcc234.3gppnetwork.org"
	if identity != want {
		t.Fatalf("identity=%q want=%q", identity, want)
	}
	override := "pseudonym@nai.operator.example"
	identity, err = eapIdentityForTunnel(config, override)
	if err != nil || identity != override {
		t.Fatalf("override identity=%q err=%v", identity, err)
	}
}
