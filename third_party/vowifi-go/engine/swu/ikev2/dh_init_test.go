package ikev2

import (
	"bytes"
	"context"
	"crypto"
	"testing"
)

func TestMODP1024KeyAgreement(t *testing.T) {
	initiator, err := newDHKeyAgreement(DHGroup1024BitMODP, nil, []byte{5}, nil)
	if err != nil {
		t.Fatal(err)
	}
	responder, err := newDHKeyAgreement(DHGroup1024BitMODP, nil, []byte{7}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sharedI, err := initiator.SharedSecret(responder.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	sharedR, err := responder.SharedSecret(initiator.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if len(initiator.PublicKey()) != 128 || len(sharedI) != 128 {
		t.Fatalf("public/shared lengths=%d/%d", len(initiator.PublicKey()), len(sharedI))
	}
	if !bytes.Equal(sharedI, sharedR) {
		t.Fatal("MODP peers derived different shared secrets")
	}
	if _, err := initiator.SharedSecret([]byte{1}); err == nil {
		t.Fatal("invalid responder public key was accepted")
	}
}

func TestRunIKESAInitSupportsMODP1024SHA1(t *testing.T) {
	sa := SecurityAssociation{Proposals: []Proposal{{
		Number:     1,
		ProtocolID: ProtocolIKE,
		Transforms: []Transform{
			{Type: TransformENCR, ID: ENCR_AES_CBC, Attributes: []TransformAttribute{KeyLengthAttribute(128)}},
			{Type: TransformPRF, ID: PRF_HMAC_SHA1},
			{Type: TransformINTEG, ID: INTEG_HMAC_SHA1_96},
			{Type: TransformDHRGroup, ID: DHGroup1024BitMODP},
		},
	}}}
	responder, err := newDHKeyAgreement(DHGroup1024BitMODP, nil, []byte{7}, nil)
	if err != nil {
		t.Fatal(err)
	}
	transport := InitTransportFunc(func(_ context.Context, request []byte) ([]byte, error) {
		parsed, err := ParseMessage(request)
		if err != nil {
			return nil, err
		}
		ke, err := ParseKeyExchange(parsed.Payloads[1].Body)
		if err != nil {
			return nil, err
		}
		if ke.DHGroup != DHGroup1024BitMODP || len(ke.KeyData) != 128 {
			t.Fatalf("request KE group/length=%d/%d", ke.DHGroup, len(ke.KeyData))
		}
		return (Message{
			Header: Header{
				InitiatorSPI: parsed.Header.InitiatorSPI,
				ResponderSPI: 0x1112131415161718,
				ExchangeType: ExchangeIKE_SA_INIT,
				Flags:        FlagResponse,
			},
			Payloads: []Payload{
				parsed.Payloads[0],
				KeyExchangePayload(DHGroup1024BitMODP, responder.PublicKey()),
				NoncePayload(bytes.Repeat([]byte{0xb2}, 32)),
			},
		}).MarshalBinary()
	})

	result, err := RunIKE_SA_INIT(context.Background(), InitConfig{
		Transport:         transport,
		SA:                sa,
		InitiatorSPI:      0x0102030405060708,
		NonceI:            bytes.Repeat([]byte{0xa1}, 32),
		DHPrivateKey:      []byte{5},
		AssumeNAT:         true,
		KeyMaterialLength: 140,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.PRF != crypto.SHA1 || !result.NATDetected {
		t.Fatalf("PRF=%v NAT=%t", result.PRF, result.NATDetected)
	}
	wantShared, err := responder.SharedSecret(result.PublicKeyI)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(result.SharedSecret, wantShared) {
		t.Fatal("IKE_SA_INIT derived the wrong MODP shared secret")
	}
}
