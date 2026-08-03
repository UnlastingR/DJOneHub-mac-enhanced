package ikev2

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/jane-rui/vowifi-go/engine/swu/eapaka"
)

func TestAuthenticationPayloadRoundTrip(t *testing.T) {
	want := Authentication{
		Method: AuthenticationMethodSharedKeyMessageIntegrityCode,
		Data:   []byte{0xde, 0xad, 0xbe, 0xef},
	}
	payload, err := AuthenticationPayload(want.Method, want.Data)
	if err != nil {
		t.Fatalf("AuthenticationPayload() error = %v", err)
	}
	if payload.Type != PayloadAUTH || !bytes.Equal(payload.Body, []byte{2, 0, 0, 0, 0xde, 0xad, 0xbe, 0xef}) {
		t.Fatalf("payload=%+v", payload)
	}
	got, err := ParseAuthentication(payload.Body)
	if err != nil {
		t.Fatalf("ParseAuthentication() error = %v", err)
	}
	if got.Method != want.Method || !bytes.Equal(got.Data, want.Data) {
		t.Fatalf("ParseAuthentication()=%+v, want %+v", got, want)
	}
	payload.Body[4] ^= 0xff
	if bytes.Equal(got.Data, payload.Body[4:]) {
		t.Fatal("ParseAuthentication() did not clone authentication data")
	}
	if _, err := ParseAuthentication([]byte{2, 0, 0, 0}); !errors.Is(err, ErrInvalidAuthentication) {
		t.Fatalf("ParseAuthentication(short) error = %v, want ErrInvalidAuthentication", err)
	}
}

func TestRunIKEAuthFullCompletesFinalEAPAuthentication(t *testing.T) {
	init := fakeInitResult(t)
	init.RequestBytes = []byte("ike-sa-init-request")
	init.ResponseBytes = []byte("ike-sa-init-response")
	identity := "310280233641503@nai.epc.mnc280.mcc310.3gppnetwork.org"
	initiatorID := Identity{Type: IDRFC822Addr, Data: []byte(identity)}
	responderID := Identity{Type: IDFQDN, Data: []byte("epdg.epc.mnc280.mcc310.pub.3gppnetwork.org")}
	responderIDPayload, err := IdentityPayload(PayloadIDr, responderID)
	if err != nil {
		t.Fatalf("IdentityPayload(IDr) error = %v", err)
	}
	aka := simAKAResult()
	eapKeys, err := eapaka.DeriveKeys(identity, aka)
	if err != nil {
		t.Fatalf("DeriveKeys() error = %v", err)
	}
	challenge := signedAKAChallenge(t, identity, aka)
	challengeRaw, err := challenge.MarshalBinary()
	if err != nil {
		t.Fatalf("challenge.MarshalBinary() error = %v", err)
	}
	localSPI := []byte{0xca, 0xfe, 0xba, 0xbe}
	remoteSPI := []byte{0xde, 0xad, 0xbe, 0xef}
	exchanges := 0
	transport := InitTransportFunc(func(_ context.Context, request []byte) ([]byte, error) {
		msg, inner, err := UnprotectMessage(request, init.Keys, true)
		if err != nil {
			return nil, err
		}
		switch exchanges {
		case 0:
			if msg.Header.MessageID != 1 || !bytes.Equal(gotTypes(inner), []byte{PayloadIDi, PayloadCP, PayloadSA, PayloadTSi, PayloadTSr}) {
				t.Fatalf("initial auth header=%+v inner types=%v", msg.Header, gotTypes(inner))
			}
			exchanges++
			_, raw, err := ProtectMessage(
				authHeader(init, 1, false),
				init.Keys,
				false,
				[]Payload{responderIDPayload, EAPPayload(challengeRaw)},
				bytes.Repeat([]byte{0x31}, init.Keys.Profile.EncryptionBlockSize),
			)
			return raw, err
		case 1:
			if msg.Header.MessageID != 2 || len(inner) != 1 || inner[0].Type != PayloadEAP {
				t.Fatalf("challenge auth header=%+v inner=%+v", msg.Header, inner)
			}
			response := parseTestEAP(t, inner[0].Body)
			if response.Code != eapaka.CodeResponse || response.Subtype != eapaka.SubtypeChallenge {
				t.Fatalf("challenge response=%+v", response)
			}
			responseRaw, err := response.MarshalBinary()
			if err != nil {
				return nil, err
			}
			if err := eapaka.VerifyMAC(eapKeys.KAut, responseRaw, nil); err != nil {
				return nil, err
			}
			success, err := (eapaka.Packet{Code: eapaka.CodeSuccess, Identifier: response.Identifier}).MarshalBinary()
			if err != nil {
				return nil, err
			}
			exchanges++
			_, raw, err := ProtectMessage(
				authHeader(init, 2, false),
				init.Keys,
				false,
				[]Payload{EAPPayload(success)},
				bytes.Repeat([]byte{0x32}, init.Keys.Profile.EncryptionBlockSize),
			)
			return raw, err
		case 2:
			if msg.Header.MessageID != 3 || len(inner) != 1 || inner[0].Type != PayloadAUTH {
				t.Fatalf("final auth header=%+v inner=%+v", msg.Header, inner)
			}
			gotAUTH, err := ParseAuthentication(inner[0].Body)
			if err != nil {
				return nil, err
			}
			initiatorSignedOctets, err := ikeAuthSignedOctets(init, init.Keys, initiatorID, true)
			if err != nil {
				return nil, err
			}
			wantAUTH, err := eapSharedKeyAuthentication(init.Keys.Profile.PRF, eapKeys.MSK, initiatorSignedOctets)
			if err != nil {
				return nil, err
			}
			if gotAUTH.Method != AuthenticationMethodSharedKeyMessageIntegrityCode || !bytes.Equal(gotAUTH.Data, wantAUTH) {
				t.Fatalf("initiator AUTH=%+v, want method=%d data=%x", gotAUTH, AuthenticationMethodSharedKeyMessageIntegrityCode, wantAUTH)
			}
			responderSignedOctets, err := ikeAuthSignedOctets(init, init.Keys, responderID, false)
			if err != nil {
				return nil, err
			}
			responderAUTH, err := eapSharedKeyAuthentication(init.Keys.Profile.PRF, eapKeys.MSK, responderSignedOctets)
			if err != nil {
				return nil, err
			}
			authPayload, err := AuthenticationPayload(AuthenticationMethodSharedKeyMessageIntegrityCode, responderAUTH)
			if err != nil {
				return nil, err
			}
			saPayload, err := SecurityAssociationPayload(DefaultESPProposal(remoteSPI))
			if err != nil {
				return nil, err
			}
			tsiPayload, err := TrafficSelectorsPayload(PayloadTSi, IPv4AnyTrafficSelectors())
			if err != nil {
				return nil, err
			}
			tsrPayload, err := TrafficSelectorsPayload(PayloadTSr, IPv4AnyTrafficSelectors())
			if err != nil {
				return nil, err
			}
			configurationPayload, err := ConfigurationPayload(Configuration{
				Type: CFGReply,
				Attributes: []ConfigurationAttribute{{
					Type:  ConfigInternalIPv4Address,
					Value: []byte{10, 0, 0, 2},
				}},
			})
			if err != nil {
				return nil, err
			}
			exchanges++
			_, raw, err := ProtectMessage(
				authHeader(init, 3, false),
				init.Keys,
				false,
				[]Payload{authPayload, configurationPayload, saPayload, tsiPayload, tsrPayload},
				bytes.Repeat([]byte{0x33}, init.Keys.Profile.EncryptionBlockSize),
			)
			return raw, err
		default:
			return nil, errors.New("unexpected extra exchange")
		}
	})

	result, err := RunIKE_AUTH_Full(context.Background(), FullAuthConfig{
		Transport:   transport,
		Init:        init,
		SIM:         akaProviderStub{result: aka},
		InitiatorID: initiatorID,
		EAPIdentity: identity,
		ChildSPI:    localSPI,
		Random:      bytes.NewReader(bytes.Repeat([]byte{0x44}, 256)),
	})
	if err != nil {
		t.Fatalf("RunIKE_AUTH_Full() error = %v", err)
	}
	if exchanges != 3 {
		t.Fatalf("exchanges=%d, want 3", exchanges)
	}
	if result.ChildSA == nil || !bytes.Equal(result.ChildSA.LocalSPI, localSPI) || !bytes.Equal(result.ChildSA.RemoteSPI, remoteSPI) {
		t.Fatalf("child SA=%+v", result.ChildSA)
	}
	if result.EAPLast == nil || result.EAPLast.Code != eapaka.CodeSuccess || result.NextMessageID != 4 {
		t.Fatalf("result=%+v", result)
	}
}
