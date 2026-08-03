package ikev2

import (
	"bytes"
	"context"
	"crypto"
	"crypto/hmac"
	"errors"
	"fmt"
	"io"
)

const AuthenticationMethodSharedKeyMessageIntegrityCode uint8 = 2

var ErrInvalidAuthentication = errors.New("invalid ikev2 authentication payload")

type Authentication struct {
	Method uint8
	Data   []byte
}

func (a Authentication) MarshalBinary() ([]byte, error) {
	if a.Method == 0 {
		return nil, fmt.Errorf("%w: method is zero", ErrInvalidAuthentication)
	}
	if len(a.Data) == 0 {
		return nil, fmt.Errorf("%w: authentication data is empty", ErrInvalidAuthentication)
	}
	out := make([]byte, 4, 4+len(a.Data))
	out[0] = a.Method
	out = append(out, a.Data...)
	return out, nil
}

func ParseAuthentication(data []byte) (Authentication, error) {
	if len(data) < 5 {
		return Authentication{}, ErrInvalidAuthentication
	}
	if data[0] == 0 {
		return Authentication{}, fmt.Errorf("%w: method is zero", ErrInvalidAuthentication)
	}
	return Authentication{Method: data[0], Data: append([]byte(nil), data[4:]...)}, nil
}

func AuthenticationPayload(method uint8, data []byte) (Payload, error) {
	body, err := (Authentication{Method: method, Data: data}).MarshalBinary()
	if err != nil {
		return Payload{}, err
	}
	return Payload{Type: PayloadAUTH, Body: body}, nil
}

type eapFinalAuthConfig struct {
	Transport   InitTransport
	Init        InitResult
	Keys        IKEKeys
	MSK         []byte
	InitiatorID Identity
	ResponderID Identity
	MessageID   uint32
	Random      io.Reader
}

type eapFinalAuthResult struct {
	RequestBytes  []byte
	ResponseBytes []byte
	ResponseInner []Payload
	NextMessageID uint32
}

func runIKEAuthEAPFinal(ctx context.Context, cfg eapFinalAuthConfig) (eapFinalAuthResult, error) {
	if cfg.Transport == nil {
		return eapFinalAuthResult{}, fmt.Errorf("%w: transport is nil", ErrInvalidAuthConfig)
	}
	if cfg.MessageID == 0 {
		return eapFinalAuthResult{}, fmt.Errorf("%w: message_id is zero", ErrInvalidAuthConfig)
	}
	if len(cfg.MSK) == 0 {
		return eapFinalAuthResult{}, fmt.Errorf("%w: EAP MSK is empty", ErrInvalidAuthConfig)
	}
	keys := cfg.Keys
	if keys.Profile.RequiredLength() == 0 {
		keys = cfg.Init.Keys
	}
	if err := validateKeySet(keys); err != nil {
		return eapFinalAuthResult{}, err
	}
	initiatorSignedOctets, err := ikeAuthSignedOctets(cfg.Init, keys, cfg.InitiatorID, true)
	if err != nil {
		return eapFinalAuthResult{}, err
	}
	initiatorAUTH, err := eapSharedKeyAuthentication(keys.Profile.PRF, cfg.MSK, initiatorSignedOctets)
	if err != nil {
		return eapFinalAuthResult{}, err
	}
	authPayload, err := AuthenticationPayload(AuthenticationMethodSharedKeyMessageIntegrityCode, initiatorAUTH)
	if err != nil {
		return eapFinalAuthResult{}, err
	}
	iv, err := authIV(cfg.Random, keys.Profile, nil)
	if err != nil {
		return eapFinalAuthResult{}, err
	}
	_, requestBytes, err := ProtectMessage(authHeader(cfg.Init, cfg.MessageID, true), keys, true, []Payload{authPayload}, iv)
	if err != nil {
		return eapFinalAuthResult{}, err
	}
	responseBytes, err := cfg.Transport.ExchangeIKE(ctx, requestBytes)
	if err != nil {
		return eapFinalAuthResult{}, fmt.Errorf("final EAP IKE_AUTH exchange: %w", err)
	}
	_, responseInner, err := unprotectAuthResponse(responseBytes, cfg.Init, keys, cfg.MessageID)
	if err != nil {
		return eapFinalAuthResult{}, fmt.Errorf("final EAP IKE_AUTH response: %w", err)
	}
	responderAUTH, ok, err := firstAuthentication(responseInner)
	if err != nil {
		return eapFinalAuthResult{}, err
	}
	if !ok {
		return eapFinalAuthResult{}, fmt.Errorf("%w: final EAP IKE_AUTH response has no AUTH payload", ErrInvalidAuthResponse)
	}
	if responderAUTH.Method != AuthenticationMethodSharedKeyMessageIntegrityCode {
		return eapFinalAuthResult{}, fmt.Errorf("%w: final responder AUTH method %d", ErrInvalidAuthResponse, responderAUTH.Method)
	}
	responderSignedOctets, err := ikeAuthSignedOctets(cfg.Init, keys, cfg.ResponderID, false)
	if err != nil {
		return eapFinalAuthResult{}, err
	}
	expectedResponderAUTH, err := eapSharedKeyAuthentication(keys.Profile.PRF, cfg.MSK, responderSignedOctets)
	if err != nil {
		return eapFinalAuthResult{}, err
	}
	if !hmac.Equal(responderAUTH.Data, expectedResponderAUTH) {
		return eapFinalAuthResult{}, fmt.Errorf("%w: final responder AUTH verification failed", ErrInvalidAuthResponse)
	}
	return eapFinalAuthResult{
		RequestBytes:  append([]byte(nil), requestBytes...),
		ResponseBytes: append([]byte(nil), responseBytes...),
		ResponseInner: clonePayloads(responseInner),
		NextMessageID: cfg.MessageID + 1,
	}, nil
}

func ikeAuthSignedOctets(init InitResult, keys IKEKeys, id Identity, initiator bool) ([]byte, error) {
	idBody, err := id.MarshalBinary()
	if err != nil {
		return nil, err
	}
	var message, nonce, skp []byte
	if initiator {
		message = init.RequestBytes
		nonce = init.NonceR
		skp = keys.SKPi
	} else {
		message = init.ResponseBytes
		nonce = init.NonceI
		skp = keys.SKPr
	}
	if len(message) == 0 {
		return nil, fmt.Errorf("%w: IKE_SA_INIT transcript is empty", ErrInvalidAuthConfig)
	}
	if len(nonce) == 0 {
		return nil, fmt.Errorf("%w: IKE_SA_INIT nonce is empty", ErrInvalidAuthConfig)
	}
	macedID, err := PRF(keys.Profile.PRF, skp, idBody)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(message)+len(nonce)+len(macedID))
	out = append(out, message...)
	out = append(out, nonce...)
	out = append(out, macedID...)
	return out, nil
}

func eapSharedKeyAuthentication(hash crypto.Hash, msk, signedOctets []byte) ([]byte, error) {
	keyPad, err := PRF(hash, msk, []byte("Key Pad for IKEv2"))
	if err != nil {
		return nil, err
	}
	return PRF(hash, keyPad, signedOctets)
}

func firstAuthentication(payloads []Payload) (Authentication, bool, error) {
	for _, payload := range payloads {
		if payload.Type != PayloadAUTH {
			continue
		}
		auth, err := ParseAuthentication(payload.Body)
		if err != nil {
			return Authentication{}, false, err
		}
		return auth, true, nil
	}
	return Authentication{}, false, nil
}

func responderIdentityForFullAuth(out FullAuthResult) (Identity, bool, error) {
	groups := make([][]Payload, 0, 4+len(out.IdentityExchanges)+2*len(out.AKAChallenges))
	groups = append(groups, out.Auth.InitialResponseInner, out.Auth.IdentityResponseInner)
	for _, exchange := range out.IdentityExchanges {
		groups = append(groups, exchange.ResponseInner)
	}
	for _, challenge := range out.AKAChallenges {
		groups = append(groups, challenge.ResponseInner, challenge.FinalResponseInner)
	}
	groups = append(groups, out.FinalResponseInner)
	var selected Identity
	found := false
	for _, payloads := range groups {
		for _, payload := range payloads {
			if payload.Type != PayloadIDr {
				continue
			}
			id, err := ParseIdentity(payload.Body)
			if err != nil {
				return Identity{}, false, err
			}
			if found && (selected.Type != id.Type || !bytes.Equal(selected.Data, id.Data)) {
				return Identity{}, false, fmt.Errorf("%w: responder identity changed during IKE_AUTH", ErrInvalidAuthResponse)
			}
			selected = id
			found = true
		}
	}
	return selected, found, nil
}
