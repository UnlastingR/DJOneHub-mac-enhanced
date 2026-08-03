package vowifi

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"

	swusim "github.com/jane-rui/vowifi-go/engine/sim"
	"github.com/jane-rui/vowifi-go/runtimehost/identity"
	"github.com/jane-rui/vowifi-go/runtimehost/simauth"
)

type BasicAPDUTransmitter func(hexAPDU string) (string, error)

// BasicAKAProvider performs USIM AKA over the basic APDU channel. Some modems
// reject CCHO for the active USIM while continuing to support CSIM on channel 0.
type BasicAKAProvider struct {
	mu       sync.Mutex
	locker   sync.Locker
	imsi     string
	usimAID  string
	transmit BasicAPDUTransmitter
}

func NewBasicAKAProvider(imsi, usimAID string, transmit BasicAPDUTransmitter) (*BasicAKAProvider, error) {
	return NewBasicAKAProviderWithLocker(imsi, usimAID, transmit, nil)
}

func NewBasicAKAProviderWithLocker(imsi, usimAID string, transmit BasicAPDUTransmitter, locker sync.Locker) (*BasicAKAProvider, error) {
	imsi = strings.TrimSpace(imsi)
	usimAID = strings.ToUpper(strings.TrimSpace(usimAID))
	if len(imsi) < 5 || len(imsi) > 15 || !decimalDigits(imsi) {
		return nil, fmt.Errorf("invalid IMSI")
	}
	aid, err := hex.DecodeString(usimAID)
	if err != nil || len(aid) <= 7 || !strings.HasPrefix(usimAID, simauth.USIMAIDPrefix) {
		return nil, fmt.Errorf("invalid full USIM AID")
	}
	if transmit == nil {
		return nil, errors.New("basic APDU transmitter is nil")
	}
	provider := &BasicAKAProvider{imsi: imsi, usimAID: usimAID, transmit: transmit, locker: locker}
	if provider.locker == nil {
		provider.locker = &provider.mu
	}
	return provider, nil
}

func (p *BasicAKAProvider) GetIMSI() (string, error) {
	if p == nil || p.imsi == "" {
		return "", errors.New("IMSI is unavailable")
	}
	return p.imsi, nil
}

func (p *BasicAKAProvider) CalculateAKA(rand16, autn16 []byte) (swusim.AKAResult, error) {
	return p.CalculateAKAWithPreference(rand16, autn16, identity.AKAAppPreferenceUSIM)
}

func (p *BasicAKAProvider) CalculateISIMAKA(rand16, autn16 []byte) (swusim.AKAResult, error) {
	return swusim.AKAResult{}, errors.New("ISIM is unavailable; USIM basic-channel AKA is required")
}

func (p *BasicAKAProvider) CalculateAKAWithPreference(rand16, autn16 []byte, preference string) (swusim.AKAResult, error) {
	if p == nil {
		return swusim.AKAResult{}, errors.New("basic AKA provider is nil")
	}
	if strings.EqualFold(strings.TrimSpace(preference), identity.AKAAppPreferenceISIMStrict) {
		return swusim.AKAResult{}, errors.New("strict ISIM AKA requested but ISIM is unavailable")
	}
	p.locker.Lock()
	defer p.locker.Unlock()

	if err := p.selectUSIM(); err != nil {
		return swusim.AKAResult{}, err
	}
	first, err := simauth.BuildUSIMAuthAPDU(rand16, autn16, false)
	if err != nil {
		return swusim.AKAResult{}, err
	}
	result, firstErr := p.authenticate(first)
	if firstErr == nil {
		return result, nil
	}
	second, err := simauth.BuildUSIMAuthAPDU(rand16, autn16, true)
	if err != nil {
		return swusim.AKAResult{}, err
	}
	result, secondErr := p.authenticate(second)
	if secondErr == nil {
		return result, nil
	}
	return swusim.AKAResult{}, fmt.Errorf("USIM basic-channel AKA failed: first=%v second=%v", firstErr, secondErr)
}

func (p *BasicAKAProvider) selectUSIM() error {
	aid, _ := hex.DecodeString(p.usimAID)
	var lastErr error
	for _, p2 := range []byte{0x04, 0x00} {
		apdu := append([]byte{0x00, 0xA4, 0x04, p2, byte(len(aid))}, aid...)
		resp, err := p.exchange(apdu)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.SW1 == 0x90 || resp.SW1 == 0x61 || resp.SW1 == 0x62 || resp.SW1 == 0x63 {
			return nil
		}
		lastErr = fmt.Errorf("select USIM returned SW=%s", resp.StatusString())
	}
	return fmt.Errorf("select USIM on basic channel: %w", lastErr)
}

func (p *BasicAKAProvider) authenticate(apdu []byte) (swusim.AKAResult, error) {
	resp, err := p.exchange(apdu)
	if err != nil {
		return swusim.AKAResult{}, err
	}
	return simauth.ParseUSIMAuthResponse(resp.Body, resp.SW1, resp.SW2)
}

func (p *BasicAKAProvider) exchange(apdu []byte) (simauth.Response, error) {
	raw, err := p.transmit(strings.ToUpper(hex.EncodeToString(apdu)))
	if err != nil {
		return simauth.Response{}, err
	}
	return simauth.ParseAPDUResponseHex(raw)
}

func decimalDigits(value string) bool {
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return value != ""
}
