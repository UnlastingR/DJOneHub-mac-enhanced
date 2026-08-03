package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"time"

	internalvowifi "github.com/iniwex5/vohive/internal/vowifi"
	"github.com/jane-rui/vowifi-go/engine/swu/ikev2"
)

const modp14PrimeHex = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"
const modp2PrimeHex = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF"

const dhGroup1024BitMODP uint16 = 2

type probeCase struct {
	Name   string
	Port   int
	Group  uint16
	Legacy bool
	MOBIKE bool
}

type probeResult struct {
	Name             string   `json:"name"`
	Port             int      `json:"port"`
	DHGroup          uint16   `json:"dh_group"`
	RequestLength    int      `json:"request_length"`
	Response         bool     `json:"response"`
	ResponseLength   int      `json:"response_length,omitempty"`
	ResponderSPISet  bool     `json:"responder_spi_set,omitempty"`
	PayloadTypes     []uint8  `json:"payload_types,omitempty"`
	NotifyTypes      []uint16 `json:"notify_types,omitempty"`
	SuggestedDHGroup uint16   `json:"suggested_dh_group,omitempty"`
	Error            string   `json:"error,omitempty"`
}

func main() {
	if len(os.Args) < 3 || len(os.Args) > 4 {
		fmt.Fprintln(os.Stderr, "usage: vowifi-ike-probe SOCKS5_ADDRESS EPDG_HOST [quick]")
		os.Exit(2)
	}
	cases := []probeCase{
		{Name: "current-4500", Port: 4500, Group: ikev2.DHGroupCurve25519, MOBIKE: true},
		{Name: "current-500", Port: 500, Group: ikev2.DHGroupCurve25519, MOBIKE: true},
		{Name: "modp14-sha2-500", Port: 500, Group: ikev2.DHGroup2048BitMODP},
		{Name: "modp14-sha1-500", Port: 500, Group: ikev2.DHGroup2048BitMODP, Legacy: true},
		{Name: "modp14-sha1-4500", Port: 4500, Group: ikev2.DHGroup2048BitMODP, Legacy: true},
		{Name: "modp2-sha1-500", Port: 500, Group: dhGroup1024BitMODP, Legacy: true},
	}
	if len(os.Args) == 4 && os.Args[3] == "quick" {
		cases = []probeCase{cases[0], cases[3], cases[5]}
	}
	results := make([]probeResult, 0, len(cases))
	for _, candidate := range cases {
		results = append(results, runProbe(os.Args[1], os.Args[2], candidate))
		time.Sleep(750 * time.Millisecond)
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(results); err != nil {
		panic(err)
	}
}

func runProbe(proxyAddress, epdg string, candidate probeCase) probeResult {
	result := probeResult{Name: candidate.Name, Port: candidate.Port, DHGroup: candidate.Group}
	request, err := buildRequest(candidate)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	result.RequestLength = len(request)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dataplane, err := internalvowifi.NewSOCKS5UDPDataplane(ctx, proxyAddress, fmt.Sprintf("%s:%d", epdg, candidate.Port), 8*time.Second)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer dataplane.Close(context.Background())
	response, err := dataplane.ExchangeIKE(ctx, request)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	result.Response = true
	result.ResponseLength = len(response)
	message, err := ikev2.ParseMessage(response)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	result.ResponderSPISet = message.Header.ResponderSPI != 0
	for _, payload := range message.Payloads {
		result.PayloadTypes = append(result.PayloadTypes, payload.Type)
		if payload.Type != ikev2.PayloadNotify {
			continue
		}
		notify, parseErr := ikev2.ParseNotify(payload.Body)
		if parseErr != nil {
			continue
		}
		result.NotifyTypes = append(result.NotifyTypes, notify.NotifyType)
		if notify.NotifyType == ikev2.NotifyInvalidKEPayload && len(notify.NotificationData) >= 2 {
			result.SuggestedDHGroup = binary.BigEndian.Uint16(notify.NotificationData[:2])
		}
	}
	return result
}

func buildRequest(candidate probeCase) ([]byte, error) {
	spiBytes := make([]byte, 8)
	if _, err := rand.Read(spiBytes); err != nil {
		return nil, err
	}
	spi := binary.BigEndian.Uint64(spiBytes)
	if spi == 0 {
		spi = 1
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	publicKey, err := dhPublicKey(candidate.Group)
	if err != nil {
		return nil, err
	}
	proposal := ikev2.Proposal{
		Number:     1,
		ProtocolID: ikev2.ProtocolIKE,
		Transforms: []ikev2.Transform{
			{Type: ikev2.TransformENCR, ID: ikev2.ENCR_AES_CBC, Attributes: []ikev2.TransformAttribute{ikev2.KeyLengthAttribute(128)}},
			{Type: ikev2.TransformPRF, ID: ikev2.PRF_HMAC_SHA2_256},
			{Type: ikev2.TransformINTEG, ID: ikev2.INTEG_HMAC_SHA2_256_128},
			{Type: ikev2.TransformDHRGroup, ID: candidate.Group},
		},
	}
	if candidate.Legacy {
		proposal.Transforms[1].ID = ikev2.PRF_HMAC_SHA1
		proposal.Transforms[2].ID = ikev2.INTEG_HMAC_SHA1_96
	}
	sa, err := ikev2.SecurityAssociationPayload(ikev2.SecurityAssociation{Proposals: []ikev2.Proposal{proposal}})
	if err != nil {
		return nil, err
	}
	payloads := []ikev2.Payload{
		sa,
		ikev2.KeyExchangePayload(candidate.Group, publicKey),
		ikev2.NoncePayload(nonce),
	}
	if candidate.MOBIKE {
		payloads = append(payloads, ikev2.MOBIKESupportedNotify())
	}
	return (ikev2.Message{
		Header:   ikev2.Header{InitiatorSPI: spi, ExchangeType: ikev2.ExchangeIKE_SA_INIT, Flags: ikev2.FlagInitiator},
		Payloads: payloads,
	}).MarshalBinary()
}

func dhPublicKey(group uint16) ([]byte, error) {
	if group == ikev2.DHGroupCurve25519 {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return key.PublicKey().Bytes(), nil
	}
	primeHex := ""
	width := 0
	switch group {
	case dhGroup1024BitMODP:
		primeHex, width = modp2PrimeHex, 128
	case ikev2.DHGroup2048BitMODP:
		primeHex, width = modp14PrimeHex, 256
	default:
		return nil, fmt.Errorf("unsupported DH group %d", group)
	}
	prime, ok := new(big.Int).SetString(primeHex, 16)
	if !ok {
		return nil, fmt.Errorf("invalid MODP14 prime")
	}
	limit := new(big.Int).Sub(prime, big.NewInt(3))
	private, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	private.Add(private, big.NewInt(2))
	public := new(big.Int).Exp(big.NewInt(2), private, prime).Bytes()
	padded := make([]byte, width)
	copy(padded[len(padded)-len(public):], public)
	return padded, nil
}
