package ikev2

import (
	"crypto/ecdh"
	cryptorand "crypto/rand"
	"fmt"
	"io"
	"math/big"
)

const (
	modp1024PrimeHex = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF"
	modp2048PrimeHex = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"
)

type dhKeyAgreement interface {
	Group() uint16
	PublicKey() []byte
	SharedSecret([]byte) ([]byte, error)
}

type x25519KeyAgreement struct {
	private *ecdh.PrivateKey
}

func (k x25519KeyAgreement) Group() uint16 { return DHGroupCurve25519 }

func (k x25519KeyAgreement) PublicKey() []byte {
	return append([]byte(nil), k.private.PublicKey().Bytes()...)
}

func (k x25519KeyAgreement) SharedSecret(peer []byte) ([]byte, error) {
	public, err := ecdh.X25519().NewPublicKey(append([]byte(nil), peer...))
	if err != nil {
		return nil, fmt.Errorf("%w: responder KE: %w", ErrInvalidInitResponse, err)
	}
	shared, err := k.private.ECDH(public)
	if err != nil {
		return nil, fmt.Errorf("%w: ECDH: %w", ErrInvalidInitResponse, err)
	}
	return shared, nil
}

type modpKeyAgreement struct {
	group   uint16
	prime   *big.Int
	private *big.Int
	width   int
}

func (k modpKeyAgreement) Group() uint16 { return k.group }

func (k modpKeyAgreement) PublicKey() []byte {
	public := new(big.Int).Exp(big.NewInt(2), k.private, k.prime)
	return leftPadBigInt(public, k.width)
}

func (k modpKeyAgreement) SharedSecret(peer []byte) ([]byte, error) {
	if len(peer) == 0 || len(peer) > k.width {
		return nil, fmt.Errorf("%w: responder MODP key length %d", ErrInvalidInitResponse, len(peer))
	}
	public := new(big.Int).SetBytes(peer)
	max := new(big.Int).Sub(k.prime, big.NewInt(2))
	if public.Cmp(big.NewInt(2)) < 0 || public.Cmp(max) > 0 {
		return nil, fmt.Errorf("%w: responder MODP public key is outside the valid range", ErrInvalidInitResponse)
	}
	return leftPadBigInt(new(big.Int).Exp(public, k.private, k.prime), k.width), nil
}

func newDHKeyAgreement(group uint16, x25519PrivateKey, dhPrivateKey []byte, random io.Reader) (dhKeyAgreement, error) {
	switch group {
	case DHGroupCurve25519:
		private, err := x25519PrivateKeyFromBytes(x25519PrivateKey, random)
		if err != nil {
			return nil, err
		}
		return x25519KeyAgreement{private: private}, nil
	case DHGroup1024BitMODP, DHGroup2048BitMODP:
		prime, width, err := modpParameters(group)
		if err != nil {
			return nil, err
		}
		private, err := modpPrivateExponent(prime, dhPrivateKey, random)
		if err != nil {
			return nil, err
		}
		return modpKeyAgreement{group: group, prime: prime, private: private, width: width}, nil
	default:
		return nil, fmt.Errorf("%w: unsupported DH group %d", ErrInvalidInitConfig, group)
	}
}

func selectedDHGroup(sa SecurityAssociation) (uint16, error) {
	for _, proposal := range sa.Proposals {
		if proposal.ProtocolID != ProtocolIKE {
			continue
		}
		for _, transform := range proposal.Transforms {
			if transform.Type == TransformDHRGroup {
				return transform.ID, nil
			}
		}
	}
	return 0, fmt.Errorf("%w: IKE proposal is missing a DH transform", ErrInvalidInitConfig)
}

func x25519PrivateKeyFromBytes(raw []byte, random io.Reader) (*ecdh.PrivateKey, error) {
	if len(raw) > 0 {
		return ecdh.X25519().NewPrivateKey(append([]byte(nil), raw...))
	}
	return ecdh.X25519().GenerateKey(random)
}

func modpParameters(group uint16) (*big.Int, int, error) {
	hexPrime := ""
	width := 0
	switch group {
	case DHGroup1024BitMODP:
		hexPrime, width = modp1024PrimeHex, 128
	case DHGroup2048BitMODP:
		hexPrime, width = modp2048PrimeHex, 256
	default:
		return nil, 0, fmt.Errorf("%w: unsupported MODP group %d", ErrInvalidInitConfig, group)
	}
	prime, ok := new(big.Int).SetString(hexPrime, 16)
	if !ok {
		return nil, 0, fmt.Errorf("%w: invalid MODP group %d prime", ErrInvalidInitConfig, group)
	}
	return prime, width, nil
}

func modpPrivateExponent(prime *big.Int, raw []byte, random io.Reader) (*big.Int, error) {
	maximum := new(big.Int).Sub(prime, big.NewInt(2))
	if len(raw) > 0 {
		private := new(big.Int).SetBytes(raw)
		if private.Cmp(big.NewInt(2)) < 0 || private.Cmp(maximum) > 0 {
			return nil, fmt.Errorf("%w: MODP private exponent is outside the valid range", ErrInvalidInitConfig)
		}
		return private, nil
	}
	span := new(big.Int).Sub(prime, big.NewInt(3))
	private, err := cryptorand.Int(random, span)
	if err != nil {
		return nil, err
	}
	return private.Add(private, big.NewInt(2)), nil
}

func leftPadBigInt(value *big.Int, width int) []byte {
	raw := value.Bytes()
	output := make([]byte, width)
	copy(output[width-len(raw):], raw)
	return output
}
