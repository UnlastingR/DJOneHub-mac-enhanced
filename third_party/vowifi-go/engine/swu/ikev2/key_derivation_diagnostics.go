package ikev2

import (
	"crypto"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

var ErrIndependentKeyVerification = errors.New("independent ikev2 key verification failed")

// KeyDerivationDiagnostics exposes only lengths, comparison results, and
// truncated one-way fingerprints. It never retains raw session key material.
type KeyDerivationDiagnostics struct {
	PRF                      string
	SKEYSEEDMatch            bool
	IKEProfileMatch          bool
	IKEKeyMaterialLen        int
	IKEKeyMaterialMatch      bool
	IKEKeysMatch             bool
	SKDLen                   int
	SKDFingerprint           string
	ChildProfileMatch        bool
	ChildKeyMaterialLen      int
	ChildKeysMatch           bool
	I2REncryptionFingerprint string
	I2RIntegrityFingerprint  string
	R2IEncryptionFingerprint string
	R2IIntegrityFingerprint  string
}

func (d KeyDerivationDiagnostics) Valid() bool {
	return d.SKEYSEEDMatch && d.IKEProfileMatch && d.IKEKeyMaterialMatch &&
		d.IKEKeysMatch && d.ChildProfileMatch && d.ChildKeysMatch
}

// ChildKeyDerivationDiagnostics is the safe result of independently deriving
// one CHILD_SA from its request and response nonces.
type ChildKeyDerivationDiagnostics struct {
	PRF                      string
	ProfileMatch             bool
	KeyMaterialLen           int
	KeysMatch                bool
	I2REncryptionFingerprint string
	I2RIntegrityFingerprint  string
	R2IEncryptionFingerprint string
	R2IIntegrityFingerprint  string
}

func (d ChildKeyDerivationDiagnostics) Valid() bool {
	return d.ProfileMatch && d.KeysMatch
}

type independentKeyProfile struct {
	prf                 crypto.Hash
	encryptionID        uint16
	encryptionKeyLength int
	integrityID         uint16
	integrityKeyLength  int
	esn                 bool
}

func (p independentKeyProfile) ikeKeyMaterialLength() int {
	return p.prf.Size()*3 + p.integrityKeyLength*2 + p.encryptionKeyLength*2
}

func (p independentKeyProfile) childDirectionLength() int {
	return p.encryptionKeyLength + p.integrityKeyLength
}

// VerifyKeyDerivationIndependent recomputes SKEYSEED, the IKE SA key block,
// and the initial CHILD_SA key block without using PRFPlus, SplitIKEKeys, or
// DeriveChildSAKeys. This keeps the diagnostic path independent of the code it
// is checking while leaving raw key material in memory only for the duration of
// this call.
func VerifyKeyDerivationIndependent(init InitResult, child ChildSAResult) (KeyDerivationDiagnostics, error) {
	ikeProfile, err := independentProfileFromSA(init.SelectedSA, true)
	if err != nil {
		return KeyDerivationDiagnostics{}, err
	}
	if len(init.NonceI) == 0 || len(init.NonceR) == 0 || len(init.SharedSecret) == 0 || len(init.SKEYSEED) == 0 {
		return KeyDerivationDiagnostics{}, fmt.Errorf("%w: incomplete IKE_SA_INIT key inputs", ErrIndependentKeyVerification)
	}

	diagnostics := KeyDerivationDiagnostics{
		PRF:               ikeProfile.prf.String(),
		IKEKeyMaterialLen: ikeProfile.ikeKeyMaterialLength(),
		SKDLen:            ikeProfile.prf.Size(),
	}
	diagnostics.IKEProfileMatch = init.PRF == ikeProfile.prf &&
		init.Keys.Profile.PRF == ikeProfile.prf &&
		init.Keys.Profile.EncryptionID == ikeProfile.encryptionID &&
		init.Keys.Profile.EncryptionKeyLength == ikeProfile.encryptionKeyLength &&
		init.Keys.Profile.IntegrityID == ikeProfile.integrityID &&
		init.Keys.Profile.IntegrityKeyLength == ikeProfile.integrityKeyLength &&
		init.Keys.Profile.PRFKeyLength == ikeProfile.prf.Size()

	skeyseedKey := append(append(make([]byte, 0, len(init.NonceI)+len(init.NonceR)), init.NonceI...), init.NonceR...)
	skeyseed, err := independentPRF(ikeProfile.prf, skeyseedKey, init.SharedSecret)
	if err != nil {
		return KeyDerivationDiagnostics{}, err
	}
	diagnostics.SKEYSEEDMatch = hmac.Equal(skeyseed, init.SKEYSEED)

	ikeSeed := make([]byte, 0, len(init.NonceI)+len(init.NonceR)+16)
	ikeSeed = append(ikeSeed, init.NonceI...)
	ikeSeed = append(ikeSeed, init.NonceR...)
	var spiBytes [16]byte
	binary.BigEndian.PutUint64(spiBytes[0:8], init.InitiatorSPI)
	binary.BigEndian.PutUint64(spiBytes[8:16], init.ResponderSPI)
	ikeSeed = append(ikeSeed, spiBytes[:]...)
	ikeKeyMaterial, err := independentPRFPlus(ikeProfile.prf, skeyseed, ikeSeed, diagnostics.IKEKeyMaterialLen)
	if err != nil {
		return KeyDerivationDiagnostics{}, err
	}
	diagnostics.IKEKeyMaterialMatch = len(init.KeyMaterial) >= len(ikeKeyMaterial) &&
		hmac.Equal(ikeKeyMaterial, init.KeyMaterial[:len(ikeKeyMaterial)])

	position := 0
	take := func(length int) []byte {
		value := ikeKeyMaterial[position : position+length]
		position += length
		return value
	}
	skD := take(ikeProfile.prf.Size())
	skAi := take(ikeProfile.integrityKeyLength)
	skAr := take(ikeProfile.integrityKeyLength)
	skEi := take(ikeProfile.encryptionKeyLength)
	skEr := take(ikeProfile.encryptionKeyLength)
	skPi := take(ikeProfile.prf.Size())
	skPr := take(ikeProfile.prf.Size())
	diagnostics.SKDFingerprint = shortKeyFingerprint(skD)
	diagnostics.IKEKeysMatch = hmac.Equal(skD, init.Keys.SKD) &&
		hmac.Equal(skAi, init.Keys.SKAi) && hmac.Equal(skAr, init.Keys.SKAr) &&
		hmac.Equal(skEi, init.Keys.SKEi) && hmac.Equal(skEr, init.Keys.SKEr) &&
		hmac.Equal(skPi, init.Keys.SKPi) && hmac.Equal(skPr, init.Keys.SKPr)

	childDiagnostics, err := VerifyChildKeyDerivationIndependent(ikeProfile.prf, skD, init.NonceI, init.NonceR, child)
	if err != nil {
		return KeyDerivationDiagnostics{}, err
	}
	diagnostics.ChildKeyMaterialLen = childDiagnostics.KeyMaterialLen
	diagnostics.ChildProfileMatch = childDiagnostics.ProfileMatch
	diagnostics.ChildKeysMatch = childDiagnostics.KeysMatch
	diagnostics.I2REncryptionFingerprint = childDiagnostics.I2REncryptionFingerprint
	diagnostics.I2RIntegrityFingerprint = childDiagnostics.I2RIntegrityFingerprint
	diagnostics.R2IEncryptionFingerprint = childDiagnostics.R2IEncryptionFingerprint
	diagnostics.R2IIntegrityFingerprint = childDiagnostics.R2IIntegrityFingerprint
	return diagnostics, nil
}

// VerifyChildKeyDerivationIndependent recomputes CHILD_SA KEYMAT without using
// PRFPlus, ESPKeyProfileFromSA, splitESPKeys, or DeriveChildSAKeys. The caller
// supplies SK_d, but the returned value contains only comparison metadata and
// truncated one-way fingerprints.
func VerifyChildKeyDerivationIndependent(prf crypto.Hash, skD, nonceI, nonceR []byte, child ChildSAResult) (ChildKeyDerivationDiagnostics, error) {
	if len(skD) == 0 || len(nonceI) == 0 || len(nonceR) == 0 {
		return ChildKeyDerivationDiagnostics{}, fmt.Errorf("%w: incomplete CHILD_SA key inputs", ErrIndependentKeyVerification)
	}
	if !prf.Available() {
		return ChildKeyDerivationDiagnostics{}, fmt.Errorf("%w: PRF %v unavailable", ErrIndependentKeyVerification, prf)
	}
	profile, err := independentProfileFromSA(child.SelectedSA, false)
	if err != nil {
		return ChildKeyDerivationDiagnostics{}, err
	}
	directionLength := profile.childDirectionLength()
	diagnostics := ChildKeyDerivationDiagnostics{
		PRF:            prf.String(),
		KeyMaterialLen: directionLength * 2,
		ProfileMatch: child.Keys.Profile.EncryptionID == profile.encryptionID &&
			child.Keys.Profile.EncryptionKeyLength == profile.encryptionKeyLength &&
			child.Keys.Profile.IntegrityID == profile.integrityID &&
			child.Keys.Profile.IntegrityKeyLength == profile.integrityKeyLength &&
			child.Keys.Profile.ESN == profile.esn,
	}
	seed := append(append(make([]byte, 0, len(nonceI)+len(nonceR)), nonceI...), nonceR...)
	keyMaterial, err := independentPRFPlus(prf, skD, seed, diagnostics.KeyMaterialLen)
	if err != nil {
		return ChildKeyDerivationDiagnostics{}, err
	}
	i2rEncryption := keyMaterial[:profile.encryptionKeyLength]
	i2rIntegrity := keyMaterial[profile.encryptionKeyLength:directionLength]
	r2iEncryption := keyMaterial[directionLength : directionLength+profile.encryptionKeyLength]
	r2iIntegrity := keyMaterial[directionLength+profile.encryptionKeyLength:]
	diagnostics.I2REncryptionFingerprint = shortKeyFingerprint(i2rEncryption)
	diagnostics.I2RIntegrityFingerprint = shortKeyFingerprint(i2rIntegrity)
	diagnostics.R2IEncryptionFingerprint = shortKeyFingerprint(r2iEncryption)
	diagnostics.R2IIntegrityFingerprint = shortKeyFingerprint(r2iIntegrity)
	diagnostics.KeysMatch = hmac.Equal(i2rEncryption, child.Keys.Outbound.EncryptionKey) &&
		hmac.Equal(i2rIntegrity, child.Keys.Outbound.IntegrityKey) &&
		hmac.Equal(r2iEncryption, child.Keys.Inbound.EncryptionKey) &&
		hmac.Equal(r2iIntegrity, child.Keys.Inbound.IntegrityKey)
	return diagnostics, nil
}

func independentPRF(hash crypto.Hash, key, data []byte) ([]byte, error) {
	if !hash.Available() {
		return nil, fmt.Errorf("%w: PRF %v unavailable", ErrIndependentKeyVerification, hash)
	}
	mac := hmac.New(hash.New, key)
	if _, err := mac.Write(data); err != nil {
		return nil, err
	}
	return mac.Sum(nil), nil
}

func independentPRFPlus(hash crypto.Hash, key, seed []byte, length int) ([]byte, error) {
	if length < 0 || length > 255*hash.Size() {
		return nil, fmt.Errorf("%w: invalid prf+ length %d", ErrIndependentKeyVerification, length)
	}
	if length == 0 {
		return nil, nil
	}
	result := make([]byte, 0, length)
	var previous []byte
	for counter := 1; len(result) < length; counter++ {
		input := make([]byte, 0, len(previous)+len(seed)+1)
		input = append(input, previous...)
		input = append(input, seed...)
		input = append(input, byte(counter))
		block, err := independentPRF(hash, key, input)
		if err != nil {
			return nil, err
		}
		result = append(result, block...)
		previous = block
	}
	return result[:length], nil
}

func independentProfileFromSA(sa SecurityAssociation, ike bool) (independentKeyProfile, error) {
	if len(sa.Proposals) == 0 {
		return independentKeyProfile{}, fmt.Errorf("%w: no selected proposal", ErrIndependentKeyVerification)
	}
	proposal := sa.Proposals[0]
	wantProtocol := uint8(ProtocolESP)
	if ike {
		wantProtocol = ProtocolIKE
	}
	if proposal.ProtocolID != wantProtocol {
		return independentKeyProfile{}, fmt.Errorf("%w: selected protocol %d", ErrIndependentKeyVerification, proposal.ProtocolID)
	}
	profile := independentKeyProfile{}
	var foundEncryption, foundIntegrity, foundPRF bool
	for _, transform := range proposal.Transforms {
		switch transform.Type {
		case TransformENCR:
			profile.encryptionID = transform.ID
			bits := independentKeyLengthBits(transform)
			if bits == 0 {
				bits = 128
			}
			switch transform.ID {
			case ENCR_AES_CBC:
				if bits != 128 && bits != 192 && bits != 256 {
					return independentKeyProfile{}, fmt.Errorf("%w: AES-CBC key length %d", ErrIndependentKeyVerification, bits)
				}
				profile.encryptionKeyLength = int(bits / 8)
			case ENCR_AES_GCM_16:
				if bits != 128 && bits != 192 && bits != 256 {
					return independentKeyProfile{}, fmt.Errorf("%w: AES-GCM key length %d", ErrIndependentKeyVerification, bits)
				}
				profile.encryptionKeyLength = int(bits/8) + 4
			default:
				return independentKeyProfile{}, fmt.Errorf("%w: encryption transform %d", ErrIndependentKeyVerification, transform.ID)
			}
			foundEncryption = true
		case TransformPRF:
			profile.prf = independentPRFHash(transform.ID)
			if profile.prf == 0 {
				return independentKeyProfile{}, fmt.Errorf("%w: PRF transform %d", ErrIndependentKeyVerification, transform.ID)
			}
			foundPRF = true
		case TransformINTEG:
			profile.integrityID = transform.ID
			switch transform.ID {
			case INTEG_HMAC_SHA1_96:
				profile.integrityKeyLength = crypto.SHA1.Size()
			case INTEG_HMAC_SHA2_256_128:
				profile.integrityKeyLength = crypto.SHA256.Size()
			case INTEG_HMAC_SHA2_384_192:
				profile.integrityKeyLength = crypto.SHA384.Size()
			case INTEG_HMAC_SHA2_512_256:
				profile.integrityKeyLength = crypto.SHA512.Size()
			default:
				return independentKeyProfile{}, fmt.Errorf("%w: integrity transform %d", ErrIndependentKeyVerification, transform.ID)
			}
			foundIntegrity = true
		case TransformESN:
			profile.esn = transform.ID == ESNYes
		}
	}
	if !foundEncryption || (profile.encryptionID != ENCR_AES_GCM_16 && !foundIntegrity) || (ike && !foundPRF) {
		return independentKeyProfile{}, fmt.Errorf("%w: incomplete selected key profile", ErrIndependentKeyVerification)
	}
	if profile.encryptionID == ENCR_AES_GCM_16 && foundIntegrity {
		return independentKeyProfile{}, fmt.Errorf("%w: combined-mode encryption includes integrity transform", ErrIndependentKeyVerification)
	}
	return profile, nil
}

func independentPRFHash(id uint16) crypto.Hash {
	switch id {
	case PRF_HMAC_SHA1:
		return crypto.SHA1
	case PRF_HMAC_SHA2_256:
		return crypto.SHA256
	case PRF_HMAC_SHA2_384:
		return crypto.SHA384
	case PRF_HMAC_SHA2_512:
		return crypto.SHA512
	default:
		return 0
	}
}

func independentKeyLengthBits(transform Transform) uint16 {
	for _, attribute := range transform.Attributes {
		if attribute.Type == AttributeKeyLength && len(attribute.Value) >= 2 {
			return binary.BigEndian.Uint16(attribute.Value[:2])
		}
	}
	return 0
}

func shortKeyFingerprint(key []byte) string {
	if len(key) == 0 {
		return ""
	}
	digest := sha256.Sum256(key)
	return hex.EncodeToString(digest[:8])
}
