package ikev2

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"testing"
)

func TestIndependentPRFPlusKnownVector(t *testing.T) {
	result, err := independentPRFPlus(crypto.SHA256, []byte("key"), []byte("seed"), 48)
	if err != nil {
		t.Fatal(err)
	}
	want := "a2392e429a99b173341b368bb5ce320bfd483d89567c14ec187c2d77e3c0a208ba45d21d42611712996c0cd4b329ac86"
	if hex.EncodeToString(result) != want {
		t.Fatalf("independentPRFPlus()=%x, want %s", result, want)
	}
}

func TestVerifyKeyDerivationIndependent(t *testing.T) {
	init := completeDiagnosticInitResult(t)
	selected := SecurityAssociation{Proposals: []Proposal{{
		Number:     1,
		ProtocolID: ProtocolESP,
		SPI:        []byte{0xde, 0xad, 0xbe, 0xef},
		Transforms: []Transform{
			{Type: TransformENCR, ID: ENCR_AES_CBC, Attributes: []TransformAttribute{KeyLengthAttribute(256)}},
			{Type: TransformINTEG, ID: INTEG_HMAC_SHA1_96},
			{Type: TransformESN, ID: ESNNo},
		},
	}}}
	keys, err := DeriveChildSAKeys(init, selected)
	if err != nil {
		t.Fatal(err)
	}
	diagnostics, err := VerifyKeyDerivationIndependent(init, ChildSAResult{SelectedSA: selected, Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	if !diagnostics.Valid() {
		t.Fatalf("diagnostics=%+v", diagnostics)
	}
	if diagnostics.IKEKeyMaterialLen != 132 || diagnostics.SKDLen != 20 || diagnostics.ChildKeyMaterialLen != 104 {
		t.Fatalf("unexpected key lengths: %+v", diagnostics)
	}
	if len(diagnostics.SKDFingerprint) != 16 || len(diagnostics.I2REncryptionFingerprint) != 16 || len(diagnostics.I2RIntegrityFingerprint) != 16 {
		t.Fatalf("unexpected fingerprints: %+v", diagnostics)
	}
}

func TestVerifyKeyDerivationIndependentDetectsWrongSKDAndChildKeys(t *testing.T) {
	init := completeDiagnosticInitResult(t)
	init.Keys.SKD = append([]byte(nil), init.Keys.SKD...)
	init.Keys.SKD[0] ^= 0xff
	selected := DefaultESPProposal([]byte{0xde, 0xad, 0xbe, 0xef})
	keys, err := DeriveChildSAKeys(init, selected)
	if err != nil {
		t.Fatal(err)
	}
	diagnostics, err := VerifyKeyDerivationIndependent(init, ChildSAResult{SelectedSA: selected, Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	if diagnostics.Valid() || diagnostics.IKEKeysMatch || diagnostics.ChildKeysMatch {
		t.Fatalf("tampered SK_d was not detected: %+v", diagnostics)
	}
	if !diagnostics.SKEYSEEDMatch || !diagnostics.IKEKeyMaterialMatch {
		t.Fatalf("unrelated comparisons failed: %+v", diagnostics)
	}
}

func TestVerifyChildKeyDerivationIndependentUsesRekeyNonces(t *testing.T) {
	init := completeDiagnosticInitResult(t)
	requestNonce := bytes.Repeat([]byte{0x44}, 32)
	responseNonce := bytes.Repeat([]byte{0x55}, 32)
	selected := DefaultESPProposal([]byte{0xde, 0xad, 0xbe, 0xef})
	keys, err := DeriveChildSAKeysWithNonces(init.PRF, init.Keys.SKD, requestNonce, responseNonce, selected)
	if err != nil {
		t.Fatal(err)
	}
	diagnostics, err := VerifyChildKeyDerivationIndependent(init.PRF, init.Keys.SKD, requestNonce, responseNonce, ChildSAResult{SelectedSA: selected, Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	if !diagnostics.Valid() || diagnostics.KeyMaterialLen != 96 {
		t.Fatalf("diagnostics=%+v", diagnostics)
	}

	wrong, err := VerifyChildKeyDerivationIndependent(init.PRF, init.Keys.SKD, init.NonceI, init.NonceR, ChildSAResult{SelectedSA: selected, Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	if wrong.KeysMatch {
		t.Fatalf("wrong nonce pair unexpectedly matched: %+v", wrong)
	}
}

func completeDiagnosticInitResult(t *testing.T) InitResult {
	t.Helper()
	nonceI := bytes.Repeat([]byte{0x11}, 32)
	nonceR := bytes.Repeat([]byte{0x22}, 32)
	shared := bytes.Repeat([]byte{0x33}, 128)
	selected := SecurityAssociation{Proposals: []Proposal{{
		Number:     1,
		ProtocolID: ProtocolIKE,
		Transforms: []Transform{
			{Type: TransformENCR, ID: ENCR_AES_CBC, Attributes: []TransformAttribute{KeyLengthAttribute(128)}},
			{Type: TransformPRF, ID: PRF_HMAC_SHA1},
			{Type: TransformINTEG, ID: INTEG_HMAC_SHA1_96},
			{Type: TransformDHRGroup, ID: DHGroup1024BitMODP},
		},
	}}}
	profile, err := KeyMaterialProfileFromSA(selected)
	if err != nil {
		t.Fatal(err)
	}
	skeyseed, err := SKEYSEED(profile.PRF, nonceI, nonceR, shared)
	if err != nil {
		t.Fatal(err)
	}
	const initiatorSPI = 0x0102030405060708
	const responderSPI = 0x1112131415161718
	keyMaterial, err := DeriveIKESAKeyMaterial(profile.PRF, skeyseed, nonceI, nonceR, initiatorSPI, responderSPI, profile.RequiredLength())
	if err != nil {
		t.Fatal(err)
	}
	keys, err := SplitIKEKeys(profile, keyMaterial)
	if err != nil {
		t.Fatal(err)
	}
	return InitResult{
		SelectedSA:   selected,
		InitiatorSPI: initiatorSPI,
		ResponderSPI: responderSPI,
		NonceI:       nonceI,
		NonceR:       nonceR,
		SharedSecret: shared,
		PRF:          profile.PRF,
		SKEYSEED:     skeyseed,
		KeyMaterial:  keyMaterial,
		Keys:         keys,
	}
}
