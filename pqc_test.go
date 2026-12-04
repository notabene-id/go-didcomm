package didcomm

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

func TestA256KW_RFC3394Vector(t *testing.T) {
	// RFC 3394 §4.6: Wrap 256 bits of Key Data with a 256-bit KEK
	kek, _ := hex.DecodeString("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
	keyData, _ := hex.DecodeString("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F")
	wantWrapped, _ := hex.DecodeString("28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21")

	wrapped, err := a256kwWrap(kek, keyData)
	if err != nil {
		t.Fatalf("a256kwWrap: %v", err)
	}
	if !bytes.Equal(wrapped, wantWrapped) {
		t.Fatalf("wrapped mismatch:\ngot  %x\nwant %x", wrapped, wantWrapped)
	}

	unwrapped, err := a256kwUnwrap(kek, wrapped)
	if err != nil {
		t.Fatalf("a256kwUnwrap: %v", err)
	}
	if !bytes.Equal(unwrapped, keyData) {
		t.Fatalf("unwrapped mismatch:\ngot  %x\nwant %x", unwrapped, keyData)
	}

	// Tampered ciphertext must fail integrity check
	tampered := append([]byte(nil), wrapped...)
	tampered[0] ^= 0x01
	if _, err := a256kwUnwrap(kek, tampered); err == nil {
		t.Fatal("expected tampered ciphertext to fail unwrap")
	}
}

func TestAKPJWK_Roundtrip(t *testing.T) {
	for _, tc := range []struct {
		name     string
		gen      func() (jwk.Key, error)
		wantAlg  string
		wantSize int
	}{
		{"ML-KEM-1024", GenerateMLKEM1024Key, "ML-KEM-1024+A256KW", mlkem.EncapsulationKeySize1024},
		{"ML-KEM-768", GenerateMLKEM768Key, "ML-KEM-768+A256KW", mlkem.EncapsulationKeySize768},
	} {
		t.Run(tc.name, func(t *testing.T) {
			priv, err := tc.gen()
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			if err = priv.Set(jwk.KeyIDKey, "did:web:example.com#mlkem"); err != nil {
				t.Fatalf("set kid: %v", err)
			}
			if err = priv.Validate(); err != nil {
				t.Fatalf("validate: %v", err)
			}

			// Roundtrip private key through JSON and jwk.ParseKey
			privJSON, err := json.Marshal(priv)
			if err != nil {
				t.Fatalf("marshal private JWK: %v", err)
			}
			parsedPriv, err := jwk.ParseKey(privJSON)
			if err != nil {
				t.Fatalf("jwk.ParseKey(private): %v", err)
			}
			if parsedPriv.KeyType().String() != "AKP" {
				t.Fatalf("kty = %q, want AKP", parsedPriv.KeyType().String())
			}
			alg, ok := parsedPriv.Algorithm()
			if !ok || alg.String() != tc.wantAlg {
				t.Fatalf("alg = %v (ok=%v), want %s", alg, ok, tc.wantAlg)
			}
			kid, ok := parsedPriv.KeyID()
			if !ok || kid != "did:web:example.com#mlkem" {
				t.Fatalf("kid = %q (ok=%v)", kid, ok)
			}

			// Roundtrip in a JWK Set (used by CLI LoadKeyFile / MarshalKeyPair)
			set := jwk.NewSet()
			if err = set.AddKey(priv); err != nil {
				t.Fatalf("set.AddKey: %v", err)
			}
			setJSON, err := json.Marshal(set)
			if err != nil {
				t.Fatalf("marshal JWK set: %v", err)
			}
			parsedSet, err := jwk.Parse(setJSON)
			if err != nil {
				t.Fatalf("jwk.Parse(set): %v", err)
			}
			if parsedSet.Len() != 1 {
				t.Fatalf("parsed set len = %d, want 1", parsedSet.Len())
			}

			// PublicKeyOf strips priv
			pub, err := jwk.PublicKeyOf(parsedPriv)
			if err != nil {
				t.Fatalf("PublicKeyOf: %v", err)
			}
			if pub.Has("priv") {
				t.Fatal("public key must not contain priv")
			}
			var pubBytes []byte
			if err = pub.Get("pub", &pubBytes); err != nil {
				t.Fatalf("get pub: %v", err)
			}
			if len(pubBytes) != tc.wantSize {
				t.Fatalf("pub size = %d, want %d", len(pubBytes), tc.wantSize)
			}

			// Thumbprint matches between private and public key
			tpPriv, err := parsedPriv.Thumbprint(crypto.SHA256)
			if err != nil {
				t.Fatalf("priv thumbprint: %v", err)
			}
			tpPub, err := pub.Thumbprint(crypto.SHA256)
			if err != nil {
				t.Fatalf("pub thumbprint: %v", err)
			}
			if !bytes.Equal(tpPriv, tpPub) {
				t.Fatal("private and public key thumbprints differ")
			}

			// Parse short alg name ("ML-KEM-1024" / "ML-KEM-768") as emitted by draft-ietf-jose-pqc-kem
			shortJSON, _ := json.Marshal(map[string]string{
				"kty": "AKP",
				"alg": tc.name,
				"pub": base64.RawURLEncoding.EncodeToString(pubBytes),
			})
			shortParsed, err := jwk.ParseKey(shortJSON)
			if err != nil {
				t.Fatalf("parse short alg JWK: %v", err)
			}
			shortAlg, _ := shortParsed.Algorithm()
			if shortAlg.String() != tc.wantAlg {
				t.Fatalf("normalized short alg = %q, want %q", shortAlg.String(), tc.wantAlg)
			}
		})
	}
}

func TestClient_MLKEM_Anoncrypt_And_Authcrypt(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		name         string
		alg          jwa.KeyEncryptionAlgorithm
		wantAlg      string
		wantKemCtLen int
	}{
		{"ML-KEM-1024", MLKEM1024A256KW(), "ML-KEM-1024+A256KW", mlkem.CiphertextSize1024},
		{"ML-KEM-768", MLKEM768A256KW(), "ML-KEM-768+A256KW", mlkem.CiphertextSize768},
	} {
		t.Run(tc.name, func(t *testing.T) {
			aliceDoc, aliceKP, err := GenerateDIDWebMLKEM("alice.example", "", tc.alg)
			if err != nil {
				t.Fatalf("GenerateDIDWebMLKEM alice: %v", err)
			}
			bobDoc, bobKP, err := GenerateDIDWebMLKEM("bob.example", "", tc.alg)
			if err != nil {
				t.Fatalf("GenerateDIDWebMLKEM bob: %v", err)
			}

			// Roundtrip Bob's DIDDocument through JSON (as did:web does over HTTPS)
			bobDocJSON, err := json.Marshal(bobDoc)
			if err != nil {
				t.Fatalf("marshal bob DIDDoc: %v", err)
			}
			var bobDocParsed DIDDocument
			if err = json.Unmarshal(bobDocJSON, &bobDocParsed); err != nil {
				t.Fatalf("unmarshal bob DIDDoc: %v", err)
			}

			resolver := NewInMemoryResolver()
			resolver.Store(aliceDoc)
			resolver.Store(&bobDocParsed)

			aliceSecrets := NewInMemorySecretsStore()
			aliceSecrets.Store(aliceKP)
			bobSecrets := NewInMemorySecretsStore()
			bobSecrets.Store(bobKP)

			aliceClient := NewClient(resolver, aliceSecrets)
			bobClient := NewClient(resolver, bobSecrets)

			msg := &Message{
				ID:   "msg-mlkem-1",
				Type: "https://tap.rsvp/schema/1.0#Transfer",
				From: aliceDoc.ID,
				To:   []string{bobDoc.ID},
				Body: json.RawMessage(`{"amount":"100.00","asset":"eip155:1/erc20:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"}`),
			}

			// 1. Anoncrypt
			anonEnv, err := aliceClient.PackAnoncrypt(ctx, msg)
			if err != nil {
				t.Fatalf("PackAnoncrypt: %v", err)
			}
			verifyMLKEMWireFormat(t, anonEnv, tc.wantAlg, tc.wantKemCtLen, false)

			anonRes, err := bobClient.Unpack(ctx, anonEnv)
			if err != nil {
				t.Fatalf("Unpack anoncrypt: %v", err)
			}
			if !anonRes.Encrypted || anonRes.Signed || !anonRes.Anonymous {
				t.Fatalf("unexpected anoncrypt flags: %+v", anonRes)
			}
			if anonRes.Message.ID != msg.ID {
				t.Fatalf("message ID = %q, want %q", anonRes.Message.ID, msg.ID)
			}

			// Wrong recipient (Alice) cannot decrypt Bob's message
			if _, wrongErr := aliceClient.Unpack(ctx, anonEnv); !errors.Is(wrongErr, ErrDecryptionFailed) {
				t.Fatalf("expected ErrDecryptionFailed for wrong recipient, got %v", wrongErr)
			}

			// 2. Authcrypt (EdDSA inner JWS + ML-KEM outer JWE)
			authEnv, err := aliceClient.PackAuthcrypt(ctx, msg)
			if err != nil {
				t.Fatalf("PackAuthcrypt: %v", err)
			}
			verifyMLKEMWireFormat(t, authEnv, tc.wantAlg, tc.wantKemCtLen, true)

			authRes, err := bobClient.Unpack(ctx, authEnv)
			if err != nil {
				t.Fatalf("Unpack authcrypt: %v", err)
			}
			if !authRes.Encrypted || !authRes.Signed || authRes.Anonymous {
				t.Fatalf("unexpected authcrypt flags: %+v", authRes)
			}
			if authRes.Message.ID != msg.ID {
				t.Fatalf("message ID = %q, want %q", authRes.Message.ID, msg.ID)
			}
		})
	}
}

func verifyMLKEMWireFormat(t *testing.T, jweBytes []byte, wantAlg string, wantKemCtLen int, wantSkid bool) {
	t.Helper()

	type recipientHeader struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		EK  string `json:"ek"`
	}
	var env struct {
		Protected    string          `json:"protected"`
		IV           string          `json:"iv"`
		Ciphertext   string          `json:"ciphertext"`
		Tag          string          `json:"tag"`
		Header       recipientHeader `json:"header"`
		EncryptedKey string          `json:"encrypted_key"`
		Recipients   []struct {
			Header       recipientHeader `json:"header"`
			EncryptedKey string          `json:"encrypted_key"`
		} `json:"recipients"`
	}
	if err := json.Unmarshal(jweBytes, &env); err != nil {
		t.Fatalf("unmarshal JWE JSON: %v\nraw: %s", err, string(jweBytes))
	}

	protBytes, err := base64.RawURLEncoding.DecodeString(env.Protected)
	if err != nil {
		t.Fatalf("decode protected: %v", err)
	}
	var prot map[string]any
	if err = json.Unmarshal(protBytes, &prot); err != nil {
		t.Fatalf("unmarshal protected: %v", err)
	}
	if prot["typ"] != "application/didcomm-encrypted+json" {
		t.Fatalf("protected.typ = %v", prot["typ"])
	}
	if prot["enc"] != "A256CBC-HS512" {
		t.Fatalf("protected.enc = %v", prot["enc"])
	}
	if wantSkid {
		if skid, _ := prot["skid"].(string); skid == "" {
			t.Fatal("expected skid in protected header for authcrypt")
		}
	}

	hdr := env.Header
	encKey := env.EncryptedKey
	if len(env.Recipients) > 0 {
		hdr = env.Recipients[0].Header
		encKey = env.Recipients[0].EncryptedKey
	}

	if hdr.Alg != wantAlg {
		t.Fatalf("recipient.header.alg = %q, want %q", hdr.Alg, wantAlg)
	}
	if hdr.Kid == "" {
		t.Fatal("recipient.header.kid is empty")
	}
	kemCt, err := base64.RawURLEncoding.DecodeString(hdr.EK)
	if err != nil {
		t.Fatalf("decode recipient.header.ek: %v", err)
	}
	if len(kemCt) != wantKemCtLen {
		t.Fatalf("KEM ciphertext len = %d, want %d", len(kemCt), wantKemCtLen)
	}
	wrapped, err := base64.RawURLEncoding.DecodeString(encKey)
	if err != nil {
		t.Fatalf("decode encrypted_key: %v", err)
	}
	if len(wrapped) != 72 {
		t.Fatalf("wrapped CEK len = %d, want 72", len(wrapped))
	}
}

func TestClient_Unpack_TapCleverGeneralJWEFormat(t *testing.T) {
	// Verify go-didcomm can unpack General JWE JSON Serialization produced by tap-clever
	// where `alg`, `kid`, and `ek` live exclusively in `recipients[0].header` and
	// `protected` contains only `typ` and `enc`.
	ctx := context.Background()

	seed := make([]byte, mlkem.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	bobKey, err := NewMLKEMKeyFromSeed(MLKEM1024A256KW(), seed)
	if err != nil {
		t.Fatalf("NewMLKEMKeyFromSeed: %v", err)
	}
	bobKID := "did:web:bob.example#mlkem1024"
	if err = bobKey.Set(jwk.KeyIDKey, bobKID); err != nil {
		t.Fatalf("set kid: %v", err)
	}

	// Build a second dummy recipient to force General JWE JSON, then strip to 1 recipient
	// in exact tap-clever layout (`protected` has only typ + enc; `recipients[0].header` has alg + kid + ek).
	bobPub, err := jwk.PublicKeyOf(bobKey)
	if err != nil {
		t.Fatalf("PublicKeyOf: %v", err)
	}
	dummyKey, err := GenerateMLKEM1024Key()
	if err != nil {
		t.Fatalf("GenerateMLKEM1024Key: %v", err)
	}
	_ = dummyKey.Set(jwk.KeyIDKey, "did:web:dummy.example#mlkem1024")
	dummyPub, _ := jwk.PublicKeyOf(dummyKey)

	payload := []byte(`{"id":"tap-clever-1","type":"https://tap.rsvp/schema/1.0#Transfer","body":{"amount":"42"}}`)
	multiJWE, err := anoncrypt(payload, []jwk.Key{bobPub, dummyPub})
	if err != nil {
		t.Fatalf("anoncrypt: %v", err)
	}

	// Strip second recipient so it matches tap-clever's single-recipient General JWE JSON exactly.
	var raw map[string]any
	if err = json.Unmarshal(multiJWE, &raw); err != nil {
		t.Fatalf("unmarshal multiJWE: %v", err)
	}
	recips := raw["recipients"].([]any)
	raw["recipients"] = recips[:1]
	singleGeneralJWE, err := json.Marshal(raw)
	if err != nil {
		t.Fatalf("marshal singleGeneralJWE: %v", err)
	}

	secrets := NewInMemorySecretsStore()
	secrets.StoreKey(bobKey)
	client := NewClient(NewInMemoryResolver(), secrets)

	res, err := client.Unpack(ctx, singleGeneralJWE)
	if err != nil {
		t.Fatalf("Unpack tap-clever General JWE: %v", err)
	}
	if !res.Encrypted || res.Signed || !res.Anonymous {
		t.Fatalf("unexpected flags: %+v", res)
	}
	if res.Message.ID != "tap-clever-1" {
		t.Fatalf("message ID = %q, want tap-clever-1", res.Message.ID)
	}
}

func TestClient_MixedClassicAndMLKEMRecipients(t *testing.T) {
	ctx := context.Background()

	senderDoc, senderKP, err := GenerateDIDKey()
	if err != nil {
		t.Fatalf("sender: %v", err)
	}
	classicDoc, classicKP, err := GenerateDIDKey()
	if err != nil {
		t.Fatalf("classic recipient: %v", err)
	}
	kem768Doc, kem768KP, err := GenerateDIDWebMLKEM("kem768.example", "", MLKEM768A256KW())
	if err != nil {
		t.Fatalf("kem768 recipient: %v", err)
	}
	kem1024Doc, kem1024KP, err := GenerateDIDWebMLKEM("kem1024.example", "", MLKEM1024A256KW())
	if err != nil {
		t.Fatalf("kem1024 recipient: %v", err)
	}

	resolver := NewInMemoryResolver()
	resolver.Store(senderDoc)
	resolver.Store(classicDoc)
	resolver.Store(kem768Doc)
	resolver.Store(kem1024Doc)

	senderSecrets := NewInMemorySecretsStore()
	senderSecrets.Store(senderKP)
	senderClient := NewClient(resolver, senderSecrets)

	msg := &Message{
		ID:   "msg-mixed-1",
		Type: "https://example.com/mixed",
		From: senderDoc.ID,
		To:   []string{classicDoc.ID, kem768Doc.ID, kem1024Doc.ID},
		Body: json.RawMessage(`{"hello":"quantum world"}`),
	}

	env, err := senderClient.PackAuthcrypt(ctx, msg)
	if err != nil {
		t.Fatalf("PackAuthcrypt mixed: %v", err)
	}

	for _, tc := range []struct {
		name string
		kp   *KeyPair
	}{
		{"X25519", classicKP},
		{"ML-KEM-768", kem768KP},
		{"ML-KEM-1024", kem1024KP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewInMemorySecretsStore()
			s.Store(tc.kp)
			c := NewClient(resolver, s)
			res, err := c.Unpack(ctx, env)
			if err != nil {
				t.Fatalf("Unpack (%s): %v", tc.name, err)
			}
			if !res.Encrypted || !res.Signed || res.Anonymous {
				t.Fatalf("unexpected flags (%s): %+v", tc.name, res)
			}
			if res.Message.ID != msg.ID {
				t.Fatalf("message ID mismatch")
			}
		})
	}
}
