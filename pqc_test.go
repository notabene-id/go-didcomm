package didcomm

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwe"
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

	// Invalid KEK and input lengths
	if _, err := a256kwWrap(kek[:16], keyData); err == nil {
		t.Fatal("expected short KEK to fail wrap")
	}
	if _, err := a256kwWrap(kek, keyData[:15]); err == nil {
		t.Fatal("expected non-multiple-of-8 plaintext to fail wrap")
	}
	if _, err := a256kwUnwrap(kek[:16], wrapped); err == nil {
		t.Fatal("expected short KEK to fail unwrap")
	}
	if _, err := a256kwUnwrap(kek, wrapped[:16]); err == nil {
		t.Fatal("expected short ciphertext to fail unwrap")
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

			// PublicKeyOf strips priv (both in memory and serialized JSON)
			pub, err := jwk.PublicKeyOf(parsedPriv)
			if err != nil {
				t.Fatalf("PublicKeyOf: %v", err)
			}
			if pub.Has("priv") {
				t.Fatal("public key must not contain priv")
			}
			pubJSON, err := json.Marshal(pub)
			if err != nil {
				t.Fatalf("marshal public JWK: %v", err)
			}
			if strings.Contains(string(pubJSON), `"priv"`) {
				t.Fatalf("serialized public JWK must not contain priv: %s", string(pubJSON))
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

			// Short alg name ("ML-KEM-1024" / "ML-KEM-768") is preserved in MarshalJSON & RFC 9964 Thumbprint
			// while Algorithm() normalizes to ML-KEM-*+A256KW for JWE dispatch.
			pubB64 := base64.RawURLEncoding.EncodeToString(pubBytes)
			shortJSON, _ := json.Marshal(map[string]any{
				"kty":     "AKP",
				"alg":     tc.name,
				"pub":     pubB64,
				"key_ops": []string{"deriveKey"},
			})
			shortParsed, err := jwk.ParseKey(shortJSON)
			if err != nil {
				t.Fatalf("parse short alg JWK: %v", err)
			}
			shortAlg, _ := shortParsed.Algorithm()
			if shortAlg.String() != tc.wantAlg {
				t.Fatalf("normalized short alg = %q, want %q", shortAlg.String(), tc.wantAlg)
			}
			ops, hasOps := shortParsed.KeyOps()
			if !hasOps || len(ops) != 1 || string(ops[0]) != "deriveKey" {
				t.Fatalf("key_ops = %v (ok=%v), want [deriveKey]", ops, hasOps)
			}
			shortTP, err := shortParsed.Thumbprint(crypto.SHA256)
			if err != nil {
				t.Fatalf("short thumbprint: %v", err)
			}
			wantCanonical := fmt.Sprintf(`{"alg":%q,"kty":"AKP","pub":%q}`, tc.name, pubB64)
			wantTP := sha256.Sum256([]byte(wantCanonical))
			if !bytes.Equal(shortTP, wantTP[:]) {
				t.Fatalf("short-alg thumbprint mismatch: preserved raw alg should be hashed")
			}
			remarshaled, err := json.Marshal(shortParsed)
			if err != nil {
				t.Fatalf("remarshal short JWK: %v", err)
			}
			var rawOut map[string]any
			_ = json.Unmarshal(remarshaled, &rawOut)
			if rawOut["alg"] != tc.name {
				t.Fatalf("remarshaled alg = %v, want %s", rawOut["alg"], tc.name)
			}
		})
	}
}

func TestAKPJWK_ValidationAndNegativeCases(t *testing.T) {
	priv, err := GenerateMLKEM1024Key()
	if err != nil {
		t.Fatalf("GenerateMLKEM1024Key: %v", err)
	}

	// Immutable fields cannot be overwritten via Set or removed via Remove
	for _, field := range []string{"kty", "pub", "priv"} {
		if setErr := priv.Set(field, "tampered"); setErr == nil {
			t.Fatalf("expected Set(%q) to fail", field)
		}
	}
	if setErr := priv.Set(jwk.AlgorithmKey, MLKEM768A256KW()); setErr == nil {
		t.Fatal("expected changing ML-KEM-1024 key to ML-KEM-768 to fail")
	}
	for _, field := range []string{"kty", "alg", "pub"} {
		if remErr := priv.Remove(field); remErr == nil {
			t.Fatalf("expected Remove(%q) to fail", field)
		}
	}

	// Unavailable hash must return an error, not panic
	if _, tpErr := priv.Thumbprint(crypto.Hash(0)); tpErr == nil {
		t.Fatal("expected unavailable hash to return error")
	}

	// Malformed AKP JWKs
	pub, _ := jwk.PublicKeyOf(priv)
	var pubBytes []byte
	_ = pub.Get("pub", &pubBytes)
	otherPriv, _ := GenerateMLKEM1024Key()
	var otherSeed []byte
	_ = otherPriv.Get("priv", &otherSeed)

	badJWKs := []struct {
		name string
		json string
	}{
		{"missing pub and priv", `{"kty":"AKP","alg":"ML-KEM-1024+A256KW"}`},
		{"empty priv", fmt.Sprintf(`{"kty":"AKP","alg":"ML-KEM-1024+A256KW","pub":%q,"priv":""}`, base64.RawURLEncoding.EncodeToString(pubBytes))},
		{"null priv", fmt.Sprintf(`{"kty":"AKP","alg":"ML-KEM-1024+A256KW","pub":%q,"priv":null}`, base64.RawURLEncoding.EncodeToString(pubBytes))},
		{"bad base64 pub", `{"kty":"AKP","alg":"ML-KEM-1024+A256KW","pub":"!!!not-base64!!!"}`},
		{"wrong length pub", `{"kty":"AKP","alg":"ML-KEM-1024+A256KW","pub":"AAAA"}`},
		{"oversized pub", fmt.Sprintf(`{"kty":"AKP","alg":"ML-KEM-1024+A256KW","pub":%q}`, strings.Repeat("A", 10000))},
		{"pub priv mismatch", fmt.Sprintf(`{"kty":"AKP","alg":"ML-KEM-1024+A256KW","pub":%q,"priv":%q}`,
			base64.RawURLEncoding.EncodeToString(pubBytes),
			base64.RawURLEncoding.EncodeToString(otherSeed))},
	}
	for _, tc := range badJWKs {
		t.Run(tc.name, func(t *testing.T) {
			if _, parseErr := jwk.ParseKey([]byte(tc.json)); parseErr == nil {
				t.Fatalf("expected parse failure for %s", tc.name)
			}
		})
	}

	// Nil recipient key must return ErrEncryptionFailed, not panic
	if _, optErr := recipientEncryptOption(nil); !errors.Is(optErr, ErrEncryptionFailed) {
		t.Fatalf("expected ErrEncryptionFailed for nil key, got %v", optErr)
	}

	// Public-only ML-KEM key cannot create a decrypter
	if _, _, decErr := NewMLKEMDecrypter(pub); decErr == nil {
		t.Fatal("expected NewMLKEMDecrypter to fail on public-only key")
	}

	// Unsupported alg in constructors
	if _, seedErr := NewMLKEMKeyFromSeed(jwa.ECDH_ES_A256KW(), make([]byte, 64)); !errors.Is(seedErr, ErrUnsupportedKeyType) {
		t.Fatalf("expected ErrUnsupportedKeyType, got %v", seedErr)
	}
	if _, pubErr := NewMLKEMPublicKey(jwa.ECDH_ES_A256KW(), pubBytes); !errors.Is(pubErr, ErrUnsupportedKeyType) {
		t.Fatalf("expected ErrUnsupportedKeyType, got %v", pubErr)
	}
	if _, kpErr := GenerateMLKEMKeyPair(jwa.ECDH_ES_A256KW()); !errors.Is(kpErr, ErrUnsupportedKeyType) {
		t.Fatalf("expected ErrUnsupportedKeyType, got %v", kpErr)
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
			verifyMLKEMGeneralJWEFormat(t, anonEnv, tc.wantAlg, tc.wantKemCtLen, false)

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

			// Tampered ek header must fail decryption
			tamperedEK := mutateFirstRecipientField(t, anonEnv, "ek", func(s string) string {
				b, _ := base64.RawURLEncoding.DecodeString(s)
				b[0] ^= 0xff
				return base64.RawURLEncoding.EncodeToString(b)
			})
			if _, tamperErr := bobClient.Unpack(ctx, tamperedEK); !errors.Is(tamperErr, ErrDecryptionFailed) {
				t.Fatalf("expected ErrDecryptionFailed for tampered ek, got %v", tamperErr)
			}

			// 2. Authcrypt (EdDSA inner JWS + ML-KEM outer JWE)
			authEnv, err := aliceClient.PackAuthcrypt(ctx, msg)
			if err != nil {
				t.Fatalf("PackAuthcrypt: %v", err)
			}
			verifyMLKEMGeneralJWEFormat(t, authEnv, tc.wantAlg, tc.wantKemCtLen, true)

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

func mutateFirstRecipientField(t *testing.T, jweBytes []byte, field string, fn func(string) string) []byte {
	t.Helper()
	var raw map[string]any
	if err := json.Unmarshal(jweBytes, &raw); err != nil {
		t.Fatalf("unmarshal JWE: %v", err)
	}
	recips := raw["recipients"].([]any)
	r0 := recips[0].(map[string]any)
	hdr := r0["header"].(map[string]any)
	hdr[field] = fn(hdr[field].(string))
	out, err := json.Marshal(raw)
	if err != nil {
		t.Fatalf("marshal mutated JWE: %v", err)
	}
	return out
}

// verifyMLKEMGeneralJWEFormat verifies strict RFC 7516 §7.2.1 General JWE JSON Serialization
// matching tap-clever: `recipients` array with disjoint `protected` and `recipients[0].header`.
func verifyMLKEMGeneralJWEFormat(t *testing.T, jweBytes []byte, wantAlg string, wantKemCtLen int, wantSkid bool) {
	t.Helper()

	var env struct {
		Protected    string          `json:"protected"`
		IV           string          `json:"iv"`
		Ciphertext   string          `json:"ciphertext"`
		Tag          string          `json:"tag"`
		Header       json.RawMessage `json:"header"`
		EncryptedKey string          `json:"encrypted_key"`
		Recipients   []struct {
			Header struct {
				Alg string `json:"alg"`
				Kid string `json:"kid"`
				EK  string `json:"ek"`
			} `json:"header"`
			EncryptedKey string `json:"encrypted_key"`
		} `json:"recipients"`
	}
	if err := json.Unmarshal(jweBytes, &env); err != nil {
		t.Fatalf("unmarshal JWE JSON: %v\nraw: %s", err, string(jweBytes))
	}
	if len(env.Header) > 0 || env.EncryptedKey != "" {
		t.Fatal("expected General JWE JSON without top-level flattened header/encrypted_key")
	}
	if len(env.Recipients) != 1 {
		t.Fatalf("expected 1 recipient in General JWE JSON, got %d", len(env.Recipients))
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

	r := env.Recipients[0]
	if r.Header.Alg != wantAlg {
		t.Fatalf("recipient.header.alg = %q, want %q", r.Header.Alg, wantAlg)
	}
	if r.Header.Kid == "" {
		t.Fatal("recipient.header.kid is empty")
	}
	kemCt, err := base64.RawURLEncoding.DecodeString(r.Header.EK)
	if err != nil {
		t.Fatalf("decode recipient.header.ek: %v", err)
	}
	if len(kemCt) != wantKemCtLen {
		t.Fatalf("KEM ciphertext len = %d, want %d", len(kemCt), wantKemCtLen)
	}
	wrapped, err := base64.RawURLEncoding.DecodeString(r.EncryptedKey)
	if err != nil {
		t.Fatalf("decode encrypted_key: %v", err)
	}
	if len(wrapped) != a256CBCHS512WrappedLen {
		t.Fatalf("wrapped CEK len = %d, want %d", len(wrapped), a256CBCHS512WrappedLen)
	}
}

func TestMLKEM_RejectsContentEncryptionDowngrade(t *testing.T) {
	priv, err := GenerateMLKEM1024Key()
	if err != nil {
		t.Fatalf("GenerateMLKEM1024Key: %v", err)
	}
	_ = priv.Set(jwk.KeyIDKey, "did:web:bob.example#mlkem1024")
	pub, _ := jwk.PublicKeyOf(priv)

	opt, err := recipientEncryptOption(pub)
	if err != nil {
		t.Fatalf("recipientEncryptOption: %v", err)
	}
	// Encrypt with A128GCM (downgraded from A256CBC-HS512)
	downgraded, err := jwe.Encrypt(
		[]byte(`{"id":"1","type":"test","body":{}}`),
		jwe.WithContentEncryption(jwa.A128GCM()),
		opt,
		jwe.WithLegacyHeaderMerging(false),
		jwe.WithJSON(),
	)
	if err != nil {
		t.Fatalf("encrypt downgraded: %v", err)
	}

	alg, dec, err := NewMLKEMDecrypter(priv)
	if err != nil {
		t.Fatalf("NewMLKEMDecrypter: %v", err)
	}
	if _, err := jwe.Decrypt(downgraded, jwe.WithKey(alg, dec)); err == nil {
		t.Fatal("expected ML-KEM decrypter to reject A128GCM content encryption downgrade")
	}
}

func TestAKPKey_ConcurrentAccess(t *testing.T) {
	ctx := context.Background()
	doc, kp, err := GenerateDIDWebMLKEM("concurrent.example", "", MLKEM1024A256KW())
	if err != nil {
		t.Fatalf("GenerateDIDWebMLKEM: %v", err)
	}

	resolver := NewInMemoryResolver()
	resolver.Store(doc)
	secrets := NewInMemorySecretsStore()
	secrets.Store(kp)
	client := NewClient(resolver, secrets)

	msg := &Message{
		ID:   "msg-race-1",
		Type: "https://example.com/race",
		To:   []string{doc.ID},
		Body: json.RawMessage(`{"ok":true}`),
	}
	env, err := client.PackAnoncrypt(ctx, msg)
	if err != nil {
		t.Fatalf("PackAnoncrypt: %v", err)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, decErr := client.Unpack(ctx, env); decErr != nil {
				t.Errorf("concurrent Unpack: %v", decErr)
			}
			if _, pubErr := jwk.PublicKeyOf(kp.EncryptionJWK); pubErr != nil {
				t.Errorf("concurrent PublicKeyOf: %v", pubErr)
			}
			if _, jsonErr := json.Marshal(kp.EncryptionJWK); jsonErr != nil {
				t.Errorf("concurrent MarshalJSON: %v", jsonErr)
			}
		}()
	}
	wg.Wait()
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
