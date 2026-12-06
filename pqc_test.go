package didcomm

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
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

func TestAKPJWK_CustomFieldsRoundtrip(t *testing.T) {
	key, err := GenerateMLKEM1024Key()
	if err != nil {
		t.Fatalf("GenerateMLKEM1024Key: %v", err)
	}

	if err = key.Set("enabled", true); err != nil {
		t.Fatalf("Set bool: %v", err)
	}
	if err = key.Set("priority", 7); err != nil {
		t.Fatalf("Set int: %v", err)
	}
	if err = key.Set("tags", []string{"pqc", "cnsa2"}); err != nil {
		t.Fatalf("Set []string: %v", err)
	}

	var enabled bool
	if err = key.Get("enabled", &enabled); err != nil || !enabled {
		t.Fatalf("Get bool = %v, err=%v", enabled, err)
	}
	var priority int
	if err = key.Get("priority", &priority); err != nil || priority != 7 {
		t.Fatalf("Get int = %v, err=%v", priority, err)
	}
	var tags []string
	if err = key.Get("tags", &tags); err != nil || len(tags) != 2 || tags[0] != "pqc" {
		t.Fatalf("Get []string = %v, err=%v", tags, err)
	}

	// Incompatible destination type must fail cleanly
	var wrongType string
	if err = key.Get("enabled", &wrongType); err == nil {
		t.Fatal("expected Get(bool) into *string to fail")
	}

	// JSON roundtrip preserves custom bool field
	raw, err := json.Marshal(key)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	parsed, err := jwk.ParseKey(raw)
	if err != nil {
		t.Fatalf("ParseKey: %v", err)
	}
	var parsedEnabled bool
	if err = parsed.Get("enabled", &parsedEnabled); err != nil || !parsedEnabled {
		t.Fatalf("parsed Get bool = %v, err=%v", parsedEnabled, err)
	}
}

func TestConcatKDFSHA256_IndependentVectors(t *testing.T) {
	// Independent NIST SP 800-56A / RFC 7518 §4.6.2 SHA-256 Concat KDF vectors
	// computed outside this package: SHA256(BE32(1) || Z || LP(algID) || LP(apu) || LP(apv) || BE32(256)).
	z := make([]byte, 32)
	for i := range z {
		z[i] = byte(i)
	}

	for _, tc := range []struct {
		name    string
		algID   string
		apu     string
		apv     string
		wantHex string
	}{
		{
			name:    "ML-KEM-1024+A256KW empty party info (tap-clever default)",
			algID:   "ML-KEM-1024+A256KW",
			wantHex: "28c257ee16fce720cba20709a2cac3bc621356cf7491dd1eecd2636da428116d",
		},
		{
			name:    "ML-KEM-768+A256KW with apu and apv",
			algID:   "ML-KEM-768+A256KW",
			apu:     "Alice",
			apv:     "Bob",
			wantHex: "a82e9c889ba5a458f1c7139e8b09d581cd57acfa3e8d1f512f67f048f892cc12",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := concatKDFSHA256(z, []byte(tc.algID), []byte(tc.apu), []byte(tc.apv))
			if hex.EncodeToString(got) != tc.wantHex {
				t.Fatalf("KDF mismatch:\ngot  %x\nwant %s", got, tc.wantHex)
			}
		})
	}
}

func TestMLKEM_IndependentTapCleverWireInterop(t *testing.T) {
	// Independent bidirectional wire-format interop test matching tap-clever/didcomm/jwe.clvr:
	// 1) Peer -> go-didcomm: encrypt using only stdlib crypto (no jwx/go-didcomm helpers)
	//    emitting tap-clever's exact General JWE JSON layout, then decrypt via Client.Unpack.
	// 2) go-didcomm -> Peer: encrypt via Client.PackAnoncrypt, then independently decrypt
	//    following tap-clever's jweDecryptJsonMlKem1024A256Kw steps using only stdlib crypto.
	ctx := context.Background()

	seed := make([]byte, mlkem.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	bobDK, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		t.Fatalf("NewDecapsulationKey1024: %v", err)
	}

	bobKey, err := NewMLKEMKeyFromSeed(MLKEM1024A256KW(), seed)
	if err != nil {
		t.Fatalf("NewMLKEMKeyFromSeed: %v", err)
	}
	bobKID := "did:web:bob.example#mlkem1024"
	if err = bobKey.Set(jwk.KeyIDKey, bobKID); err != nil {
		t.Fatalf("set kid: %v", err)
	}
	bobPub, err := jwk.PublicKeyOf(bobKey)
	if err != nil {
		t.Fatalf("PublicKeyOf: %v", err)
	}

	bobDoc := &DIDDocument{
		ID: "did:web:bob.example",
		KeyAgreement: []VerificationMethod{
			{ID: bobKID, Type: "JsonWebKey2020", Controller: "did:web:bob.example", PublicKey: bobPub},
		},
	}
	resolver := NewInMemoryResolver()
	resolver.Store(bobDoc)
	secrets := NewInMemorySecretsStore()
	secrets.StoreKey(bobKey)
	client := NewClient(resolver, secrets)

	// --- Direction 1: Independent peer (tap-clever layout) -> go-didcomm Client.Unpack ---
	peerPlaintext := []byte(`{"id":"peer-clever-1","type":"https://tap.rsvp/schema/1.0#Transfer","body":{"amount":"99.50"}}`)
	peerJWE := independentTapCleverEncryptMLKEM1024(t, bobDK.EncapsulationKey(), bobKID, peerPlaintext)

	unpacked, err := client.Unpack(ctx, peerJWE)
	if err != nil {
		t.Fatalf("Client.Unpack failed on independent tap-clever JWE: %v", err)
	}
	if !unpacked.Encrypted || unpacked.Signed || !unpacked.Anonymous {
		t.Fatalf("unexpected flags: %+v", unpacked)
	}
	if unpacked.Message.ID != "peer-clever-1" {
		t.Fatalf("message ID = %q, want peer-clever-1", unpacked.Message.ID)
	}

	// --- Direction 2: go-didcomm Client.PackAnoncrypt -> Independent peer decrypt ---
	msg := &Message{
		ID:   "go-to-clever-1",
		Type: "https://tap.rsvp/schema/1.0#Transfer",
		To:   []string{bobDoc.ID},
		Body: json.RawMessage(`{"amount":"123.45"}`),
	}
	goJWE, err := client.PackAnoncrypt(ctx, msg)
	if err != nil {
		t.Fatalf("Client.PackAnoncrypt: %v", err)
	}
	peerDecrypted := independentTapCleverDecryptMLKEM1024(t, bobDK, goJWE)
	var decoded Message
	if err = json.Unmarshal(peerDecrypted, &decoded); err != nil {
		t.Fatalf("unmarshal peer-decrypted payload: %v", err)
	}
	if decoded.ID != msg.ID {
		t.Fatalf("peer-decrypted ID = %q, want %q", decoded.ID, msg.ID)
	}
}

func independentTapCleverEncryptMLKEM1024(t *testing.T, ek *mlkem.EncapsulationKey1024, kid string, plaintext []byte) []byte {
	t.Helper()
	ss, kemCt := ek.Encapsulate()

	// Independent NIST SP 800-56A Concat KDF SHA-256
	algBytes := []byte("ML-KEM-1024+A256KW")
	kdfIn := make([]byte, 0, 4+32+4+len(algBytes)+4+4+4)
	kdfIn = binary.BigEndian.AppendUint32(kdfIn, 1)
	kdfIn = append(kdfIn, ss...)
	kdfIn = binary.BigEndian.AppendUint32(kdfIn, uint32(len(algBytes)))
	kdfIn = append(kdfIn, algBytes...)
	kdfIn = binary.BigEndian.AppendUint32(kdfIn, 0) // empty apu
	kdfIn = binary.BigEndian.AppendUint32(kdfIn, 0) // empty apv
	kdfIn = binary.BigEndian.AppendUint32(kdfIn, 256)
	kek := sha256.Sum256(kdfIn)

	// Deterministic 64-byte CEK (32-byte MAC key || 32-byte AES-256-CBC key) and 16-byte IV
	cek := make([]byte, 64)
	for i := range cek {
		cek[i] = byte(0x10 + i)
	}
	iv := make([]byte, 16)
	for i := range iv {
		iv[i] = byte(0xa0 + i)
	}

	wrapped, err := a256kwWrap(kek[:], cek)
	if err != nil {
		t.Fatalf("wrap CEK: %v", err)
	}

	// Protected header matching tap-clever/didcomm/jwe.clvr:306-313
	protB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"application/didcomm-encrypted+json","enc":"A256CBC-HS512"}`))

	// RFC 7518 §5.2.5 A256CBC-HS512
	padLen := aes.BlockSize - (len(plaintext) % aes.BlockSize)
	padded := append(append([]byte(nil), plaintext...), bytes.Repeat([]byte{byte(padLen)}, padLen)...)
	block, err := aes.NewCipher(cek[32:])
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, padded)

	mac := hmac.New(sha512.New, cek[:32])
	mac.Write([]byte(protB64))
	mac.Write(iv)
	mac.Write(ct)
	var al [8]byte
	binary.BigEndian.PutUint64(al[:], uint64(len(protB64))*8)
	mac.Write(al[:])
	tag := mac.Sum(nil)[:32]

	jweObj := map[string]any{
		"protected": protB64,
		"recipients": []map[string]any{
			{
				"header": map[string]string{
					"alg": "ML-KEM-1024+A256KW",
					"kid": kid,
					"ek":  base64.RawURLEncoding.EncodeToString(kemCt),
				},
				"encrypted_key": base64.RawURLEncoding.EncodeToString(wrapped),
			},
		},
		"iv":         base64.RawURLEncoding.EncodeToString(iv),
		"ciphertext": base64.RawURLEncoding.EncodeToString(ct),
		"tag":        base64.RawURLEncoding.EncodeToString(tag),
	}
	out, err := json.Marshal(jweObj)
	if err != nil {
		t.Fatalf("marshal peer JWE: %v", err)
	}
	return out
}

func independentTapCleverDecryptMLKEM1024(t *testing.T, dk *mlkem.DecapsulationKey1024, jweBytes []byte) []byte {
	t.Helper()
	var env struct {
		Protected  string `json:"protected"`
		IV         string `json:"iv"`
		Ciphertext string `json:"ciphertext"`
		Tag        string `json:"tag"`
		Recipients []struct {
			Header struct {
				Alg string `json:"alg"`
				EK  string `json:"ek"`
			} `json:"header"`
			EncryptedKey string `json:"encrypted_key"`
		} `json:"recipients"`
	}
	if err := json.Unmarshal(jweBytes, &env); err != nil {
		t.Fatalf("unmarshal JWE: %v", err)
	}
	if len(env.Recipients) == 0 {
		t.Fatal("tap-clever requires recipients[0]")
	}
	r0 := env.Recipients[0]
	if r0.Header.Alg != "ML-KEM-1024+A256KW" {
		t.Fatalf("alg = %q", r0.Header.Alg)
	}
	kemCt, err := base64.RawURLEncoding.DecodeString(r0.Header.EK)
	if err != nil {
		t.Fatalf("decode ek: %v", err)
	}
	ss, err := dk.Decapsulate(kemCt)
	if err != nil {
		t.Fatalf("Decapsulate: %v", err)
	}

	algBytes := []byte("ML-KEM-1024+A256KW")
	kdfIn := make([]byte, 0, 4+32+4+len(algBytes)+12)
	kdfIn = binary.BigEndian.AppendUint32(kdfIn, 1)
	kdfIn = append(kdfIn, ss...)
	kdfIn = binary.BigEndian.AppendUint32(kdfIn, uint32(len(algBytes)))
	kdfIn = append(kdfIn, algBytes...)
	kdfIn = binary.BigEndian.AppendUint32(kdfIn, 0)
	kdfIn = binary.BigEndian.AppendUint32(kdfIn, 0)
	kdfIn = binary.BigEndian.AppendUint32(kdfIn, 256)
	kek := sha256.Sum256(kdfIn)

	wrapped, err := base64.RawURLEncoding.DecodeString(r0.EncryptedKey)
	if err != nil {
		t.Fatalf("decode encrypted_key: %v", err)
	}
	cek, err := a256kwUnwrap(kek[:], wrapped)
	if err != nil {
		t.Fatalf("unwrap CEK: %v", err)
	}

	iv, _ := base64.RawURLEncoding.DecodeString(env.IV)
	ct, _ := base64.RawURLEncoding.DecodeString(env.Ciphertext)
	tag, _ := base64.RawURLEncoding.DecodeString(env.Tag)

	mac := hmac.New(sha512.New, cek[:32])
	mac.Write([]byte(env.Protected))
	mac.Write(iv)
	mac.Write(ct)
	var al [8]byte
	binary.BigEndian.PutUint64(al[:], uint64(len(env.Protected))*8)
	mac.Write(al[:])
	if !hmac.Equal(mac.Sum(nil)[:32], tag) {
		t.Fatal("A256CBC-HS512 MAC mismatch")
	}

	block, _ := aes.NewCipher(cek[32:])
	pt := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(pt, ct)
	padLen := int(pt[len(pt)-1])
	return pt[:len(pt)-padLen]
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
