package didcomm

import (
	"crypto"
	"crypto/aes"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/lestrrat-go/jwx/v3/cert"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwe"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

const (
	akpKeyTypeName         = "AKP"
	akpPubField            = "pub"
	akpPrivField           = "priv"
	mlkem768AlgName        = "ML-KEM-768+A256KW"
	mlkem1024AlgName       = "ML-KEM-1024+A256KW"
	mlkem768ShortAlgName   = "ML-KEM-768"
	mlkem1024ShortAlgName  = "ML-KEM-1024"
	jweHeaderEncapKeyField = "ek"
)

var (
	keyTypeAKP         = jwa.NewKeyType(akpKeyTypeName)
	algMLKEM768A256KW  = jwa.NewKeyEncryptionAlgorithm(mlkem768AlgName)
	algMLKEM1024A256KW = jwa.NewKeyEncryptionAlgorithm(mlkem1024AlgName)
)

func init() {
	jwa.RegisterKeyType(keyTypeAKP)
	jwa.RegisterKeyEncryptionAlgorithm(algMLKEM768A256KW)
	jwa.RegisterKeyEncryptionAlgorithm(algMLKEM1024A256KW)
	jwk.RegisterKeyParser(jwk.KeyParseFunc(parseAKPKey))
}

// KeyTypeAKP returns the IETF JOSE Algorithm Key Pair (AKP) key type (RFC 9964 / draft-ietf-jose-pqc-kem).
func KeyTypeAKP() jwa.KeyType {
	return keyTypeAKP
}

// MLKEM768A256KW returns the JWE key encryption algorithm for FIPS 203 ML-KEM-768 with AES-256 Key Wrap.
func MLKEM768A256KW() jwa.KeyEncryptionAlgorithm {
	return algMLKEM768A256KW
}

// MLKEM1024A256KW returns the JWE key encryption algorithm for FIPS 203 ML-KEM-1024 with AES-256 Key Wrap (NSA CNSA 2.0).
func MLKEM1024A256KW() jwa.KeyEncryptionAlgorithm {
	return algMLKEM1024A256KW
}

// normalizeMLKEMAlg maps short or full ML-KEM algorithm names to the registered JWE KeyEncryptionAlgorithm.
func normalizeMLKEMAlg(name string) (jwa.KeyEncryptionAlgorithm, bool) {
	switch name {
	case mlkem1024AlgName, mlkem1024ShortAlgName:
		return algMLKEM1024A256KW, true
	case mlkem768AlgName, mlkem768ShortAlgName:
		return algMLKEM768A256KW, true
	default:
		return jwa.EmptyKeyEncryptionAlgorithm(), false
	}
}

// GenerateMLKEM1024Key generates a new FIPS 203 ML-KEM-1024 (NSA CNSA 2.0) private key as an AKP JWK.
func GenerateMLKEM1024Key() (jwk.Key, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, fmt.Errorf("generate ML-KEM-1024 key: %w", err)
	}
	return &akpKey{
		alg:  algMLKEM1024A256KW,
		pub:  dk.EncapsulationKey().Bytes(),
		priv: dk.Bytes(),
	}, nil
}

// GenerateMLKEM768Key generates a new FIPS 203 ML-KEM-768 private key as an AKP JWK.
func GenerateMLKEM768Key() (jwk.Key, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, fmt.Errorf("generate ML-KEM-768 key: %w", err)
	}
	return &akpKey{
		alg:  algMLKEM768A256KW,
		pub:  dk.EncapsulationKey().Bytes(),
		priv: dk.Bytes(),
	}, nil
}

// NewMLKEMKeyFromSeed constructs an ML-KEM private AKP JWK from a 64-byte FIPS 203 seed (d || z).
func NewMLKEMKeyFromSeed(alg jwa.KeyEncryptionAlgorithm, seed []byte) (jwk.Key, error) {
	normAlg, ok := normalizeMLKEMAlg(alg.String())
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedKeyType, alg.String())
	}
	pub, priv, err := mlkemKeysFromSeed(normAlg, seed)
	if err != nil {
		return nil, err
	}
	return &akpKey{
		alg:  normAlg,
		pub:  pub,
		priv: priv,
	}, nil
}

// NewMLKEMPublicKey constructs an ML-KEM public AKP JWK from raw encapsulation key bytes.
func NewMLKEMPublicKey(alg jwa.KeyEncryptionAlgorithm, pub []byte) (jwk.Key, error) {
	normAlg, ok := normalizeMLKEMAlg(alg.String())
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedKeyType, alg.String())
	}
	if err := validateMLKEMPublicKey(normAlg, pub); err != nil {
		return nil, err
	}
	return &akpKey{
		alg: normAlg,
		pub: slices.Clone(pub),
	}, nil
}

func mlkemKeysFromSeed(alg jwa.KeyEncryptionAlgorithm, seed []byte) (pub, priv []byte, err error) {
	switch alg.String() {
	case mlkem1024AlgName:
		dk, decErr := mlkem.NewDecapsulationKey1024(seed)
		if decErr != nil {
			return nil, nil, fmt.Errorf("invalid ML-KEM-1024 seed: %w", decErr)
		}
		return dk.EncapsulationKey().Bytes(), dk.Bytes(), nil
	case mlkem768AlgName:
		dk, decErr := mlkem.NewDecapsulationKey768(seed)
		if decErr != nil {
			return nil, nil, fmt.Errorf("invalid ML-KEM-768 seed: %w", decErr)
		}
		return dk.EncapsulationKey().Bytes(), dk.Bytes(), nil
	default:
		return nil, nil, fmt.Errorf("%w: %s", ErrUnsupportedKeyType, alg.String())
	}
}

func validateMLKEMPublicKey(alg jwa.KeyEncryptionAlgorithm, pub []byte) error {
	switch alg.String() {
	case mlkem1024AlgName:
		if _, err := mlkem.NewEncapsulationKey1024(pub); err != nil {
			return fmt.Errorf("invalid ML-KEM-1024 public key: %w", err)
		}
		return nil
	case mlkem768AlgName:
		if _, err := mlkem.NewEncapsulationKey768(pub); err != nil {
			return fmt.Errorf("invalid ML-KEM-768 public key: %w", err)
		}
		return nil
	default:
		return fmt.Errorf("%w: %s", ErrUnsupportedKeyType, alg.String())
	}
}

// akpKey implements jwk.Key for IETF JOSE Algorithm Key Pair (kty: "AKP") ML-KEM keys.
type akpKey struct {
	alg   jwa.KeyEncryptionAlgorithm
	kid   string
	use   string
	pub   []byte
	priv  []byte
	extra map[string]any
}

var (
	_ jwk.Key        = (*akpKey)(nil)
	_ json.Marshaler = (*akpKey)(nil)
)

func parseAKPKey(probe *jwk.KeyProbe, _ jwk.KeyUnmarshaler, payload []byte) (jwk.Key, error) {
	var kty string
	if err := probe.Get("Kty", &kty); err != nil || kty != akpKeyTypeName {
		return nil, jwk.ContinueError()
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(payload, &raw); err != nil {
		return nil, fmt.Errorf("unmarshal AKP JWK: %w", err)
	}

	var algStr string
	if v, ok := raw["alg"]; ok {
		if err := json.Unmarshal(v, &algStr); err != nil {
			return nil, fmt.Errorf("parse AKP alg: %w", err)
		}
	}
	normAlg, ok := normalizeMLKEMAlg(algStr)
	if !ok {
		return nil, fmt.Errorf("%w: unsupported AKP alg %q", ErrUnsupportedKeyType, algStr)
	}

	pub, err := decodeOptionalB64Field(raw, akpPubField)
	if err != nil {
		return nil, err
	}
	priv, err := decodeOptionalB64Field(raw, akpPrivField)
	if err != nil {
		return nil, err
	}

	k, err := buildAKPKeyFromBytes(normAlg, pub, priv)
	if err != nil {
		return nil, err
	}

	if err := populateAKPMetadata(k, raw); err != nil {
		return nil, err
	}
	return k, nil
}

func decodeOptionalB64Field(raw map[string]json.RawMessage, name string) ([]byte, error) {
	v, ok := raw[name]
	if !ok {
		return nil, nil
	}
	var s string
	if err := json.Unmarshal(v, &s); err != nil {
		return nil, fmt.Errorf("parse AKP %s: %w", name, err)
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("decode AKP %s base64url: %w", name, err)
	}
	return b, nil
}

func buildAKPKeyFromBytes(alg jwa.KeyEncryptionAlgorithm, pub, priv []byte) (*akpKey, error) {
	if len(priv) > 0 {
		derivedPub, validPriv, err := mlkemKeysFromSeed(alg, priv)
		if err != nil {
			return nil, err
		}
		if len(pub) > 0 && subtle.ConstantTimeCompare(pub, derivedPub) != 1 {
			return nil, errors.New("AKP pub does not match priv seed")
		}
		return &akpKey{alg: alg, pub: derivedPub, priv: validPriv}, nil
	}
	if len(pub) == 0 {
		return nil, errors.New("AKP JWK missing pub field")
	}
	if err := validateMLKEMPublicKey(alg, pub); err != nil {
		return nil, err
	}
	return &akpKey{alg: alg, pub: pub}, nil
}

func populateAKPMetadata(k *akpKey, raw map[string]json.RawMessage) error {
	for name, val := range raw {
		switch name {
		case "kty", "alg", akpPubField, akpPrivField:
			continue
		case "kid":
			if err := json.Unmarshal(val, &k.kid); err != nil {
				return fmt.Errorf("parse AKP kid: %w", err)
			}
		case "use":
			if err := json.Unmarshal(val, &k.use); err != nil {
				return fmt.Errorf("parse AKP use: %w", err)
			}
		default:
			var anyVal any
			if err := json.Unmarshal(val, &anyVal); err != nil {
				return fmt.Errorf("parse AKP field %s: %w", name, err)
			}
			if k.extra == nil {
				k.extra = make(map[string]any)
			}
			k.extra[name] = anyVal
		}
	}
	return nil
}

func (k *akpKey) MarshalJSON() ([]byte, error) {
	out := make(map[string]any, 6+len(k.extra))
	maps.Copy(out, k.extra)
	out["kty"] = akpKeyTypeName
	out["alg"] = k.alg.String()
	out[akpPubField] = base64.RawURLEncoding.EncodeToString(k.pub)
	if len(k.priv) > 0 {
		out[akpPrivField] = base64.RawURLEncoding.EncodeToString(k.priv)
	}
	if k.kid != "" {
		out["kid"] = k.kid
	}
	if k.use != "" {
		out["use"] = k.use
	}
	return json.Marshal(out)
}

func (k *akpKey) KeyType() jwa.KeyType { return keyTypeAKP }

func (k *akpKey) Algorithm() (jwa.KeyAlgorithm, bool) {
	if k.alg.String() == "" {
		return nil, false
	}
	return k.alg, true
}

func (k *akpKey) KeyID() (string, bool) {
	return k.kid, k.kid != ""
}

func (k *akpKey) KeyUsage() (string, bool) {
	return k.use, k.use != ""
}

func (k *akpKey) KeyOps() (jwk.KeyOperationList, bool)   { return nil, false }
func (k *akpKey) X509URL() (string, bool)                { return "", false }
func (k *akpKey) X509CertChain() (*cert.Chain, bool)     { return nil, false }
func (k *akpKey) X509CertThumbprint() (string, bool)     { return "", false }
func (k *akpKey) X509CertThumbprintS256() (string, bool) { return "", false }

func (k *akpKey) Has(name string) bool {
	switch name {
	case jwk.KeyTypeKey:
		return true
	case jwk.AlgorithmKey:
		return k.alg.String() != ""
	case jwk.KeyIDKey:
		return k.kid != ""
	case jwk.KeyUsageKey:
		return k.use != ""
	case akpPubField:
		return len(k.pub) > 0
	case akpPrivField:
		return len(k.priv) > 0
	default:
		_, ok := k.extra[name]
		return ok
	}
}

func (k *akpKey) Get(name string, dst any) error {
	switch name {
	case jwk.KeyTypeKey:
		return assignValue(dst, keyTypeAKP)
	case jwk.AlgorithmKey:
		return assignValue(dst, k.alg)
	case jwk.KeyIDKey:
		if k.kid == "" {
			return fmt.Errorf("field %s not found", name)
		}
		return assignValue(dst, k.kid)
	case jwk.KeyUsageKey:
		if k.use == "" {
			return fmt.Errorf("field %s not found", name)
		}
		return assignValue(dst, k.use)
	case akpPubField:
		return assignValue(dst, slices.Clone(k.pub))
	case akpPrivField:
		if len(k.priv) == 0 {
			return fmt.Errorf("field %s not found", name)
		}
		return assignValue(dst, slices.Clone(k.priv))
	default:
		v, ok := k.extra[name]
		if !ok {
			return fmt.Errorf("field %s not found", name)
		}
		return assignValue(dst, v)
	}
}

func assignValue(dst, src any) error {
	switch d := dst.(type) {
	case *string:
		if s, ok := src.(string); ok {
			*d = s
			return nil
		}
	case *[]byte:
		if b, ok := src.([]byte); ok {
			*d = b
			return nil
		}
	case *jwa.KeyType:
		if kt, ok := src.(jwa.KeyType); ok {
			*d = kt
			return nil
		}
	case *jwa.KeyAlgorithm:
		if ka, ok := src.(jwa.KeyAlgorithm); ok {
			*d = ka
			return nil
		}
	case *jwa.KeyEncryptionAlgorithm:
		if kea, ok := src.(jwa.KeyEncryptionAlgorithm); ok {
			*d = kea
			return nil
		}
	case *any:
		*d = src
		return nil
	}
	return fmt.Errorf("cannot assign %T to %T", src, dst)
}

func (k *akpKey) Set(name string, value any) error {
	switch name {
	case jwk.KeyTypeKey:
		return nil
	case jwk.KeyIDKey:
		s, ok := value.(string)
		if !ok {
			return fmt.Errorf("kid must be string, got %T", value)
		}
		k.kid = s
		return nil
	case jwk.KeyUsageKey:
		s, ok := value.(string)
		if !ok {
			return fmt.Errorf("use must be string, got %T", value)
		}
		k.use = s
		return nil
	case jwk.AlgorithmKey:
		return k.setAlg(value)
	default:
		if k.extra == nil {
			k.extra = make(map[string]any)
		}
		k.extra[name] = value
		return nil
	}
}

func (k *akpKey) setAlg(value any) error {
	var algStr string
	switch v := value.(type) {
	case string:
		algStr = v
	case fmt.Stringer:
		algStr = v.String()
	default:
		return fmt.Errorf("alg must be string or algorithm, got %T", value)
	}
	norm, ok := normalizeMLKEMAlg(algStr)
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnsupportedKeyType, algStr)
	}
	k.alg = norm
	return nil
}

func (k *akpKey) Remove(name string) error {
	switch name {
	case jwk.KeyTypeKey:
		return errors.New("cannot remove kty")
	case jwk.KeyIDKey:
		k.kid = ""
	case jwk.KeyUsageKey:
		k.use = ""
	case akpPrivField:
		k.priv = nil
	default:
		delete(k.extra, name)
	}
	return nil
}

func (k *akpKey) Validate() error {
	if err := validateMLKEMPublicKey(k.alg, k.pub); err != nil {
		return err
	}
	if len(k.priv) > 0 {
		if _, _, err := mlkemKeysFromSeed(k.alg, k.priv); err != nil {
			return err
		}
	}
	return nil
}

func (k *akpKey) Thumbprint(hash crypto.Hash) ([]byte, error) {
	// RFC 9964 §5: canonical AKP JWK thumbprint uses lexicographically ordered {"alg","kty","pub"}.
	canonical := fmt.Sprintf(`{"alg":%q,"kty":"AKP","pub":%q}`,
		k.alg.String(),
		base64.RawURLEncoding.EncodeToString(k.pub),
	)
	h := hash.New()
	_, _ = h.Write([]byte(canonical))
	return h.Sum(nil), nil
}

func (k *akpKey) Keys() []string {
	keys := []string{jwk.KeyTypeKey, jwk.AlgorithmKey, akpPubField}
	if len(k.priv) > 0 {
		keys = append(keys, akpPrivField)
	}
	if k.kid != "" {
		keys = append(keys, jwk.KeyIDKey)
	}
	if k.use != "" {
		keys = append(keys, jwk.KeyUsageKey)
	}
	for extraKey := range k.extra {
		keys = append(keys, extraKey)
	}
	return keys
}

func (k *akpKey) Clone() (jwk.Key, error) {
	cp := &akpKey{
		alg:  k.alg,
		kid:  k.kid,
		use:  k.use,
		pub:  slices.Clone(k.pub),
		priv: slices.Clone(k.priv),
	}
	if k.extra != nil {
		cp.extra = maps.Clone(k.extra)
	}
	return cp, nil
}

func (k *akpKey) PublicKey() (jwk.Key, error) {
	cp := &akpKey{
		alg: k.alg,
		kid: k.kid,
		use: k.use,
		pub: slices.Clone(k.pub),
	}
	if k.extra != nil {
		cp.extra = maps.Clone(k.extra)
	}
	return cp, nil
}

func asMLKEMKey(key jwk.Key) (*akpKey, bool) {
	akp, ok := key.(*akpKey)
	return akp, ok
}

// ---- NIST SP 800-56A / RFC 7518 §4.6.2 Concat KDF (SHA-256, 256-bit output) ----

func concatKDFSHA256(z, algID, apu, apv []byte) []byte {
	h := sha256.New()
	var be4 [4]byte

	// Round counter = 1
	binary.BigEndian.PutUint32(be4[:], 1)
	h.Write(be4[:])
	h.Write(z)

	writeLenPrefixed(h, algID)
	writeLenPrefixed(h, apu)
	writeLenPrefixed(h, apv)

	// SuppPubInfo = keydatalen in bits (256)
	binary.BigEndian.PutUint32(be4[:], 256)
	h.Write(be4[:])

	return h.Sum(nil)
}

func writeLenPrefixed(h interface{ Write([]byte) (int, error) }, b []byte) {
	var be4 [4]byte
	//nolint:gosec // KDF inputs (algorithm ID, apu, apv) are bounded JOSE header values well below uint32 max.
	binary.BigEndian.PutUint32(be4[:], uint32(len(b)))
	_, _ = h.Write(be4[:])
	_, _ = h.Write(b)
}

// ---- RFC 3394 AES-256 Key Wrap (A256KW) ----

var rfc3394DefaultIV = [8]byte{0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6}

func a256kwWrap(kek, plaintext []byte) ([]byte, error) {
	if len(kek) != 32 {
		return nil, fmt.Errorf("A256KW requires 32-byte KEK, got %d", len(kek))
	}
	if len(plaintext) < 16 || len(plaintext)%8 != 0 {
		return nil, fmt.Errorf("A256KW plaintext must be a multiple of 8 bytes (>= 16), got %d", len(plaintext))
	}

	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, fmt.Errorf("create AES-256 cipher: %w", err)
	}

	n := len(plaintext) / 8
	r := make([][8]byte, n)
	for i := range n {
		copy(r[i][:], plaintext[i*8:(i+1)*8])
	}

	a := rfc3394DefaultIV
	var buf [16]byte
	for j := range 6 {
		for i := range n {
			copy(buf[:8], a[:])
			copy(buf[8:], r[i][:])
			block.Encrypt(buf[:], buf[:])
			t := uint64(j*n + i + 1)
			aVal := binary.BigEndian.Uint64(buf[:8]) ^ t
			binary.BigEndian.PutUint64(a[:], aVal)
			copy(r[i][:], buf[8:])
		}
	}

	out := make([]byte, (n+1)*8)
	copy(out[:8], a[:])
	for i := range n {
		copy(out[(i+1)*8:(i+2)*8], r[i][:])
	}
	return out, nil
}

func a256kwUnwrap(kek, ciphertext []byte) ([]byte, error) {
	if len(kek) != 32 {
		return nil, fmt.Errorf("A256KW requires 32-byte KEK, got %d", len(kek))
	}
	if len(ciphertext) < 24 || len(ciphertext)%8 != 0 {
		return nil, fmt.Errorf("A256KW ciphertext must be a multiple of 8 bytes (>= 24), got %d", len(ciphertext))
	}

	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, fmt.Errorf("create AES-256 cipher: %w", err)
	}

	n := (len(ciphertext) / 8) - 1
	var a [8]byte
	copy(a[:], ciphertext[:8])
	r := make([][8]byte, n)
	for i := range n {
		copy(r[i][:], ciphertext[(i+1)*8:(i+2)*8])
	}

	var buf [16]byte
	for j := 5; j >= 0; j-- {
		for i := n - 1; i >= 0; i-- {
			//nolint:gosec // n is small and j >= 0, i >= 0, so j*n+i+1 is always positive.
			t := uint64(j*n + i + 1)
			aVal := binary.BigEndian.Uint64(a[:]) ^ t
			binary.BigEndian.PutUint64(buf[:8], aVal)
			copy(buf[8:], r[i][:])
			block.Decrypt(buf[:], buf[:])
			copy(a[:], buf[:8])
			copy(r[i][:], buf[8:])
		}
	}

	if subtle.ConstantTimeCompare(a[:], rfc3394DefaultIV[:]) != 1 {
		return nil, errors.New("A256KW integrity check failed")
	}

	out := make([]byte, n*8)
	for i := range n {
		copy(out[i*8:(i+1)*8], r[i][:])
	}
	return out, nil
}

// ---- JWE KeyEncrypter / KeyDecrypter for ML-KEM-1024+A256KW and ML-KEM-768+A256KW ----

type mlkemKeyEncrypter struct {
	alg       jwa.KeyEncryptionAlgorithm
	sharedKey []byte
}

func (e *mlkemKeyEncrypter) Algorithm() jwa.KeyEncryptionAlgorithm {
	return e.alg
}

func (e *mlkemKeyEncrypter) EncryptKey(cek []byte) ([]byte, error) {
	kek := concatKDFSHA256(e.sharedKey, []byte(e.alg.String()), nil, nil)
	return a256kwWrap(kek, cek)
}

type mlkemKeyDecrypter struct {
	alg jwa.KeyEncryptionAlgorithm
	dk  *akpKey
}

func (d *mlkemKeyDecrypter) DecryptKey(
	alg jwa.KeyEncryptionAlgorithm,
	encryptedKey []byte,
	recipient jwe.Recipient,
	message *jwe.Message,
) ([]byte, error) {
	if alg.String() != d.alg.String() {
		return nil, fmt.Errorf("algorithm mismatch: expected %s, got %s", d.alg.String(), alg.String())
	}

	ekB64, ok := extractEncapsulatedKeyHeader(recipient, message)
	if !ok {
		return nil, errors.New("missing JWE ek header for ML-KEM recipient")
	}
	kemCt, err := base64.RawURLEncoding.DecodeString(ekB64)
	if err != nil {
		return nil, fmt.Errorf("decode JWE ek header: %w", err)
	}

	sharedKey, err := d.decapsulate(kemCt)
	if err != nil {
		return nil, err
	}

	kek := concatKDFSHA256(sharedKey, []byte(d.alg.String()), nil, nil)
	return a256kwUnwrap(kek, encryptedKey)
}

func (d *mlkemKeyDecrypter) decapsulate(kemCt []byte) ([]byte, error) {
	switch d.alg.String() {
	case mlkem1024AlgName:
		dk, err := mlkem.NewDecapsulationKey1024(d.dk.priv)
		if err != nil {
			return nil, fmt.Errorf("load ML-KEM-1024 decapsulation key: %w", err)
		}
		return dk.Decapsulate(kemCt)
	case mlkem768AlgName:
		dk, err := mlkem.NewDecapsulationKey768(d.dk.priv)
		if err != nil {
			return nil, fmt.Errorf("load ML-KEM-768 decapsulation key: %w", err)
		}
		return dk.Decapsulate(kemCt)
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedKeyType, d.alg.String())
	}
}

func extractEncapsulatedKeyHeader(recipient jwe.Recipient, message *jwe.Message) (string, bool) {
	var ek string
	if recipient != nil && recipient.Headers() != nil {
		if err := recipient.Headers().Get(jweHeaderEncapKeyField, &ek); err == nil && ek != "" {
			return ek, true
		}
	}
	if message != nil && message.ProtectedHeaders() != nil {
		if err := message.ProtectedHeaders().Get(jweHeaderEncapKeyField, &ek); err == nil && ek != "" {
			return ek, true
		}
	}
	return "", false
}

func encapsulateMLKEM(akp *akpKey) (sharedKey, kemCt []byte, err error) {
	switch akp.alg.String() {
	case mlkem1024AlgName:
		ek, parseErr := mlkem.NewEncapsulationKey1024(akp.pub)
		if parseErr != nil {
			return nil, nil, fmt.Errorf("invalid ML-KEM-1024 encapsulation key: %w", parseErr)
		}
		ss, ct := ek.Encapsulate()
		return ss, ct, nil
	case mlkem768AlgName:
		ek, parseErr := mlkem.NewEncapsulationKey768(akp.pub)
		if parseErr != nil {
			return nil, nil, fmt.Errorf("invalid ML-KEM-768 encapsulation key: %w", parseErr)
		}
		ss, ct := ek.Encapsulate()
		return ss, ct, nil
	default:
		return nil, nil, fmt.Errorf("%w: %s", ErrUnsupportedKeyType, akp.alg.String())
	}
}

func newMLKEMKeyDecrypter(akp *akpKey) (jwa.KeyEncryptionAlgorithm, *mlkemKeyDecrypter, error) {
	if len(akp.priv) == 0 {
		return jwa.EmptyKeyEncryptionAlgorithm(), nil, errors.New("ML-KEM key does not contain private key material")
	}
	return akp.alg, &mlkemKeyDecrypter{alg: akp.alg, dk: akp}, nil
}

// recipientEncryptOption builds the jwe.EncryptOption for a single recipient key,
// supporting both classic X25519 (ECDH-ES+A256KW) and post-quantum ML-KEM (ML-KEM-768+A256KW, ML-KEM-1024+A256KW).
func recipientEncryptOption(rk jwk.Key) (jwe.EncryptOption, error) {
	per := jwe.NewHeaders()
	if kid, ok := rk.KeyID(); ok && kid != "" {
		if err := mustSet(per, jwe.KeyIDKey, kid); err != nil {
			return nil, err
		}
	}

	if akp, ok := asMLKEMKey(rk); ok {
		sharedKey, kemCt, err := encapsulateMLKEM(akp)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrEncryptionFailed, err)
		}
		if err := mustSet(per, jweHeaderEncapKeyField, base64.RawURLEncoding.EncodeToString(kemCt)); err != nil {
			return nil, err
		}
		encrypter := &mlkemKeyEncrypter{
			alg:       akp.alg,
			sharedKey: sharedKey,
		}
		return jwe.WithKey(akp.alg, encrypter, jwe.WithPerRecipientHeaders(per)), nil
	}

	return jwe.WithKey(jwa.ECDH_ES_A256KW(), rk, jwe.WithPerRecipientHeaders(per)), nil
}
