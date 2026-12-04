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
	"sync"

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
	a256CBCHS512WrappedLen = 72 // 64-byte CEK + 8-byte RFC 3394 IV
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

func mlkemPubSize(alg jwa.KeyEncryptionAlgorithm) int {
	if alg.String() == mlkem1024AlgName {
		return mlkem.EncapsulationKeySize1024
	}
	return mlkem.EncapsulationKeySize768
}

func mlkemCiphertextSize(alg jwa.KeyEncryptionAlgorithm) int {
	if alg.String() == mlkem1024AlgName {
		return mlkem.CiphertextSize1024
	}
	return mlkem.CiphertextSize768
}

// GenerateMLKEM1024Key generates a new FIPS 203 ML-KEM-1024 (NSA CNSA 2.0) private key as an AKP JWK.
func GenerateMLKEM1024Key() (jwk.Key, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, fmt.Errorf("generate ML-KEM-1024 key: %w", err)
	}
	return &akpKey{
		alg:    algMLKEM1024A256KW,
		rawAlg: mlkem1024AlgName,
		pub:    dk.EncapsulationKey().Bytes(),
		priv:   dk.Bytes(),
	}, nil
}

// GenerateMLKEM768Key generates a new FIPS 203 ML-KEM-768 private key as an AKP JWK.
func GenerateMLKEM768Key() (jwk.Key, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, fmt.Errorf("generate ML-KEM-768 key: %w", err)
	}
	return &akpKey{
		alg:    algMLKEM768A256KW,
		rawAlg: mlkem768AlgName,
		pub:    dk.EncapsulationKey().Bytes(),
		priv:   dk.Bytes(),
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
		alg:    normAlg,
		rawAlg: normAlg.String(),
		pub:    pub,
		priv:   priv,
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
		alg:    normAlg,
		rawAlg: normAlg.String(),
		pub:    slices.Clone(pub),
	}, nil
}

// NewMLKEMDecrypter creates a jwe.KeyDecrypter for an ML-KEM private AKP JWK.
// Custom CryptoOperations implementations can use this with jwe.Decrypt(encrypted, jwe.WithKey(alg, dec)).
func NewMLKEMDecrypter(key jwk.Key) (jwa.KeyEncryptionAlgorithm, jwe.KeyDecrypter, error) {
	akp, ok := asMLKEMKey(key)
	if !ok {
		return jwa.EmptyKeyEncryptionAlgorithm(), nil, fmt.Errorf("%w: expected ML-KEM AKP key", ErrUnsupportedKeyType)
	}
	return newMLKEMKeyDecrypter(akp)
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
// All exported methods are safe for concurrent use.
type akpKey struct {
	mu     sync.RWMutex
	alg    jwa.KeyEncryptionAlgorithm // normalized JWE wrapping algorithm (ML-KEM-*+A256KW)
	rawAlg string                     // original JWK alg string preserved for MarshalJSON & Thumbprint
	kid    string
	use    string
	keyOps jwk.KeyOperationList
	pub    []byte
	priv   []byte
	extra  map[string]any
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
		// Delegate non-ML-KEM AKP algorithms (e.g., ML-DSA) to other registered parsers.
		return nil, jwk.ContinueError()
	}

	pub, pubPresent, err := decodeBoundedB64Field(raw, akpPubField, mlkemPubSize(normAlg))
	if err != nil {
		return nil, err
	}
	priv, privPresent, err := decodeBoundedB64Field(raw, akpPrivField, mlkem.SeedSize)
	if err != nil {
		return nil, err
	}
	if !pubPresent && !privPresent {
		return nil, errors.New("AKP JWK missing pub field")
	}

	k, err := buildAKPKeyFromBytes(normAlg, algStr, pub, priv)
	if err != nil {
		return nil, err
	}

	if err := populateAKPMetadata(k, raw); err != nil {
		return nil, err
	}
	return k, nil
}

func decodeBoundedB64Field(raw map[string]json.RawMessage, name string, exactBytes int) (decoded []byte, present bool, err error) {
	v, ok := raw[name]
	if !ok {
		return nil, false, nil
	}
	var s string
	if unmarshalErr := json.Unmarshal(v, &s); unmarshalErr != nil {
		return nil, true, fmt.Errorf("parse AKP %s: %w", name, unmarshalErr)
	}
	if s == "" {
		return nil, true, fmt.Errorf("AKP %s field must not be empty", name)
	}
	if base64.RawURLEncoding.DecodedLen(len(s)) > exactBytes+2 {
		return nil, true, fmt.Errorf("AKP %s exceeds expected size %d", name, exactBytes)
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, true, fmt.Errorf("decode AKP %s base64url: %w", name, err)
	}
	if len(b) != exactBytes {
		return nil, true, fmt.Errorf("AKP %s length %d != expected %d", name, len(b), exactBytes)
	}
	return b, true, nil
}

func buildAKPKeyFromBytes(alg jwa.KeyEncryptionAlgorithm, rawAlg string, pub, priv []byte) (*akpKey, error) {
	if len(priv) > 0 {
		derivedPub, validPriv, err := mlkemKeysFromSeed(alg, priv)
		if err != nil {
			return nil, err
		}
		if len(pub) > 0 && subtle.ConstantTimeCompare(pub, derivedPub) != 1 {
			return nil, errors.New("AKP pub does not match priv seed")
		}
		return &akpKey{alg: alg, rawAlg: rawAlg, pub: derivedPub, priv: validPriv}, nil
	}
	if len(pub) == 0 {
		return nil, errors.New("AKP JWK missing pub field")
	}
	if err := validateMLKEMPublicKey(alg, pub); err != nil {
		return nil, err
	}
	return &akpKey{alg: alg, rawAlg: rawAlg, pub: pub}, nil
}

func populateAKPMetadata(k *akpKey, raw map[string]json.RawMessage) error {
	for name, val := range raw {
		switch name {
		case jwk.KeyTypeKey, jwk.AlgorithmKey, akpPubField, akpPrivField:
			continue
		case jwk.KeyIDKey:
			if err := json.Unmarshal(val, &k.kid); err != nil {
				return fmt.Errorf("parse AKP kid: %w", err)
			}
		case jwk.KeyUsageKey:
			if err := json.Unmarshal(val, &k.use); err != nil {
				return fmt.Errorf("parse AKP use: %w", err)
			}
		case jwk.KeyOpsKey:
			var ops jwk.KeyOperationList
			if err := json.Unmarshal(val, &ops); err != nil {
				return fmt.Errorf("parse AKP key_ops: %w", err)
			}
			k.keyOps = ops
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

func (k *akpKey) effectiveAlgStringLocked() string {
	if k.rawAlg != "" {
		return k.rawAlg
	}
	return k.alg.String()
}

func (k *akpKey) MarshalJSON() ([]byte, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()

	out := make(map[string]any, 7+len(k.extra))
	maps.Copy(out, k.extra)
	delete(out, akpPrivField)
	out[jwk.KeyTypeKey] = akpKeyTypeName
	out[jwk.AlgorithmKey] = k.effectiveAlgStringLocked()
	out[akpPubField] = base64.RawURLEncoding.EncodeToString(k.pub)
	if len(k.priv) > 0 {
		out[akpPrivField] = base64.RawURLEncoding.EncodeToString(k.priv)
	}
	if k.kid != "" {
		out[jwk.KeyIDKey] = k.kid
	}
	if k.use != "" {
		out[jwk.KeyUsageKey] = k.use
	}
	if len(k.keyOps) > 0 {
		out[jwk.KeyOpsKey] = k.keyOps
	}
	return json.Marshal(out)
}

func (k *akpKey) KeyType() jwa.KeyType { return keyTypeAKP }

func (k *akpKey) Algorithm() (jwa.KeyAlgorithm, bool) {
	k.mu.RLock()
	defer k.mu.RUnlock()

	if k.alg.String() == "" {
		return nil, false
	}
	return k.alg, true
}

func (k *akpKey) KeyID() (string, bool) {
	k.mu.RLock()
	defer k.mu.RUnlock()

	return k.kid, k.kid != ""
}

func (k *akpKey) KeyUsage() (string, bool) {
	k.mu.RLock()
	defer k.mu.RUnlock()

	return k.use, k.use != ""
}

func (k *akpKey) KeyOps() (jwk.KeyOperationList, bool) {
	k.mu.RLock()
	defer k.mu.RUnlock()

	if len(k.keyOps) == 0 {
		return nil, false
	}
	return slices.Clone(k.keyOps), true
}

func (k *akpKey) X509URL() (string, bool)                { return "", false }
func (k *akpKey) X509CertChain() (*cert.Chain, bool)     { return nil, false }
func (k *akpKey) X509CertThumbprint() (string, bool)     { return "", false }
func (k *akpKey) X509CertThumbprintS256() (string, bool) { return "", false }

func (k *akpKey) Has(name string) bool {
	k.mu.RLock()
	defer k.mu.RUnlock()

	switch name {
	case jwk.KeyTypeKey:
		return true
	case jwk.AlgorithmKey:
		return k.alg.String() != ""
	case jwk.KeyIDKey:
		return k.kid != ""
	case jwk.KeyUsageKey:
		return k.use != ""
	case jwk.KeyOpsKey:
		return len(k.keyOps) > 0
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
	k.mu.RLock()
	defer k.mu.RUnlock()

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
	case jwk.KeyOpsKey:
		if len(k.keyOps) == 0 {
			return fmt.Errorf("field %s not found", name)
		}
		return assignValue(dst, slices.Clone(k.keyOps))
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
	case *jwk.KeyOperationList:
		if ops, ok := src.(jwk.KeyOperationList); ok {
			*d = ops
			return nil
		}
	case *any:
		*d = src
		return nil
	}
	return fmt.Errorf("cannot assign %T to %T", src, dst)
}

func (k *akpKey) Set(name string, value any) error {
	k.mu.Lock()
	defer k.mu.Unlock()

	switch name {
	case jwk.KeyTypeKey, akpPubField, akpPrivField:
		return fmt.Errorf("cannot mutate immutable AKP field %q", name)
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
	case jwk.KeyOpsKey:
		ops, ok := value.(jwk.KeyOperationList)
		if !ok {
			return fmt.Errorf("key_ops must be jwk.KeyOperationList, got %T", value)
		}
		k.keyOps = slices.Clone(ops)
		return nil
	case jwk.AlgorithmKey:
		return k.setAlgLocked(value)
	default:
		if k.extra == nil {
			k.extra = make(map[string]any)
		}
		k.extra[name] = value
		return nil
	}
}

func (k *akpKey) setAlgLocked(value any) error {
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
	if k.alg.String() != "" && norm.String() != k.alg.String() {
		return fmt.Errorf("cannot change ML-KEM parameter set from %s to %s", k.alg.String(), norm.String())
	}
	k.alg = norm
	k.rawAlg = algStr
	return nil
}

func (k *akpKey) Remove(name string) error {
	k.mu.Lock()
	defer k.mu.Unlock()

	switch name {
	case jwk.KeyTypeKey, jwk.AlgorithmKey, akpPubField:
		return fmt.Errorf("cannot remove required AKP field %q", name)
	case jwk.KeyIDKey:
		k.kid = ""
	case jwk.KeyUsageKey:
		k.use = ""
	case jwk.KeyOpsKey:
		k.keyOps = nil
	case akpPrivField:
		clear(k.priv)
		k.priv = nil
	default:
		delete(k.extra, name)
	}
	return nil
}

func (k *akpKey) Validate() error {
	k.mu.RLock()
	defer k.mu.RUnlock()

	if err := validateMLKEMPublicKey(k.alg, k.pub); err != nil {
		return err
	}
	if len(k.priv) > 0 {
		derivedPub, _, err := mlkemKeysFromSeed(k.alg, k.priv)
		if err != nil {
			return err
		}
		if subtle.ConstantTimeCompare(k.pub, derivedPub) != 1 {
			return errors.New("AKP pub does not match priv seed")
		}
	}
	return nil
}

func (k *akpKey) Thumbprint(hash crypto.Hash) ([]byte, error) {
	if !hash.Available() {
		return nil, fmt.Errorf("hash algorithm %v is not available", hash)
	}
	k.mu.RLock()
	algStr := k.effectiveAlgStringLocked()
	pubB64 := base64.RawURLEncoding.EncodeToString(k.pub)
	k.mu.RUnlock()

	// RFC 9964 §5: canonical AKP JWK thumbprint uses lexicographically ordered {"alg","kty","pub"}.
	canonical := fmt.Sprintf(`{"alg":%q,"kty":"AKP","pub":%q}`, algStr, pubB64)
	h := hash.New()
	_, _ = h.Write([]byte(canonical))
	return h.Sum(nil), nil
}

func (k *akpKey) Keys() []string {
	k.mu.RLock()
	defer k.mu.RUnlock()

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
	if len(k.keyOps) > 0 {
		keys = append(keys, jwk.KeyOpsKey)
	}
	for extraKey := range k.extra {
		keys = append(keys, extraKey)
	}
	return keys
}

func (k *akpKey) Clone() (jwk.Key, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()

	cp := &akpKey{
		alg:    k.alg,
		rawAlg: k.rawAlg,
		kid:    k.kid,
		use:    k.use,
		keyOps: slices.Clone(k.keyOps),
		pub:    slices.Clone(k.pub),
		priv:   slices.Clone(k.priv),
	}
	if k.extra != nil {
		cp.extra = maps.Clone(k.extra)
	}
	return cp, nil
}

func (k *akpKey) PublicKey() (jwk.Key, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()

	cp := &akpKey{
		alg:    k.alg,
		rawAlg: k.rawAlg,
		kid:    k.kid,
		use:    k.use,
		keyOps: slices.Clone(k.keyOps),
		pub:    slices.Clone(k.pub),
	}
	if k.extra != nil {
		cp.extra = maps.Clone(k.extra)
		delete(cp.extra, akpPrivField)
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
	defer clear(r)
	for i := range n {
		copy(r[i][:], plaintext[i*8:(i+1)*8])
	}

	a := rfc3394DefaultIV
	var buf [16]byte
	defer clear(buf[:])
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
	defer clear(r)
	for i := range n {
		copy(r[i][:], ciphertext[(i+1)*8:(i+2)*8])
	}

	var buf [16]byte
	defer clear(buf[:])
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
	defer clear(e.sharedKey)
	kek := concatKDFSHA256(e.sharedKey, []byte(e.alg.String()), nil, nil)
	defer clear(kek)
	return a256kwWrap(kek, cek)
}

type mlkemKeyDecrypter struct {
	alg    jwa.KeyEncryptionAlgorithm
	kid    string
	decaps func(ciphertext []byte) ([]byte, error)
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
	if d.kid != "" && recipient != nil && recipient.Headers() != nil {
		if rkid, ok := recipient.Headers().KeyID(); ok && rkid != "" && rkid != d.kid {
			return nil, fmt.Errorf("recipient kid %q does not match key %q", rkid, d.kid)
		}
	}
	if err := verifyMLKEMContentEncryption(message); err != nil {
		return nil, err
	}
	if len(encryptedKey) != a256CBCHS512WrappedLen {
		return nil, fmt.Errorf("unexpected wrapped CEK length %d (expected %d)", len(encryptedKey), a256CBCHS512WrappedLen)
	}

	ekB64, ok := extractStringHeader(jweHeaderEncapKeyField, recipient, message)
	if !ok {
		return nil, errors.New("missing JWE ek header for ML-KEM recipient")
	}
	expectedCtLen := mlkemCiphertextSize(d.alg)
	if base64.RawURLEncoding.DecodedLen(len(ekB64)) > expectedCtLen+2 {
		return nil, fmt.Errorf("JWE ek header exceeds expected size %d", expectedCtLen)
	}
	kemCt, err := base64.RawURLEncoding.DecodeString(ekB64)
	if err != nil {
		return nil, fmt.Errorf("decode JWE ek header: %w", err)
	}
	if len(kemCt) != expectedCtLen {
		return nil, fmt.Errorf("ML-KEM ciphertext length %d != expected %d", len(kemCt), expectedCtLen)
	}

	sharedKey, err := d.decaps(kemCt)
	if err != nil {
		return nil, err
	}
	defer clear(sharedKey)

	apu, apv := extractKDFPartyInfo(recipient, message)
	kek := concatKDFSHA256(sharedKey, []byte(d.alg.String()), apu, apv)
	defer clear(kek)
	return a256kwUnwrap(kek, encryptedKey)
}

func verifyMLKEMContentEncryption(message *jwe.Message) error {
	if message == nil || message.ProtectedHeaders() == nil {
		return errors.New("missing JWE protected headers")
	}
	enc, ok := message.ProtectedHeaders().ContentEncryption()
	if !ok {
		return errors.New("missing JWE enc header")
	}
	if enc.String() != jwa.A256CBC_HS512().String() {
		return fmt.Errorf("unsupported content encryption %q for ML-KEM (expected %s)", enc.String(), jwa.A256CBC_HS512().String())
	}
	return nil
}

func extractStringHeader(name string, recipient jwe.Recipient, message *jwe.Message) (string, bool) {
	var val string
	if recipient != nil && recipient.Headers() != nil {
		if err := recipient.Headers().Get(name, &val); err == nil && val != "" {
			return val, true
		}
	}
	if message != nil && message.UnprotectedHeaders() != nil {
		if err := message.UnprotectedHeaders().Get(name, &val); err == nil && val != "" {
			return val, true
		}
	}
	if message != nil && message.ProtectedHeaders() != nil {
		if err := message.ProtectedHeaders().Get(name, &val); err == nil && val != "" {
			return val, true
		}
	}
	return "", false
}

func extractKDFPartyInfo(recipient jwe.Recipient, message *jwe.Message) (apu, apv []byte) {
	apu = extractBytesHeader(jwe.AgreementPartyUInfoKey, recipient, message)
	apv = extractBytesHeader(jwe.AgreementPartyVInfoKey, recipient, message)
	return apu, apv
}

func extractBytesHeader(name string, recipient jwe.Recipient, message *jwe.Message) []byte {
	var b []byte
	if recipient != nil && recipient.Headers() != nil {
		if err := recipient.Headers().Get(name, &b); err == nil && len(b) > 0 {
			return b
		}
	}
	if message != nil && message.UnprotectedHeaders() != nil {
		if err := message.UnprotectedHeaders().Get(name, &b); err == nil && len(b) > 0 {
			return b
		}
	}
	if message != nil && message.ProtectedHeaders() != nil {
		if err := message.ProtectedHeaders().Get(name, &b); err == nil && len(b) > 0 {
			return b
		}
	}
	return nil
}

func encapsulateMLKEM(akp *akpKey) (alg jwa.KeyEncryptionAlgorithm, sharedKey, kemCt []byte, err error) {
	akp.mu.RLock()
	alg = akp.alg
	pub := slices.Clone(akp.pub)
	akp.mu.RUnlock()

	switch alg.String() {
	case mlkem1024AlgName:
		ek, parseErr := mlkem.NewEncapsulationKey1024(pub)
		if parseErr != nil {
			return jwa.EmptyKeyEncryptionAlgorithm(), nil, nil, fmt.Errorf("invalid ML-KEM-1024 encapsulation key: %w", parseErr)
		}
		ss, ct := ek.Encapsulate()
		return alg, ss, ct, nil
	case mlkem768AlgName:
		ek, parseErr := mlkem.NewEncapsulationKey768(pub)
		if parseErr != nil {
			return jwa.EmptyKeyEncryptionAlgorithm(), nil, nil, fmt.Errorf("invalid ML-KEM-768 encapsulation key: %w", parseErr)
		}
		ss, ct := ek.Encapsulate()
		return alg, ss, ct, nil
	default:
		return jwa.EmptyKeyEncryptionAlgorithm(), nil, nil, fmt.Errorf("%w: %s", ErrUnsupportedKeyType, alg.String())
	}
}

func newMLKEMKeyDecrypter(akp *akpKey) (jwa.KeyEncryptionAlgorithm, *mlkemKeyDecrypter, error) {
	akp.mu.RLock()
	alg := akp.alg
	kid := akp.kid
	priv := slices.Clone(akp.priv)
	akp.mu.RUnlock()
	defer clear(priv)

	if len(priv) == 0 {
		return jwa.EmptyKeyEncryptionAlgorithm(), nil, errors.New("ML-KEM key does not contain private key material")
	}

	switch alg.String() {
	case mlkem1024AlgName:
		dk, err := mlkem.NewDecapsulationKey1024(priv)
		if err != nil {
			return jwa.EmptyKeyEncryptionAlgorithm(), nil, fmt.Errorf("load ML-KEM-1024 decapsulation key: %w", err)
		}
		return alg, &mlkemKeyDecrypter{alg: alg, kid: kid, decaps: dk.Decapsulate}, nil
	case mlkem768AlgName:
		dk, err := mlkem.NewDecapsulationKey768(priv)
		if err != nil {
			return jwa.EmptyKeyEncryptionAlgorithm(), nil, fmt.Errorf("load ML-KEM-768 decapsulation key: %w", err)
		}
		return alg, &mlkemKeyDecrypter{alg: alg, kid: kid, decaps: dk.Decapsulate}, nil
	default:
		return jwa.EmptyKeyEncryptionAlgorithm(), nil, fmt.Errorf("%w: %s", ErrUnsupportedKeyType, alg.String())
	}
}

// recipientEncryptOption builds the jwe.EncryptOption for a single recipient key,
// supporting both classic X25519 (ECDH-ES+A256KW) and post-quantum ML-KEM (ML-KEM-768+A256KW, ML-KEM-1024+A256KW).
func recipientEncryptOption(rk jwk.Key) (jwe.EncryptOption, error) {
	if rk == nil {
		return nil, fmt.Errorf("%w: nil recipient key", ErrEncryptionFailed)
	}

	per := jwe.NewHeaders()
	if kid, ok := rk.KeyID(); ok && kid != "" {
		if err := mustSet(per, jwe.KeyIDKey, kid); err != nil {
			return nil, err
		}
	}

	if akp, ok := asMLKEMKey(rk); ok {
		alg, sharedKey, kemCt, err := encapsulateMLKEM(akp)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrEncryptionFailed, err)
		}
		if err := mustSet(per, jweHeaderEncapKeyField, base64.RawURLEncoding.EncodeToString(kemCt)); err != nil {
			clear(sharedKey)
			return nil, err
		}
		encrypter := &mlkemKeyEncrypter{
			alg:       alg,
			sharedKey: sharedKey,
		}
		return jwe.WithKey(alg, encrypter, jwe.WithPerRecipientHeaders(per)), nil
	}

	return jwe.WithKey(jwa.ECDH_ES_A256KW(), rk, jwe.WithPerRecipientHeaders(per)), nil
}

// ensureGeneralJWEJSON converts Flattened JWE JSON Serialization (emitted by jwx/v3 for a single recipient)
// into General JWE JSON Serialization (`recipients: [{header, encrypted_key}]`) without altering `protected`,
// `iv`, `ciphertext`, or `tag`. Multi-recipient envelopes are returned unchanged.
func ensureGeneralJWEJSON(encrypted []byte) ([]byte, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(encrypted, &raw); err != nil {
		return nil, fmt.Errorf("parse JWE JSON: %w", err)
	}
	if _, hasRecipients := raw["recipients"]; hasRecipients {
		return encrypted, nil
	}

	recip := make(map[string]json.RawMessage, 2)
	if hdr, ok := raw["header"]; ok {
		recip["header"] = hdr
		delete(raw, "header")
	}
	if ek, ok := raw["encrypted_key"]; ok {
		recip["encrypted_key"] = ek
		delete(raw, "encrypted_key")
	}

	recipsJSON, err := json.Marshal([]map[string]json.RawMessage{recip})
	if err != nil {
		return nil, fmt.Errorf("marshal JWE recipients: %w", err)
	}
	raw["recipients"] = recipsJSON

	out, err := json.Marshal(raw)
	if err != nil {
		return nil, fmt.Errorf("marshal General JWE JSON: %w", err)
	}
	return out, nil
}
