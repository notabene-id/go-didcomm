package didcomm

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/notabene-id/go-didcomm/internal/jcs"
)

// WebVHOption configures GenerateDIDWebVH.
type WebVHOption func(*webVHCreateConfig)

type webVHCreateConfig struct {
	portable bool
	hasTTL   bool
	ttl      int64
	services []Service
}

// WithWebVHPortable sets the portable parameter in the initial did:webvh log entry.
func WithWebVHPortable(portable bool) WebVHOption {
	return func(c *webVHCreateConfig) {
		c.portable = portable
	}
}

// WithWebVHTTL sets the ttl parameter (in seconds, 0..2^31) in the initial did:webvh log entry.
func WithWebVHTTL(ttl int64) WebVHOption {
	return func(c *webVHCreateConfig) {
		c.hasTTL = true
		c.ttl = ttl
	}
}

// WithWebVHService adds a service entry to the initial did:webvh DID document.
// If svc.ID starts with "#", it is prefixed with the generated DID.
func WithWebVHService(svc *Service) WebVHOption {
	return func(c *webVHCreateConfig) {
		if svc != nil {
			c.services = append(c.services, *svc)
		}
	}
}

// webVHCreateParams is the wire format of parameters in the initial log entry.
type webVHCreateParams struct {
	Method     string   `json:"method"`
	SCID       string   `json:"scid"`
	UpdateKeys []string `json:"updateKeys"`
	Portable   bool     `json:"portable"`
	TTL        *int64   `json:"ttl,omitempty"`
}

// webVHPrelimEntry is the wire format of a log entry prior to attaching proof.
type webVHPrelimEntry struct {
	VersionID   string            `json:"versionId"`
	VersionTime string            `json:"versionTime"`
	Parameters  webVHCreateParams `json:"parameters"`
	State       *DIDDocument      `json:"state"`
}

// GenerateDIDWebVH generates a did:webvh v1.0 identity with an Ed25519 signing
// key (also authorized in parameters.updateKeys) and its derived X25519
// key-agreement key. It returns the public DIDDocument, the private KeyMaterial
// for a KeyStore, and the initial signed did.jsonl log line (ending in '\n')
// ready to publish at the DID's HTTPS location.
func GenerateDIDWebVH(domain, path string, opts ...WebVHOption) (*DIDDocument, *KeyMaterial, []byte, error) {
	var cfg webVHCreateConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.hasTTL && (cfg.ttl < 0 || cfg.ttl > webVHMaxTTL) {
		return nil, nil, nil, fmt.Errorf("%w: ttl %d out of range [0, %d]", ErrInvalidMessage, cfg.ttl, webVHMaxTTL)
	}

	didTemplate, err := buildWebVHDIDTemplate(domain, path)
	if err != nil {
		return nil, nil, nil, err
	}

	gk, err := generateKeys()
	if err != nil {
		return nil, nil, nil, err
	}

	docTemplate, _, err := buildDIDDocument(didTemplate, didTemplate+"#key-1", didTemplate+"#key-2", gk)
	if err != nil {
		return nil, nil, nil, err
	}
	for _, svc := range cfg.services {
		if strings.HasPrefix(svc.ID, "#") {
			svc.ID = didTemplate + svc.ID
		}
		docTemplate.Service = append(docTemplate.Service, svc)
	}

	updateKey := encodeDIDKeyFragment(multicodecEd25519, gk.ed25519Public)
	params := webVHCreateParams{
		Method:     webVHMethodV1,
		SCID:       webVHSCIDHolder,
		UpdateKeys: []string{updateKey},
		Portable:   cfg.portable,
	}
	if cfg.hasTTL {
		ttl := cfg.ttl
		params.TTL = &ttl
	}

	now := time.Now().UTC().Truncate(time.Second)
	prelim := webVHPrelimEntry{
		VersionID:   webVHSCIDHolder,
		VersionTime: now.Format(time.RFC3339),
		Parameters:  params,
		State:       docTemplate,
	}

	scid, logLine, err := finalizeWebVHGenesisEntry(&prelim, gk.ed25519Seed, updateKey, now)
	if err != nil {
		return nil, nil, nil, err
	}

	did := strings.ReplaceAll(didTemplate, webVHSCIDHolder, scid)
	_, km, err := buildDIDDocument(did, did+"#key-1", did+"#key-2", gk)
	if err != nil {
		return nil, nil, nil, err
	}

	// Unmarshal the returned DIDDocument directly from the finalized genesis
	// entry so it is guaranteed identical to what was signed into did.jsonl.
	var entryState struct {
		State DIDDocument `json:"state"`
	}
	if err := json.Unmarshal(logLine, &entryState); err != nil {
		return nil, nil, nil, fmt.Errorf("parse finalized genesis state: %w", err)
	}

	return &entryState.State, km, logLine, nil
}

func buildWebVHDIDTemplate(domain, path string) (string, error) {
	if domain == "" {
		return "", fmt.Errorf("%w: empty domain", ErrInvalidMessage)
	}
	if strings.ContainsAny(domain, " \t\n\r") {
		return "", fmt.Errorf("%w: domain contains whitespace", ErrInvalidMessage)
	}
	rawDomain := strings.ReplaceAll(domain, ":", "%3A")
	normalizedHostPort, err := parseWebVHDomain(rawDomain, true)
	if err != nil {
		return "", fmt.Errorf("%w: invalid domain %q: %w", ErrInvalidMessage, domain, err)
	}
	// Re-encode the port separator as uppercase %3A per did:webvh v1.0 spec.
	canonicalDomain := strings.ReplaceAll(normalizedHostPort, ":", "%3A")

	didTemplate := webVHPrefix + webVHSCIDHolder + ":" + canonicalDomain
	if path != "" {
		trimmed := strings.Trim(path, "/")
		if trimmed != "" {
			parts := strings.Split(trimmed, "/")
			encodedPath, err := parseWebVHPath(parts)
			if err != nil {
				return "", fmt.Errorf("%w: invalid path %q: %w", ErrInvalidMessage, path, err)
			}
			// url.PathEscape leaves ':' unescaped, but ':' is the DID segment delimiter
			// in did:webvh, so encode literal colons inside segments as uppercase %3A.
			encodedSegs := strings.Split(encodedPath, "/")
			for i, seg := range encodedSegs {
				encodedSegs[i] = strings.ReplaceAll(seg, ":", "%3A")
			}
			didTemplate += ":" + strings.Join(encodedSegs, ":")
		}
	}
	return didTemplate, nil
}

func finalizeWebVHGenesisEntry(prelim *webVHPrelimEntry, ed25519Seed []byte, updateKey string, now time.Time) (scid string, logLine []byte, err error) {
	prelimJSON, err := json.Marshal(prelim)
	if err != nil {
		return "", nil, fmt.Errorf("marshal preliminary log entry: %w", err)
	}
	prelimCanon, err := jcs.Canonicalize(prelimJSON)
	if err != nil {
		return "", nil, fmt.Errorf("canonicalize preliminary log entry: %w", err)
	}
	scid = sha256Multihash(prelimCanon)

	// Replace every {SCID} placeholder with the computed SCID.
	// At this point versionId equals scid, which is the predecessor for entry 1.
	resolvedJSON := bytes.ReplaceAll(prelimJSON, []byte(webVHSCIDHolder), []byte(scid))
	entryCanon, err := jcs.Canonicalize(resolvedJSON)
	if err != nil {
		return "", nil, fmt.Errorf("canonicalize genesis entry: %w", err)
	}
	entryHash := sha256Multihash(entryCanon)
	versionID := "1-" + entryHash

	var entryObj map[string]json.RawMessage
	if err = json.Unmarshal(resolvedJSON, &entryObj); err != nil {
		return "", nil, fmt.Errorf("unmarshal genesis entry: %w", err)
	}
	vidJSON, err := json.Marshal(versionID)
	if err != nil {
		return "", nil, fmt.Errorf("marshal versionId: %w", err)
	}
	entryObj["versionId"] = vidJSON

	unsignedJSON, err := json.Marshal(entryObj)
	if err != nil {
		return "", nil, fmt.Errorf("marshal unsigned entry: %w", err)
	}
	privKey := ed25519.NewKeyFromSeed(ed25519Seed)
	proof, err := signDataIntegrityProof(privKey, updateKey, now, unsignedJSON)
	if err != nil {
		return "", nil, fmt.Errorf("sign genesis entry: %w", err)
	}
	proofJSON, err := json.Marshal([]*dataIntegrityProof{proof})
	if err != nil {
		return "", nil, fmt.Errorf("marshal proof: %w", err)
	}
	entryObj["proof"] = proofJSON

	logLine, err = json.Marshal(entryObj)
	if err != nil {
		return "", nil, fmt.Errorf("marshal final log entry: %w", err)
	}
	logLine = append(logLine, '\n')
	return scid, logLine, nil
}
