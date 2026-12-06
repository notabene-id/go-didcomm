package didcomm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/net/idna"
	"golang.org/x/text/unicode/norm"
)

// did:webvh v1.0 protocol constants and resolution limits.
const (
	webVHPrefix              = "did:webvh:"
	webVHMethodV1            = "did:webvh:1.0"
	webVHSCIDHolder          = "{SCID}"
	webVHLogFile             = "did.jsonl"
	webVHWitnessFile         = "did-witness.json"
	webVHDefaultTTL    int64 = 3600
	webVHMaxTTL        int64 = 1 << 31
	webVHFutureSkew          = 5 * time.Minute
	maxDIDLogBytes           = 4 << 20 // 4 MiB
	maxWitnessBytes          = 2 << 20 // 2 MiB
	webVHSCIDLen             = 46
	sha256MultihashLen       = 34 // 0x12 (sha2-256) + 0x20 (32) + 32-byte digest
)

// DIDWebVHResolver resolves did:webvh v1.0 DIDs over HTTPS and cryptographically
// verifies the full DID log (SCID, entry hashes, eddsa-jcs-2022 Data Integrity
// proofs, key pre-rotation, portability, and witnesses).
//
// Like DIDWebResolver, the default HTTP client uses SafeHTTPClient to block
// loopback, private, link-local, and cloud-metadata addresses at dial time,
// enforces timeouts, caps response sizes, and refuses redirects.
type DIDWebVHResolver struct {
	// HTTPClient overrides the default guarded client. Setting it opts out of
	// built-in SSRF protections, so supply your own guard if you do.
	HTTPClient *http.Client
	// AllowLoopback permits resolving did:webvh DIDs on loopback addresses
	// (including "localhost") for local development.
	AllowLoopback bool
	// Now overrides the clock used for future versionTime validation.
	// Defaults to time.Now when nil.
	Now func() time.Time
}

// WebVHResolutionResult holds the resolved DID document and did:webvh metadata.
type WebVHResolutionResult struct {
	// Document is the resolved DID document. It is nil when the DID is
	// deactivated and no historical version query parameter was supplied.
	Document *DIDDocument
	// Metadata contains the did:webvh v1.0 DID Document Metadata.
	Metadata WebVHMetadata
}

// WebVHMetadata represents the DID Document Metadata for a resolved did:webvh DID.
type WebVHMetadata struct {
	VersionID   string        `json:"versionId"`
	VersionTime string        `json:"versionTime"`
	Created     string        `json:"created"`
	Updated     string        `json:"updated"`
	SCID        string        `json:"scid"`
	Portable    bool          `json:"portable"`
	Deactivated bool          `json:"deactivated"`
	TTL         int64         `json:"ttl"`
	Witness     *WebVHWitness `json:"witness,omitempty"`
	Watchers    []string      `json:"watchers,omitempty"`
}

// WebVHWitness defines the witness threshold and authorized witness DIDs for a did:webvh DID.
type WebVHWitness struct {
	Threshold int                 `json:"threshold"`
	Witnesses []WebVHWitnessEntry `json:"witnesses"`
}

// WebVHWitnessEntry identifies a single authorized witness by its did:key DID.
type WebVHWitnessEntry struct {
	ID string `json:"id"`
}

// parsedWebVHDID holds the parsed components of a did:webvh DID or DID URL.
type parsedWebVHDID struct {
	bareDID       string
	scid          string
	logURL        string
	witnessURL    string
	versionID     string
	versionTime   string
	versionNumber int
	hasQuery      bool
}

// Resolve fetches, verifies, and resolves a did:webvh DID (or DID URL with
// versionId/versionTime/versionNumber query parameters) to its DIDDocument.
// Deactivated DIDs return ErrDIDDeactivated unless a historical version query
// parameter is provided.
func (r *DIDWebVHResolver) Resolve(ctx context.Context, did string) (*DIDDocument, error) {
	res, err := r.ResolveWithMetadata(ctx, did)
	if err != nil {
		return nil, err
	}
	if res.Document == nil {
		return nil, fmt.Errorf("%w: %s", ErrDIDDeactivated, did)
	}
	return res.Document, nil
}

// ResolveWithMetadata fetches and verifies a did:webvh DID log and returns both
// the resolved DIDDocument (nil if deactivated without a version query) and
// the full WebVHMetadata.
func (r *DIDWebVHResolver) ResolveWithMetadata(ctx context.Context, did string) (*WebVHResolutionResult, error) {
	parsed, err := parseDIDWebVH(did, r.AllowLoopback)
	if err != nil {
		return nil, err
	}

	client := r.HTTPClient
	if client == nil {
		client = SafeHTTPClient(r.AllowLoopback)
		defer client.CloseIdleConnections()
	}

	logBytes, err := fetchWebVHResource(ctx, client, parsed.logURL, "text/jsonl", maxDIDLogBytes, did)
	if err != nil {
		return nil, err
	}

	nowFn := r.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	verified, err := verifyWebVHLog(parsed.bareDID, parsed.scid, logBytes, nowFn())
	if err != nil {
		return nil, err
	}

	if verified.needsWitness {
		witnessBytes, fetchErr := fetchWebVHResource(ctx, client, parsed.witnessURL, "application/json", maxWitnessBytes, did)
		if fetchErr != nil {
			return nil, fmt.Errorf("fetch witness proofs for %s: %w", did, fetchErr)
		}
		if err := verifyWebVHWitnesses(verified.entries, witnessBytes, nowFn()); err != nil {
			return nil, err
		}
	}

	return selectWebVHVersion(verified, parsed)
}

// fetchWebVHResource performs an HTTP GET with status and size enforcement.
func fetchWebVHResource(ctx context.Context, client *http.Client, targetURL, accept string, maxBytes int64, did string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("create request for %s: %w", did, err)
	}
	req.Header.Set("Accept", accept)

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", targetURL, err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusGone:
		return nil, fmt.Errorf("%w: HTTP %d fetching %s", ErrDIDNotFound, resp.StatusCode, targetURL)
	default:
		return nil, fmt.Errorf("fetch %s: HTTP %d", targetURL, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", targetURL, err)
	}
	if int64(len(body)) > maxBytes {
		return nil, fmt.Errorf("%w: response from %s exceeds %d bytes", ErrInvalidDIDLog, targetURL, maxBytes)
	}
	return body, nil
}

// parseDIDWebVH validates a did:webvh DID (or DID URL) and computes its
// did.jsonl and did-witness.json HTTPS URLs per the did:webvh v1.0 spec.
func parseDIDWebVH(raw string, allowLoopback bool) (*parsedWebVHDID, error) {
	if !strings.HasPrefix(raw, webVHPrefix) {
		return nil, fmt.Errorf("%w: not a did:webvh DID: %s", ErrDIDNotFound, raw)
	}

	// Separate DID URL fragment and query before transforming the DID.
	withoutFrag, _, _ := strings.Cut(raw, "#")
	bareDID, rawQuery, hasQueryStr := strings.Cut(withoutFrag, "?")

	// Strip any DID URL path component if present.
	if slashIdx := strings.IndexByte(bareDID, '/'); slashIdx >= 0 {
		bareDID = bareDID[:slashIdx]
	}

	scid, hostPort, encodedPath, err := parseBareWebVHDID(bareDID, allowLoopback)
	if err != nil {
		return nil, err
	}

	var baseURL string
	if encodedPath == "" {
		baseURL = "https://" + hostPort + "/.well-known/"
	} else {
		baseURL = "https://" + hostPort + "/" + encodedPath + "/"
	}

	parsed := &parsedWebVHDID{
		bareDID:    bareDID,
		scid:       scid,
		logURL:     baseURL + webVHLogFile,
		witnessURL: baseURL + webVHWitnessFile,
	}

	if hasQueryStr && rawQuery != "" {
		if err := parseWebVHQuery(parsed, rawQuery); err != nil {
			return nil, err
		}
	}
	return parsed, nil
}

// parseBareWebVHDID parses and validates a bare did:webvh DID (no path/query/fragment).
func parseBareWebVHDID(bareDID string, allowLoopback bool) (scid, hostPort, encodedPath string, err error) {
	if !strings.HasPrefix(bareDID, webVHPrefix) {
		return "", "", "", fmt.Errorf("%w: not a did:webvh DID: %s", ErrDIDNotFound, bareDID)
	}
	specific := bareDID[len(webVHPrefix):]
	parts := strings.Split(specific, ":")
	if len(parts) < 2 {
		return "", "", "", fmt.Errorf("%w: malformed did:webvh identifier: %s", ErrDIDNotFound, bareDID)
	}

	scid = parts[0]
	if err = validateSCIDFormat(scid); err != nil {
		return "", "", "", fmt.Errorf("%w: %w", ErrDIDNotFound, err)
	}

	hostPort, err = parseWebVHDomain(parts[1], allowLoopback)
	if err != nil {
		return "", "", "", fmt.Errorf("%w: %w", ErrDIDNotFound, err)
	}

	if len(parts) > 2 {
		encodedPath, err = parseWebVHPath(parts[2:])
		if err != nil {
			return "", "", "", fmt.Errorf("%w: %w", ErrDIDNotFound, err)
		}
	}
	return scid, hostPort, encodedPath, nil
}

// parseWebVHDomain validates and transforms the domain[:port] component per
// did:webvh v1.0 §Method-Specific Identifier and §DID to HTTPS Transformation.
func parseWebVHDomain(raw string, allowLoopback bool) (string, error) {
	if raw == "" {
		return "", errors.New("empty domain")
	}

	decoded, err := url.PathUnescape(raw)
	if err != nil {
		return "", fmt.Errorf("decode domain: %w", err)
	}

	// Reject more than one colon (port separator).
	if strings.Count(decoded, ":") > 1 {
		return "", fmt.Errorf("multiple port separators in domain %q", raw)
	}

	domainPart, portStr, hasPort := strings.Cut(decoded, ":")
	if hasPort {
		if portErr := validatePort(portStr); portErr != nil {
			return "", portErr
		}
	}

	// Apply Unicode NFC normalization + IDNA2008 ASCII conversion.
	normalized := norm.NFC.String(domainPart)
	asciiHost, err := idna.Lookup.ToASCII(normalized)
	if err != nil {
		return "", fmt.Errorf("IDNA domain %q: %w", domainPart, err)
	}
	asciiHost = strings.ToLower(asciiHost)

	if err := validateDomainHost(asciiHost, allowLoopback); err != nil {
		return "", err
	}

	if hasPort {
		return asciiHost + ":" + portStr, nil
	}
	return asciiHost, nil
}

// validatePort checks that portStr is 1..5 ASCII digits representing 1..65535.
func validatePort(portStr string) error {
	if portStr == "" || len(portStr) > 5 {
		return fmt.Errorf("invalid port %q", portStr)
	}
	for i := range len(portStr) {
		if portStr[i] < '0' || portStr[i] > '9' {
			return fmt.Errorf("non-digit in port %q", portStr)
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("port out of range: %q", portStr)
	}
	return nil
}

// validateDomainHost enforces FQDN rules and rejects IPv4/IPv6 addresses.
func validateDomainHost(host string, allowLoopback bool) error {
	if host == "" || len(host) > 253 {
		return fmt.Errorf("invalid domain length: %q", host)
	}
	if net.ParseIP(host) != nil {
		return fmt.Errorf("IP address not allowed as did:webvh domain: %q", host)
	}
	if allowLoopback && host == "localhost" {
		return nil
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return fmt.Errorf("domain must be a fully qualified domain name: %q", host)
	}
	allNumericOrHex := true
	for _, label := range labels {
		if err := validateDNSLabel(label); err != nil {
			return err
		}
		if !isNumericOrHexLabel(label) {
			allNumericOrHex = false
		}
	}
	// Reject non-canonical IPv4 forms such as 0x7f.0.0.1 or 2130706433.0.
	if allNumericOrHex {
		return fmt.Errorf("numeric IP-like host not allowed: %q", host)
	}
	return nil
}

func validateDNSLabel(label string) error {
	if label == "" || len(label) > 63 {
		return fmt.Errorf("invalid DNS label length: %q", label)
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return fmt.Errorf("DNS label cannot start or end with hyphen: %q", label)
	}
	for i := range len(label) {
		c := label[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return fmt.Errorf("invalid character %q in DNS label %q", c, label)
		}
	}
	return nil
}

func isNumericOrHexLabel(s string) bool {
	if strings.HasPrefix(s, "0x") && len(s) > 2 {
		for i := 2; i < len(s); i++ {
			c := s[i]
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
		return true
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// parseWebVHPath validates and RFC 3986 percent-encodes deployment path segments.
func parseWebVHPath(segments []string) (string, error) {
	encoded := make([]string, 0, len(segments))
	for _, seg := range segments {
		if seg == "" {
			return "", errors.New("empty path segment")
		}
		decoded, err := url.PathUnescape(seg)
		if err != nil {
			return "", fmt.Errorf("decode path segment: %w", err)
		}
		if err := validateDecodedPathSegment(decoded); err != nil {
			return "", err
		}
		encoded = append(encoded, url.PathEscape(decoded))
	}
	return strings.Join(encoded, "/"), nil
}

func validateDecodedPathSegment(decoded string) error {
	if decoded == "" || decoded == "." || decoded == ".." {
		return fmt.Errorf("invalid path segment %q", decoded)
	}
	if strings.ContainsAny(decoded, `/\`) || strings.IndexByte(decoded, 0) >= 0 {
		return fmt.Errorf("forbidden character in path segment %q", decoded)
	}
	if strings.TrimFunc(decoded, unicode.IsSpace) != decoded {
		return fmt.Errorf("leading or trailing whitespace in path segment %q", decoded)
	}
	return nil
}

// parseWebVHQuery parses versionId, versionTime, or versionNumber query params.
func parseWebVHQuery(parsed *parsedWebVHDID, rawQuery string) error {
	vals, err := url.ParseQuery(rawQuery)
	if err != nil {
		return fmt.Errorf("%w: invalid DID URL query: %w", ErrDIDNotFound, err)
	}
	count := 0
	if vid := vals.Get("versionId"); vid != "" {
		parsed.versionID = vid
		parsed.hasQuery = true
		count++
	}
	if vt := vals.Get("versionTime"); vt != "" {
		parsed.versionTime = vt
		parsed.hasQuery = true
		count++
	}
	if vn := vals.Get("versionNumber"); vn != "" {
		n, err := strconv.Atoi(vn)
		if err != nil || n < 1 {
			return fmt.Errorf("%w: invalid versionNumber %q", ErrDIDNotFound, vn)
		}
		parsed.versionNumber = n
		parsed.hasQuery = true
		count++
	}
	if count > 1 {
		return fmt.Errorf("%w: conflicting version query parameters", ErrDIDNotFound)
	}
	return nil
}

// selectWebVHVersion selects the requested log version (or latest) and builds
// the WebVHResolutionResult.
func selectWebVHVersion(v *verifiedWebVHLog, parsed *parsedWebVHDID) (*WebVHResolutionResult, error) {
	chosen, err := pickWebVHEntry(v.entries, parsed)
	if err != nil {
		return nil, err
	}

	last := v.entries[len(v.entries)-1]
	meta := WebVHMetadata{
		VersionID:   chosen.versionID,
		VersionTime: chosen.versionTimeStr,
		Created:     v.entries[0].versionTimeStr,
		Updated:     last.versionTimeStr,
		SCID:        v.scid,
		Portable:    last.activeParams.portable,
		Deactivated: last.activeParams.deactivated,
		TTL:         last.activeParams.ttl,
		Watchers:    last.activeParams.watchers,
	}
	if last.activeParams.witness != nil && len(last.activeParams.witness.Witnesses) > 0 {
		w := *last.activeParams.witness
		meta.Witness = &w
	}

	// Spec §Deactivate: a deactivated DID MUST NOT return the DIDDoc unless a
	// historical version was explicitly requested via query parameters.
	if meta.Deactivated && !parsed.hasQuery {
		return &WebVHResolutionResult{
			Document: nil,
			Metadata: meta,
		}, nil
	}

	var doc DIDDocument
	if err := json.Unmarshal(chosen.stateRaw, &doc); err != nil {
		return nil, fmt.Errorf("%w: parse resolved DID document: %w", ErrInvalidDIDLog, err)
	}
	return &WebVHResolutionResult{
		Document: &doc,
		Metadata: meta,
	}, nil
}

func pickWebVHEntry(entries []*verifiedWebVHEntry, parsed *parsedWebVHDID) (*verifiedWebVHEntry, error) {
	if !parsed.hasQuery {
		return entries[len(entries)-1], nil
	}
	if parsed.versionID != "" {
		for _, e := range entries {
			if e.versionID == parsed.versionID {
				return e, nil
			}
		}
		return nil, fmt.Errorf("%w: versionId %q not found", ErrDIDNotFound, parsed.versionID)
	}
	if parsed.versionNumber > 0 {
		if parsed.versionNumber <= len(entries) {
			return entries[parsed.versionNumber-1], nil
		}
		return nil, fmt.Errorf("%w: versionNumber %d not found", ErrDIDNotFound, parsed.versionNumber)
	}
	if parsed.versionTime != "" {
		target, err := parseStrictUTC(parsed.versionTime)
		if err != nil {
			// Also accept RFC3339 with offset in query parameters per DID Core.
			target, err = time.Parse(time.RFC3339Nano, parsed.versionTime)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid versionTime %q", ErrDIDNotFound, parsed.versionTime)
			}
		}
		var match *verifiedWebVHEntry
		for _, e := range entries {
			if !e.versionTime.After(target) {
				match = e
			}
		}
		if match == nil {
			return nil, fmt.Errorf("%w: no version active at %s", ErrDIDNotFound, parsed.versionTime)
		}
		return match, nil
	}
	return entries[len(entries)-1], nil
}
