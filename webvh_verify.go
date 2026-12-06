package didcomm

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mr-tron/base58"

	"github.com/notabene-id/go-didcomm/internal/jcs"
)

const (
	diProofType        = "DataIntegrityProof"
	diCryptosuite      = "eddsa-jcs-2022"
	diProofPurpose     = "assertionMethod"
	multihashSHA256    = 0x12
	multihashSHA256Len = 0x20
	maxProofsPerEntry  = 64
	maxWitnessProofs   = 256
)

// verifiedWebVHLog holds the verified entries and summary state of a did.jsonl log.
type verifiedWebVHLog struct {
	scid         string
	entries      []*verifiedWebVHEntry
	needsWitness bool
}

// verifiedWebVHEntry holds one verified log entry and its governing parameters.
type verifiedWebVHEntry struct {
	versionNumber    int
	versionID        string
	versionTimeStr   string
	versionTime      time.Time
	stateRaw         json.RawMessage
	activeParams     webVHParamsState
	governingWitness *WebVHWitness
}

// webVHParamsState holds the accumulated active parameters at a point in the log.
type webVHParamsState struct {
	scid          string
	updateKeys    []string
	nextKeyHashes []string
	witness       *WebVHWitness
	watchers      []string
	portable      bool
	deactivated   bool
	ttl           int64
}

func defaultWebVHParamsState() webVHParamsState {
	return webVHParamsState{
		ttl: webVHDefaultTTL,
	}
}

// webVHParamsDelta tracks which parameter fields were explicitly present in one entry.
type webVHParamsDelta struct {
	hasMethod        bool
	method           string
	hasSCID          bool
	scid             string
	hasUpdateKeys    bool
	updateKeys       []string
	hasNextKeyHashes bool
	nextKeyHashes    []string
	hasWitness       bool
	witness          *WebVHWitness // nil when explicitly cleared ({} or null)
	hasWatchers      bool
	watchers         []string
	hasPortable      bool
	portable         bool
	hasDeactivated   bool
	deactivated      bool
	hasTTL           bool
	ttl              int64
}

// dataIntegrityProof represents a W3C Data Integrity proof in a did:webvh log or witness file.
type dataIntegrityProof struct {
	ID                 string `json:"id,omitempty"`
	Type               string `json:"type"`
	Cryptosuite        string `json:"cryptosuite"`
	VerificationMethod string `json:"verificationMethod"`
	Created            string `json:"created,omitempty"`
	Expires            string `json:"expires,omitempty"`
	ProofPurpose       string `json:"proofPurpose"`
	ProofValue         string `json:"proofValue"`
}

// verifyWebVHLog parses and cryptographically verifies every entry in a did.jsonl log.
func verifyWebVHLog(expectedDID, expectedSCID string, logBytes []byte, now time.Time) (*verifiedWebVHLog, error) {
	lines := splitJSONLines(logBytes)
	if len(lines) == 0 {
		return nil, fmt.Errorf("%w: empty DID log", ErrInvalidDIDLog)
	}

	active := defaultWebVHParamsState()
	verified := &verifiedWebVHLog{
		scid:    expectedSCID,
		entries: make([]*verifiedWebVHEntry, 0, len(lines)),
	}

	var prevVersionID string
	var prevVersionTime time.Time
	var prevStateID string
	didMatchCount := 0

	for i, line := range lines {
		if active.deactivated {
			return nil, fmt.Errorf("%w: entry %d appears after deactivation", ErrInvalidDIDLog, i+1)
		}

		entry, newActive, stateID, err := verifyWebVHEntry(
			i, line, expectedSCID, prevVersionID, prevVersionTime, prevStateID, &active, now,
		)
		if err != nil {
			return nil, fmt.Errorf("%w: entry %d: %w", ErrInvalidDIDLog, i+1, err)
		}

		if stateID == expectedDID {
			didMatchCount++
		}
		if entry.governingWitness != nil {
			verified.needsWitness = true
		}

		verified.entries = append(verified.entries, entry)
		active = newActive
		prevVersionID = entry.versionID
		prevVersionTime = entry.versionTime
		prevStateID = stateID
	}

	if didMatchCount == 0 {
		return nil, fmt.Errorf("%w: no log entry matches requested DID %q", ErrInvalidDIDLog, expectedDID)
	}
	// Require the latest log entry's state.id to match expectedDID so an
	// attacker controlling an earlier domain cannot spoof a victim domain via
	// a portable rename without ever hosting the log at the victim's domain.
	if prevStateID != expectedDID {
		return nil, fmt.Errorf("%w: latest entry state.id %q does not match requested DID %q", ErrInvalidDIDLog, prevStateID, expectedDID)
	}
	return verified, nil
}

// splitJSONLines splits a JSONL byte slice into non-empty trimmed lines.
func splitJSONLines(data []byte) [][]byte {
	rawLines := bytes.Split(data, []byte("\n"))
	out := make([][]byte, 0, len(rawLines))
	for _, line := range rawLines {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			out = append(out, trimmed)
		}
	}
	return out
}

// verifyWebVHEntry validates a single log entry against its predecessor state.
func verifyWebVHEntry(
	idx int,
	rawLine []byte,
	expectedSCID string,
	prevVersionID string,
	prevVersionTime time.Time,
	prevStateID string,
	prevActive *webVHParamsState,
	now time.Time,
) (*verifiedWebVHEntry, webVHParamsState, string, error) {
	// Validate strict RFC 8785 JSON rules (no duplicate object keys, no lone
	// Unicode surrogates) before unmarshaling into a Go map.
	if _, err := jcs.Canonicalize(rawLine); err != nil {
		return nil, webVHParamsState{}, "", fmt.Errorf("invalid JSON: %w", err)
	}

	var rawObj map[string]json.RawMessage
	if err := json.Unmarshal(rawLine, &rawObj); err != nil {
		return nil, webVHParamsState{}, "", fmt.Errorf("parse JSON object: %w", err)
	}

	versionID, versionNum, entryHash, err := parseEntryVersionID(rawObj, idx+1)
	if err != nil {
		return nil, webVHParamsState{}, "", err
	}

	versionTimeStr, versionTime, err := parseEntryVersionTime(rawObj, prevVersionTime, now)
	if err != nil {
		return nil, webVHParamsState{}, "", err
	}

	delta, err := parseWebVHParams(rawObj["parameters"])
	if err != nil {
		return nil, webVHParamsState{}, "", fmt.Errorf("parameters: %w", err)
	}

	newActive, err := applyAndValidateParams(idx, &delta, prevActive, expectedSCID)
	if err != nil {
		return nil, webVHParamsState{}, "", err
	}

	if cryptoErr := verifyEntryCrypto(idx, entryHash, prevVersionID, rawObj, prevActive, &newActive, now); cryptoErr != nil {
		return nil, webVHParamsState{}, "", cryptoErr
	}

	stateRaw := rawObj["state"]
	stateID, err := validateEntryState(stateRaw, expectedSCID, prevStateID, newActive.portable)
	if err != nil {
		return nil, webVHParamsState{}, "", err
	}

	entry := &verifiedWebVHEntry{
		versionNumber:    versionNum,
		versionID:        versionID,
		versionTimeStr:   versionTimeStr,
		versionTime:      versionTime,
		stateRaw:         stateRaw,
		activeParams:     newActive,
		governingWitness: selectGoverningWitness(prevActive, &newActive),
	}
	return entry, newActive, stateID, nil
}

func verifyEntryCrypto(
	idx int,
	entryHash string,
	prevVersionID string,
	rawObj map[string]json.RawMessage,
	prevActive *webVHParamsState,
	newActive *webVHParamsState,
	now time.Time,
) error {
	if idx == 0 {
		if err := verifySCID(newActive.scid, rawObj); err != nil {
			return err
		}
	}
	predecessor := prevVersionID
	if idx == 0 {
		predecessor = newActive.scid
	}
	if err := verifyEntryHash(entryHash, predecessor, rawObj); err != nil {
		return err
	}
	signingKeys := activeSigningKeys(idx, prevActive, newActive)
	return verifyEntryProofs(rawObj, signingKeys, now)
}

func selectGoverningWitness(prevActive, newActive *webVHParamsState) *WebVHWitness {
	if prevActive.witness != nil && len(prevActive.witness.Witnesses) > 0 {
		return prevActive.witness
	}
	if newActive.witness != nil && len(newActive.witness.Witnesses) > 0 {
		return newActive.witness
	}
	return nil
}

func parseEntryVersionID(rawObj map[string]json.RawMessage, expectedNum int) (versionID string, num int, entryHash string, err error) {
	rawVID, ok := rawObj["versionId"]
	if !ok {
		return "", 0, "", errors.New("missing versionId")
	}
	if err = json.Unmarshal(rawVID, &versionID); err != nil || versionID == "" {
		return "", 0, "", errors.New("invalid versionId")
	}
	if strings.Count(versionID, "-") != 1 {
		return "", 0, "", fmt.Errorf("versionId %q must contain exactly one '-'", versionID)
	}
	numStr, hashStr, _ := strings.Cut(versionID, "-")
	if numStr != strconv.Itoa(expectedNum) {
		return "", 0, "", fmt.Errorf("expected version number %d, got %q", expectedNum, numStr)
	}
	num = expectedNum
	if err := validateSHA256Multihash(hashStr); err != nil {
		return "", 0, "", fmt.Errorf("entryHash %q: %w", hashStr, err)
	}
	return versionID, num, hashStr, nil
}

func parseEntryVersionTime(rawObj map[string]json.RawMessage, prevTime, now time.Time) (string, time.Time, error) {
	rawVT, ok := rawObj["versionTime"]
	if !ok {
		return "", time.Time{}, errors.New("missing versionTime")
	}
	var vtStr string
	if err := json.Unmarshal(rawVT, &vtStr); err != nil || vtStr == "" {
		return "", time.Time{}, errors.New("invalid versionTime")
	}
	vt, err := parseStrictUTC(vtStr)
	if err != nil {
		return "", time.Time{}, err
	}
	if !prevTime.IsZero() && !vt.After(prevTime) {
		return "", time.Time{}, fmt.Errorf("versionTime %s must be strictly after previous %s", vtStr, prevTime.Format(time.RFC3339))
	}
	if vt.After(now.Add(webVHFutureSkew)) {
		return "", time.Time{}, fmt.Errorf("versionTime %s is too far in the future", vtStr)
	}
	return vtStr, vt, nil
}

// parseStrictUTC parses an ISO8601/RFC3339 timestamp requiring explicit UTC ("Z" or "+00:00").
func parseStrictUTC(s string) (time.Time, error) {
	if !strings.HasSuffix(s, "Z") && !strings.HasSuffix(s, "+00:00") {
		return time.Time{}, fmt.Errorf("versionTime %q must be UTC with explicit Z or +00:00", s)
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse versionTime %q: %w", s, err)
	}
	return t.UTC(), nil
}

// parseWebVHParams decodes the parameters object of a log entry, rejecting
// unknown keys and validating individual field types.
func parseWebVHParams(raw json.RawMessage) (webVHParamsDelta, error) {
	var delta webVHParamsDelta
	if len(raw) == 0 {
		return delta, errors.New("missing parameters object")
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return delta, errors.New("parameters must be a JSON object")
	}
	for k, v := range obj {
		if err := parseSingleWebVHParam(&delta, k, bytes.TrimSpace(v)); err != nil {
			return delta, err
		}
	}
	return delta, nil
}

func parseSingleWebVHParam(delta *webVHParamsDelta, key string, val []byte) error {
	isNull := bytes.Equal(val, []byte("null"))
	switch key {
	case "method":
		delta.hasMethod = true
		return parseNonNullString(val, isNull, "method", &delta.method)
	case "scid":
		delta.hasSCID = true
		return parseNonNullString(val, isNull, "scid", &delta.scid)
	case "updateKeys":
		delta.hasUpdateKeys = true
		return parseNullableStringSlice(val, isNull, &delta.updateKeys)
	case "nextKeyHashes":
		delta.hasNextKeyHashes = true
		return parseNullableStringSlice(val, isNull, &delta.nextKeyHashes)
	case "witness":
		delta.hasWitness = true
		return parseWitnessParam(delta, val, isNull)
	case "watchers":
		delta.hasWatchers = true
		return parseNullableStringSlice(val, isNull, &delta.watchers)
	case "portable":
		delta.hasPortable = true
		return parseNullableBool(val, isNull, &delta.portable)
	case "deactivated":
		delta.hasDeactivated = true
		return parseNullableBool(val, isNull, &delta.deactivated)
	case "ttl":
		delta.hasTTL = true
		return parseTTLParam(delta, val, isNull)
	default:
		return fmt.Errorf("unknown parameter %q", key)
	}
}

func parseNonNullString(val []byte, isNull bool, name string, dst *string) error {
	if isNull {
		return fmt.Errorf("%s cannot be null", name)
	}
	return json.Unmarshal(val, dst)
}

func parseNullableStringSlice(val []byte, isNull bool, dst *[]string) error {
	if isNull {
		*dst = nil
		return nil
	}
	return json.Unmarshal(val, dst)
}

func parseNullableBool(val []byte, isNull bool, dst *bool) error {
	if isNull {
		*dst = false
		return nil
	}
	return json.Unmarshal(val, dst)
}

func parseTTLParam(delta *webVHParamsDelta, val []byte, isNull bool) error {
	if isNull {
		delta.ttl = webVHDefaultTTL
		return nil
	}
	var n int64
	if err := json.Unmarshal(val, &n); err != nil {
		return fmt.Errorf("ttl must be an integer: %w", err)
	}
	if n < 0 || n > webVHMaxTTL {
		return fmt.Errorf("ttl %d out of range [0, %d]", n, webVHMaxTTL)
	}
	delta.ttl = n
	return nil
}

func parseWitnessParam(delta *webVHParamsDelta, val []byte, isNull bool) error {
	if isNull {
		delta.witness = nil
		return nil
	}
	var rawObj map[string]json.RawMessage
	if err := json.Unmarshal(val, &rawObj); err != nil {
		return fmt.Errorf("witness must be a JSON object: %w", err)
	}
	if len(rawObj) == 0 {
		delta.witness = nil
		return nil
	}

	// Strictly parse threshold as a JSON integer (reject floats/strings/missing).
	rawThresh, ok := rawObj["threshold"]
	if !ok {
		return errors.New("witness missing threshold")
	}
	var threshold int
	if err := json.Unmarshal(rawThresh, &threshold); err != nil || threshold < 1 {
		return errors.New("witness threshold must be an integer >= 1")
	}

	rawList, ok := rawObj["witnesses"]
	if !ok {
		return errors.New("witness missing witnesses array")
	}
	var list []WebVHWitnessEntry
	if err := json.Unmarshal(rawList, &list); err != nil || len(list) == 0 {
		return errors.New("witnesses must be a non-empty array")
	}

	if err := validateWitnessEntries(threshold, list); err != nil {
		return err
	}
	delta.witness = &WebVHWitness{
		Threshold: threshold,
		Witnesses: list,
	}
	return nil
}

func validateWitnessEntries(threshold int, list []WebVHWitnessEntry) error {
	seen := make(map[string]struct{}, len(list))
	for _, entry := range list {
		if entry.ID == "" {
			return errors.New("witness entry missing id")
		}
		// Deduplicate by multikey so "did:key:<mk>" and "<mk>" cannot double-count one key.
		mk := strings.TrimPrefix(entry.ID, "did:key:")
		if _, err := decodeEd25519Multikey(mk); err != nil {
			return fmt.Errorf("invalid witness key %q: %w", entry.ID, err)
		}
		if _, dup := seen[mk]; dup {
			return fmt.Errorf("duplicate witness id %q", entry.ID)
		}
		seen[mk] = struct{}{}
	}
	if threshold > len(seen) {
		return fmt.Errorf("witness threshold %d exceeds distinct witness count %d", threshold, len(seen))
	}
	return nil
}

func applyAndValidateParams(idx int, delta *webVHParamsDelta, prev *webVHParamsState, expectedSCID string) (webVHParamsState, error) {
	if idx == 0 {
		if err := validateFirstEntryDelta(delta, expectedSCID); err != nil {
			return webVHParamsState{}, err
		}
	} else {
		if err := validateSubsequentEntryDelta(delta, prev); err != nil {
			return webVHParamsState{}, err
		}
	}

	// Validate updateKeys and nextKeyHashes formats whenever explicitly provided.
	for _, k := range delta.updateKeys {
		if _, err := decodeEd25519Multikey(k); err != nil {
			return webVHParamsState{}, fmt.Errorf("invalid updateKey %q: %w", k, err)
		}
	}
	for _, h := range delta.nextKeyHashes {
		if err := validateSHA256Multihash(h); err != nil {
			return webVHParamsState{}, fmt.Errorf("invalid nextKeyHash %q: %w", h, err)
		}
	}

	return mergeWebVHParams(prev, delta), nil
}

func validateFirstEntryDelta(delta *webVHParamsDelta, expectedSCID string) error {
	if !delta.hasMethod || delta.method != webVHMethodV1 {
		return fmt.Errorf("unsupported or missing method %q (only %q is supported)", delta.method, webVHMethodV1)
	}
	if !delta.hasSCID {
		return errors.New("first entry must specify scid")
	}
	if err := validateSCIDFormat(delta.scid); err != nil {
		return err
	}
	if delta.scid != expectedSCID {
		return fmt.Errorf("first entry scid %q does not match requested DID SCID %q", delta.scid, expectedSCID)
	}
	if !delta.hasUpdateKeys || len(delta.updateKeys) == 0 {
		return errors.New("first entry must specify non-empty updateKeys")
	}
	return nil
}

func validateSubsequentEntryDelta(delta *webVHParamsDelta, prev *webVHParamsState) error {
	if delta.hasSCID {
		return errors.New("scid must only appear in the first entry")
	}
	if delta.hasMethod && delta.method != webVHMethodV1 {
		return fmt.Errorf("unsupported method %q (only %q is supported)", delta.method, webVHMethodV1)
	}
	if delta.hasPortable && delta.portable {
		return errors.New("portable: true is only permitted in the first entry")
	}

	// Pre-rotation enforcement when previous entry committed nextKeyHashes.
	if len(prev.nextKeyHashes) > 0 {
		if !delta.hasUpdateKeys || len(delta.updateKeys) == 0 {
			return errors.New("pre-rotation active: updateKeys must be explicitly provided and non-empty")
		}
		if !delta.hasNextKeyHashes {
			return errors.New("pre-rotation active: nextKeyHashes must be explicitly provided")
		}
		allowedHashes := make(map[string]struct{}, len(prev.nextKeyHashes))
		for _, h := range prev.nextKeyHashes {
			allowedHashes[h] = struct{}{}
		}
		for _, key := range delta.updateKeys {
			h := sha256Multihash([]byte(key))
			if _, ok := allowedHashes[h]; !ok {
				return fmt.Errorf("pre-rotation: updateKey %q hash %q not in previous nextKeyHashes", key, h)
			}
		}
	}
	return nil
}

func mergeWebVHParams(prev *webVHParamsState, delta *webVHParamsDelta) webVHParamsState {
	next := *prev
	if delta.hasSCID {
		next.scid = delta.scid
	}
	if delta.hasUpdateKeys {
		next.updateKeys = delta.updateKeys
	}
	if delta.hasNextKeyHashes {
		next.nextKeyHashes = delta.nextKeyHashes
	}
	if delta.hasWitness {
		next.witness = delta.witness
	}
	if delta.hasWatchers {
		next.watchers = delta.watchers
	}
	if delta.hasPortable {
		next.portable = delta.portable
	}
	if delta.hasDeactivated {
		next.deactivated = delta.deactivated
	}
	if delta.hasTTL {
		next.ttl = delta.ttl
	}
	return next
}

// activeSigningKeys determines which updateKeys are authorized to sign entry idx.
func activeSigningKeys(idx int, prev, current *webVHParamsState) []string {
	if idx == 0 || len(prev.nextKeyHashes) > 0 {
		return current.updateKeys
	}
	return prev.updateKeys
}

// validateEntryState validates the state DID Document's id, SCID immutability,
// and portability rules.
func validateEntryState(stateRaw json.RawMessage, expectedSCID, prevStateID string, portable bool) (string, error) {
	if len(stateRaw) == 0 {
		return "", errors.New("missing state")
	}
	var probe struct {
		ID          string   `json:"id"`
		AlsoKnownAs []string `json:"alsoKnownAs"`
	}
	if err := json.Unmarshal(stateRaw, &probe); err != nil {
		return "", fmt.Errorf("parse state: %w", err)
	}
	if probe.ID == "" {
		return "", errors.New("state missing id")
	}
	// state.id must be a valid bare did:webvh DID (no path/query/fragment).
	if strings.ContainsAny(probe.ID, "/?#") {
		return "", fmt.Errorf("state.id %q must be a bare DID without path, query, or fragment", probe.ID)
	}
	// Validate syntax and SCID immutability (allowLoopback=true here so local dev DIDs validate).
	stateSCID, _, _, err := parseBareWebVHDID(probe.ID, true)
	if err != nil {
		return "", fmt.Errorf("invalid state.id %q: %w", probe.ID, err)
	}
	if stateSCID != expectedSCID {
		return "", fmt.Errorf("state.id SCID %q does not match expected SCID %q", stateSCID, expectedSCID)
	}

	if prevStateID != "" && probe.ID != prevStateID {
		if !portable {
			return "", fmt.Errorf("state.id changed from %q to %q but portable is false", prevStateID, probe.ID)
		}
		if !slices.Contains(probe.AlsoKnownAs, prevStateID) {
			return "", fmt.Errorf("portable rename from %q to %q missing prior DID in alsoKnownAs", prevStateID, probe.ID)
		}
	}
	return probe.ID, nil
}

// verifySCID verifies the self-certifying identifier of the first log entry.
func verifySCID(scid string, rawObj map[string]json.RawMessage) error {
	prelim := copyWithoutProof(rawObj)
	prelim["versionId"] = json.RawMessage(`"` + webVHSCIDHolder + `"`)

	encoded, err := json.Marshal(prelim)
	if err != nil {
		return fmt.Errorf("marshal preliminary entry: %w", err)
	}
	canon, err := jcs.Canonicalize(encoded)
	if err != nil {
		return fmt.Errorf("canonicalize preliminary entry: %w", err)
	}

	// Replace every occurrence of the SCID with {SCID}, then re-canonicalize.
	replaced := bytes.ReplaceAll(canon, []byte(scid), []byte(webVHSCIDHolder))
	finalCanon, err := jcs.Canonicalize(replaced)
	if err != nil {
		return fmt.Errorf("re-canonicalize SCID input: %w", err)
	}

	computed := sha256Multihash(finalCanon)
	if computed != scid {
		return fmt.Errorf("SCID mismatch: computed %q, expected %q", computed, scid)
	}
	return nil
}

// verifyEntryHash verifies the entryHash of a log entry against its predecessor versionId.
func verifyEntryHash(expectedHash, predecessorVersionID string, rawObj map[string]json.RawMessage) error {
	entry := copyWithoutProof(rawObj)
	predJSON, err := json.Marshal(predecessorVersionID)
	if err != nil {
		return fmt.Errorf("marshal predecessor versionId: %w", err)
	}
	entry["versionId"] = predJSON

	encoded, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal entry for hash: %w", err)
	}
	canon, err := jcs.Canonicalize(encoded)
	if err != nil {
		return fmt.Errorf("canonicalize entry for hash: %w", err)
	}

	computed := sha256Multihash(canon)
	if computed != expectedHash {
		return fmt.Errorf("entryHash mismatch: computed %q, expected %q", computed, expectedHash)
	}
	return nil
}

// verifyEntryProofs verifies the Data Integrity proof(s) on a log entry.
func verifyEntryProofs(rawObj map[string]json.RawMessage, signingKeys []string, now time.Time) error {
	if len(signingKeys) == 0 {
		return errors.New("no active updateKeys")
	}
	rawProof, ok := rawObj["proof"]
	if !ok || len(rawProof) == 0 {
		return errors.New("missing proof")
	}
	proofList, err := parseProofList(rawProof)
	if err != nil {
		return fmt.Errorf("parse proof: %w", err)
	}
	if len(proofList) == 0 {
		return errors.New("empty proof array")
	}
	if len(proofList) > maxProofsPerEntry {
		return fmt.Errorf("proof count %d exceeds limit %d", len(proofList), maxProofsPerEntry)
	}

	// Canonicalize and hash the entry body once before verifying proofs to prevent
	// quadratic JCS work when an entry carries multiple proofs.
	docWithoutProof, err := json.Marshal(copyWithoutProof(rawObj))
	if err != nil {
		return fmt.Errorf("marshal document without proof: %w", err)
	}
	docHash, err := hashJCSDocument(docWithoutProof)
	if err != nil {
		return err
	}

	allowedKeys := make(map[string]struct{}, len(signingKeys))
	for _, k := range signingKeys {
		allowedKeys[k] = struct{}{}
	}
	seenSigners := make(map[string]struct{}, len(proofList))
	for _, proofRaw := range proofList {
		multikey, err := verifyDataIntegrityProofWithDocHash(proofRaw, docHash, allowedKeys, now)
		if err != nil {
			return err
		}
		if _, dup := seenSigners[multikey]; dup {
			return fmt.Errorf("duplicate proof from signing key %q", multikey)
		}
		seenSigners[multikey] = struct{}{}
	}
	return nil
}

// parseProofList accepts either a single JSON proof object or a JSON array of proof objects.
func parseProofList(raw json.RawMessage) ([]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty proof")
	}
	if trimmed[0] == '[' {
		var list []json.RawMessage
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, err
		}
		return list, nil
	}
	if trimmed[0] == '{' {
		return []json.RawMessage{trimmed}, nil
	}
	return nil, errors.New("proof must be a JSON object or array")
}

// hashJCSDocument computes SHA256(JCS(docJSON)).
func hashJCSDocument(docJSON []byte) ([sha256.Size]byte, error) {
	docCanon, err := jcs.Canonicalize(docJSON)
	if err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("canonicalize document: %w", err)
	}
	return sha256.Sum256(docCanon), nil
}

// verifyDataIntegrityProofWithDocHash verifies an eddsa-jcs-2022 Data Integrity
// proof against a precomputed SHA256(JCS(doc)) digest. If allowedKeys is non-nil,
// unauthorized keys are rejected before any JCS or signature verification.
func verifyDataIntegrityProofWithDocHash(proofRaw []byte, docHash [sha256.Size]byte, allowedKeys map[string]struct{}, now time.Time) (string, error) {
	var proof dataIntegrityProof
	if err := json.Unmarshal(proofRaw, &proof); err != nil {
		return "", fmt.Errorf("unmarshal proof: %w", err)
	}
	if err := validateProofMetadata(&proof, now); err != nil {
		return "", err
	}

	multikey, err := extractVerifiedDidKeyMultikey(proof.VerificationMethod)
	if err != nil {
		return "", err
	}
	if allowedKeys != nil {
		if _, ok := allowedKeys[multikey]; !ok {
			return "", fmt.Errorf("signing key %q is not authorized", multikey)
		}
	}
	pubKey, err := decodeEd25519Multikey(multikey)
	if err != nil {
		return "", fmt.Errorf("decode verificationMethod key: %w", err)
	}

	sig, err := decodeMultibaseBase58(proof.ProofValue)
	if err != nil {
		return "", fmt.Errorf("decode proofValue: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return "", fmt.Errorf("invalid Ed25519 signature length %d", len(sig))
	}

	hashData, err := buildEddsaJCS2022HashDataFromDocHash(proofRaw, docHash)
	if err != nil {
		return "", err
	}
	if !ed25519.Verify(pubKey, hashData, sig) {
		return "", errors.New("data integrity proof signature invalid")
	}
	return multikey, nil
}

func validateProofMetadata(proof *dataIntegrityProof, now time.Time) error {
	if proof.Type != diProofType {
		return fmt.Errorf("unsupported proof type %q", proof.Type)
	}
	if proof.Cryptosuite != diCryptosuite {
		return fmt.Errorf("unsupported cryptosuite %q (expected %q)", proof.Cryptosuite, diCryptosuite)
	}
	if proof.ProofPurpose != diProofPurpose {
		return fmt.Errorf("unsupported proofPurpose %q (expected %q)", proof.ProofPurpose, diProofPurpose)
	}
	if proof.Expires != "" {
		exp, err := time.Parse(time.RFC3339Nano, proof.Expires)
		if err != nil {
			return fmt.Errorf("parse proof expires %q: %w", proof.Expires, err)
		}
		if now.After(exp) {
			return fmt.Errorf("proof expired at %s", proof.Expires)
		}
	}
	return nil
}

// buildEddsaJCS2022HashDataFromDocHash computes SHA256(JCS(proofConfig)) || docHash
// per W3C Data Integrity EdDSA Cryptosuites v1.0 (eddsa-jcs-2022).
func buildEddsaJCS2022HashDataFromDocHash(proofRaw []byte, docHash [sha256.Size]byte) ([]byte, error) {
	var proofMap map[string]json.RawMessage
	if err := json.Unmarshal(proofRaw, &proofMap); err != nil {
		return nil, fmt.Errorf("parse proof object: %w", err)
	}
	delete(proofMap, "proofValue")

	proofConfigJSON, err := json.Marshal(proofMap)
	if err != nil {
		return nil, fmt.Errorf("marshal proof config: %w", err)
	}
	proofCanon, err := jcs.Canonicalize(proofConfigJSON)
	if err != nil {
		return nil, fmt.Errorf("canonicalize proof config: %w", err)
	}

	proofHash := sha256.Sum256(proofCanon)
	out := make([]byte, sha256.Size*2)
	copy(out[:sha256.Size], proofHash[:])
	copy(out[sha256.Size:], docHash[:])
	return out, nil
}

// signDataIntegrityProof signs docJSON using eddsa-jcs-2022 and returns the
// populated dataIntegrityProof.
func signDataIntegrityProof(priv ed25519.PrivateKey, multikey string, created time.Time, docJSON []byte) (*dataIntegrityProof, error) {
	proof := &dataIntegrityProof{
		Type:               diProofType,
		Cryptosuite:        diCryptosuite,
		VerificationMethod: "did:key:" + multikey + "#" + multikey,
		Created:            created.UTC().Format(time.RFC3339),
		ProofPurpose:       diProofPurpose,
	}
	proofConfigJSON, err := json.Marshal(proof)
	if err != nil {
		return nil, fmt.Errorf("marshal proof config: %w", err)
	}
	docHash, err := hashJCSDocument(docJSON)
	if err != nil {
		return nil, err
	}
	hashData, err := buildEddsaJCS2022HashDataFromDocHash(proofConfigJSON, docHash)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, hashData)
	proof.ProofValue = "z" + base58.Encode(sig)
	return proof, nil
}

// extractVerifiedDidKeyMultikey parses did:key:<multikey>#<multikey> and
// enforces that body and fragment are byte-for-byte identical per spec.
func extractVerifiedDidKeyMultikey(vm string) (string, error) {
	const prefix = "did:key:"
	if !strings.HasPrefix(vm, prefix) {
		return "", fmt.Errorf("verificationMethod %q must be a did:key DID URL", vm)
	}
	rest := vm[len(prefix):]
	body, frag, hasFrag := strings.Cut(rest, "#")
	if !hasFrag || body == "" || frag == "" {
		return "", fmt.Errorf("verificationMethod %q must have form did:key:<multikey>#<multikey>", vm)
	}
	if body != frag {
		return "", fmt.Errorf("verificationMethod %q body and fragment mismatch", vm)
	}
	return body, nil
}

// decodeEd25519Multikey decodes a z-prefixed base58btc Ed25519 multikey.
func decodeEd25519Multikey(mk string) (ed25519.PublicKey, error) {
	raw, err := decodeMultibaseBase58(mk)
	if err != nil {
		return nil, err
	}
	codec, n := binary.Uvarint(raw)
	if n <= 0 || codec != multicodecEd25519 {
		return nil, fmt.Errorf("expected Ed25519 multicodec 0xed, got 0x%x", codec)
	}
	keyBytes := raw[n:]
	if len(keyBytes) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid Ed25519 public key length %d", len(keyBytes))
	}
	return ed25519.PublicKey(keyBytes), nil
}

func decodeMultibaseBase58(s string) ([]byte, error) {
	if len(s) < 2 || s[0] != 'z' {
		return nil, errors.New("missing multibase 'z' prefix")
	}
	return base58.Decode(s[1:])
}

// sha256Multihash computes base58btc(0x12 || 0x20 || SHA256(data)).
func sha256Multihash(data []byte) string {
	sum := sha256.Sum256(data)
	mh := make([]byte, sha256MultihashLen)
	mh[0] = multihashSHA256
	mh[1] = multihashSHA256Len
	copy(mh[2:], sum[:])
	return base58.Encode(mh)
}

func validateSCIDFormat(scid string) error {
	if len(scid) != webVHSCIDLen {
		return fmt.Errorf("SCID %q must be %d base58btc characters", scid, webVHSCIDLen)
	}
	return validateSHA256Multihash(scid)
}

func validateSHA256Multihash(encoded string) error {
	decoded, err := base58.Decode(encoded)
	if err != nil {
		return fmt.Errorf("invalid base58btc: %w", err)
	}
	if len(decoded) != sha256MultihashLen || decoded[0] != multihashSHA256 || decoded[1] != multihashSHA256Len {
		return errors.New("must be a SHA-256 multihash (0x12 0x20 + 32 bytes)")
	}
	return nil
}

func copyWithoutProof(rawObj map[string]json.RawMessage) map[string]json.RawMessage {
	cp := maps.Clone(rawObj)
	delete(cp, "proof")
	return cp
}

// witnessProofFileEntry matches one object in did-witness.json.
type witnessProofFileEntry struct {
	VersionID string            `json:"versionId"`
	Proof     []json.RawMessage `json:"proof"`
}

// verifyWebVHWitnesses verifies did-witness.json proofs against every log entry
// that has an active governing witness configuration.
func verifyWebVHWitnesses(entries []*verifiedWebVHEntry, witnessBytes []byte, now time.Time) error {
	var fileEntries []witnessProofFileEntry
	if err := json.Unmarshal(witnessBytes, &fileEntries); err != nil {
		return fmt.Errorf("%w: parse did-witness.json: %w", ErrInvalidDIDLog, err)
	}

	publishedVersions := make(map[string]int, len(entries))
	allAuthorized := make(map[string]struct{})
	for _, e := range entries {
		publishedVersions[e.versionID] = e.versionNumber
		if e.governingWitness == nil {
			continue
		}
		for _, w := range e.governingWitness.Witnesses {
			allAuthorized[strings.TrimPrefix(w.ID, "did:key:")] = struct{}{}
		}
	}

	maxVersionBySigner, err := collectMaxWitnessVersionBySigner(fileEntries, publishedVersions, allAuthorized, now)
	if err != nil {
		return err
	}

	for _, e := range entries {
		if e.governingWitness == nil {
			continue
		}
		approvers := 0
		for _, w := range e.governingWitness.Witnesses {
			mk := strings.TrimPrefix(w.ID, "did:key:")
			if maxVersionBySigner[mk] >= e.versionNumber {
				approvers++
			}
		}
		if approvers < e.governingWitness.Threshold {
			return fmt.Errorf(
				"%w: insufficient witness approvals for %s: got %d, need %d",
				ErrInvalidDIDLog, e.versionID, approvers, e.governingWitness.Threshold,
			)
		}
	}
	return nil
}

func collectMaxWitnessVersionBySigner(
	fileEntries []witnessProofFileEntry,
	publishedVersions map[string]int,
	allAuthorized map[string]struct{},
	now time.Time,
) (map[string]int, error) {
	maxVersion := make(map[string]int, len(allAuthorized))
	verifiedCount := 0
	for _, fe := range fileEntries {
		vNum, ok := publishedVersions[fe.VersionID]
		if !ok {
			// Spec §Witness Proofs File: ignore proofs for unpublished versionIds.
			continue
		}
		docJSON, err := json.Marshal(struct {
			VersionID string `json:"versionId"`
		}{VersionID: fe.VersionID})
		if err != nil {
			continue
		}
		docHash, err := hashJCSDocument(docJSON)
		if err != nil {
			continue
		}
		for _, proofRaw := range fe.Proof {
			verifiedCount++
			if verifiedCount > maxWitnessProofs {
				return nil, fmt.Errorf("%w: witness proof count exceeds limit %d", ErrInvalidDIDLog, maxWitnessProofs)
			}
			mk, err := verifyDataIntegrityProofWithDocHash(proofRaw, docHash, allAuthorized, now)
			if err != nil {
				// Invalid individual proofs are ignored if remaining valid proofs meet threshold.
				continue
			}
			if vNum > maxVersion[mk] {
				maxVersion[mk] = vNum
			}
		}
	}
	return maxVersion, nil
}
