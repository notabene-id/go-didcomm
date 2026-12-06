package didcomm

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/notabene-id/go-didcomm/internal/jcs"
)

const testValidSCID = "QmXhVjFG6EBTosDastaaHMRypm2qSv4SMGctADsx878Yux"

func TestParseDIDWebVH_Valid(t *testing.T) {
	tests := []struct {
		name        string
		did         string
		loopback    bool
		wantLogURL  string
		wantWitness string
		wantBare    string
	}{
		{
			name:        "root domain",
			did:         "did:webvh:" + testValidSCID + ":example.com",
			wantLogURL:  "https://example.com/.well-known/did.jsonl",
			wantWitness: "https://example.com/.well-known/did-witness.json",
			wantBare:    "did:webvh:" + testValidSCID + ":example.com",
		},
		{
			name:        "subdomain",
			did:         "did:webvh:" + testValidSCID + ":issuer.example.com",
			wantLogURL:  "https://issuer.example.com/.well-known/did.jsonl",
			wantWitness: "https://issuer.example.com/.well-known/did-witness.json",
			wantBare:    "did:webvh:" + testValidSCID + ":issuer.example.com",
		},
		{
			name:        "path segments",
			did:         "did:webvh:" + testValidSCID + ":example.com:dids:issuer",
			wantLogURL:  "https://example.com/dids/issuer/did.jsonl",
			wantWitness: "https://example.com/dids/issuer/did-witness.json",
			wantBare:    "did:webvh:" + testValidSCID + ":example.com:dids:issuer",
		},
		{
			name:        "port and path",
			did:         "did:webvh:" + testValidSCID + ":example.com%3A3000:dids:issuer",
			wantLogURL:  "https://example.com:3000/dids/issuer/did.jsonl",
			wantWitness: "https://example.com:3000/dids/issuer/did-witness.json",
			wantBare:    "did:webvh:" + testValidSCID + ":example.com%3A3000:dids:issuer",
		},
		{
			name:        "lowercase percent-encoded port",
			did:         "did:webvh:" + testValidSCID + ":example.com%3a8443",
			wantLogURL:  "https://example.com:8443/.well-known/did.jsonl",
			wantWitness: "https://example.com:8443/.well-known/did-witness.json",
			wantBare:    "did:webvh:" + testValidSCID + ":example.com%3a8443",
		},
		{
			name:        "internationalized domain and path",
			did:         "did:webvh:" + testValidSCID + ":jp納豆.例.jp:用户",
			wantLogURL:  "https://xn--jp-cd2fp15c.xn--fsq.jp/%E7%94%A8%E6%88%B7/did.jsonl",
			wantWitness: "https://xn--jp-cd2fp15c.xn--fsq.jp/%E7%94%A8%E6%88%B7/did-witness.json",
			wantBare:    "did:webvh:" + testValidSCID + ":jp納豆.例.jp:用户",
		},
		{
			name:        "with query and fragment",
			did:         "did:webvh:" + testValidSCID + ":example.com?versionNumber=2#key-1",
			wantLogURL:  "https://example.com/.well-known/did.jsonl",
			wantWitness: "https://example.com/.well-known/did-witness.json",
			wantBare:    "did:webvh:" + testValidSCID + ":example.com",
		},
		{
			name:        "localhost allowed when AllowLoopback is true",
			did:         "did:webvh:" + testValidSCID + ":localhost%3A8080",
			loopback:    true,
			wantLogURL:  "https://localhost:8080/.well-known/did.jsonl",
			wantWitness: "https://localhost:8080/.well-known/did-witness.json",
			wantBare:    "did:webvh:" + testValidSCID + ":localhost%3A8080",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseDIDWebVH(tt.did, tt.loopback)
			if err != nil {
				t.Fatalf("parseDIDWebVH(%q): %v", tt.did, err)
			}
			if got.logURL != tt.wantLogURL {
				t.Errorf("logURL = %q, want %q", got.logURL, tt.wantLogURL)
			}
			if got.witnessURL != tt.wantWitness {
				t.Errorf("witnessURL = %q, want %q", got.witnessURL, tt.wantWitness)
			}
			if got.bareDID != tt.wantBare {
				t.Errorf("bareDID = %q, want %q", got.bareDID, tt.wantBare)
			}
		})
	}
}

func TestParseDIDWebVH_Invalid(t *testing.T) {
	tests := []struct {
		name string
		did  string
	}{
		{"wrong method", "did:web:example.com"},
		{"empty specific id", "did:webvh:"},
		{"missing domain", "did:webvh:" + testValidSCID},
		{"placeholder scid", "did:webvh:{SCID}:example.com"},
		{"short scid", "did:webvh:QmShort:example.com"},
		{"ipv4 address", "did:webvh:" + testValidSCID + ":127.0.0.1"},
		{"numeric ipv4", "did:webvh:" + testValidSCID + ":0x7f.0.0.1"},
		{"localhost without loopback", "did:webvh:" + testValidSCID + ":localhost"},
		{"port zero", "did:webvh:" + testValidSCID + ":example.com%3A0"},
		{"port too high", "did:webvh:" + testValidSCID + ":example.com%3A70000"},
		{"multiple ports", "did:webvh:" + testValidSCID + ":example.com%3A80%3A81"},
		{"bad percent encoding", "did:webvh:" + testValidSCID + ":example.com%ZZ"},
		{"empty path segment", "did:webvh:" + testValidSCID + ":example.com::alice"},
		{"dot path segment", "did:webvh:" + testValidSCID + ":example.com:."},
		{"dotdot path segment", "did:webvh:" + testValidSCID + ":example.com:.."},
		{"encoded slash in path", "did:webvh:" + testValidSCID + ":example.com:a%2Fb"},
		{"encoded backslash in path", "did:webvh:" + testValidSCID + ":example.com:a%5Cb"},
		{"encoded null in path", "did:webvh:" + testValidSCID + ":example.com:a%00b"},
		{"whitespace in path", "did:webvh:" + testValidSCID + ":example.com:%20alice"},
		{"invalid versionNumber", "did:webvh:" + testValidSCID + ":example.com?versionNumber=0"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := parseDIDWebVH(tt.did, false); err == nil {
				t.Fatalf("expected error for %q, got nil", tt.did)
			}
		})
	}
}

func TestGenerateDIDWebVH_AndResolve(t *testing.T) {
	doc, km, logLine, err := GenerateDIDWebVH(
		"example.com",
		"agents/alice",
		WithWebVHPortable(true),
		WithWebVHTTL(600),
		WithWebVHService(&Service{
			ID:              "#didcomm",
			Type:            ServiceTypeDIDCommMessaging,
			ServiceEndpoint: ServiceEndpoint{URI: "https://example.com/didcomm", Accept: []string{"didcomm/v2"}},
		}),
	)
	if err != nil {
		t.Fatalf("GenerateDIDWebVH: %v", err)
	}
	if !strings.HasPrefix(doc.ID, "did:webvh:") || !strings.HasSuffix(doc.ID, ":example.com:agents:alice") {
		t.Fatalf("unexpected DID: %q", doc.ID)
	}
	if km.DID != doc.ID {
		t.Fatalf("KeyMaterial.DID %q != doc.ID %q", km.DID, doc.ID)
	}
	if !strings.HasSuffix(string(logLine), "\n") {
		t.Fatalf("expected trailing newline in did.jsonl")
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/agents/alice/did.jsonl" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/jsonl")
		w.Write(logLine)
	}))
	defer srv.Close()

	res := newTestWebVHResolver(srv)
	result, err := res.ResolveWithMetadata(context.Background(), doc.ID)
	if err != nil {
		t.Fatalf("ResolveWithMetadata: %v", err)
	}
	if result.Document.ID != doc.ID {
		t.Fatalf("resolved ID = %q, want %q", result.Document.ID, doc.ID)
	}
	if !result.Metadata.Portable {
		t.Errorf("expected Portable=true")
	}
	if result.Metadata.TTL != 600 {
		t.Errorf("TTL = %d, want 600", result.Metadata.TTL)
	}
	if result.Metadata.Deactivated {
		t.Errorf("expected Deactivated=false")
	}
	ep, err := result.Document.FindDIDCommEndpoint()
	if err != nil || ep != "https://example.com/didcomm" {
		t.Fatalf("endpoint = %q, err = %v", ep, err)
	}
}

func TestDIDWebVHResolver_InteropFixtures(t *testing.T) {
	tests := []struct {
		name            string
		fixture         string
		hasWitness      bool
		wantDeactivated bool
		wantErr         bool
		wantVersionNum  string
	}{
		{
			name:           "python basic create",
			fixture:        "basic-create-python",
			wantVersionNum: "1-",
		},
		{
			name:           "typescript basic update",
			fixture:        "basic-update-ts",
			wantVersionNum: "2-",
		},
		{
			name:           "rust pre-rotation consume (3 entries)",
			fixture:        "pre-rotation-consume-rust",
			wantVersionNum: "3-",
		},
		{
			name:           "java key rotation",
			fixture:        "key-rotation-java-eecc",
			wantVersionNum: "2-",
		},
		{
			name:            "java deactivation",
			fixture:         "deactivate-java-eecc",
			wantDeactivated: true,
			wantVersionNum:  "2-",
		},
		{
			name:           "rust witness threshold",
			fixture:        "witness-threshold-rust",
			hasWitness:     true,
			wantVersionNum: "1-",
		},
		{
			name:           "rust witness update",
			fixture:        "witness-update-rust",
			hasWitness:     true,
			wantVersionNum: "2-",
		},
		{
			name:       "negative cross-DID witness replay (TS)",
			fixture:    "negative-cross-did-witness-replay-ts",
			hasWitness: true,
			wantErr:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logBytes, err := os.ReadFile(filepath.Join("testdata", "didwebvh", tt.fixture+".jsonl"))
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			var witnessBytes []byte
			if tt.hasWitness {
				witnessBytes, err = os.ReadFile(filepath.Join("testdata", "didwebvh", tt.fixture+".witness.json"))
				if err != nil {
					t.Fatalf("read witness fixture: %v", err)
				}
			}

			did := extractLastStateID(t, logBytes)
			srv := serveWebVHFixture(t, logBytes, witnessBytes)
			defer srv.Close()

			res := newTestWebVHResolver(srv)
			result, err := res.ResolveWithMetadata(context.Background(), did)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error for %s, got nil", tt.fixture)
				}
				if !errors.Is(err, ErrInvalidDIDLog) {
					t.Fatalf("expected ErrInvalidDIDLog, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ResolveWithMetadata(%s): %v", did, err)
			}
			if !strings.HasPrefix(result.Metadata.VersionID, tt.wantVersionNum) {
				t.Errorf("versionId = %q, want prefix %q", result.Metadata.VersionID, tt.wantVersionNum)
			}
			if result.Metadata.Deactivated != tt.wantDeactivated {
				t.Errorf("deactivated = %v, want %v", result.Metadata.Deactivated, tt.wantDeactivated)
			}

			if tt.wantDeactivated {
				if result.Document != nil {
					t.Fatalf("expected nil Document for deactivated DID")
				}
				// Resolve() must return ErrDIDDeactivated.
				if _, err := res.Resolve(context.Background(), did); !errors.Is(err, ErrDIDDeactivated) {
					t.Fatalf("Resolve(deactivated) err = %v, want ErrDIDDeactivated", err)
				}
				// Historical version query must still return version 1 document with Deactivated=true.
				hist, err := res.ResolveWithMetadata(context.Background(), did+"?versionNumber=1")
				if err != nil {
					t.Fatalf("historical resolve: %v", err)
				}
				if hist.Document == nil || !hist.Metadata.Deactivated {
					t.Fatalf("expected historical doc with Deactivated=true, got doc=%v meta=%+v", hist.Document, hist.Metadata)
				}
			} else if result.Document == nil || result.Document.ID != did {
				t.Fatalf("unexpected document: %+v", result.Document)
			}
		})
	}
}

func TestDIDWebVHResolver_QueryParameters(t *testing.T) {
	logBytes, err := os.ReadFile(filepath.Join("testdata", "didwebvh", "pre-rotation-consume-rust.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	did := extractLastStateID(t, logBytes)
	srv := serveWebVHFixture(t, logBytes, nil)
	defer srv.Close()

	res := newTestWebVHResolver(srv)

	// versionNumber=2
	r2, err := res.ResolveWithMetadata(context.Background(), did+"?versionNumber=2")
	if err != nil {
		t.Fatalf("versionNumber=2: %v", err)
	}
	if !strings.HasPrefix(r2.Metadata.VersionID, "2-") {
		t.Fatalf("got versionId %q, want 2-...", r2.Metadata.VersionID)
	}

	// versionId exact match
	rByID, err := res.ResolveWithMetadata(context.Background(), did+"?versionId="+r2.Metadata.VersionID)
	if err != nil {
		t.Fatalf("versionId: %v", err)
	}
	if rByID.Metadata.VersionID != r2.Metadata.VersionID {
		t.Fatalf("versionId mismatch: %q != %q", rByID.Metadata.VersionID, r2.Metadata.VersionID)
	}

	// versionTime between entry 1 (2000-01-01) and entry 2 (2000-01-02) -> returns entry 1
	rByTime, err := res.ResolveWithMetadata(context.Background(), did+"?versionTime=2000-01-01T12:00:00Z")
	if err != nil {
		t.Fatalf("versionTime: %v", err)
	}
	if !strings.HasPrefix(rByTime.Metadata.VersionID, "1-") {
		t.Fatalf("got versionId %q, want 1-...", rByTime.Metadata.VersionID)
	}

	// Not found queries
	for _, q := range []string{"?versionNumber=99", "?versionId=99-QmNonexistent", "?versionTime=1999-01-01T00:00:00Z"} {
		if _, err := res.ResolveWithMetadata(context.Background(), did+q); !errors.Is(err, ErrDIDNotFound) {
			t.Errorf("query %s: expected ErrDIDNotFound, got %v", q, err)
		}
	}
}

func TestDIDWebVHResolver_NegativeSecurityChecks(t *testing.T) {
	t.Run("tampered proof signature", func(t *testing.T) {
		doc, _, logLine, err := GenerateDIDWebVH("example.com", "")
		if err != nil {
			t.Fatal(err)
		}
		var obj map[string]any
		json.Unmarshal(logLine, &obj)
		proofs := obj["proof"].([]any)
		p0 := proofs[0].(map[string]any)
		// Flip last character of proofValue.
		pv := p0["proofValue"].(string)
		if pv[len(pv)-1] == '1' {
			p0["proofValue"] = pv[:len(pv)-1] + "2"
		} else {
			p0["proofValue"] = pv[:len(pv)-1] + "1"
		}
		tampered, _ := json.Marshal(obj)
		if _, err := verifyWebVHLog(doc.ID, extractSCID(doc.ID), tampered, time.Now()); !errors.Is(err, ErrInvalidDIDLog) {
			t.Fatalf("expected ErrInvalidDIDLog, got %v", err)
		}
	})

	t.Run("wrong cryptosuite rejected", func(t *testing.T) {
		doc, _, logLine, err := GenerateDIDWebVH("example.com", "")
		if err != nil {
			t.Fatal(err)
		}
		tampered := strings.Replace(string(logLine), "eddsa-jcs-2022", "ecdsa-jcs-2019", 1)
		if _, err := verifyWebVHLog(doc.ID, extractSCID(doc.ID), []byte(tampered), time.Now()); !errors.Is(err, ErrInvalidDIDLog) {
			t.Fatalf("expected ErrInvalidDIDLog, got %v", err)
		}
	})

	t.Run("unknown method rejected", func(t *testing.T) {
		doc, _, logLine, err := GenerateDIDWebVH("example.com", "")
		if err != nil {
			t.Fatal(err)
		}
		tampered := strings.Replace(string(logLine), "did:webvh:1.0", "did:webvh:99.0", 1)
		if _, err := verifyWebVHLog(doc.ID, extractSCID(doc.ID), []byte(tampered), time.Now()); !errors.Is(err, ErrInvalidDIDLog) {
			t.Fatalf("expected ErrInvalidDIDLog, got %v", err)
		}
	})

	t.Run("future versionTime rejected", func(t *testing.T) {
		doc, _, logLine, err := GenerateDIDWebVH("example.com", "")
		if err != nil {
			t.Fatal(err)
		}
		// Pretend resolver clock is 10 minutes in the past (beyond 5-minute skew).
		pastClock := time.Now().Add(-10 * time.Minute)
		if _, err := verifyWebVHLog(doc.ID, extractSCID(doc.ID), logLine, pastClock); !errors.Is(err, ErrInvalidDIDLog) {
			t.Fatalf("expected ErrInvalidDIDLog for future versionTime, got %v", err)
		}
	})

	t.Run("non-UTC versionTime rejected", func(t *testing.T) {
		if _, err := parseStrictUTC("2025-01-01T00:00:00+02:00"); err == nil {
			t.Fatal("expected error for non-UTC offset")
		}
		if _, err := parseStrictUTC("2025-01-01T00:00:00"); err == nil {
			t.Fatal("expected error for missing zone")
		}
		if _, err := parseStrictUTC("2025-01-01T00:00:00+00:00"); err != nil {
			t.Fatalf("expected +00:00 to be accepted: %v", err)
		}
	})

	t.Run("did:key body fragment mismatch rejected", func(t *testing.T) {
		pub1, _, _ := ed25519.GenerateKey(rand.Reader)
		pub2, _, _ := ed25519.GenerateKey(rand.Reader)
		mk1 := encodeDIDKeyFragment(multicodecEd25519, pub1)
		mk2 := encodeDIDKeyFragment(multicodecEd25519, pub2)
		if _, err := extractVerifiedDidKeyMultikey("did:key:" + mk1 + "#" + mk2); err == nil {
			t.Fatal("expected error for mismatched did:key body and fragment")
		}
	})

	t.Run("duplicate witness ids rejected", func(t *testing.T) {
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		mk := encodeDIDKeyFragment(multicodecEd25519, pub)
		wk := "did:key:" + mk
		raw := json.RawMessage(`{"threshold":1,"witnesses":[{"id":"` + wk + `"},{"id":"` + wk + `"}]}`)
		var delta webVHParamsDelta
		if err := parseWitnessParam(&delta, raw, false); err == nil {
			t.Fatal("expected error for duplicate witness IDs")
		}
		// Mixed did:key:<mk> and bare <mk> for the same key must also be rejected as duplicate.
		mixed := json.RawMessage(`{"threshold":2,"witnesses":[{"id":"` + wk + `"},{"id":"` + mk + `"}]}`)
		var delta2 webVHParamsDelta
		if err := parseWitnessParam(&delta2, mixed, false); err == nil {
			t.Fatal("expected error for duplicate witness key across did:key and bare multikey")
		}
	})

	t.Run("witness threshold exceeds count rejected", func(t *testing.T) {
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		wk := "did:key:" + encodeDIDKeyFragment(multicodecEd25519, pub)
		raw := json.RawMessage(`{"threshold":2,"witnesses":[{"id":"` + wk + `"}]}`)
		var delta webVHParamsDelta
		if err := parseWitnessParam(&delta, raw, false); err == nil {
			t.Fatal("expected error when threshold > witness count")
		}
	})

	t.Run("pre-rotation omitting updateKeys rejected", func(t *testing.T) {
		prev := webVHParamsState{
			nextKeyHashes: []string{"QmSomeHash"},
		}
		delta := webVHParamsDelta{hasNextKeyHashes: true, nextKeyHashes: []string{}}
		if err := validateSubsequentEntryDelta(&delta, &prev); err == nil {
			t.Fatal("expected error when updateKeys omitted during active pre-rotation")
		}
	})

	t.Run("pre-rotation omitting nextKeyHashes or uncommitted key rejected", func(t *testing.T) {
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		mk := encodeDIDKeyFragment(multicodecEd25519, pub)
		prev := webVHParamsState{
			nextKeyHashes: []string{sha256Multihash([]byte("other-key"))},
		}
		// Omitting nextKeyHashes
		d1 := webVHParamsDelta{hasUpdateKeys: true, updateKeys: []string{mk}}
		if err := validateSubsequentEntryDelta(&d1, &prev); err == nil {
			t.Fatal("expected error when nextKeyHashes omitted during active pre-rotation")
		}
		// Uncommitted updateKey
		d2 := webVHParamsDelta{hasUpdateKeys: true, updateKeys: []string{mk}, hasNextKeyHashes: true, nextKeyHashes: []string{}}
		if err := validateSubsequentEntryDelta(&d2, &prev); err == nil {
			t.Fatal("expected error when updateKey hash is not in previous nextKeyHashes")
		}
	})

	t.Run("portable true in subsequent entry rejected", func(t *testing.T) {
		prev := webVHParamsState{portable: true}
		delta := webVHParamsDelta{hasPortable: true, portable: true}
		if err := validateSubsequentEntryDelta(&delta, &prev); err == nil {
			t.Fatal("expected error when portable: true appears after first entry")
		}
	})

	t.Run("unauthorized Ed25519 signer rejected", func(t *testing.T) {
		doc, _, logLine, err := GenerateDIDWebVH("example.com", "")
		if err != nil {
			t.Fatal(err)
		}
		var obj map[string]json.RawMessage
		json.Unmarshal(logLine, &obj)
		delete(obj, "proof")
		unsigned, _ := json.Marshal(obj)
		roguePub, roguePriv, _ := ed25519.GenerateKey(rand.Reader)
		rogueMK := encodeDIDKeyFragment(multicodecEd25519, roguePub)
		proof, err := signDataIntegrityProof(roguePriv, rogueMK, time.Now(), unsigned)
		if err != nil {
			t.Fatal(err)
		}
		obj["proof"], _ = json.Marshal([]*dataIntegrityProof{proof})
		tampered, _ := json.Marshal(obj)
		if _, err := verifyWebVHLog(doc.ID, extractSCID(doc.ID), tampered, time.Now()); !errors.Is(err, ErrInvalidDIDLog) {
			t.Fatalf("expected ErrInvalidDIDLog for unauthorized signer, got %v", err)
		}
	})

	t.Run("tampered SCID and entryHash rejected", func(t *testing.T) {
		doc, _, logLine, err := GenerateDIDWebVH("example.com", "")
		if err != nil {
			t.Fatal(err)
		}
		// Tamper state.id / SCID
		scid := extractSCID(doc.ID)
		otherSCID := sha256Multihash([]byte("different-scid"))
		badSCID := strings.ReplaceAll(string(logLine), scid, otherSCID)
		badDID := strings.ReplaceAll(doc.ID, scid, otherSCID)
		if _, err := verifyWebVHLog(badDID, otherSCID, []byte(badSCID), time.Now()); !errors.Is(err, ErrInvalidDIDLog) {
			t.Fatalf("expected ErrInvalidDIDLog for tampered SCID, got %v", err)
		}
		// Tamper entryHash in versionId
		var obj map[string]json.RawMessage
		json.Unmarshal(logLine, &obj)
		obj["versionId"], _ = json.Marshal("1-" + sha256Multihash([]byte("wrong-hash")))
		badHash, _ := json.Marshal(obj)
		if _, err := verifyWebVHLog(doc.ID, scid, badHash, time.Now()); !errors.Is(err, ErrInvalidDIDLog) {
			t.Fatalf("expected ErrInvalidDIDLog for tampered entryHash, got %v", err)
		}
	})

	t.Run("duplicate top-level log key rejected", func(t *testing.T) {
		doc, _, logLine, err := GenerateDIDWebVH("example.com", "")
		if err != nil {
			t.Fatal(err)
		}
		// Inject a duplicate top-level key before the closing brace.
		trimmed := strings.TrimSpace(string(logLine))
		dup := trimmed[:len(trimmed)-1] + `,"versionTime":"2000-01-01T00:00:00Z"}`
		if _, err := verifyWebVHLog(doc.ID, extractSCID(doc.ID), []byte(dup), time.Now()); !errors.Is(err, ErrInvalidDIDLog) {
			t.Fatalf("expected ErrInvalidDIDLog for duplicate top-level log key, got %v", err)
		}
	})

	t.Run("portability migration, spoofing, and post-deactivation", func(t *testing.T) {
		// Create portable DID on old.example, then append valid entry 2 migrating to new.example.
		doc1, km1, line1, err := GenerateDIDWebVH("old.example", "", WithWebVHPortable(true))
		if err != nil {
			t.Fatal(err)
		}
		scid := extractSCID(doc1.ID)
		newDID := "did:webvh:" + scid + ":new.example"
		priv := ed25519.NewKeyFromSeed(km1.Ed25519Seed)
		updateKey := encodeDIDKeyFragment(multicodecEd25519, priv.Public().(ed25519.PublicKey))

		var e1 map[string]json.RawMessage
		json.Unmarshal(line1, &e1)
		var v1ID, v1TimeStr string
		json.Unmarshal(e1["versionId"], &v1ID)
		json.Unmarshal(e1["versionTime"], &v1TimeStr)
		v1Time, _ := time.Parse(time.RFC3339, v1TimeStr)
		v2Time := v1Time.Add(time.Second)

		buildNext := func(prevVID string, vNum int, vt time.Time, params map[string]any, state map[string]any) []byte {
			entry := map[string]any{
				"versionId":   prevVID,
				"versionTime": vt.UTC().Format(time.RFC3339),
				"parameters":  params,
				"state":       state,
			}
			b, _ := json.Marshal(entry)
			canon, _ := hashJCSDocument(b)
			_ = canon
			// Compute entryHash via verifyEntryHash's formula (JCS + sha256Multihash).
			var raw map[string]json.RawMessage
			json.Unmarshal(b, &raw)
			entry["versionId"] = v1ID
			if vNum > 2 {
				entry["versionId"] = prevVID
			}
			enc, _ := json.Marshal(entry)
			eh := sha256Multihash(mustJCS(t, enc))
			entry["versionId"] = string(rune('0'+vNum)) + "-" + eh
			unsigned, _ := json.Marshal(entry)
			proof, pErr := signDataIntegrityProof(priv, updateKey, vt, unsigned)
			if pErr != nil {
				t.Fatal(pErr)
			}
			entry["proof"] = []*dataIntegrityProof{proof}
			out, _ := json.Marshal(entry)
			return out
		}

		// Valid portable migration to new.example with alsoKnownAs: [doc1.ID]
		line2Valid := buildNext(v1ID, 2, v2Time, map[string]any{}, map[string]any{
			"@context":    []string{contextDIDCore},
			"id":          newDID,
			"alsoKnownAs": []string{doc1.ID},
		})
		migratedLog := append(append([]byte{}, line1...), line2Valid...)
		// Resolving at new.example succeeds:
		if _, err := verifyWebVHLog(newDID, scid, migratedLog, v2Time.Add(time.Second)); err != nil {
			t.Fatalf("valid portable migration failed: %v", err)
		}
		// Resolving at old.example MUST fail (prevents portability DID spoofing):
		if _, err := verifyWebVHLog(doc1.ID, scid, migratedLog, v2Time.Add(time.Second)); !errors.Is(err, ErrInvalidDIDLog) {
			t.Fatalf("expected ErrInvalidDIDLog when resolving old.example after rename to new.example, got %v", err)
		}

		// Missing alsoKnownAs on portable rename rejected:
		line2NoAKA := buildNext(v1ID, 2, v2Time, map[string]any{}, map[string]any{
			"@context": []string{contextDIDCore},
			"id":       newDID,
		})
		if _, err := verifyWebVHLog(newDID, scid, append(append([]byte{}, line1...), line2NoAKA...), v2Time.Add(time.Second)); !errors.Is(err, ErrInvalidDIDLog) {
			t.Fatalf("expected ErrInvalidDIDLog for portable rename missing alsoKnownAs, got %v", err)
		}

		// Post-deactivation entry rejected:
		line2Deact := buildNext(v1ID, 2, v2Time, map[string]any{"deactivated": true}, map[string]any{
			"@context": []string{contextDIDCore},
			"id":       doc1.ID,
		})
		var e2 map[string]json.RawMessage
		json.Unmarshal(line2Deact, &e2)
		var v2ID string
		json.Unmarshal(e2["versionId"], &v2ID)
		line3AfterDeact := buildNext(v2ID, 3, v2Time.Add(time.Second), map[string]any{}, map[string]any{
			"@context": []string{contextDIDCore},
			"id":       doc1.ID,
		})
		deactLog := append(append(append([]byte{}, line1...), line2Deact...), append([]byte("\n"), line3AfterDeact...)...)
		if _, err := verifyWebVHLog(doc1.ID, scid, deactLog, v2Time.Add(2*time.Second)); !errors.Is(err, ErrInvalidDIDLog) {
			t.Fatalf("expected ErrInvalidDIDLog for entry after deactivation, got %v", err)
		}
	})
}

func TestDIDWebVHResolver_HTTPStatus(t *testing.T) {
	tests := []struct {
		name         string
		status       int
		wantNotFound bool
	}{
		{"404 not found", http.StatusNotFound, true},
		{"410 gone", http.StatusGone, true},
		{"500 internal error", http.StatusInternalServerError, false},
		{"503 unavailable", http.StatusServiceUnavailable, false},
		{"429 too many requests", http.StatusTooManyRequests, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, http.StatusText(tt.status), tt.status)
			}))
			defer srv.Close()

			res := newTestWebVHResolver(srv)
			_, err := res.Resolve(context.Background(), "did:webvh:"+testValidSCID+":example.com")
			if err == nil {
				t.Fatal("expected error")
			}
			if got := errors.Is(err, ErrDIDNotFound); got != tt.wantNotFound {
				t.Fatalf("errors.Is(err, ErrDIDNotFound) = %v, want %v (err: %v)", got, tt.wantNotFound, err)
			}
		})
	}
}

func TestDIDWebVHResolver_ResponseSizeCap(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write(make([]byte, maxDIDLogBytes+1))
	}))
	defer srv.Close()

	res := newTestWebVHResolver(srv)
	_, err := res.Resolve(context.Background(), "did:webvh:"+testValidSCID+":example.com")
	if !errors.Is(err, ErrInvalidDIDLog) {
		t.Fatalf("expected ErrInvalidDIDLog for oversized log, got %v", err)
	}
}

func TestGenerateDIDWebVH_ValidationAndNormalization(t *testing.T) {
	// Invalid inputs
	for _, tc := range []struct {
		name   string
		domain string
		path   string
		opts   []WebVHOption
	}{
		{"empty domain", "", "", nil},
		{"whitespace domain", "example .com", "", nil},
		{"IP domain", "127.0.0.1", "", nil},
		{"traversal path", "example.com", "../secret", nil},
		{"negative ttl", "example.com", "", []WebVHOption{WithWebVHTTL(-1)}},
		{"overflow ttl", "example.com", "", []WebVHOption{WithWebVHTTL(webVHMaxTTL + 1)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, _, err := GenerateDIDWebVH(tc.domain, tc.path, tc.opts...); !errors.Is(err, ErrInvalidMessage) {
				t.Fatalf("expected ErrInvalidMessage, got %v", err)
			}
		})
	}

	// Normalization: uppercase domain + path requiring percent-encoding produces a resolvable DID.
	doc, _, logLine, err := GenerateDIDWebVH("Example.COM:8443", "users/alice smith", WithWebVHTTL(webVHMaxTTL))
	if err != nil {
		t.Fatalf("GenerateDIDWebVH normalized: %v", err)
	}
	if !strings.HasSuffix(doc.ID, ":example.com%3A8443:users:alice%20smith") {
		t.Fatalf("expected normalized DID, got %q", doc.ID)
	}
	if _, verifyErr := verifyWebVHLog(doc.ID, extractSCID(doc.ID), logLine, time.Now()); verifyErr != nil {
		t.Fatalf("generated normalized log failed self-verification: %v", verifyErr)
	}

	// Literal colon inside a path segment must be encoded as %3A so resolution
	// fetches /a:b/did.jsonl instead of splitting into /a/b/did.jsonl.
	colonDoc, _, colonLog, err := GenerateDIDWebVH("example.com", "a:b")
	if err != nil {
		t.Fatalf("GenerateDIDWebVH colon path: %v", err)
	}
	if !strings.HasSuffix(colonDoc.ID, ":example.com:a%3Ab") {
		t.Fatalf("expected colon encoded as %%3A, got %q", colonDoc.ID)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/a:b/did.jsonl" {
			t.Errorf("unexpected request path %q, want /a:b/did.jsonl", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/jsonl")
		w.Write(colonLog)
	}))
	defer srv.Close()
	resolved, err := newTestWebVHResolver(srv).Resolve(context.Background(), colonDoc.ID)
	if err != nil {
		t.Fatalf("resolve colon-path did:webvh: %v", err)
	}
	if resolved.ID != colonDoc.ID {
		t.Fatalf("resolved ID = %q, want %q", resolved.ID, colonDoc.ID)
	}
}

func TestMultiResolver_RoutesDIDWebVH(t *testing.T) {
	multi, _ := DefaultResolver()
	// Resolve an uncached did:webvh DID with an invalid/loopback host:
	// DefaultResolver must route it to DIDWebVHResolver (not "no resolver for").
	_, err := multi.Resolve(context.Background(), "did:webvh:"+testValidSCID+":localhost")
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), "no resolver for") {
		t.Fatalf("DefaultResolver did not route did:webvh to DIDWebVHResolver: %v", err)
	}
	if got := extractDIDMethod("did:webvh:" + testValidSCID + ":example.com"); got != methodDIDWebVH {
		t.Fatalf("extractDIDMethod = %q, want %q", got, methodDIDWebVH)
	}
}

func newTestWebVHResolver(srv *httptest.Server) *DIDWebVHResolver {
	host := srv.Listener.Addr().String()
	client := srv.Client()
	origTransport := client.Transport
	client.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		cloned := req.Clone(req.Context())
		cloned.URL.Scheme = "https"
		cloned.URL.Host = host
		return origTransport.RoundTrip(cloned)
	})
	return &DIDWebVHResolver{HTTPClient: client}
}

func serveWebVHFixture(t *testing.T, logBytes, witnessBytes []byte) *httptest.Server {
	t.Helper()
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/did.jsonl"):
			w.Header().Set("Content-Type", "text/jsonl")
			w.Write(logBytes)
		case strings.HasSuffix(r.URL.Path, "/did-witness.json") && len(witnessBytes) > 0:
			w.Header().Set("Content-Type", "application/json")
			w.Write(witnessBytes)
		default:
			http.NotFound(w, r)
		}
	}))
}

func extractLastStateID(t *testing.T, logBytes []byte) string {
	t.Helper()
	lines := splitJSONLines(logBytes)
	if len(lines) == 0 {
		t.Fatal("empty fixture")
	}
	var entry struct {
		State struct {
			ID string `json:"id"`
		} `json:"state"`
	}
	if err := json.Unmarshal(lines[len(lines)-1], &entry); err != nil {
		t.Fatalf("unmarshal fixture entry: %v", err)
	}
	return entry.State.ID
}

func extractSCID(did string) string {
	parts := strings.Split(strings.TrimPrefix(did, webVHPrefix), ":")
	return parts[0]
}

func mustJCS(t *testing.T, raw []byte) []byte {
	t.Helper()
	out, err := jcs.Canonicalize(raw)
	if err != nil {
		t.Fatalf("jcs.Canonicalize: %v", err)
	}
	return out
}
