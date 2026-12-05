package didcomm_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	didcomm "github.com/notabene-id/go-didcomm"
	"github.com/notabene-id/go-didcomm/softkey"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestRoundTripDIDWebVH(t *testing.T) {
	aliceDoc, aliceKeys, aliceLog, err := didcomm.GenerateDIDWebVH("alice.example", "")
	if err != nil {
		t.Fatalf("generate alice did:webvh: %v", err)
	}
	bobDoc, bobKeys, bobLog, err := didcomm.GenerateDIDWebVH("bob.example", "agent")
	if err != nil {
		t.Fatalf("generate bob did:webvh: %v", err)
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/did.jsonl":
			w.Header().Set("Content-Type", "text/jsonl")
			_, _ = w.Write(aliceLog)
		case "/agent/did.jsonl":
			w.Header().Set("Content-Type", "text/jsonl")
			_, _ = w.Write(bobLog)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	host := srv.Listener.Addr().String()
	httpClient := srv.Client()
	orig := httpClient.Transport
	httpClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		cloned := req.Clone(req.Context())
		cloned.URL.Scheme = "https"
		cloned.URL.Host = host
		return orig.RoundTrip(cloned)
	})

	resolver := didcomm.NewMultiResolver(map[string]didcomm.DIDResolver{
		"did:webvh": &didcomm.DIDWebVHResolver{HTTPClient: httpClient},
	}, nil)

	store, err := softkey.New(aliceKeys, bobKeys)
	if err != nil {
		t.Fatalf("softkey.New: %v", err)
	}
	client := didcomm.NewClient(resolver, store)

	ctx := context.Background()
	msg := &didcomm.Message{
		ID:   "webvh-msg-1",
		Type: "https://example.com/greeting",
		From: aliceDoc.ID,
		To:   []string{bobDoc.ID},
		Body: json.RawMessage(`{"text":"hello over did:webvh"}`),
	}

	packed, err := client.Pack(ctx, msg, didcomm.WithProfile(didcomm.ProfileAuthcrypt1PUv3))
	if err != nil {
		t.Fatalf("pack: %v", err)
	}

	got, meta, err := client.Unpack(ctx, packed)
	if err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if got.ID != msg.ID {
		t.Fatalf("id = %q, want %q", got.ID, msg.ID)
	}
	if meta.SenderDID != aliceDoc.ID {
		t.Fatalf("sender = %q, want %q", meta.SenderDID, aliceDoc.ID)
	}
}
