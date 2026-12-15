package proxy_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/tlsct/testtls"
)

// streamErrorMessage stands for text that can repeat inference data; teep
// must forward it and must not log it.
const streamErrorMessage = "upstream message that repeats the prompt"

const streamErrorRecord = `data: {"error":{"message":"` + streamErrorMessage + `","type":"server_error","code":"internal_error"}}`

// A plaintext provider starts a stream with HTTP 200 and then sends an
// error event. teep forwards the event unchanged, counts the request as an
// error, does not record a success, and logs the event without its message.
func TestPlaintextStreamUpstreamErrorEvent(t *testing.T) {
	testtls.RunWithFallbackRoot(t, testPlaintextStreamUpstreamErrorEvent)
}

func testPlaintextStreamUpstreamErrorEvent(t *testing.T, authority *testtls.Authority) {
	t.Helper()
	upstream := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/v1/tee/attestation") {
			var n attestation.Nonce
			b, _ := hex.DecodeString(r.URL.Query().Get("nonce"))
			copy(n[:], b)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(attestationJSON(n, true)))
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\"}}]}\n\n"+streamErrorRecord+"\n\ndata: [DONE]\n\n")
	}))
	defer upstream.Close()
	cfg := &config.Config{
		ListenAddr: "127.0.0.1:0",
		Providers:  map[string]*config.Provider{"venice": {Name: "venice", BaseURL: upstream.URL, APIKey: "key"}},
		AllowFail:  attestation.KnownFactors,
	}
	proxySrv := newProxyServer(t, cfg)

	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	resp, err := postChat(t, proxySrv.URL, "venice:test-model", true)
	if err != nil {
		t.Fatalf("POST chat: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), streamErrorRecord+"\n\n") {
		t.Fatalf("status %d, body %q: want 200 with the error record unchanged", resp.StatusCode, body)
	}
	out := logs.String()
	if !strings.Contains(out, "status=upstream_stream_error") || strings.Contains(out, "status=ok") {
		t.Errorf("completion log does not give status=upstream_stream_error:\n%s", out)
	}
	if !strings.Contains(out, "error_type=server_error") || !strings.Contains(out, "error_code=internal_error") {
		t.Errorf("warning does not give the error type and code:\n%s", out)
	}
	if strings.Contains(out, streamErrorMessage) {
		t.Errorf("log contains the upstream error message:\n%s", out)
	}

	health, err := http.Get(proxySrv.URL + "/health")
	if err != nil {
		t.Fatalf("GET /health: %v", err)
	}
	defer health.Body.Close()
	var h struct {
		LastSuccessAt *string `json:"last_success_at"`
		ErrorsTotal   int64   `json:"errors_total"`
	}
	if err := json.NewDecoder(health.Body).Decode(&h); err != nil {
		t.Fatalf("decode /health: %v", err)
	}
	if h.ErrorsTotal != 1 || h.LastSuccessAt != nil {
		t.Errorf("errors_total = %d, last_success_at = %v; want 1 and null", h.ErrorsTotal, h.LastSuccessAt)
	}
}
