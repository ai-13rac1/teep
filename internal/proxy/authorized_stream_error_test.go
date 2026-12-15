package proxy

import (
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/tlsct/testtls"
)

// A Tinfoil stream that the upstream starts with HTTP 200 and that carries
// an error event after the first chunk. teep forwards the event unchanged,
// counts the request as an error for the model, and keeps the
// authorization: the event is not a transport, attestation or E2EE failure.
func TestAuthorizedStreamUpstreamErrorEvent(t *testing.T) {
	const errorRecord = `data: {"error":{"message":"m","type":"server_error"}}`
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		for _, tc := range []struct {
			name       string
			stream     string
			wantStatus string
			wantErrors int64
		}{
			{name: "error_event", stream: "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\"}}]}\n\n" + errorRecord + "\n\ndata: [DONE]\n\n", wantStatus: upstreamStreamErrorStatus, wantErrors: 1},
			{name: "no_error_event", stream: "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\ndata: [DONE]\n\n", wantStatus: "ok"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				private := authorizedTestKey(t)
				upstream := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					encap, err := hex.DecodeString(r.Header.Get("Ehbp-Encapsulated-Key"))
					if err != nil {
						t.Error(err)
						return
					}
					_ = decryptAuthorizedTestRequest(t, private, encap, io.LimitReader(r.Body, 1<<20))
					body, nonce := encryptAuthorizedTestResponse(t, private, encap, [][]byte{[]byte(tc.stream)})
					w.Header().Set("Ehbp-Response-Nonce", nonce)
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = w.Write(body)
				}))
				defer upstream.Close()
				server, input, _ := authorizedFailureFixture(t, upstream, private)
				input.stream = true
				recorder := newInferenceRecorder()

				outcome := server.handleAuthorizedEndpoint(t.Context(), recorder, input)

				if tc.wantErrors > 0 && !strings.Contains(recorder.Body.String(), errorRecord+"\n\n") {
					t.Fatalf("body %q: want the error record unchanged", recorder.Body.String())
				}
				ms := server.stats.getModelStats(input.key.ProviderName(), input.key.Model()+"@"+input.key.Authority())
				if outcome.status != tc.wantStatus || ms.errors.Load() != tc.wantErrors || server.stats.errors.Load() != tc.wantErrors {
					t.Fatalf("status=%s model_errors=%d total_errors=%d; want %s, %d, %d", outcome.status, ms.errors.Load(), server.stats.errors.Load(), tc.wantStatus, tc.wantErrors, tc.wantErrors)
				}
				if success := server.stats.lastSuccessAt.Load() != 0; success != (tc.wantErrors == 0) {
					t.Errorf("last success recorded = %v, want %v", success, tc.wantErrors == 0)
				}
				if _, ok := server.authorizations.acquire(input.key); !ok {
					t.Error("the authorization was removed")
				}
			})
		}
	})
}
