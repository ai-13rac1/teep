package e2ee

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// An OpenAI-compatible server that fails after the first chunk sends an
// error object in a later data record. RelayStream forwards the record
// unchanged, returns no error, and records the event without its message.
func TestRelayStreamRecordsUpstreamErrorEvent(t *testing.T) {
	const errorMember = `{"message":"Internal server error","type":"server_error","code":"internal_error"}`
	const errorRecord = `data: {"error":` + errorMember + `}`
	input := "data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\"}}]}\n\n" + errorRecord + "\n\ndata: [DONE]\n\n"

	rec := httptest.NewRecorder()
	stats, err := RelayStream(t.Context(), rec, strings.NewReader(input), nil, EndpointChat)
	if err != nil {
		t.Fatalf("RelayStream: %v", err)
	}
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), errorRecord+"\n\n") {
		t.Fatalf("status %d, body %q: want 200 with the error record unchanged", rec.Code, rec.Body.String())
	}
	if !stats.EndMarkerSeen || stats.Chunks != 2 {
		t.Errorf("EndMarkerSeen = %v, Chunks = %d; want true, 2", stats.EndMarkerSeen, stats.Chunks)
	}
	want := StreamErrorEvent{Type: "server_error", Code: "internal_error", Bytes: len(errorMember)}
	if stats.UpstreamError == nil || *stats.UpstreamError != want {
		t.Fatalf("UpstreamError = %+v, want %+v", stats.UpstreamError, want)
	}
}

func TestStreamErrorEvent(t *testing.T) {
	long := strings.Repeat("x", maxStreamErrorLabel+1)
	for _, tc := range []struct {
		name, payload      string
		want               bool
		wantType, wantCode string
	}{
		{name: "chunk", payload: `{"choices":[{"index":0,"delta":{"content":"an error"}}]}`},
		{name: "word_error_in_content", payload: `{"choices":[{"index":0,"delta":{"content":"\"error\""}}]}`},
		{name: "null_error", payload: `{"error":null,"choices":[]}`},
		{name: "not_json", payload: `"error"`},
		{name: "nested_error", payload: `{"choices":[{"error":{"message":"m"}}]}`},
		{name: "object", payload: `{"error":{"message":"m","type":"t","code":"c"}}`, want: true, wantType: "t", wantCode: "c"},
		{name: "escaped_name", payload: `{"\u0065rror":{"type":"t"}}`, want: true, wantType: "t"},
		{name: "string", payload: `{"error":"m"}`, want: true},
		{name: "numeric_code", payload: `{"error":{"message":"m","code":500}}`, want: true},
		{name: "long_type", payload: `{"error":{"type":"` + long + `"}}`, want: true},
		{name: "text_in_type", payload: `{"error":{"type":"the prompt","code":"Bad\nCode"}}`, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := streamErrorEvent(tc.payload)
			if (ev != nil) != tc.want {
				t.Fatalf("streamErrorEvent = %+v, want event %v", ev, tc.want)
			}
			if ev != nil && (ev.Type != tc.wantType || ev.Code != tc.wantCode) {
				t.Errorf("type %q code %q, want %q %q", ev.Type, ev.Code, tc.wantType, tc.wantCode)
			}
		})
	}
}
