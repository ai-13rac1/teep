package e2ee

import (
	"encoding/json"

	"github.com/13rac1/teep/internal/jsonstrict"
)

// maxStreamErrorLabel bounds the error type and code that teep logs.
const maxStreamErrorLabel = 64

// isStreamErrorLabel reports whether s has only the characters of an
// identifier such as "server_error": lower-case letters, digits, '_', '.'
// and '-'. Other text can repeat inference data, so teep does not log it.
func isStreamErrorLabel(s string) bool {
	if s == "" || len(s) > maxStreamErrorLabel {
		return false
	}
	for _, c := range []byte(s) {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

// StreamErrorEvent describes an error object that the upstream sent in an
// SSE data record of a stream that it started with HTTP 200, as an
// OpenAI-compatible server does when it fails after the first chunk. It
// holds no message text: only the error's type and code, when each is an
// identifier of at most 64 bytes (isStreamErrorLabel), and the length of
// the error member.
type StreamErrorEvent struct {
	Type  string
	Code  string
	Bytes int
}

// streamErrorEvent returns the error event in a plaintext SSE data payload:
// a JSON object with a top-level "error" member that is not null. It
// decodes every payload, so an escaped member name is found too. It
// returns nil for any other payload, including one that is not a valid
// JSON object for jsonstrict (such as one with a duplicate member); the
// relay forwards every payload unchanged either way.
func streamErrorEvent(payload string) *StreamErrorEvent {
	var envelope struct {
		Error json.RawMessage `json:"error"`
	}
	// Other members of the chunk are unknown to this envelope, and a chunk
	// without "error" is not an error event, so unknown and missing fields
	// are not errors here.
	if _, _, err := jsonstrict.Unmarshal([]byte(payload), &envelope); err != nil {
		return nil
	}
	if len(envelope.Error) == 0 || string(envelope.Error) == "null" {
		return nil
	}
	ev := &StreamErrorEvent{Bytes: len(envelope.Error)}
	var labels struct {
		Type any `json:"type"`
		Code any `json:"code"`
	}
	if _, _, err := jsonstrict.Unmarshal(envelope.Error, &labels); err == nil {
		ev.Type = streamErrorLabel(labels.Type)
		ev.Code = streamErrorLabel(labels.Code)
	}
	return ev
}

// streamErrorLabel returns v when it is a string that isStreamErrorLabel
// accepts, and "" otherwise.
func streamErrorLabel(v any) string {
	if s, ok := v.(string); ok && isStreamErrorLabel(s) {
		return s
	}
	return ""
}
