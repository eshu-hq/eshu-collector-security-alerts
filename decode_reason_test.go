// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"errors"
	"strings"
	"testing"
)

// unknownFieldCanary is a secret-like unknown JSON key name. Decode errors
// must classify it as an unknown field without echoing the name verbatim.
const unknownFieldCanary = "canary_unknown_field_9185"

// TestParseRequestUnknownFieldIsNotEchoed proves the stdin request decode
// reports a bounded "unknown field" reason and never the unknown key name.
func TestParseRequestUnknownFieldIsNotEchoed(t *testing.T) {
	t.Parallel()

	base, err := marshalRequestForTest()
	if err != nil {
		t.Fatal(err)
	}
	mutated := strings.Replace(base, `"claim":`, `"`+unknownFieldCanary+`":1,"claim":`, 1)
	_, err = ParseRequest(strings.NewReader(mutated))
	if err == nil {
		t.Fatal("ParseRequest(unknown field) error = nil, want non-nil")
	}
	if !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("error %q does not contain %q", err, "unknown field")
	}
	if strings.Contains(err.Error(), unknownFieldCanary) {
		t.Fatalf("error %q echoes unknown field name %q", err, unknownFieldCanary)
	}
}

// TestParseSettingsUnknownFieldIsNotEchoed proves the activation-config
// decode reports a bounded "unknown field" reason and never the unknown
// key name.
func TestParseSettingsUnknownFieldIsNotEchoed(t *testing.T) {
	t.Parallel()

	_, err := parseSettings(map[string]any{
		"targets":          []any{validTarget()},
		unknownFieldCanary: map[string]any{"max_pages": float64(2)},
	}, func(string) string { return "x" }, hostMintedScope)
	if err == nil {
		t.Fatal("parseSettings(unknown field) error = nil, want non-nil")
	}
	if !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("error %q does not contain %q", err, "unknown field")
	}
	if strings.Contains(err.Error(), unknownFieldCanary) {
		t.Fatalf("error %q echoes unknown field name %q", err, unknownFieldCanary)
	}
}

// TestParseSettingsHostTokenUnknownFieldIsNotEchoed proves the host-minted
// credential stanza decode reports a bounded "unknown field" reason and
// never the unknown key name.
func TestParseSettingsHostTokenUnknownFieldIsNotEchoed(t *testing.T) {
	t.Parallel()

	config := hostMintedConfig(hostMintedTarget(), "host-minted-token", hostMintedScope)
	stanza, ok := config["host_github_app_token"].(map[string]any)
	if !ok {
		t.Fatal("host stanza has unexpected shape")
	}
	stanza[unknownFieldCanary] = "x"
	_, err := parseSettings(config, func(string) string { return "" }, hostMintedScope)
	if err == nil {
		t.Fatal("parseSettings(host stanza unknown field) error = nil, want non-nil")
	}
	if !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("error %q does not contain %q", err, "unknown field")
	}
	if strings.Contains(err.Error(), unknownFieldCanary) {
		t.Fatalf("error %q echoes unknown field name %q", err, unknownFieldCanary)
	}
}

// TestDecodeReasonDefaultsToMalformedJSON proves an unclassified decode
// error falls back to a bounded reason instead of echoing err.Error(),
// which can carry untrusted keys or values.
func TestDecodeReasonDefaultsToMalformedJSON(t *testing.T) {
	t.Parallel()

	got := decodeReason(errors.New("json: unexpected " + unknownFieldCanary))
	if got != "malformed JSON" {
		t.Fatalf("decodeReason(unclassified) = %q, want %q", got, "malformed JSON")
	}
	if strings.Contains(got, unknownFieldCanary) {
		t.Fatalf("decodeReason(unclassified) = %q echoes %q", got, unknownFieldCanary)
	}
}

// TestParseRequestMalformedAndWrongTypeReasons pins the surviving bounded
// reasons: syntax errors stay "malformed JSON" and type errors keep naming
// the known struct field with the wrong type.
func TestParseRequestMalformedAndWrongTypeReasons(t *testing.T) {
	t.Parallel()

	if _, err := ParseRequest(strings.NewReader("{")); err == nil ||
		!strings.Contains(err.Error(), "malformed JSON") {
		t.Fatalf("ParseRequest(malformed) error = %v, want malformed JSON", err)
	}

	base, err := marshalRequestForTest()
	if err != nil {
		t.Fatal(err)
	}
	wrongType := strings.Replace(base, `"attempt":1`, `"attempt":"one"`, 1)
	if wrongType == base {
		t.Fatal("marshalRequestForTest output missing attempt field to mutate")
	}
	_, err = ParseRequest(strings.NewReader(wrongType))
	if err == nil || !strings.Contains(err.Error(), "has the wrong type") {
		t.Fatalf("ParseRequest(wrong type) error = %v, want wrong-type reason", err)
	}
	if !strings.Contains(err.Error(), `"claim.attempt"`) {
		t.Fatalf("ParseRequest(wrong type) error = %v, want field claim.attempt", err)
	}
}
