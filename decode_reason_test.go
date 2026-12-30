// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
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

// TestDecodeErrorsNeverEchoAttackerCanary proves every decode entry point
// classifies failures to exactly the shared fail-closed reason strings. An
// unknown-field canary, a map-key canary riding inside the config object, a
// mistyped field (the UnmarshalTypeError.Field channel that also carries map
// keys), trailing JSON, and empty input all report fixed reasons that never
// echo the hostile name.
func TestDecodeErrorsNeverEchoAttackerCanary(t *testing.T) {
	t.Parallel()

	const canary = "SECRET-ATTACKER"

	base, err := marshalRequestForTest()
	if err != nil {
		t.Fatal(err)
	}

	unknownField := strings.Replace(base, `"claim":`, `"`+canary+`":1,"claim":`, 1)
	if _, err := ParseRequest(strings.NewReader(unknownField)); err == nil {
		t.Fatal("ParseRequest(unknown field) error = nil, want rejection")
	} else if got := err.Error(); got != "decode request: unknown field" {
		t.Fatalf("ParseRequest() error = %q, want the fixed unknown-field reason without the canary", got)
	}

	mapKey := strings.Replace(base, `"claim":`, `"config":{"`+canary+`":{"nested":true}},"smuggled":1,"claim":`, 1)
	if _, err := ParseRequest(strings.NewReader(mapKey)); err == nil {
		t.Fatal("ParseRequest(map-key canary) error = nil, want rejection")
	} else if got := err.Error(); got != "decode request: unknown field" {
		t.Fatalf("ParseRequest() error = %q, want the fixed unknown-field reason without the canary", got)
	}

	wrongType := strings.Replace(base, `"attempt":1`, `"attempt":"one"`, 1)
	if wrongType == base {
		t.Fatal("marshalRequestForTest output missing attempt field to mutate")
	}
	if _, err := ParseRequest(strings.NewReader(wrongType)); err == nil {
		t.Fatal("ParseRequest(wrong type) error = nil, want rejection")
	} else if got := err.Error(); got != "decode request: field has the wrong type" {
		t.Fatalf("ParseRequest() error = %q, want the fixed type reason without the field name", got)
	}

	if _, err := ParseRequest(strings.NewReader(base + " {}")); err == nil {
		t.Fatal("ParseRequest(trailing JSON) error = nil, want rejection")
	} else if got := err.Error(); got != "decode request: trailing JSON value" {
		t.Fatalf("ParseRequest() error = %q, want the fixed trailing reason", got)
	}

	if _, err := ParseRequest(strings.NewReader("")); err == nil {
		t.Fatal("ParseRequest(empty) error = nil, want rejection")
	} else if got := err.Error(); got != "decode request: malformed JSON" {
		t.Fatalf("ParseRequest() error = %q, want the fixed malformed reason", got)
	}

	if _, err := parseSettings(map[string]any{
		"targets": []any{validTarget()},
		canary:    map[string]any{"max_pages": float64(2)},
	}, func(string) string { return "x" }, hostMintedScope); err == nil {
		t.Fatal("parseSettings(unknown field) error = nil, want rejection")
	} else if got := err.Error(); got != "decode config: unknown field" {
		t.Fatalf("parseSettings() error = %q, want the fixed unknown-field reason without the canary", got)
	}
}

// TestParseRequestMalformedAndWrongTypeReasons pins the surviving bounded
// reasons: syntax errors stay "malformed JSON" and type errors report the
// fixed reason without naming the field.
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
	if err == nil || err.Error() != "decode request: field has the wrong type" {
		t.Fatalf("ParseRequest(wrong type) error = %v, want the fixed type reason without the field name", err)
	}
}
