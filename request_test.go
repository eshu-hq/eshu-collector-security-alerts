// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-collector-security-alerts/securityalert"
)

func stringReader(s string) *strings.Reader { return strings.NewReader(s) }

// marshalRequestForTest returns one valid stdio request document.
func marshalRequestForTest() (string, error) {
	raw, err := json.Marshal(Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim: sdk.Claim{
			ComponentID:   ComponentID,
			InstanceID:    "security-alert-primary",
			CollectorKind: CollectorKind,
			SourceSystem:  CollectorKind,
			Scope:         sdk.Scope{ID: "security-alert:github:example-org/example-repo", Kind: "security_alert"},
			SourceRunID:   "run-1",
			GenerationID:  "security-alert:generation-9",
			WorkItemID:    "work-1",
			FencingToken:  "7",
			Attempt:       1,
			Deadline:      time.Now().Add(time.Hour).UTC(),
			ConfigHandle:  "component-config:security-alert",
		},
		Contract: Contract(),
		Config:   map[string]any{},
	})
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// TestParseRequestAcceptsMinimalValidRequest proves the documented wire shape
// decodes, including the DisallowUnknownFields-tolerant empty config.
func TestParseRequestAcceptsMinimalValidRequest(t *testing.T) {
	t.Parallel()

	base, err := marshalRequestForTest()
	if err != nil {
		t.Fatal(err)
	}
	request, err := ParseRequest(stringReader(base))
	if err != nil {
		t.Fatalf("ParseRequest() error = %v", err)
	}
	if request.Claim.InstanceID != "security-alert-primary" {
		t.Fatalf("InstanceID = %q, want security-alert-primary", request.Claim.InstanceID)
	}

	// Padded protocol_version is accepted by stdio.RequireProtocol.
	padded := strings.Replace(base, sdk.ProtocolVersionV1Alpha1, "  "+sdk.ProtocolVersionV1Alpha1+"  ", 1)
	if _, err := ParseRequest(stringReader(padded)); err != nil {
		t.Fatalf("ParseRequest(padded protocol) error = %v", err)
	}
	// Trailing malformed trailer and unsupported protocol fail closed.
	if _, err := ParseRequest(stringReader(base + " not-json")); err == nil {
		t.Fatal("ParseRequest(malformed trailer) = nil, want error")
	}
	for _, badProto := range []string{"collector-sdk/v99", "  collector-sdk/v99  "} {
		_, err := ParseRequest(stringReader(strings.Replace(base, sdk.ProtocolVersionV1Alpha1, badProto, 1)))
		want := `protocol_version "` + badProto + `" is unsupported`
		if err == nil || err.Error() != want {
			t.Fatalf("ParseRequest(protocol=%q) error = %v, want %q", badProto, err, want)
		}
	}
	contractMismatch := strings.ReplaceAll(base, sdk.ProtocolVersionV1Alpha1, "collector-sdk/v99")
	contractMismatch = strings.Replace(contractMismatch, "collector-sdk/v99", sdk.ProtocolVersionV1Alpha1, 1)
	if _, err := ParseRequest(stringReader(contractMismatch)); err == nil ||
		err.Error() != `contract protocol_version "collector-sdk/v99" is unsupported` {
		t.Fatalf("ParseRequest(contract protocol mismatch) error = %v, want exact unsupported contract protocol_version", err)
	}
}

// TestREADMEQuickstartRequestDecodesAndValidates pins the README quickstart
// request.json snippet against the strict request decoder, config parser, and
// source constructor so doc drift fails tests immediately.
func TestREADMEQuickstartRequestDecodesAndValidates(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}
	const startMarker = "cat <<'EOF' > request.json\n"
	_, afterStart, found := strings.Cut(string(raw), startMarker)
	if !found {
		t.Fatalf("README.md missing %q snippet", startMarker)
	}
	snippet, _, found := strings.Cut(afterStart, "\nEOF\n")
	if !found {
		t.Fatal("README.md quickstart snippet missing closing EOF")
	}

	req, err := ParseRequest(stringReader(snippet))
	if err != nil {
		t.Fatalf("ParseRequest(README snippet) error = %v", err)
	}
	parsed, err := parseSettings(req.Config, func(key string) string {
		if key == "GITHUB_TOKEN" {
			return "token-value"
		}
		return ""
	}, req.Claim.Scope.ID)
	if err != nil {
		t.Fatalf("parseSettings(README snippet) error = %v", err)
	}
	if _, err := securityalert.NewClaimedSource(securityalert.SourceConfig{
		CollectorInstanceID: req.Claim.InstanceID,
		Targets:             parsed.targets,
	}); err != nil {
		t.Fatalf("NewClaimedSource(README snippet) error = %v", err)
	}
}
