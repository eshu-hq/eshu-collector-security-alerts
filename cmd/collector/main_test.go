// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/seed"

	collector "github.com/eshu-hq/eshu-collector-security-alerts"
	"github.com/eshu-hq/eshu-collector-security-alerts/securityalert"
)

// stubClient serves one canned Dependabot alert page without a network.
type stubClient struct {
	alerts []securityalert.GitHubDependabotAlert
}

func (s stubClient) ListRepositoryAlertsPages(
	_ context.Context, _ string, _ int,
) (securityalert.GitHubDependabotAlertResult, error) {
	return securityalert.GitHubDependabotAlertResult{
		Alerts:       s.alerts,
		PagesFetched: 1,
		ObservedAt:   time.Now().UTC(),
	}, nil
}

func (s stubClient) ListOrganizationAlertsPages(
	_ context.Context, _ string, _ int,
) (securityalert.GitHubDependabotAlertResult, error) {
	return securityalert.GitHubDependabotAlertResult{}, errUnimplemented
}

type errString string

func (e errString) Error() string { return string(e) }

const errUnimplemented = errString("organization fan-out is not covered by this stub")

func stubFactory(alerts []securityalert.GitHubDependabotAlert) securityalert.ClientFactory {
	return func(securityalert.TargetConfig) (securityalert.RepositoryAlertClient, error) {
		return stubClient{alerts: alerts}, nil
	}
}

func serveEnv() map[string]string {
	return map[string]string{"GITHUB_TOKEN": "token-value"}
}

func claimJSON(t *testing.T, scopeID string) string {
	t.Helper()

	raw, err := json.Marshal(collector.Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim: sdk.Claim{
			ComponentID:   collector.ComponentID,
			InstanceID:    "security-alert-primary",
			CollectorKind: collector.CollectorKind,
			SourceSystem:  collector.CollectorKind,
			Scope:         sdk.Scope{ID: scopeID, Kind: "security_alert"},
			SourceRunID:   "run-1",
			GenerationID:  "security-alert:generation-9",
			WorkItemID:    "work-1",
			FencingToken:  "7",
			Attempt:       1,
			Deadline:      time.Now().Add(time.Hour).UTC(),
			ConfigHandle:  "component-config:security-alert",
		},
		Contract: collector.Contract(),
		Config: map[string]any{
			"targets": []any{map[string]any{
				"provider":               "github_dependabot",
				"scope_id":               "security-alert:github:example-org/example-repo",
				"repository":             "example-org/example-repo",
				"token_env":              "GITHUB_TOKEN",
				"allowed_repositories":   []any{"example-org/example-repo"},
				"repository_alert_limit": float64(25),
				"max_pages":              float64(2),
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func getenv(env map[string]string) func(string) string {
	return func(key string) string { return env[key] }
}

// TestRunServesOneClaimFromStdin serves one claim through run and asserts
// stdout carries exactly one complete SDK result that passes the published
// validator.
func TestRunServesOneClaimFromStdin(t *testing.T) {
	t.Parallel()

	alert := securityalert.GitHubDependabotAlert{
		Number:    42,
		State:     "open",
		HTMLURL:   "https://github.com/example-org/example-repo/security/dependabot/42",
		CreatedAt: "2026-05-20T12:00:00Z",
		UpdatedAt: "2026-05-23T10:15:00Z",
		Dependency: securityalert.GitHubDependabotDependency{
			ManifestPath: "package-lock.json",
			Scope:        "runtime",
			Package:      securityalert.GitHubDependabotPackage{Ecosystem: "npm", Name: "@scope/left-pad"},
			Relationship: "direct",
		},
		SecurityAdvisory: securityalert.GitHubDependabotSecurityAdvisory{
			GHSAID:      "GHSA-abcd-1234",
			Summary:     "Synthetic advisory",
			Description: "Synthetic advisory description",
			Severity:    "critical",
		},
		SecurityVulnerability: securityalert.GitHubDependabotSecurityVulnerability{
			VulnerableVersionRange: "<1.2.3",
			FirstPatchedVersion:    securityalert.GitHubDependabotVersion{Identifier: "1.2.3"},
			Package:                securityalert.GitHubDependabotPackage{Ecosystem: "npm", Name: "@scope/left-pad"},
		},
	}
	for _, args := range [][]string{nil, {"--sdk-stdio"}} {
		var stdout, stderr bytes.Buffer
		err := run(context.Background(), args,
			strings.NewReader(claimJSON(t, "security-alert:github:example-org/example-repo")),
			&stdout, &stderr, getenv(serveEnv()), time.Now, stubFactory([]securityalert.GitHubDependabotAlert{alert}))
		if err != nil {
			t.Fatalf("run(%v) error = %v", args, err)
		}
		decoder := json.NewDecoder(&stdout)
		decoder.DisallowUnknownFields()
		var result sdk.Result
		if err := decoder.Decode(&result); err != nil {
			t.Fatalf("stdout is not one SDK result: %v", err)
		}
		if decoder.More() {
			t.Fatal("stdout carries more than one JSON value")
		}
		if result.State != sdk.ResultComplete {
			t.Fatalf("State = %q, want complete", result.State)
		}
		if len(result.Facts) != 1 {
			t.Fatalf("facts = %d, want 1", len(result.Facts))
		}
		if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(result); err != nil {
			t.Fatalf("ValidateResult() error = %v", err)
		}
	}
}

// TestRunFailsExpiredClaimRetryable proves a claim arriving with no lease
// time left ends retryable with no facts and no provider contact.
func TestRunFailsExpiredClaimRetryable(t *testing.T) {
	t.Parallel()

	raw, err := json.Marshal(collector.Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim: sdk.Claim{
			ComponentID:   collector.ComponentID,
			InstanceID:    "security-alert-primary",
			CollectorKind: collector.CollectorKind,
			SourceSystem:  collector.CollectorKind,
			Scope:         sdk.Scope{ID: "security-alert:github:example-org/example-repo", Kind: "security_alert"},
			SourceRunID:   "run-1",
			GenerationID:  "security-alert:generation-9",
			WorkItemID:    "work-1",
			FencingToken:  "7",
			Attempt:       1,
			Deadline:      time.Now().Add(-time.Minute).UTC(),
			ConfigHandle:  "component-config:security-alert",
		},
		Contract: collector.Contract(),
		Config:   map[string]any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	contacted := false
	factory := func(securityalert.TargetConfig) (securityalert.RepositoryAlertClient, error) {
		contacted = true
		return stubClient{}, nil
	}
	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), nil, bytes.NewReader(raw), &stdout, &stderr,
		getenv(serveEnv()), time.Now, factory); err != nil {
		t.Fatalf("run() error = %v", err)
	}
	if contacted {
		t.Fatal("expired claim constructed a provider client")
	}
	var result sdk.Result
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &result); err != nil {
		t.Fatalf("stdout is not one SDK result: %v", err)
	}
	if result.State != sdk.ResultRetryable {
		t.Fatalf("State = %q, want retryable", result.State)
	}
	var found bool
	for _, status := range result.Statuses {
		if status.Class == sdk.StatusFailure && status.FailureClass == collector.FailureClaimDeadline {
			found = true
		}
	}
	if !found {
		t.Fatalf("result %+v carries no claim_deadline_exceeded failure status", result.Statuses)
	}
}

// TestRunRejectsMalformedInput proves protocol failures exit non-zero with no
// result on stdout: an unknown argument and a non-JSON request.
func TestRunRejectsMalformedInput(t *testing.T) {
	t.Parallel()

	for name, args := range map[string][]string{
		"unknown argument": {"--sdk-stdio", "extra"},
	} {
		var stdout, stderr bytes.Buffer
		if err := run(context.Background(), args, strings.NewReader(""),
			&stdout, &stderr, getenv(nil), time.Now, stubFactory(nil)); err == nil {
			t.Fatalf("%s: run() error = nil, want non-nil", name)
		}
	}
	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), nil, strings.NewReader("not json"),
		&stdout, &stderr, getenv(nil), time.Now, stubFactory(nil)); err == nil {
		t.Fatal("malformed request: run() error = nil, want non-nil")
	}
	if stdout.Len() != 0 {
		t.Fatal("malformed request wrote a result to stdout")
	}
}

// TestSeedWritesBinaryAndManifest runs the seed subcommand into a temp dir
// and asserts the binary is executable and the manifest matches the embedded
// one.
func TestSeedWritesBinaryAndManifest(t *testing.T) {
	t.Parallel()

	dest := t.TempDir()
	var stdout bytes.Buffer
	if err := run(context.Background(), []string{"seed", "--dest", dest},
		strings.NewReader(""), &stdout, io.Discard, getenv(nil), time.Now, nil); err != nil {
		t.Fatalf("run(seed) error = %v", err)
	}
	binary := filepath.Join(dest, "collector")
	info, err := os.Stat(binary)
	if err != nil {
		t.Fatalf("seeded binary missing: %v", err)
	}
	if info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("seeded binary %s is not executable", binary)
	}
	manifest, err := os.ReadFile(filepath.Join(dest, "manifest.yaml"))
	if err != nil {
		t.Fatalf("seeded manifest missing: %v", err)
	}
	if !bytes.Equal(manifest, collector.ManifestYAML) {
		t.Fatal("seeded manifest differs from the embedded manifest")
	}
	if !strings.HasPrefix(stdout.String(), "seeded ") {
		t.Fatalf("seed printed %q, want a seeded summary line", stdout.String())
	}
}

// TestSeedStampsImageRef proves --image-ref (and the COLLECTOR_IMAGE_REF
// fallback) replaces the placeholder digest, and that a malformed reference
// fails before any file is written.
func TestSeedStampsImageRef(t *testing.T) {
	t.Parallel()

	ref := "ghcr.io/eshu-hq/eshu-collector-security-alerts@sha256:" + strings.Repeat("a", 64)
	dest := t.TempDir()
	var stdout bytes.Buffer
	if err := run(context.Background(), []string{"seed", "--dest", dest, "--image-ref", ref},
		strings.NewReader(""), &stdout, io.Discard, getenv(nil), time.Now, nil); err != nil {
		t.Fatalf("run(seed --image-ref) error = %v", err)
	}
	manifest, err := os.ReadFile(filepath.Join(dest, "manifest.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(manifest), ref) {
		t.Fatal("seeded manifest does not carry the stamped image reference")
	}
	if strings.Contains(string(manifest), strings.Repeat("0", 64)) {
		t.Fatal("seeded manifest still carries the placeholder digest")
	}

	envDest := t.TempDir()
	var envStdout bytes.Buffer
	env := map[string]string{seed.ImageRefEnv: ref + "\n"}
	if err := run(context.Background(), []string{"seed", "--dest", envDest},
		strings.NewReader(""), &envStdout, io.Discard, getenv(env), time.Now, nil); err != nil {
		t.Fatalf("run(seed with $%s) error = %v", seed.ImageRefEnv, err)
	}
	envManifest, err := os.ReadFile(filepath.Join(envDest, "manifest.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(envManifest), ref) {
		t.Fatal("seeded manifest does not carry the environment image reference")
	}

	badDest := t.TempDir()
	var badStdout bytes.Buffer
	if err := run(context.Background(), []string{"seed", "--dest", badDest, "--image-ref", "not-a-digest"},
		strings.NewReader(""), &badStdout, io.Discard, getenv(nil), time.Now, nil); !errors.Is(err, seed.ErrInvalidImageRef) {
		t.Fatalf("run(seed --image-ref bogus) error = %v, want ErrInvalidImageRef", err)
	}
	if entries, err := os.ReadDir(badDest); err != nil || len(entries) != 0 {
		t.Fatalf("malformed image reference wrote files into %s", badDest)
	}

	// SDK seed.Run sentinels & failing stdout writer.
	for _, badArgs := range [][]string{{"seed"}, {"seed", "--unknown"}, {"seed", "--dest", t.TempDir(), "extra"}} {
		if err := run(context.Background(), badArgs, strings.NewReader(""), &badStdout, io.Discard, getenv(nil), time.Now, nil); !errors.Is(err, seed.ErrUsage) {
			t.Fatalf("run(%v) error = %v, want ErrUsage", badArgs, err)
		}
	}
	if _, err := seed.StampImageRef([]byte("kind: ComponentPackage\n"), ref); !errors.Is(err, seed.ErrManifestImage) {
		t.Fatalf("StampImageRef(no image) error = %v, want ErrManifestImage", err)
	}
	if err := run(context.Background(), []string{"seed", "--dest", t.TempDir()},
		strings.NewReader(""), failingSeedStdout{}, io.Discard, getenv(nil), time.Now, nil); err == nil {
		t.Fatal("run(seed) with failing stdout error = nil, want error")
	}
}

type failingSeedStdout struct{}

func (failingSeedStdout) Write([]byte) (int, error) {
	return 0, errors.New("stdout write failed")
}
