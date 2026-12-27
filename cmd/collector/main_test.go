// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/seed"

	collector "github.com/eshu-hq/eshu-collector-security-alerts"
	"github.com/eshu-hq/eshu-collector-security-alerts/internal/scopecursor"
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
		var wire scopecursor.WireResult
		if err := decoder.Decode(&wire); err != nil {
			t.Fatalf("stdout is not one SDK result: %v", err)
		}
		result := wire.Result
		if wire.Cursor == nil || wire.Cursor.CursorValue == "" || wire.Cursor.Hold {
			t.Fatalf("cursor = %+v, want a first-claim advance", wire.Cursor)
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
// result on stdout: an unknown argument, a non-JSON request, and an
// unsupported protocol_version (preserving exact error text).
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

	unsupported := strings.Replace(
		claimJSON(t, "security-alert:github:example-org/example-repo"),
		sdk.ProtocolVersionV1Alpha1, "collector-sdk/v99", 1,
	)
	var protoStdout, protoStderr bytes.Buffer
	err := run(context.Background(), nil, strings.NewReader(unsupported),
		&protoStdout, &protoStderr, getenv(nil), time.Now, stubFactory(nil))
	if want := `protocol_version "collector-sdk/v99" is unsupported`; err == nil || err.Error() != want {
		t.Fatalf("unsupported protocol: run() error = %v, want %q", err, want)
	}
	if protoStdout.Len() != 0 {
		t.Fatal("unsupported protocol wrote a result to stdout")
	}
}

// TestSeedWritesBinaryAndManifest runs the seed subcommand into a temp dir
// and asserts the binary (0755) and manifest (0644) match the documented
// contract, with atomic/idempotent stdout report lines across a re-run.
func TestSeedWritesBinaryAndManifest(t *testing.T) {
	t.Parallel()

	if seed.ImageRefEnv != "COLLECTOR_IMAGE_REF" {
		t.Fatalf("seed.ImageRefEnv = %q, want %q", seed.ImageRefEnv, "COLLECTOR_IMAGE_REF")
	}

	dest := t.TempDir()
	var firstStdout bytes.Buffer
	if err := run(context.Background(), []string{"seed", "--dest", dest},
		strings.NewReader(""), &firstStdout, io.Discard, getenv(nil), time.Now, nil); err != nil {
		t.Fatalf("run(seed) error = %v", err)
	}
	binaryPath := filepath.Join(dest, "collector")
	binaryInfo, err := os.Stat(binaryPath)
	if err != nil {
		t.Fatalf("seeded binary missing: %v", err)
	}
	if got := binaryInfo.Mode().Perm(); got != 0o755 {
		t.Fatalf("seeded binary %s perm = %04o, want 0755", binaryPath, got)
	}
	binaryBytes, err := os.ReadFile(binaryPath)
	if err != nil {
		t.Fatalf("read seeded binary: %v", err)
	}
	binarySum := sha256.Sum256(binaryBytes)

	manifestPath := filepath.Join(dest, "manifest.yaml")
	manifestInfo, err := os.Stat(manifestPath)
	if err != nil {
		t.Fatalf("seeded manifest missing: %v", err)
	}
	if got := manifestInfo.Mode().Perm(); got != 0o644 {
		t.Fatalf("seeded manifest %s perm = %04o, want 0644", manifestPath, got)
	}
	manifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read seeded manifest: %v", err)
	}
	if !bytes.Equal(manifest, collector.ManifestYAML) {
		t.Fatal("seeded manifest differs from the embedded manifest")
	}
	manifestSum := sha256.Sum256(manifest)

	wantFirst := fmt.Sprintf(
		"seeded collector sha256:%x changed=true\nseeded manifest.yaml sha256:%x changed=true\n",
		binarySum, manifestSum,
	)
	if firstStdout.String() != wantFirst {
		t.Fatalf("first seed stdout = %q, want %q", firstStdout.String(), wantFirst)
	}

	var secondStdout bytes.Buffer
	if err := run(context.Background(), []string{"seed", "--dest", dest},
		strings.NewReader(""), &secondStdout, io.Discard, getenv(nil), time.Now, nil); err != nil {
		t.Fatalf("second run(seed) error = %v", err)
	}
	wantSecond := fmt.Sprintf(
		"seeded collector sha256:%x changed=false\nseeded manifest.yaml sha256:%x changed=false\n",
		binarySum, manifestSum,
	)
	if secondStdout.String() != wantSecond {
		t.Fatalf("second seed stdout = %q, want %q", secondStdout.String(), wantSecond)
	}
	// Wrong permissions on identical bytes are repaired atomically and reported changed=true.
	if err := os.Chmod(manifestPath, 0o600); err != nil {
		t.Fatalf("chmod seeded manifest: %v", err)
	}
	var thirdStdout bytes.Buffer
	if err := run(context.Background(), []string{"seed", "--dest", dest},
		strings.NewReader(""), &thirdStdout, io.Discard, getenv(nil), time.Now, nil); err != nil {
		t.Fatalf("third run(seed) error = %v", err)
	}
	repairedInfo, err := os.Stat(manifestPath)
	if err != nil || repairedInfo.Mode().Perm() != 0o644 {
		t.Fatalf("repaired manifest = (%v, %v), want mode 0644", repairedInfo, err)
	}
	wantThird := fmt.Sprintf(
		"seeded collector sha256:%x changed=false\nseeded manifest.yaml sha256:%x changed=true\n",
		binarySum, manifestSum,
	)
	if thirdStdout.String() != wantThird {
		t.Fatalf("third seed stdout = %q, want %q", thirdStdout.String(), wantThird)
	}

	entries, err := os.ReadDir(dest)
	if err != nil || len(entries) != 2 {
		t.Fatalf("dest entries = (%d, %v), want exactly collector and manifest.yaml with no leftover temp files", len(entries), err)
	}
}

// TestSeedStampsImageRef proves --image-ref (and the COLLECTOR_IMAGE_REF
// fallback) replaces the placeholder digest, --image-ref wins when both are
// set, and a malformed reference fails before any file is written.
func TestSeedStampsImageRef(t *testing.T) {
	t.Parallel()

	ref := "ghcr.io/eshu-hq/eshu-collector-security-alerts@sha256:" + strings.Repeat("a", 64)
	envRef := "ghcr.io/eshu-hq/eshu-collector-security-alerts@sha256:" + strings.Repeat("b", 64)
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
	env := map[string]string{"COLLECTOR_IMAGE_REF": envRef + "\n"}
	if err := run(context.Background(), []string{"seed", "--dest", envDest},
		strings.NewReader(""), &envStdout, io.Discard, getenv(env), time.Now, nil); err != nil {
		t.Fatalf("run(seed with $COLLECTOR_IMAGE_REF) error = %v", err)
	}
	envManifest, err := os.ReadFile(filepath.Join(envDest, "manifest.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(envManifest), envRef) {
		t.Fatal("seeded manifest does not carry the environment image reference")
	}

	flagWinsDest := t.TempDir()
	var flagWinsStdout bytes.Buffer
	if err := run(context.Background(), []string{"seed", "--dest", flagWinsDest, "--image-ref", ref},
		strings.NewReader(""), &flagWinsStdout, io.Discard, getenv(env), time.Now, nil); err != nil {
		t.Fatalf("run(seed --image-ref with $COLLECTOR_IMAGE_REF) error = %v", err)
	}
	flagWinsManifest, err := os.ReadFile(filepath.Join(flagWinsDest, "manifest.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(flagWinsManifest), ref) {
		t.Fatal("seeded manifest does not carry the --image-ref reference when $COLLECTOR_IMAGE_REF is set")
	}
	if strings.Contains(string(flagWinsManifest), envRef) {
		t.Fatal("seeded manifest carries $COLLECTOR_IMAGE_REF instead of --image-ref")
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
