// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
	"github.com/eshu-hq/eshu-sdk/factschema/fixturepack"
	"gopkg.in/yaml.v3"
)

const (
	producerFixturePath    = "testdata/conformance/producer-fixture.json"
	producerFixturePinPath = "testdata/conformance/producer-fixture.pin.json"
	// conformanceSecretCanary is planted only in provider-side wire fields
	// that this collector must never decode or emit (raw secret values,
	// comments, SARIF messages, rule help, blob URL queries).
	conformanceSecretCanary = "ghp_CANARY_CONFORMANCE_SECRET_00000001"
	conformanceBearerToken  = "conformance-static-bearer-token"
)

// conformanceCoreFacts is the trusted authorization the host derives from live
// producer grants: every declared security_alert kind, scoped to the
// security_alert collector kind, feeding the registry-derived
// security_alert_reconciliation reducer phase.
func conformanceCoreFacts(manifest conformance.Manifest) *conformance.CoreFactContext {
	facts := make([]conformance.CoreFactAuthorization, 0, len(manifest.Spec.EmittedFacts))
	for _, family := range manifest.Spec.EmittedFacts {
		facts = append(facts, conformance.CoreFactAuthorization{
			Kind: family.Kind,
			Emissions: []conformance.CoreFactEmission{{
				CollectorKind:  CollectorKind,
				SchemaVersions: slices.Clone(family.SchemaVersions),
			}},
			ReducerPhases:    []string{"security_alert_reconciliation"},
			PayloadSchemaRef: family.PayloadSchemaRef,
		})
	}
	return &conformance.CoreFactContext{
		ComponentID:      manifest.Metadata.ID,
		ComponentVersion: manifest.Metadata.Version,
		Facts:            facts,
	}
}

func conformanceFixedNow() time.Time {
	return time.Date(2026, time.June, 1, 11, 0, 0, 0, time.UTC)
}

func conformanceClaim() sdk.Claim {
	return sdk.Claim{
		ComponentID:   ComponentID,
		InstanceID:    "security-alert-primary",
		CollectorKind: CollectorKind,
		SourceSystem:  SourceSystem,
		Scope:         sdk.Scope{ID: "security-alert:github:example-org/example-repo", Kind: "security_alert"},
		SourceRunID:   "run-conformance-1",
		GenerationID:  "gen-conformance-1",
		WorkItemID:    "work-conformance-1",
		FencingToken:  "fence-1",
		Attempt:       1,
		Deadline:      time.Date(2026, time.June, 1, 12, 0, 0, 0, time.UTC),
		ConfigHandle:  "component-config:security-alert",
	}
}

func conformanceProviderServer(t *testing.T) *httptest.Server {
	t.Helper()

	dependabotAlert := fixtureAlert()
	dependabotAlert.HTMLURL = "https://github.example.test/example-org/example-repo/security/dependabot/42"
	dependabotPage, err := json.Marshal([]any{dependabotAlert})
	if err != nil {
		t.Fatalf("marshal dependabot page: %v", err)
	}
	codeScanningPage := []byte(`[{
		"number": 5,
		"state": "open",
		"html_url": "https://github.example.test/example-org/example-repo/security/code-scanning/5",
		"created_at": "2026-05-20T12:00:00Z",
		"updated_at": "2026-05-23T10:15:00Z",
		"dismissed_comment": "` + conformanceSecretCanary + `",
		"rule": {
			"id": "go/sql-injection",
			"name": "SQL injection",
			"severity": "error",
			"security_severity_level": "high",
			"tags": ["external/cwe/cwe-089"],
			"help": "` + conformanceSecretCanary + `"
		},
		"tool": {"name": "CodeQL", "version": "2.20.0"},
		"most_recent_instance": {
			"ref": "refs/heads/main",
			"commit_sha": "0123456789abcdef0123456789abcdef01234567",
			"category": "go-analysis",
			"message": {"text": "` + conformanceSecretCanary + `"},
			"location": {"path": "db.go", "start_line": 7, "end_line": 9, "start_column": 2, "end_column": 24}
		}
	}]`)
	secretScanningPage := []byte(`[{
		"number": 6,
		"state": "open",
		"html_url": "https://github.example.test/example-org/example-repo/security/secret-scanning/6",
		"created_at": "2026-05-20T12:00:00Z",
		"updated_at": "2026-05-23T10:15:00Z",
		"secret_type": "github_personal_access_token",
		"secret_type_display_name": "GitHub Personal Access Token",
		"secret": "` + conformanceSecretCanary + `",
		"resolution_comment": "` + conformanceSecretCanary + `",
		"push_protection_bypass_request_comment": "` + conformanceSecretCanary + `",
		"push_protection_bypass_request_reviewer_comment": "` + conformanceSecretCanary + `",
		"validity": "active",
		"push_protection_bypassed": true,
		"publicly_leaked": false,
		"multi_repo": false,
		"first_location_detected": {
			"path": ".env",
			"start_line": 1,
			"end_line": 1,
			"start_column": 1,
			"end_column": 40,
			"commit_sha": "fedcba9876543210fedcba9876543210fedcba98",
			"blob_url": "https://github.example.test/blob?v=` + conformanceSecretCanary + `"
		}
	}]`)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+conformanceBearerToken {
			http.Error(w, `{"message":"bad credentials"}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/repos/example-org/example-repo/dependabot/alerts":
			_, _ = w.Write(dependabotPage)
		case "/repos/example-org/example-repo/code-scanning/alerts":
			_, _ = w.Write(codeScanningPage)
		case "/repos/example-org/example-repo/secret-scanning/alerts":
			if r.URL.Query().Get("hide_secret") != "true" {
				http.Error(w, `{"message":"hide_secret must be pinned"}`, http.StatusBadRequest)
				return
			}
			_, _ = w.Write(secretScanningPage)
		default:
			http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func loadConformanceManifest(t *testing.T) conformance.Manifest {
	t.Helper()

	var manifest conformance.Manifest
	if err := yaml.Unmarshal(ManifestYAML, &manifest); err != nil {
		t.Fatalf("yaml.Unmarshal(ManifestYAML) error = %v", err)
	}
	return manifest
}

func newConformanceCollector(server *httptest.Server, logBuf *bytes.Buffer) func() (sdk.Result, error) {
	return func() (sdk.Result, error) {
		handler := Handler{
			Getenv: func(key string) string {
				if key == "GITHUB_TOKEN" {
					return conformanceBearerToken
				}
				return ""
			},
			Now: conformanceFixedNow,
			Log: logBuf,
		}
		result := handler.Handle(context.Background(), Request{
			ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
			Claim:           conformanceClaim(),
			Contract:        Contract(),
			Config: map[string]any{
				"targets": []any{map[string]any{
					"provider":               "github_dependabot",
					"scope_id":               "security-alert:github:example-org/example-repo",
					"repository":             "example-org/example-repo",
					"token_env":              "GITHUB_TOKEN",
					"allowed_repositories":   []any{"example-org/example-repo"},
					"api_base_url":           server.URL,
					"source_uri":             "https://api.example.test",
					"repository_alert_limit": float64(25),
					"max_pages":              float64(2),
					"code_scanning_alerts":   true,
					"secret_scanning_alerts": true,
				}},
			},
		})
		if result.State != sdk.ResultComplete {
			return sdk.Result{}, fmt.Errorf("handler.Handle() state = %q statuses = %+v, want complete", result.State, result.Statuses)
		}
		if !result.Generation.TrustedDeletion {
			return sdk.Result{}, fmt.Errorf("TrustedDeletion = false, want true on a clean complete collection")
		}
		return result, nil
	}
}

// TestProducerFixtureConformance exercises the production Handler +
// securityalert.ClaimedSource + GitHubDependabotClient path against a local
// httptest.Server (zero external network, zero real credentials) and verifies
// every emitted fact kind against manifest.yaml, factschema/fixturepack,
// Contract(), two-run byte-for-byte determinism, share-safety/redaction,
// placeholder hosts, and the committed producer fixture and digest pin.
func TestProducerFixtureConformance(t *testing.T) {
	t.Parallel()

	server := conformanceProviderServer(t)
	manifest := loadConformanceManifest(t)
	contract := Contract()

	committedJSON, err := os.ReadFile(producerFixturePath)
	if err != nil {
		t.Fatalf("os.ReadFile(%s) error = %v", producerFixturePath, err)
	}
	committedPinBytes, err := os.ReadFile(producerFixturePinPath)
	if err != nil {
		t.Fatalf("os.ReadFile(%s) error = %v", producerFixturePinPath, err)
	}
	var committedPin conformance.ProducerFixturePin
	if err := json.Unmarshal(committedPinBytes, &committedPin); err != nil {
		t.Fatalf("json.Unmarshal(%s) error = %v", producerFixturePinPath, err)
	}

	var logBuf bytes.Buffer
	artifact, err := conformance.VerifyProducerFixture(conformance.VerifyProducerFixtureOptions{
		ProducerFixtureOptions: conformance.ProducerFixtureOptions{
			PayloadSchemas:          fixturepack.Schemas(),
			Contract:                &contract,
			Manifest:                &manifest,
			CoreFacts:               conformanceCoreFacts(manifest),
			ReservedFactKinds:       FactKinds(),
			HostRewrites:            map[string]string{server.URL: "https://api.example.test"},
			EnforcePlaceholderHosts: true,
		},
		Collect:         newConformanceCollector(server, &logBuf),
		CommittedJSON:   committedJSON,
		CommittedSHA256: committedPin.SHA256,
	})
	if err != nil {
		t.Fatalf("VerifyProducerFixture() error = %v", err)
	}

	wantKinds := slices.Clone(FactKinds())
	slices.Sort(wantKinds)
	if !reflect.DeepEqual(artifact.FactKinds, wantKinds) {
		t.Fatalf("emitted fact kinds = %v, want all manifest-declared kinds %v", artifact.FactKinds, wantKinds)
	}
	if artifact.FactCount != 5 {
		t.Fatalf("FactCount = %d, want 5 (1 repository + 1 code scanning + 1 secret scanning + 2 scanning coverage)", artifact.FactCount)
	}

	wantPin := artifact.Pin(producerFixturePath)
	if wantPin.SchemaVersion != conformance.ProducerFixturePinSchemaVersion {
		t.Fatalf("pin schema_version = %q, want %q", wantPin.SchemaVersion, conformance.ProducerFixturePinSchemaVersion)
	}
	if !reflect.DeepEqual(committedPin, wantPin) {
		t.Fatalf("committed pin = %+v, want %+v", committedPin, wantPin)
	}

	for _, secret := range []string{conformanceSecretCanary, conformanceBearerToken} {
		if strings.Contains(string(artifact.CanonicalJSON), secret) {
			t.Fatalf("canonical fixture leaked sensitive test token %q", secret)
		}
		if strings.Contains(logBuf.String(), secret) {
			t.Fatalf("diagnostic log leaked sensitive test token %q", secret)
		}
	}
}
