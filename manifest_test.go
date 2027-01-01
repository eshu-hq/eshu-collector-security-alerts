// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/eshu-hq/eshu-collector-security-alerts/securityalert"
)

// manifestFacts is the subset of manifest.yaml this repository asserts: the
// component identity, the SDK protocol, digest-pinned artifacts, the emitted
// fact kinds with their schema versions and source confidence, and the
// reducer consumer contract. The manifest is hand-maintained and tiny; a line
// scanner keeps this package free of a YAML dependency for one gate.
type manifestFacts struct {
	apiVersion        string
	kind              string
	id                string
	version           string
	compatibleCore    string
	sdkProtocol       string
	adapter           string
	collectorKinds    []string
	metricsPrefix     string
	artifactImages    []string
	reducerPhases     []string
	emittedKinds      map[string][]string
	emittedConfidence map[string][]string
}

// loadManifestFacts scans manifest.yaml for the asserted subset.
func loadManifestFacts(t *testing.T) manifestFacts {
	t.Helper()

	raw, err := os.ReadFile("manifest.yaml")
	if err != nil {
		t.Fatal(err)
	}
	facts := manifestFacts{
		emittedKinds:      map[string][]string{},
		emittedConfidence: map[string][]string{},
	}
	var (
		inEmitted    bool
		inPhases     bool
		inList       string // "versions" or "confidence" for the current kind
		currentKind  string
		currentImage bool
	)
	_ = currentImage
	for _, line := range strings.Split(string(raw), "\n") {
		stripped := strings.TrimSpace(line)
		indent := len(line) - len(strings.TrimLeft(line, " "))
		// A new two-space spec section ends the emittedFacts block.
		if indent == 2 && strings.HasSuffix(stripped, ":") && stripped != "emittedFacts:" {
			inEmitted = false
			inList = ""
		}
		if stripped == "emittedFacts:" {
			inEmitted = true
			inList = ""
			continue
		}
		// consumerContracts.reducer.phases is the only "phases:" key.
		if inPhases {
			if strings.HasPrefix(stripped, "- ") {
				facts.reducerPhases = append(facts.reducerPhases, fieldValue(stripped, "-"))
				continue
			}
			if stripped != "" {
				inPhases = false
			}
		}
		if stripped == "phases:" {
			inPhases = true
			continue
		}
		switch {
		case strings.HasPrefix(stripped, "apiVersion:"):
			facts.apiVersion = fieldValue(stripped, "apiVersion:")
		case strings.HasPrefix(stripped, "kind:") && facts.kind == "":
			facts.kind = fieldValue(stripped, "kind:")
		case strings.HasPrefix(stripped, "id:") && facts.id == "":
			facts.id = fieldValue(stripped, "id:")
		case strings.HasPrefix(stripped, "version:") && facts.version == "" && !inEmitted:
			facts.version = fieldValue(stripped, "version:")
		case strings.HasPrefix(stripped, "compatibleCore:"):
			facts.compatibleCore = strings.Trim(fieldValue(stripped, "compatibleCore:"), `"`)
		case strings.HasPrefix(stripped, "sdkProtocol:"):
			facts.sdkProtocol = fieldValue(stripped, "sdkProtocol:")
		case strings.HasPrefix(stripped, "adapter:"):
			facts.adapter = fieldValue(stripped, "adapter:")
		case strings.HasPrefix(stripped, "metricsPrefix:"):
			facts.metricsPrefix = fieldValue(stripped, "metricsPrefix:")
		case strings.HasPrefix(stripped, "image:"):
			facts.artifactImages = append(facts.artifactImages, fieldValue(stripped, "image:"))
		}
		if !inEmitted {
			if strings.HasPrefix(stripped, "- ") {
				if v := fieldValue(stripped, "-"); v == CollectorKind {
					facts.collectorKinds = append(facts.collectorKinds, v)
				}
			}
			continue
		}
		switch {
		case strings.HasPrefix(stripped, "- kind:"):
			currentKind = fieldValue(stripped, "- kind:")
			facts.emittedKinds[currentKind] = nil
			inList = ""
		case strings.HasPrefix(stripped, "schemaVersions:"):
			inList = "versions"
			facts.emittedKinds[currentKind] = appendInlineList(facts.emittedKinds[currentKind], stripped)
			if len(facts.emittedKinds[currentKind]) > 0 {
				inList = ""
			}
		case strings.HasPrefix(stripped, "sourceConfidence:"):
			inList = "confidence"
			facts.emittedConfidence[currentKind] = appendInlineList(facts.emittedConfidence[currentKind], stripped)
			if len(facts.emittedConfidence[currentKind]) > 0 {
				inList = ""
			}
		case strings.HasPrefix(stripped, "- ") && inList != "" && currentKind != "":
			v := fieldValue(stripped, "-")
			if inList == "versions" {
				facts.emittedKinds[currentKind] = append(facts.emittedKinds[currentKind], v)
			} else {
				facts.emittedConfidence[currentKind] = append(facts.emittedConfidence[currentKind], v)
			}
		case strings.HasSuffix(stripped, ":"):
			inList = ""
		}
	}
	return facts
}

// fieldValue returns the scalar after a "key:" or "-" prefix with surrounding
// quotes and whitespace trimmed.
func fieldValue(line, prefix string) string {
	return strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, prefix)), "\"'")
}

// appendInlineList appends flow-style ["a", "b"] items found on one line.
func appendInlineList(dst []string, line string) []string {
	start, end := strings.Index(line, "["), strings.Index(line, "]")
	if start < 0 || end < 0 || end < start {
		return dst
	}
	for _, item := range strings.Split(line[start+1:end], ",") {
		if v := strings.Trim(item, " \"'"); v != "" {
			dst = append(dst, v)
		}
	}
	return dst
}

// artifactRepository is the only image repository the manifest may pin.
const artifactRepository = "ghcr.io/eshu-hq/eshu-collector-security-alerts"

// digestPinned reports whether image carries a full lowercase sha256 digest
// reference (`@sha256:[0-9a-f]{64}`), the form the release pipeline records.
func digestPinned(image string) bool {
	at := strings.LastIndex(image, "@sha256:")
	if at < 0 {
		return false
	}
	digest := image[at+len("@sha256:"):]
	if len(digest) != 64 {
		return false
	}
	for _, c := range digest {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// TestDigestPinnedBoundary pins the hex predicate down: every range edge on
// both sides must classify correctly, so a one-sided mutant (e.g. `>` to
// `>=`) fails this test.
func TestDigestPinnedBoundary(t *testing.T) {
	t.Parallel()

	pin := func(digest string) string {
		return "ghcr.io/eshu-hq/x@sha256:" + digest
	}
	valid := []string{
		"0000000000000000000000000000000000000000000000000000000000000000",
		"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		"99999999999999999999999999999999999999999999999999999999999999aa",
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}
	for _, d := range valid {
		if !digestPinned(pin(d)) {
			t.Errorf("digestPinned(%q) = false, want true", d)
		}
	}
	invalid := []string{
		// Just outside each accepted range, plus the uppercase forms the
		// lowercase-only digest form rejects.
		"000000000000000000000000000000000000000000000000000000000000000g",
		"000000000000000000000000000000000000000000000000000000000000000/",
		"000000000000000000000000000000000000000000000000000000000000000:",
		"000000000000000000000000000000000000000000000000000000000000000`",
		"000000000000000000000000000000000000000000000000000000000000000A",
		"000000000000000000000000000000000000000000000000000000000000000F",
		"00000000000000000000000000000000000000000000000000000000000000",
		"00000000000000000000000000000000000000000000000000000000000000000",
		"ghcr.io/eshu-hq/x:latest",
	}
	for _, image := range invalid {
		if digestPinned(image) {
			t.Errorf("digestPinned(%q) = true, want false", image)
		}
	}
}

// TestManifestMatchesContract proves the component manifest matches the
// collector contract: the task-pinned id, the SDK protocol, digest-pinned
// artifacts in this repository's GHCR image, exactly the four emitted
// security_alert kinds (repository, code scanning, secret scanning, scanning
// coverage) at 1.0.0 reported, and the registry-derived reducer phase.
func TestManifestMatchesContract(t *testing.T) {
	t.Parallel()

	manifest := loadManifestFacts(t)
	if manifest.apiVersion != "eshu.dev/v1alpha1" {
		t.Fatalf("apiVersion = %q, want eshu.dev/v1alpha1", manifest.apiVersion)
	}
	if manifest.kind != "ComponentPackage" {
		t.Fatalf("kind = %q, want ComponentPackage", manifest.kind)
	}
	if manifest.id != ComponentID {
		t.Fatalf("metadata.id = %q, want %q", manifest.id, ComponentID)
	}
	if manifest.id != "dev.eshu.collector.security-alerts" {
		t.Fatalf("metadata.id = %q, want the task-pinned dev.eshu.collector.security-alerts", manifest.id)
	}
	if ProducerID != ComponentID {
		t.Fatalf("ProducerID = %q, want ComponentID %q", ProducerID, ComponentID)
	}
	if manifest.version != "0.3.1" {
		t.Fatalf("metadata.version = %q, want 0.3.1", manifest.version)
	}
	// >=0.1.1 rejects v0.1.0 core, which would fail closed on
	// the additive cursor object, and still admits "dev" and v0.1.1+.
	if manifest.compatibleCore != ">=0.1.1 <0.2.0" {
		t.Fatalf("compatibleCore = %q, want >=0.1.1 <0.2.0", manifest.compatibleCore)
	}
	if manifest.sdkProtocol != "collector-sdk/v1alpha1" {
		t.Fatalf("sdkProtocol = %q, want collector-sdk/v1alpha1", manifest.sdkProtocol)
	}
	if manifest.adapter != "process" {
		t.Fatalf("adapter = %q, want process", manifest.adapter)
	}
	if !reflect.DeepEqual(manifest.collectorKinds, []string{CollectorKind}) {
		t.Fatalf("collectorKinds = %v, want [%s]", manifest.collectorKinds, CollectorKind)
	}
	if manifest.metricsPrefix != MetricsPrefix {
		t.Fatalf("telemetry.metricsPrefix = %q, want %q", manifest.metricsPrefix, MetricsPrefix)
	}
	if manifest.metricsPrefix != "eshu_dp_security_alert_" {
		t.Fatalf("telemetry.metricsPrefix = %q, want eshu_dp_security_alert_", manifest.metricsPrefix)
	}
	if MetricsPrefix != securityalert.MetricsPrefix {
		t.Fatalf("MetricsPrefix = %q, producer MetricsPrefix = %q", MetricsPrefix, securityalert.MetricsPrefix)
	}
	if ServiceVersion != manifest.version {
		t.Fatalf("ServiceVersion = %q, manifest version = %q", ServiceVersion, manifest.version)
	}
	if len(manifest.artifactImages) == 0 {
		t.Fatal("manifest declares no artifacts")
	}
	for _, image := range manifest.artifactImages {
		if !digestPinned(image) {
			t.Fatalf("artifact image %q is not digest-pinned (want @sha256:<64 lowercase hex>)", image)
		}
		if !strings.HasPrefix(image, artifactRepository+"@sha256:") {
			t.Fatalf("artifact image %q is not the %s GHCR image", image, artifactRepository)
		}
		if strings.HasSuffix(image, "@sha256:"+strings.Repeat("0", 64)) {
			t.Fatalf("artifact image %q still carries the all-zero placeholder digest", image)
		}
	}
	// Every security_alert kind carries ReducerDomain
	// security_alert_reconciliation in Eshu core's fact-kind registry.
	if !reflect.DeepEqual(manifest.reducerPhases, []string{"security_alert_reconciliation"}) {
		t.Fatalf("consumerContracts.reducer.phases = %v, want [security_alert_reconciliation]", manifest.reducerPhases)
	}
	wantKinds := map[string][]string{}
	for _, kind := range FactKinds() {
		wantKinds[kind] = []string{SchemaVersion}
	}
	if !reflect.DeepEqual(manifest.emittedKinds, wantKinds) {
		t.Fatalf("manifest kinds = %v, contract kinds = %v", manifest.emittedKinds, wantKinds)
	}
	for kind, confidence := range manifest.emittedConfidence {
		if !reflect.DeepEqual(confidence, []string{"reported"}) {
			t.Fatalf("kind %q confidence=%v, want [reported]", kind, confidence)
		}
	}
	wantFactKinds := []string{
		"security_alert.repository_alert",
		"security_alert.code_scanning_alert",
		"security_alert.secret_scanning_alert",
		"security_alert.scanning_coverage",
	}
	if !reflect.DeepEqual(FactKinds(), wantFactKinds) {
		t.Fatalf("FactKinds() = %v, want exactly %v", FactKinds(), wantFactKinds)
	}
	if !reflect.DeepEqual(FactKinds(), securityalert.EmittedKinds()) {
		t.Fatalf("FactKinds() = %v, producer EmittedKinds() = %v", FactKinds(), securityalert.EmittedKinds())
	}
}
