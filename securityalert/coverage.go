// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Collection coverage and freshness, ported from the in-tree alertruntime
// census. The coverage annotation rides on every emitted fact; the
// freshness digest feeds the Result generation so the host can skip
// unchanged generations.

const (
	securityAlertSourceFreshnessActive  = "active"
	securityAlertSourceFreshnessPartial = "partial"

	collectionCoverageComplete   = "complete"
	collectionCoverageIncomplete = "incomplete"

	collectionOpenPageLimitReachedReason = "provider_open_alert_page_limit_reached"
)

// orgWindowTruncatedReason marks an allowlist-free org collection whose
// discovery window hit max_pages: repositories beyond the window were
// never discovered, read, or counted as skipped, so the discovered set is
// not a census even when every discovered repository reads complete.
const orgWindowTruncatedReason = "org_window_truncated"

// repositoryAlertCollectionCoverage is the provider-read coverage stamped
// onto every fact of one repository. truncated records that the read itself
// hit its page bound; extraReasons carries every other incompleteness
// reason (org fan-out outcomes, the org-window annotation). Either one makes
// the coverage incomplete, and every extra reason is always reported: a
// reason is never dropped because the page bound was not also reached.
type repositoryAlertCollectionCoverage struct {
	pagesFetched int
	truncated    bool
	extraReasons []string
	// present marks coverage derived from an actual provider read. A
	// zero value is absent coverage: it must never synthesize a
	// complete/active stamp (presence-gating for direct fact callers).
	present bool
	// pageLimitReason is the incomplete reason stamped when this read
	// hit its page bound, parameterized per surface so scanning facts
	// never carry Dependabot's provider_open_alert_page_limit_reached.
	pageLimitReason string
}

// alertCollection is the merged provider read for one claimed target.
type alertCollection struct {
	alerts             []GitHubDependabotAlert
	observedAt         time.Time
	pagesFetched       int
	truncated          bool
	coverage           repositoryAlertCollectionCoverage
	repositoryCoverage map[string]repositoryAlertCollectionCoverage
	fanoutOutcomes     map[string]string
	// orgWindowTruncated records that an allowlist-free org fan-out
	// discovered its repository set from an org window that hit
	// max_pages. The discovered set is then not a census, so the
	// collection stays partial with a warning.
	orgWindowTruncated bool
	// stateFilter is the canonical Dependabot state filter the reads
	// requested; it rides on every fact as collection_state_filter.
	stateFilter string
	// warnings counts per-alert and per-surface warnings by bounded reason
	// code (an alert skipped for an unsupported package ecosystem, a
	// disabled scanning surface). Warnings are deterministic exclusions,
	// not read gaps: they surface on a warning status without making the
	// collection partial.
	warnings map[string]int
	// scanning carries the code and secret scanning surface reads.
	scanning scanningCollection
}

// singleReadCollection wraps one bounded provider read without fan-out.
func singleReadCollection(result GitHubDependabotAlertResult) alertCollection {
	coverage := repositoryAlertCollectionCoverageFromResult(result)
	return alertCollection{
		alerts:       result.Alerts,
		observedAt:   result.ObservedAt,
		pagesFetched: result.PagesFetched,
		truncated:    result.Truncated,
		coverage:     coverage,
	}
}

// coverageFor returns the coverage that applies to one alert's facts. An
// org-window-truncated collection marks every fact: the discovered set is
// not a census, so even complete per-repository reads carry the window
// reason alongside their repository identity. Allowlist collections never
// set the flag, so their complete reads keep complete coverage.
func (c alertCollection) coverageFor(alert GitHubDependabotAlert) repositoryAlertCollectionCoverage {
	coverage := c.coverage
	if c.repositoryCoverage != nil {
		if rc, ok := c.repositoryCoverage[normalizeOrganizationAlertRepositoryFullName(alert)]; ok {
			coverage = rc
		}
	}
	if c.orgWindowTruncated && !slices.Contains(coverage.extraReasons, orgWindowTruncatedReason) {
		coverage.extraReasons = append(slices.Clone(coverage.extraReasons), orgWindowTruncatedReason)
	}
	return coverage
}

func repositoryAlertCollectionCoverageFromResult(
	result GitHubDependabotAlertResult,
) repositoryAlertCollectionCoverage {
	return collectionCoverageFromRead(result.PagesFetched, result.Truncated, len(result.Alerts), collectionOpenPageLimitReachedReason)
}

// collectionCoverageFromRead builds present coverage for one bounded
// provider read, parameterized by the surface's page-limit reason.
func collectionCoverageFromRead(pagesFetched int, truncated bool, alertCount int, pageLimitReason string) repositoryAlertCollectionCoverage {
	if pagesFetched <= 0 && alertCount > 0 {
		pagesFetched = 1
	}
	return repositoryAlertCollectionCoverage{
		pagesFetched:    pagesFetched,
		truncated:       truncated,
		present:         true,
		pageLimitReason: pageLimitReason,
	}
}

func annotateRepositoryAlertCollectionCoverage(
	payload map[string]any,
	coverage repositoryAlertCollectionCoverage,
	stateFilter string,
) {
	if strings.TrimSpace(stateFilter) == "" {
		stateFilter = DependabotStateFilter(nil)
	}
	payload["source_freshness"] = coverage.sourceFreshness()
	payload["collection_coverage_state"] = coverage.coverageState()
	payload["collection_truncated"] = coverage.incomplete()
	payload["collection_pages_fetched"] = int64(coverage.pagesFetched)
	payload["collection_state_filter"] = stateFilter
	if reasons := coverage.incompleteReasons(); len(reasons) > 0 {
		payload["collection_incomplete_reasons"] = reasons
	}
}

// incomplete reports whether the coverage is not a census: the read hit its
// page bound, or any extra reason (an org fan-out outcome, the org-window
// annotation) applies.
func (c repositoryAlertCollectionCoverage) incomplete() bool {
	return c.truncated || len(c.extraReasons) > 0
}

func (c repositoryAlertCollectionCoverage) sourceFreshness() string {
	if c.incomplete() {
		return securityAlertSourceFreshnessPartial
	}
	return securityAlertSourceFreshnessActive
}

func (c repositoryAlertCollectionCoverage) coverageState() string {
	if c.incomplete() {
		return collectionCoverageIncomplete
	}
	return collectionCoverageComplete
}

// incompleteReasons returns every reason the coverage is incomplete, in a
// stable order: the page-limit reason first when the read hit its bound,
// then every extra reason exactly once. Extra reasons are reported even when
// the read itself completed, so a fan-out failure or the org-window
// annotation is never silently dropped.
func (c repositoryAlertCollectionCoverage) incompleteReasons() []string {
	reason := c.pageLimitReason
	if reason == "" {
		reason = collectionOpenPageLimitReachedReason
	}
	return c.incompleteReasonsWith(reason)
}

// incompleteReasonsWith is incompleteReasons with an explicit page-limit
// reason, so a scanning surface always stamps its own reason.
func (c repositoryAlertCollectionCoverage) incompleteReasonsWith(pageLimitReason string) []string {
	if !c.incomplete() {
		return nil
	}
	if pageLimitReason == "" {
		pageLimitReason = collectionOpenPageLimitReachedReason
	}
	reasons := make([]string, 0, 1+len(c.extraReasons))
	if c.truncated {
		reasons = append(reasons, pageLimitReason)
	}
	for _, reason := range c.extraReasons {
		if reason = strings.TrimSpace(reason); reason != "" && !slices.Contains(reasons, reason) {
			reasons = append(reasons, reason)
		}
	}
	return reasons
}

// securityAlertFreshnessInput is the provider truth a freshness digest covers.
type securityAlertFreshnessInput struct {
	alerts         []GitHubDependabotAlert
	pagesFetched   int
	truncated      bool
	fanoutOutcomes map[string]string
	targetSetHash  string
	// orgWindowTruncated records that the facts carry the
	// org-window annotation. The collection was already truncated
	// before the annotation existed, so without this input a stable
	// feed's digest is identical before and after the annotation and
	// the host skips the generation that would store the new payload.
	orgWindowTruncated bool
	// stateFilter is the Dependabot state filter the facts carry as
	// collection_state_filter: a filter change rewrites every payload, so
	// it must commit a new generation even when the alert set is equal.
	stateFilter string
	// scanning holds the enabled code and secret scanning digest sections;
	// nil for a Dependabot-only target, so its digest is unchanged.
	scanning map[string]any
}

type securityAlertFreshnessSnapshot struct {
	Repository             string                              `json:"repository,omitempty"`
	Number                 int                                 `json:"number"`
	State                  string                              `json:"state"`
	Ecosystem              string                              `json:"ecosystem"`
	PackageName            string                              `json:"package_name"`
	ManifestPath           string                              `json:"manifest_path"`
	DependencyScope        string                              `json:"dependency_scope"`
	Relationship           string                              `json:"relationship"`
	GHSAIDs                []string                            `json:"ghsa_ids"`
	CVEIDs                 []string                            `json:"cve_ids"`
	VulnerableVersionRange string                              `json:"vulnerable_version_range"`
	FirstPatchedVersion    string                              `json:"first_patched_version"`
	Severity               string                              `json:"severity"`
	CVSSVector             string                              `json:"cvss_vector"`
	CVSSScore              float64                             `json:"cvss_score"`
	EPSSPercentage         string                              `json:"epss_percentage"`
	EPSSPercentile         string                              `json:"epss_percentile"`
	CWEs                   []securityAlertFreshnessCWESnapshot `json:"cwes"`
	CreatedAt              string                              `json:"created_at"`
	UpdatedAt              string                              `json:"updated_at"`
	FixedAt                string                              `json:"fixed_at"`
	DismissedAt            string                              `json:"dismissed_at"`
}

type securityAlertFreshnessCWESnapshot struct {
	CWEID string `json:"cwe_id"`
	Name  string `json:"name"`
}

func securityAlertFreshnessHint(input securityAlertFreshnessInput) string {
	snapshots := make([]securityAlertFreshnessSnapshot, 0, len(input.alerts))
	for _, alert := range input.alerts {
		snapshots = append(snapshots, securityAlertSnapshot(alert))
	}
	slices.SortFunc(snapshots, func(a, b securityAlertFreshnessSnapshot) int {
		if cmp := strings.Compare(a.Repository, b.Repository); cmp != 0 {
			return cmp
		}
		if a.Number != b.Number {
			return cmp.Compare(a.Number, b.Number)
		}
		if cmp := strings.Compare(a.PackageName, b.PackageName); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.ManifestPath, b.ManifestPath)
	})
	digest := map[string]any{
		"alerts":        snapshots,
		"pages_fetched": input.pagesFetched,
		"truncated":     input.truncated,
	}
	if len(input.fanoutOutcomes) > 0 {
		digest["org_fanout"] = input.fanoutOutcomes
	}
	// Only annotated collections hash differently, so unaffected feeds
	// keep their digest and skip as unchanged while an annotated feed
	// commits one generation carrying the new fact payload.
	if input.orgWindowTruncated {
		digest["org_window_truncated"] = true
	}
	if input.targetSetHash != "" {
		digest["target_set"] = input.targetSetHash
	}
	if input.stateFilter != "" {
		digest["state_filter"] = input.stateFilter
	}
	for key, value := range input.scanning {
		digest[key] = value
	}
	raw, err := json.Marshal(digest)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func securityAlertSnapshot(alert GitHubDependabotAlert) securityAlertFreshnessSnapshot {
	pkg := alert.Dependency.Package
	if strings.TrimSpace(pkg.Name) == "" {
		pkg = alert.SecurityVulnerability.Package
	}
	return securityAlertFreshnessSnapshot{
		Repository:             normalizeOrganizationAlertRepositoryFullName(alert),
		Number:                 alert.Number,
		State:                  strings.TrimSpace(alert.State),
		Ecosystem:              strings.TrimSpace(pkg.Ecosystem),
		PackageName:            strings.TrimSpace(pkg.Name),
		ManifestPath:           strings.TrimSpace(alert.Dependency.ManifestPath),
		DependencyScope:        strings.TrimSpace(alert.Dependency.Scope),
		Relationship:           strings.TrimSpace(alert.Dependency.Relationship),
		GHSAIDs:                securityAlertIdentifierValues(alert.SecurityAdvisory, "GHSA"),
		CVEIDs:                 securityAlertIdentifierValues(alert.SecurityAdvisory, "CVE"),
		VulnerableVersionRange: strings.TrimSpace(alert.SecurityVulnerability.VulnerableVersionRange),
		FirstPatchedVersion:    strings.TrimSpace(alert.SecurityVulnerability.FirstPatchedVersion.Identifier),
		Severity:               strings.ToLower(strings.TrimSpace(alert.SecurityAdvisory.Severity)),
		CVSSVector:             strings.TrimSpace(alert.SecurityAdvisory.CVSS.Vector),
		CVSSScore:              alert.SecurityAdvisory.CVSS.Score,
		EPSSPercentage:         securityAlertAnyString(alert.SecurityAdvisory.EPSS.Percentage),
		EPSSPercentile:         securityAlertAnyString(alert.SecurityAdvisory.EPSS.Percentile),
		CWEs:                   securityAlertCWESnapshot(alert.SecurityAdvisory.CWEs),
		CreatedAt:              strings.TrimSpace(alert.CreatedAt),
		UpdatedAt:              strings.TrimSpace(alert.UpdatedAt),
		FixedAt:                strings.TrimSpace(alert.FixedAt),
		DismissedAt:            strings.TrimSpace(alert.DismissedAt),
	}
}

func securityAlertIdentifierValues(
	advisory GitHubDependabotSecurityAdvisory,
	identifierType string,
) []string {
	values := make([]string, 0, 1+len(advisory.Identifiers))
	switch strings.ToUpper(strings.TrimSpace(identifierType)) {
	case "GHSA":
		values = append(values, advisory.GHSAID)
	case "CVE":
		values = append(values, advisory.CVEID)
	}
	for _, identifier := range advisory.Identifiers {
		if strings.EqualFold(identifier.Type, identifierType) {
			values = append(values, identifier.Value)
		}
	}
	return cleanFreshnessStrings(values)
}

func securityAlertCWESnapshot(cwes []GitHubDependabotCWE) []securityAlertFreshnessCWESnapshot {
	snapshots := make([]securityAlertFreshnessCWESnapshot, 0, len(cwes))
	seen := make(map[string]struct{}, len(cwes))
	for _, cwe := range cwes {
		cweID := strings.TrimSpace(cwe.CWEID)
		if cweID == "" {
			continue
		}
		if _, ok := seen[cweID]; ok {
			continue
		}
		seen[cweID] = struct{}{}
		snapshots = append(snapshots, securityAlertFreshnessCWESnapshot{
			CWEID: cweID,
			Name:  strings.TrimSpace(cwe.Name),
		})
	}
	slices.SortFunc(snapshots, func(a, b securityAlertFreshnessCWESnapshot) int {
		return strings.Compare(a.CWEID, b.CWEID)
	})
	return snapshots
}

func cleanFreshnessStrings(values []string) []string {
	cleaned := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		cleaned = append(cleaned, value)
	}
	slices.Sort(cleaned)
	return cleaned
}

func securityAlertAnyString(value any) string {
	switch typed := value.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(typed)
	default:
		return strings.TrimSpace(fmt.Sprint(typed))
	}
}
