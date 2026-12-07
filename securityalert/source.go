// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/transport"
)

// Shard and retirement markers. The extracted producer never expands shards
// or answers retirement claims: cross-claim position and retirement stay
// host-owned (see README "Deferred to the host"). A configured scope_id
// carrying a marker is rejected at construction; a claim naming one fails
// closed as an unconfigured scope.
const (
	shardMarker      = "#shard-"
	retirementMarker = "#retire"
)

// maxOrganizationFanoutRepositories is the default bound on the
// per-repository follow-up reads one org claim issues after a truncated
// org read. With the org read itself, one claim sends at most max_pages x
// (1 + cap) provider page requests. Repositories past the cap keep their
// org-window facts with the cap-reached coverage reason. Operators may raise
// the bound per target up to maxFanoutRepositoriesLimit.
const maxOrganizationFanoutRepositories = 100

// maxFanoutRepositoriesLimit is the largest per-target fan-out bound
// validation accepts. Anything larger fails closed at construction instead
// of issuing unbounded provider reads against one claim deadline.
const maxFanoutRepositoriesLimit = 1000

// Fanout outcome vocabulary. A repository's own read outcome is stamped on
// the host-visible metrics seam; incomplete reasons ride the fact payload.
const (
	fanoutOutcomeComplete       = "complete"
	fanoutOutcomeTruncated      = "truncated"
	fanoutOutcomeFailed         = "failed"
	fanoutOutcomeRateLimited    = "rate_limited"
	fanoutOutcomeSkippedCap     = "skipped_cap"
	fanoutOutcomeStopped        = "stopped"
	fanoutOutcomeAlertsDisabled = "alerts_disabled"
)

// SourceConfig describes one producer instance: its collector identity, its
// targets, and the host-wired seams.
type SourceConfig struct {
	CollectorInstanceID string
	Targets             []TargetConfig
	// ClientFactory builds provider clients; nil selects the production
	// GitHub client so tests drive the source without a network.
	ClientFactory ClientFactory
	// Now supplies observed-at timestamps; nil selects time.Now.
	Now func() time.Time
	// Metrics receives the host-wired recorder; nil disables recording.
	Metrics MetricsRecorder
}

// TargetConfig describes one provider security-alert target. A repository
// target (Scope=="repository", the default) polls a single allowlisted
// repository. An organization target (Scope=="org") polls one organization
// and fans the result out into per-repository facts. An organization target
// with EnumerateOrgRepositories opts into allowlist-free mode: the fan-out
// set is discovered from the organization alert window instead of a static
// allowlist, so a whole organization is collected without hand-listing
// every repository.
//
// AuthMode selects the credential shape: AuthModeTokenEnv (the default) uses
// the static Token resolved once at startup, AuthModeHostMinted uses the
// static Token the satellite receives per claim from the host, while
// AuthModeGitHubApp mints an installation token per claim through the
// host-supplied TokenProvider. The shapes never mix on one target, and a
// minted token is never stored here.
type TargetConfig struct {
	Provider                string
	Scope                   string
	ScopeID                 string
	Repository              string
	Organization            string
	Token                   string
	AuthMode                string
	GitHubAppID             string
	GitHubAppInstallationID string
	GitHubAppPrivateKey     string
	TokenProvider           func(ctx context.Context) (string, error)
	AllowedRepositories     []string
	APIBaseURL              string
	RepositoryAlertLimit    int
	MaxPages                int
	SourceURI               string
	// EnumerateOrgRepositories selects allowlist-free organization
	// collection: the fan-out repository set is discovered from the
	// organization alert window (restricted to the target organization,
	// further restricted by AllowedRepositories when non-empty) instead of
	// requiring a static allowlist. Repository scope ignores it.
	EnumerateOrgRepositories bool
	// MaxFanoutRepositories bounds the per-repository follow-up reads one
	// org claim issues after a truncated org read. Zero selects the
	// default; values above maxFanoutRepositoriesLimit fail closed at
	// construction. Repositories past the bound keep their org-window
	// facts with the cap-reached coverage reason, in deterministic sorted
	// order, so the host (which owns continuation) can resume or shard
	// from the reported skipped set.
	MaxFanoutRepositories int
}

// IsOrganizationScope reports whether the target polls the organization-wide
// Dependabot alerts endpoint.
func (t TargetConfig) IsOrganizationScope() bool {
	return t.Scope == TargetScopeOrganization
}

// RepositoryAllowed reports whether the normalized repository full name
// may be collected for this target. Allowlist mode requires an explicit
// listing. Allowlist-free org mode (EnumerateOrgRepositories) admits any
// repository owned by the target organization, further restricted by the
// allowlist when one is configured; anything else (a blank or malformed
// name, another owner's repository) stays refused.
func (t TargetConfig) RepositoryAllowed(fullName string) bool {
	normalized := normalizeRepositoryFullName(fullName)
	if normalized == "" {
		return false
	}
	if t.IsOrganizationScope() && t.EnumerateOrgRepositories {
		owner, _, _ := strings.Cut(normalized, "/")
		if owner != t.Organization {
			return false
		}
		if len(t.AllowedRepositories) == 0 {
			return true
		}
	}
	return repositoryAllowed(normalized, t.AllowedRepositories)
}

// ClientFactory builds provider clients for validated targets.
type ClientFactory func(TargetConfig) (RepositoryAlertClient, error)

// RepositoryAlertClient is the bounded provider surface Collect needs.
type RepositoryAlertClient interface {
	ListRepositoryAlertsPages(ctx context.Context, repository string, maxPages int) (GitHubDependabotAlertResult, error)
	ListOrganizationAlertsPages(ctx context.Context, organization string, maxPages int) (GitHubDependabotAlertResult, error)
}

type targetRuntime struct {
	config TargetConfig
	client RepositoryAlertClient
}

// ClaimedSource resolves host claims into source facts. It owns target
// validation, normalization, envelope construction, and source-local failure
// classification only: admission, projection, persistence, claim mutation,
// fencing, and the status read stay core-owned. Every Collect call enforces
// the core-issued producer grant first and fails closed without one.
type ClaimedSource struct {
	collectorInstanceID string
	targets             map[string]targetRuntime
	now                 func() time.Time
	recorder            MetricsRecorder
}

// NewClaimedSource validates configuration and builds a claim-driven
// source. Disabled targets are ignored before client construction; a target
// list with no enabled target fails closed.
func NewClaimedSource(config SourceConfig) (*ClaimedSource, error) {
	collectorID := strings.TrimSpace(config.CollectorInstanceID)
	if collectorID == "" {
		return nil, fmt.Errorf("security alert collector instance ID is required")
	}
	factory := config.ClientFactory
	if factory == nil {
		factory = defaultClientFactory
	}
	targets := make(map[string]targetRuntime, len(config.Targets))
	for i, target := range config.Targets {
		validated, err := validateTarget(target)
		if err != nil {
			return nil, fmt.Errorf("target %d: %w", i, err)
		}
		if _, exists := targets[validated.ScopeID]; exists {
			return nil, fmt.Errorf("duplicate security alert target scope_id %q", validated.ScopeID)
		}
		client, err := factory(validated)
		if err != nil {
			return nil, fmt.Errorf("target %d client: %w", i, err)
		}
		targets[validated.ScopeID] = targetRuntime{config: validated, client: client}
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("at least one security alert target is required")
	}
	now := config.Now
	if now == nil {
		now = time.Now
	}
	return &ClaimedSource{
		collectorInstanceID: collectorID,
		targets:             targets,
		now:                 now,
		recorder:            config.Metrics,
	}, nil
}

// Collect binds one host claim to its configured target, fetches bounded
// live metadata, and returns a collector-sdk/v1alpha1 Result. Authorization
// is host-enforced at emission, so Collect carries no grant material.
// Provider failures return a transport.ProviderFailure for host claim
// disposition; the producer never decides retryable-vs-terminal claim fate
// itself.
func (s *ClaimedSource) Collect(
	ctx context.Context,
	claim collector.Claim,
) (collector.Result, error) {
	if strings.TrimSpace(claim.InstanceID) != s.collectorInstanceID {
		return collector.Result{}, fmt.Errorf(
			"security alert work item collector_instance_id %q does not match source %q",
			claim.InstanceID,
			s.collectorInstanceID,
		)
	}
	if claim.CollectorKind != "" && claim.CollectorKind != CollectorKind {
		return collector.Result{}, fmt.Errorf("security alert source cannot collect %q work items", claim.CollectorKind)
	}
	// Strict source_system binding: the SDK host validator requires every
	// fact's source_ref.source_system to equal the claim's, and this
	// producer only emits security_alert evidence. A foreign or blank value
	// can never be admitted, so it fails closed here instead of at commit.
	if claim.SourceSystem != CollectorKind {
		return collector.Result{}, fmt.Errorf("security alert source cannot collect %q source_system claims", claim.SourceSystem)
	}
	if strings.TrimSpace(claim.GenerationID) == "" {
		return collector.Result{}, fmt.Errorf("security alert work item generation_id is required")
	}
	target, ok := s.targets[strings.TrimSpace(claim.Scope.ID)]
	if !ok {
		return collector.Result{}, transport.NewProviderFailure(
			ProviderGitHubDependabot, transport.FailureRetryable, false,
			fmt.Errorf("security alert target scope_id is not configured"),
		)
	}

	startedAt := time.Now()
	collection, err := s.collectTarget(ctx, target)
	if err != nil {
		failure := classifiedProviderFailure(err)
		s.recordFetch(target.config, string(failure.FailureClass()), startedAt)
		s.recordRateLimit(target.config, string(failure.FailureClass()))
		return collector.Result{}, failure
	}
	s.recordFetch(target.config, "success", startedAt)

	observedAt := collection.observedAt.UTC()
	if observedAt.IsZero() {
		observedAt = s.now().UTC()
	}
	facts, err := s.envelopes(claim, target.config, collection)
	if err != nil {
		return collector.Result{}, err
	}
	s.recordFacts(target.config, facts)
	return s.result(claim, target.config, collection, observedAt, facts), nil
}

// result assembles the wire Result. A partial or truncated read stays a
// partial Result with a warning status so the host never mistakes bounded
// evidence for complete evidence; the SDK validator requires that status.
func (s *ClaimedSource) result(
	claim collector.Claim,
	target TargetConfig,
	collection alertCollection,
	observedAt time.Time,
	facts []collector.Fact,
) collector.Result {
	state := collector.ResultComplete
	// The host reads its result line (extension_status.fact_count) and
	// eshu_dp_component_extension_reported_facts_total from status.fact_count,
	// never from len(Facts), so a complete result carries a complete status that
	// reports the facts it emits. Without it the host logs fact_count=0 for a
	// claim that commits every fact (eshu-hq/eshu#9289).
	statuses := []collector.Status{{
		Class:     collector.StatusComplete,
		FactCount: len(facts),
	}}
	if collection.truncated {
		state = collector.ResultPartial
		statuses = []collector.Status{{
			Class:        collector.StatusWarning,
			Partial:      true,
			WarningCount: len(collection.incompleteReasonSet()),
			FactCount:    len(facts),
		}}
	}
	return collector.Result{
		ProtocolVersion: collector.ProtocolVersionV1Alpha1,
		State:           state,
		Claim:           claim,
		Generation: collector.Generation{
			ID:            claim.GenerationID,
			ObservedAt:    observedAt,
			FreshnessHint: securityAlertFreshnessHint(securityAlertFreshnessInputFor(target, collection)),
		},
		Facts:    facts,
		Statuses: statuses,
	}
}

// collectTarget turns the target's first provider read into the merged
// collection. Only an org read that hit max_pages fans out; every other
// read is returned as is.
func (s *ClaimedSource) collectTarget(
	ctx context.Context,
	target targetRuntime,
) (alertCollection, error) {
	result, err := s.fetchTarget(ctx, target)
	if err != nil {
		return alertCollection{}, err
	}
	if result.Truncated {
		s.recordTruncatedRead(target.config, readOperation(target.config))
	}
	if !target.config.IsOrganizationScope() || !result.Truncated {
		return singleReadCollection(result), nil
	}
	return s.fanOutOrganization(ctx, target, result)
}

func (s *ClaimedSource) fetchTarget(
	ctx context.Context,
	target targetRuntime,
) (GitHubDependabotAlertResult, error) {
	var result GitHubDependabotAlertResult
	var err error
	if target.config.IsOrganizationScope() {
		result, err = target.client.ListOrganizationAlertsPages(ctx, target.config.Organization, target.config.MaxPages)
	} else {
		result, err = target.client.ListRepositoryAlertsPages(ctx, target.config.Repository, target.config.MaxPages)
	}
	if err != nil {
		// One provider request produces one fetch observation: Collect
		// records the classified failure, so recording here too would
		// double-count every failed fetch.
		return GitHubDependabotAlertResult{}, err
	}
	return result, nil
}

// envelopes assembles one SDK fact per alert of the merged collection.
// ctx.ScopeID is always the target's committed generation scope; for org
// targets ctx.RepositoryID carries the per-repo scope so payload
// repository_id and stable keys use the canonical per-repository value the
// host reducer expects.
func (s *ClaimedSource) envelopes(
	claim collector.Claim,
	target TargetConfig,
	collection alertCollection,
) ([]collector.Fact, error) {
	envs := make([]collector.Fact, 0, len(collection.alerts))
	for _, alert := range collection.alerts {
		ctx := EnvelopeContext{
			ScopeID:             target.ScopeID,
			GenerationID:        claim.GenerationID,
			CollectorInstanceID: s.collectorInstanceID,
			ObservedAt:          collection.observedAt,
			SourceURI:           safeSourceURI(firstNonBlank(target.SourceURI, alert.HTMLURL)),
		}
		if target.IsOrganizationScope() {
			// Derive the per-repository scope from the alert's repository
			// object. Alerts whose repository cannot be resolved are skipped
			// rather than misattributed to the org scope.
			repoScopeID := organizationAlertScopeID(alert)
			if repoScopeID == "" {
				continue
			}
			// Honor the collection boundary: allowlist mode admits only
			// explicitly allowed repositories, while allowlist-free org
			// mode admits any repository owned by the target organization.
			if !target.RepositoryAllowed(organizationAlertFullName(alert)) {
				continue
			}
			ctx.RepositoryID = repoScopeID
		}
		fact, err := NewRepositoryAlertFact(ctx, alert)
		if err != nil {
			return nil, err
		}
		if fact.Kind != KindRepositoryAlert {
			return nil, fmt.Errorf("security alert runtime refusing unsupported fact_kind %q", fact.Kind)
		}
		if err := CheckSchemaVersion(fact.Kind, fact.SchemaVersion); err != nil {
			return nil, err
		}
		if target.IsOrganizationScope() {
			if name := organizationAlertRepositoryName(alert); name != "" {
				fact.Payload["repository_name"] = name
			}
		}
		annotateRepositoryAlertCollectionCoverage(fact.Payload, collection.coverageFor(alert))
		envs = append(envs, fact)
	}
	return envs, nil
}
