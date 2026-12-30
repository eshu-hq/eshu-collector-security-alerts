// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
	"github.com/eshu-hq/eshu-sdk/collector/stdio"

	"github.com/eshu-hq/eshu-collector-security-alerts/securityalert"
)

// targetJSON is the activation config shape for one provider target. It
// mirrors the in-tree claimed runtime configuration (eshu-hq/eshu
// go/cmd/collector-security-alerts config.go): the same fields, the same
// token_env credential indirection, and the same fail-closed credential mix
// rules.
type targetJSON struct {
	Provider                   string   `json:"provider"`
	Scope                      string   `json:"scope"`
	ScopeID                    string   `json:"scope_id"`
	Repository                 string   `json:"repository"`
	Organization               string   `json:"organization"`
	TokenEnv                   string   `json:"token_env"`
	AuthMode                   string   `json:"auth_mode"`
	GitHubAppIDEnv             string   `json:"github_app_id_env"`
	GitHubAppInstallationIDEnv string   `json:"github_app_installation_id_env"`
	GitHubAppPrivateKeyEnv     string   `json:"github_app_private_key_env"`
	AllowedRepositories        []string `json:"allowed_repositories"`
	APIBaseURL                 string   `json:"api_base_url"`
	RepositoryAlertLimit       int      `json:"repository_alert_limit"`
	MaxPages                   int      `json:"max_pages"`
	SourceURI                  string   `json:"source_uri"`
	// EnumerateOrganizationRepositories opts an org target into
	// allowlist-free collection: the fan-out set is discovered from the
	// organization alert window instead of a static allowlist. Empty with
	// an empty allowlist still fails closed; only an explicit true opens
	// the organization-wide read.
	EnumerateOrganizationRepositories bool `json:"enumerate_organization_repositories"`
	// MaxFanoutRepositories bounds the per-repository follow-up reads one
	// org claim issues after a truncated org read (per surface: Dependabot
	// plus each enabled scanning surface), so one claim sends at most
	// max_pages x (1 + bound) x (1 + enabled_scanning_surfaces) provider
	// page requests. Zero selects the default (100); values above the
	// satellite limit fail closed.
	MaxFanoutRepositories int `json:"max_fanout_repositories"`
	// FanoutRotationSeconds is how long one org fan-out window stays
	// current when the fan-out set exceeds max_fanout_repositories. Zero
	// selects 3600; set it to the claim cadence so each claim resumes at
	// the next window. Allowed range: 60 to 604800.
	FanoutRotationSeconds int `json:"fanout_rotation_seconds"`
	// DependabotStates selects the Dependabot alert states collected:
	// any of open, fixed, dismissed, auto_dismissed. Empty selects all
	// four; an unknown state fails closed.
	DependabotStates []string `json:"dependabot_states"`
	// CodeScanningAlerts opts the target into GitHub code scanning
	// collection. The credential needs code scanning read access.
	CodeScanningAlerts bool `json:"code_scanning_alerts"`
	// SecretScanningAlerts opts the target into metadata-only GitHub
	// secret scanning collection. The credential needs secret scanning
	// read access; raw secret values are never requested or emitted.
	SecretScanningAlerts bool `json:"secret_scanning_alerts"`
}

// limitsJSON is the shared host-level limits stanza. It carries no
// satellite-side consumer today; it is accepted so the verbatim envelope
// parses and host-side enforcement stays the single owner.
type limitsJSON struct {
	MaxRecordsPerClaim  int `json:"maxRecordsPerClaim"`
	MaxPayloadBytes     int `json:"maxPayloadBytes"`
	MaxResultBytes      int `json:"maxResultBytes"`
	ClaimTimeoutSeconds int `json:"claimTimeoutSeconds"`
}

// #nosec G101 -- the flagged string is a config key name, not credential material.
// hostGitHubAppTokenKey is the top-level activation config key carrying the
// per-claim host-minted credential: {"token": ..., "scope_id": ...}. It is
// extracted before target parsing so the DisallowUnknownFields target decode
// never sees it.
const hostGitHubAppTokenKey = "host_github_app_token"

// hostAppToken is the extracted per-claim host-minted credential. Token is
// the only value that may reach a provider request; errors and logs name the
// key, never the value.
type hostAppToken struct {
	// Token is the host-minted credential, trimmed of surrounding
	// whitespace. Empty means no usable credential arrived.
	Token string
	// ScopeID is the claim scope the host minted the credential for.
	ScopeID string
	// Present reports whether the host stanza arrived at all (even an empty
	// one), distinguishing a missing stanza from an empty credential.
	Present bool
}

// settings is the parsed activation: the producer targets. The host
// delivers the activation config block verbatim, including its shared
// limits stanza and, for host_minted targets, the per-claim host-minted
// credential; core-owned-kind authorization material never arrives here
// because authorization is host-enforced at emission.
type settings struct {
	targets []securityalert.TargetConfig
	// cursor is the host-injected durable cursor state; cursorFound is false
	// when the host sent none or sent a malformed or oversized one.
	cursor      scopecursor.State
	cursorFound bool
	// cursorInvalidReason is the closed reason token when a host_scope_cursor
	// value was malformed or oversized and ignored; empty otherwise.
	cursorInvalidReason string
}

// configError is a bounded activation-config failure. The message names
// keys, never credential values; the reason is a stable machine-readable
// code for the diagnostic line, so an operator can tell a missing stanza
// from a wrong-scope mint without ever seeing a secret.
type configError struct {
	reason string
	msg    string
	// count is the number of offending entries for reasons that count them
	// (target_scope_mismatch); zero otherwise.
	count int
}

func (e *configError) Error() string { return e.msg }

// host failure reason codes carried on configError for the diagnostic line.
const (
	reasonMissingHostToken  = "missing_host_token"
	reasonHostTokenMismatch = "host_token_scope_mismatch"
	reasonMalformedHostKey  = "malformed_host_token"
	// reasonTargetScopeMismatch marks an activation that lists a target whose
	// scope_id differs from the claim scope. One activation plans exactly one
	// scope, so such a target is never collected under any auth mode.
	reasonTargetScopeMismatch = "target_scope_mismatch"
)

// configFailureReason recovers the bounded reason from a parseSettings
// failure for the diagnostic line. Unclassified failures carry no reason.
func configFailureReason(err error) string {
	var cerr *configError
	if errors.As(err, &cerr) {
		return cerr.reason
	}
	return ""
}

// configFailureCount recovers the offending-entry count a counted reason
// carries, or zero when the failure carries none.
func configFailureCount(err error) int {
	var cerr *configError
	if errors.As(err, &cerr) {
		return cerr.count
	}
	return 0
}

// parseSettings decodes the activation config into producer targets. The
// claim's instance id becomes the producer's collector identity, and the
// claim scope id binds the per-claim host-minted credential to this claim.
// Credential values never enter errors: a missing token names the variable
// or key, never its content.
func parseSettings(config map[string]any, getenv func(string) string, claimScopeID string) (settings, error) {
	host, err := extractHostAppToken(config)
	if err != nil {
		return settings{}, err
	}
	// host_scope_cursor is stripped before the strict target decode. A
	// malformed or oversized value fails open to a full collection and only
	// records a closed invalid reason; it is never a terminal error.
	cursor, cursorFound, withoutCursor, cursorInvalidReason := scopecursor.ExtractFromConfig(config)
	rest := make(map[string]any, len(withoutCursor))
	for key, value := range withoutCursor {
		if key == hostGitHubAppTokenKey {
			continue
		}
		rest[key] = value
	}
	raw, err := json.Marshal(rest)
	if err != nil {
		return settings{}, fmt.Errorf("encode config: %w", err)
	}
	var decoded struct {
		Targets []targetJSON `json:"targets"`
		Limits  *limitsJSON  `json:"limits"`
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decoded); err != nil {
		return settings{}, fmt.Errorf("decode config: %s", stdio.DecodeReason(err))
	}
	if len(decoded.Targets) == 0 {
		return settings{}, fmt.Errorf("config targets are required")
	}
	// One activation plans exactly one scope (its host.scope.id), and Collect
	// looks targets up by claim scope. A target for any other scope is never
	// collected under any auth mode, so it is a misconfiguration of the whole
	// activation: refuse it loudly instead of dropping it and leaving the
	// repository silently uncollected. The count is the only detail; no scope
	// id, repository, or credential enters the error.
	if mismatched := countTargetsOutsideClaimScope(decoded.Targets, claimScopeID); mismatched > 0 {
		return settings{}, &configError{
			reason: reasonTargetScopeMismatch,
			count:  mismatched,
			msg: fmt.Sprintf(
				"%d target(s) name a scope other than the claim scope; an activation plans exactly one scope",
				mismatched,
			),
		}
	}
	targets := make([]securityalert.TargetConfig, 0, len(decoded.Targets))
	for i, target := range decoded.Targets {
		mapped, err := mapTarget(target, getenv, host, claimScopeID)
		if err != nil {
			return settings{}, fmt.Errorf("targets[%d]: %w", i, err)
		}
		targets = append(targets, mapped)
	}
	return settings{
		targets:             targets,
		cursor:              cursor,
		cursorFound:         cursorFound,
		cursorInvalidReason: cursorInvalidReason,
	}, nil
}

// countTargetsOutsideClaimScope counts targets, in any auth mode, whose
// scope_id differs from the claim scope after trimming.
func countTargetsOutsideClaimScope(targets []targetJSON, claimScopeID string) int {
	claimScope := strings.TrimSpace(claimScopeID)
	count := 0
	for _, target := range targets {
		if strings.TrimSpace(target.ScopeID) != claimScope {
			count++
		}
	}
	return count
}

// extractHostAppToken pulls the per-claim host-minted credential out of the
// top-level activation config, independent of the {targets, limits} decode.
// A missing (or null) stanza is not an error here: targets that need it fail
// closed in mapTarget, while static targets ignore it. A present stanza with
// the wrong shape fails closed without carrying credential material.
func extractHostAppToken(config map[string]any) (hostAppToken, error) {
	raw, ok := config[hostGitHubAppTokenKey]
	if !ok || raw == nil {
		return hostAppToken{}, nil
	}
	encoded, err := json.Marshal(raw)
	if err != nil {
		return hostAppToken{}, fmt.Errorf("encode %s: %w", hostGitHubAppTokenKey, err)
	}
	var decoded struct {
		Token   string `json:"token"`
		ScopeID string `json:"scope_id"`
	}
	decoder := json.NewDecoder(strings.NewReader(string(encoded)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decoded); err != nil {
		return hostAppToken{}, &configError{reason: reasonMalformedHostKey, msg: fmt.Sprintf("decode %s: %s", hostGitHubAppTokenKey, stdio.DecodeReason(err))}
	}
	return hostAppToken{
		Token:   strings.TrimSpace(decoded.Token),
		ScopeID: strings.TrimSpace(decoded.ScopeID),
		Present: true,
	}, nil
}

// mapTarget resolves one configured target against the process environment
// and the per-claim host-minted credential, mirroring the in-tree claimed
// runtime mapping. A static token_env target resolves its credential once at
// startup. A host_minted target spends the host stanza credential, bound to
// the claim scope id, and must carry no credential env reference of its own.
// A github_app target fails closed here: installation-token minting is
// host-owned and no mint callback crosses the stdio boundary, so the stdio
// entrypoint cannot serve one.
func mapTarget(target targetJSON, getenv func(string) string, host hostAppToken, claimScopeID string) (securityalert.TargetConfig, error) {
	authMode := strings.ToLower(strings.TrimSpace(target.AuthMode))
	if authMode == "" {
		authMode = securityalert.AuthModeTokenEnv
	}
	switch authMode {
	case securityalert.AuthModeTokenEnv:
		if strings.TrimSpace(target.GitHubAppIDEnv) != "" ||
			strings.TrimSpace(target.GitHubAppInstallationIDEnv) != "" ||
			strings.TrimSpace(target.GitHubAppPrivateKeyEnv) != "" {
			return securityalert.TargetConfig{}, fmt.Errorf("github_app env references must be empty when auth_mode is %q", securityalert.AuthModeTokenEnv)
		}
		tokenEnv := strings.TrimSpace(target.TokenEnv)
		token := ""
		if tokenEnv != "" && getenv != nil {
			token = strings.TrimSpace(getenv(tokenEnv))
		}
		if token == "" {
			return securityalert.TargetConfig{}, fmt.Errorf("token_env %s did not resolve a credential", tokenEnv)
		}
		mapped := baseTarget(target)
		mapped.Token = token
		mapped.AuthMode = securityalert.AuthModeTokenEnv
		return mapped, nil
	case securityalert.AuthModeHostMinted:
		if strings.TrimSpace(target.TokenEnv) != "" ||
			strings.TrimSpace(target.GitHubAppIDEnv) != "" ||
			strings.TrimSpace(target.GitHubAppInstallationIDEnv) != "" ||
			strings.TrimSpace(target.GitHubAppPrivateKeyEnv) != "" {
			return securityalert.TargetConfig{}, fmt.Errorf("token_env and github_app env references must be empty when auth_mode is %q", securityalert.AuthModeHostMinted)
		}
		if !host.Present || host.Token == "" {
			return securityalert.TargetConfig{}, &configError{reason: reasonMissingHostToken, msg: fmt.Sprintf("host_github_app_token did not resolve a credential for auth_mode %q", securityalert.AuthModeHostMinted)}
		}
		if scope := strings.TrimSpace(claimScopeID); scope == "" || host.ScopeID != scope {
			return securityalert.TargetConfig{}, &configError{reason: reasonHostTokenMismatch, msg: "host_github_app_token is not scoped to the claim scope"}
		}
		mapped := baseTarget(target)
		mapped.Token = host.Token
		mapped.AuthMode = securityalert.AuthModeHostMinted
		return mapped, nil
	case securityalert.AuthModeGitHubApp:
		return securityalert.TargetConfig{}, fmt.Errorf("auth_mode %q is not served over stdio: installation-token minting is host-owned and no mint callback crosses the request boundary", securityalert.AuthModeGitHubApp)
	default:
		return securityalert.TargetConfig{}, fmt.Errorf("unsupported security alert auth_mode %q", strings.TrimSpace(target.AuthMode))
	}
}

// baseTarget maps the credential-independent fields of one configured
// target. The caller sets the credential and auth mode.
func baseTarget(target targetJSON) securityalert.TargetConfig {
	return securityalert.TargetConfig{
		Provider:                 strings.TrimSpace(target.Provider),
		Scope:                    strings.TrimSpace(target.Scope),
		ScopeID:                  strings.TrimSpace(target.ScopeID),
		Repository:               strings.Trim(target.Repository, "/"),
		Organization:             strings.Trim(target.Organization, "/"),
		AllowedRepositories:      cleanStrings(target.AllowedRepositories),
		APIBaseURL:               strings.TrimRight(strings.TrimSpace(target.APIBaseURL), "/"),
		RepositoryAlertLimit:     target.RepositoryAlertLimit,
		MaxPages:                 target.MaxPages,
		SourceURI:                strings.TrimSpace(firstNonBlank(target.SourceURI, target.APIBaseURL)),
		EnumerateOrgRepositories: target.EnumerateOrganizationRepositories,
		MaxFanoutRepositories:    target.MaxFanoutRepositories,
		FanoutRotation:           fanoutRotation(target.FanoutRotationSeconds),
		DependabotStates:         cleanStrings(target.DependabotStates),
		CodeScanningAlerts:       target.CodeScanningAlerts,
		SecretScanningAlerts:     target.SecretScanningAlerts,
	}
}

// maxFanoutRotationSeconds caps the seconds value before it is converted
// to a duration, so an absurd configured value fails range validation
// instead of overflowing into an accepted one.
const maxFanoutRotationSeconds = 7 * 24 * 60 * 60

// fanoutRotation converts the configured seconds to a duration. Values past
// the satellite limit map just past it, so validation rejects them.
func fanoutRotation(seconds int) time.Duration {
	if seconds > maxFanoutRotationSeconds {
		seconds = maxFanoutRotationSeconds + 1
	}
	return time.Duration(seconds) * time.Second
}

func cleanStrings(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func firstNonBlank(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
