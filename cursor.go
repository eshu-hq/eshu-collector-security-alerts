// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"

	"github.com/eshu-hq/eshu-collector-security-alerts/securityalert"
)

// The host-owned scope cursor is a Class A per-page HTTP
// 304 cursor with a Class D canonical-digest fallback:
//
//   - Class A: when the last full emission read every enabled alert family as
//     one complete, below-the-page-bound page, the cursor stores each
//     endpoint's ETag. The next claim sends them as If-None-Match, and a 304
//     from every enabled family reports unchanged with zero facts.
//   - Class D: any other clean complete claim completes the full bounded read
//     and compares its canonical freshness digest to the stored cursor value.
//
// A first-page ETag never stands for a multi-page scope: validators are only
// stored for single-page reads, are bound to the digest they were captured
// with, and a multi-page scope can only ever be confirmed by the digest of
// its full read, because a dismissal can sit on a later page.

const (
	// cursorDigestVersion names the digest algorithm the cursor value was
	// computed with. Bump it whenever the freshness digest or the emitted
	// fact shape changes, so every stored cursor misses and forces a full emit.
	cursorDigestVersion = "secalert-cursor-v1"
	// cursorBackstopMaxAge forces a full emit once the last full emission
	// recorded in full_at is at least this old, whatever the digest or a 304
	// says.
	cursorBackstopMaxAge = 24 * time.Hour
	// metaETagDigest binds the stored validators to the cursor value they
	// were captured with, so a validator that outlives its digest is never
	// replayed.
	metaETagDigest = "etag_digest"
	// cursorUnconfirmedSentinel is the cursor_value emitted on any committed
	// partial or degraded complete result (including empty freshness digest
	// and out-of-bounds update fallback). Advancing with hold=false and empty
	// etag/metadata causes the host to clear any prior validators and guard
	// metadata, forcing an unconditional full read on the next claim.
	cursorUnconfirmedSentinel = "security-alerts-unconfirmed"
)

// fingerprintTarget is the non-secret effective shape of one target. It
// carries no credential, token environment name, or app credential reference.
type fingerprintTarget struct {
	Provider                 string   `json:"provider"`
	Scope                    string   `json:"scope"`
	ScopeID                  string   `json:"scope_id"`
	Repository               string   `json:"repository"`
	Organization             string   `json:"organization"`
	AuthMode                 string   `json:"auth_mode"`
	AllowedRepositories      []string `json:"allowed_repositories"`
	APIBaseURL               string   `json:"api_base_url"`
	RepositoryAlertLimit     int      `json:"repository_alert_limit"`
	MaxPages                 int      `json:"max_pages"`
	SourceURI                string   `json:"source_uri"`
	EnumerateOrgRepositories bool     `json:"enumerate_org_repositories"`
	MaxFanoutRepositories    int      `json:"max_fanout_repositories"`
	FanoutRotationSeconds    int64    `json:"fanout_rotation_seconds"`
	DependabotStates         []string `json:"dependabot_states"`
	CodeScanningAlerts       bool     `json:"code_scanning_alerts"`
	SecretScanningAlerts     bool     `json:"secret_scanning_alerts"`
}

// fingerprintInput is the fixed, ordered struct hashed into
// config_fingerprint. The claim identity fields are included because they are
// stamped on every fact.
type fingerprintInput struct {
	ComponentID   string              `json:"component_id"`
	InstanceID    string              `json:"instance_id"`
	CollectorKind string              `json:"collector_kind"`
	SourceSystem  string              `json:"source_system"`
	ScopeKind     string              `json:"scope_kind"`
	ScopeID       string              `json:"scope_id"`
	Targets       []fingerprintTarget `json:"targets"`
}

// cursorConfigFingerprint hashes the effective non-secret configuration that
// shapes one claim's emission. It never covers a token, a token environment
// name, a per-claim fencing token, or a generation id.
func cursorConfigFingerprint(claim sdk.Claim, targets []securityalert.TargetConfig) string {
	input := fingerprintInput{
		ComponentID:   claim.ComponentID,
		InstanceID:    claim.InstanceID,
		CollectorKind: claim.CollectorKind,
		SourceSystem:  claim.SourceSystem,
		ScopeKind:     claim.Scope.Kind,
		ScopeID:       claim.Scope.ID,
	}
	for _, target := range targets {
		input.Targets = append(input.Targets, fingerprintTarget{
			Provider:                 target.Provider,
			Scope:                    target.Scope,
			ScopeID:                  target.ScopeID,
			Repository:               target.Repository,
			Organization:             target.Organization,
			AuthMode:                 target.AuthMode,
			AllowedRepositories:      sortedCopy(target.AllowedRepositories),
			APIBaseURL:               target.APIBaseURL,
			RepositoryAlertLimit:     target.RepositoryAlertLimit,
			MaxPages:                 target.MaxPages,
			SourceURI:                target.SourceURI,
			EnumerateOrgRepositories: target.EnumerateOrgRepositories,
			MaxFanoutRepositories:    target.MaxFanoutRepositories,
			FanoutRotationSeconds:    int64(target.FanoutRotation / time.Second),
			DependabotStates:         sortedCopy(target.DependabotStates),
			CodeScanningAlerts:       target.CodeScanningAlerts,
			SecretScanningAlerts:     target.SecretScanningAlerts,
		})
	}
	slices.SortFunc(input.Targets, func(a, b fingerprintTarget) int {
		return strings.Compare(a.ScopeID, b.ScopeID)
	})
	// A fixed struct of strings, ints, and bools always marshals; the error
	// branch only guards against a future field type.
	encoded, err := json.Marshal(input)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

func sortedCopy(values []string) []string {
	out := slices.Clone(values)
	if out == nil {
		out = []string{}
	}
	slices.Sort(out)
	return out
}

// encodeETags packs per-family validators into the single cursor etag
// string. It returns "" when there are none or the packed form would exceed
// the wire bound, which falls the next claim back to the digest comparison.
func encodeETags(etags map[string]string) string {
	if len(etags) == 0 {
		return ""
	}
	encoded, err := json.Marshal(etags)
	if err != nil || len(encoded) > scopecursor.MaxETagBytes {
		return ""
	}
	return string(encoded)
}

// decodeETags unpacks a cursor etag string; any malformed value yields nil so
// the claim performs an unconditional read.
func decodeETags(raw string) map[string]string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var etags map[string]string
	if err := json.Unmarshal([]byte(raw), &etags); err != nil || len(etags) == 0 {
		return nil
	}
	return etags
}

// unconfirmedCursor returns the explicit unconfirmed sentinel advance emitted
// on any committed partial or degraded result (hold=false, empty etag,
// serial, watermark_at, and metadata).
func unconfirmedCursor() *scopecursor.Update {
	return &scopecursor.Update{CursorValue: cursorUnconfirmedSentinel}
}

// isUnconfirmedCursor reports whether value is the unconfirmed sentinel.
func isUnconfirmedCursor(value string) bool {
	return strings.TrimSpace(value) == cursorUnconfirmedSentinel
}

// priorETags returns the validators a claim may send, or nil. They are only
// trusted when the stored cursor is not the unconfirmed sentinel, the cursor
// guards match, the 24h backstop is not due, and the validators are bound to
// the stored cursor value.
func priorETags(parsed settings, fingerprint string, now time.Time) map[string]string {
	if !parsed.cursorFound {
		return nil
	}
	state := parsed.cursor
	if state.CursorValue == "" ||
		isUnconfirmedCursor(state.CursorValue) ||
		!scopecursor.GuardMatch(state, fingerprint, cursorDigestVersion) ||
		scopecursor.BackstopDue(state, now, cursorBackstopMaxAge) ||
		state.Metadata[metaETagDigest] != state.CursorValue {
		return nil
	}
	return decodeETags(state.ETag)
}

// unchangedResult builds the zero-fact unchanged outcome for a claim.
func unchangedResult(claim sdk.Claim, observedAt time.Time, hint string) sdk.Result {
	return sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		State:           sdk.ResultUnchanged,
		Claim:           claim,
		Generation: sdk.Generation{
			ID:            claim.GenerationID,
			ObservedAt:    observedAt,
			FreshnessHint: hint,
		},
		Statuses: []sdk.Status{{Class: sdk.StatusProgress, FactCount: 0}},
	}
}

// preservedCursor re-asserts the stored cursor on an unchanged claim, keeping
// full_at, the guards, and the validator binding exactly as stored.
func preservedCursor(state scopecursor.State) *scopecursor.Update {
	return &scopecursor.Update{
		CursorValue: state.CursorValue,
		ETag:        state.ETag,
		Metadata:    maps.Clone(state.Metadata),
	}
}

// degradedResult reports whether a result is anything short of a clean, full
// complete collection: a non-complete state, any warning or failure status,
// any partial flag or warning count, or any per-claim warning reason.
func degradedResult(result sdk.Result, warnings map[string]int) bool {
	if result.State != sdk.ResultComplete || len(warnings) > 0 {
		return true
	}
	for _, status := range result.Statuses {
		if status.Class == sdk.StatusWarning || status.Class == sdk.StatusFailure ||
			status.Partial || status.WarningCount > 0 {
			return true
		}
	}
	return false
}

// decideCursor maps one collected outcome to the emitted result and cursor
// update, and writes one cursor_decision diagnostic line:
//
//   - retryable or terminal results never carry a cursor update or decision line.
//   - partial or degraded results (warning status or reason, empty digest, or
//     sentinel digest) keep every fact, never copy a stale clean digest into
//     generation.freshness_hint, and advance the cursor to the unconfirmed
//     sentinel (hold=false, empty etag/metadata).
//   - a clean complete result whose digest equals a guard-matching,
//     non-sentinel cursor younger than the backstop becomes unchanged with the
//     cursor preserved.
//   - any other clean complete result emits in full and advances the cursor
//     to its digest with fresh guard metadata and, for a single-page scope,
//     the validators bound to that digest.
func (h Handler) decideCursor(
	outcome securityalert.CollectOutcome,
	parsed settings,
	fingerprint string,
	now time.Time,
) (sdk.Result, *scopecursor.Update) {
	result := outcome.Result
	if result.State == sdk.ResultRetryable || result.State == sdk.ResultTerminal {
		return result, nil
	}
	hint := result.Generation.FreshnessHint
	if degradedResult(result, outcome.Warnings) || hint == "" || isUnconfirmedCursor(hint) {
		if parsed.cursorFound && result.Generation.FreshnessHint != "" &&
			result.Generation.FreshnessHint == parsed.cursor.CursorValue {
			result.Generation.FreshnessHint = ""
		}
		logScopeCursorDecision(h.Log, scopecursor.DecisionAdvanced, "unconfirmed")
		return result, unconfirmedCursor()
	}
	state := parsed.cursor
	decision, reason := scopecursor.DecisionAdvanced, ""
	switch {
	case !parsed.cursorFound:
		decision = scopecursor.DecisionMiss
	case isUnconfirmedCursor(state.CursorValue):
		decision, reason = scopecursor.DecisionMiss, "unconfirmed"
	case !scopecursor.GuardMatch(state, fingerprint, cursorDigestVersion):
		decision, reason = scopecursor.DecisionMiss, "guard_mismatch"
	case scopecursor.BackstopDue(state, now, cursorBackstopMaxAge):
		decision = scopecursor.DecisionBackstopForced
	case state.CursorValue == hint:
		unchanged := unchangedResult(result.Claim, result.Generation.ObservedAt, hint)
		update := &scopecursor.Update{
			CursorValue: state.CursorValue,
			Metadata:    maps.Clone(state.Metadata),
		}
		// Fresh validators replace the stored ones only when this read
		// produced a full set; otherwise the binding is dropped so a stale
		// validator can never be replayed against a changed scope shape.
		bindETags(update, outcome.ETags, hint)
		return h.validated(unchanged, update, scopecursor.DecisionUnchanged, "digest")
	}
	update := &scopecursor.Update{
		CursorValue: hint,
		Metadata:    scopecursor.NewMetadata(fingerprint, cursorDigestVersion, now, nil),
	}
	bindETags(update, outcome.ETags, hint)
	return h.validated(result, update, decision, reason)
}

// bindETags stores packed validators on an update and binds them to the
// digest, or removes any stored binding when there is no usable validator set.
func bindETags(update *scopecursor.Update, etags map[string]string, digest string) {
	if update.Metadata == nil {
		update.Metadata = map[string]string{}
	}
	packed := encodeETags(etags)
	if packed == "" {
		update.ETag = ""
		delete(update.Metadata, metaETagDigest)
		return
	}
	update.ETag = packed
	update.Metadata[metaETagDigest] = digest
}

// validated refuses to emit a cursor update that violates the wire bounds,
// falling back to the unconfirmed sentinel advance so a clean result can
// never fail the claim over its own cursor or leave a stale cursor pinned.
// It writes the claim's one decision line after validation, so the line
// always names what was actually emitted.
func (h Handler) validated(
	result sdk.Result,
	update *scopecursor.Update,
	decision scopecursor.Decision,
	reason string,
) (sdk.Result, *scopecursor.Update) {
	if err := scopecursor.ValidateUpdate(update); err != nil {
		logScopeCursorDecision(h.Log, scopecursor.DecisionAdvanced, "invalid_update")
		return result, unconfirmedCursor()
	}
	logScopeCursorDecision(h.Log, decision, reason)
	return result, update
}

// logScopeCursorDecision writes one bounded scope_cursor diagnostic line.
// The SDK scopecursor.LogDecision normalizes every reason outside its
// invalid-reason set to "other", which would drop this collector's closed
// sub-reasons (etag vs digest, guard mismatch, unconfirmed, invalid update).
// This emitter keeps the identical JSON shape with its own closed allowlist:
// any decision or reason outside the allowlist records as "other", so an
// unexpected value can never leak an unbounded token onto stderr.
func logScopeCursorDecision(w io.Writer, decision scopecursor.Decision, reason string) {
	if w == nil {
		return
	}
	record := struct {
		Event          string               `json:"event"`
		CursorDecision scopecursor.Decision `json:"cursor_decision"`
		Reason         string               `json:"reason,omitempty"`
	}{
		Event:          "scope_cursor",
		CursorDecision: boundedCursorDecision(decision),
		Reason:         boundedCursorReason(reason),
	}
	_ = json.NewEncoder(w).Encode(record)
}

func boundedCursorDecision(decision scopecursor.Decision) scopecursor.Decision {
	switch decision {
	case scopecursor.DecisionMiss,
		scopecursor.DecisionUnchanged,
		scopecursor.DecisionAdvanced,
		scopecursor.DecisionHeld,
		scopecursor.DecisionIgnoredInvalid,
		scopecursor.DecisionBackstopForced:
		return decision
	default:
		return scopecursor.Decision("other")
	}
}

func boundedCursorReason(reason string) string {
	switch reason {
	case "",
		"etag",
		"digest",
		"unconfirmed",
		"guard_mismatch",
		"invalid_update",
		scopecursor.InvalidReasonNotObject,
		scopecursor.InvalidReasonDecodeFailed,
		scopecursor.InvalidReasonBoundsExceeded,
		scopecursor.InvalidReasonInvalidTime,
		scopecursor.InvalidReasonInvalidMetadata:
		return reason
	default:
		return "other"
	}
}
