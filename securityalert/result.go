// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"slices"
	"sort"
	"time"

	"github.com/eshu-hq/eshu-sdk/collector"
)

// result assembles the wire Result. A partial or truncated read stays a
// partial Result with a warning status so the host never mistakes bounded
// evidence for complete evidence; the SDK validator requires that status.
// A complete Result attests TrustedDeletion: every enabled surface was read
// to the end, so an empty or shrunken successor is legitimate. Warnings
// (deterministic per-alert or per-surface exclusions) ride on a warning
// status and never make a complete read partial. A scanning surface the
// provider reported unavailable withholds the attestation, so a transient
// licensing or permission answer can never wipe that surface's prior facts
// past the host's shrink backstop.
func (s *ClaimedSource) result(
	claim collector.Claim,
	target TargetConfig,
	collection alertCollection,
	observedAt time.Time,
	facts []collector.Fact,
) collector.Result {
	state := collector.ResultComplete
	warningReasons := sortedWarningReasons(collection.warnings)
	// The host reads its result line (extension_status.fact_count) and
	// eshu_dp_component_extension_reported_facts_total from status.fact_count,
	// never from len(Facts), so a complete result carries a complete status that
	// reports the facts it emits. Without it the host logs fact_count=0 for a
	// claim that commits every fact (eshu-hq/eshu#9289).
	statuses := []collector.Status{{
		Class:     collector.StatusComplete,
		FactCount: len(facts),
	}}
	if len(warningReasons) > 0 {
		statuses = append(statuses, collector.Status{
			Class:        collector.StatusWarning,
			WarningCount: len(warningReasons),
		})
	}
	if collection.anyTruncated() {
		state = collector.ResultPartial
		statuses = []collector.Status{{
			Class:        collector.StatusWarning,
			Partial:      true,
			WarningCount: len(unionReasons(collection.incompleteReasonSet(), warningReasons)),
			FactCount:    len(facts),
		}}
	}
	return collector.Result{
		ProtocolVersion: collector.ProtocolVersionV1Alpha1,
		State:           state,
		Claim:           claim,
		Generation: collector.Generation{
			ID:              claim.GenerationID,
			ObservedAt:      observedAt,
			FreshnessHint:   securityAlertFreshnessHint(securityAlertFreshnessInputFor(target, collection)),
			TrustedDeletion: state == collector.ResultComplete && !surfaceWithheld(collection.warnings),
		},
		Facts:    facts,
		Statuses: statuses,
	}
}

// sortedWarningReasons returns the distinct warning reason codes in sorted
// order.
func sortedWarningReasons(warnings map[string]int) []string {
	out := make([]string, 0, len(warnings))
	for reason, count := range warnings {
		if count > 0 {
			out = append(out, reason)
		}
	}
	sort.Strings(out)
	return out
}

// unionReasons returns the sorted distinct union of two reason lists.
func unionReasons(left, right []string) []string {
	out := append(append([]string(nil), left...), right...)
	sort.Strings(out)
	return slices.Compact(out)
}

// surfaceWithheld reports whether a scanning surface was unavailable this
// claim, which withholds the TrustedDeletion attestation. It derives from
// surfaceUnavailableWarning, the shared unavailable-detection helper the
// scanning_coverage verdict also uses.
func surfaceWithheld(warnings map[string]int) bool {
	return surfaceUnavailableWarning(warnings, true) != "" || surfaceUnavailableWarning(warnings, false) != ""
}
