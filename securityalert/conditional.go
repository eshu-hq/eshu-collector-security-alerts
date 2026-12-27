// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"context"
	"strings"
	"sync"
)

// conditionalReadsKey carries the per-claim conditional-read recorder through
// the provider call chain without widening the client interfaces, so a test
// fake that ignores it simply answers 200 and the claim falls back to the
// canonical digest comparison.
type conditionalReadsKey struct{}

// readObservation is what one endpoint's first page answered.
type readObservation struct {
	// notModified reports a 304 to the prior validator.
	notModified bool
	// etag is the response validator of a 200 first page.
	etag string
	// singlePage reports that the 200 first page is the entire listing and
	// below the per-page bound, so its validator covers the whole endpoint.
	singlePage bool
}

// conditionalReads records the prior validators a claim may send and the
// first-page observation of every endpoint it reads. It is safe for
// concurrent use.
type conditionalReads struct {
	mu       sync.Mutex
	prior    map[string]string
	observed map[string]readObservation
}

func newConditionalReads(prior map[string]string) *conditionalReads {
	return &conditionalReads{prior: prior, observed: map[string]readObservation{}}
}

func withConditionalReads(ctx context.Context, reads *conditionalReads) context.Context {
	return context.WithValue(ctx, conditionalReadsKey{}, reads)
}

func conditionalReadsFrom(ctx context.Context) *conditionalReads {
	reads, _ := ctx.Value(conditionalReadsKey{}).(*conditionalReads)
	return reads
}

// priorETag returns the validator to send for one endpoint operation, or
// empty when none applies. Safe on a nil receiver.
func (r *conditionalReads) priorETag(operation string) string {
	if r == nil {
		return ""
	}
	return strings.TrimSpace(r.prior[operation])
}

// observe records the first-page observation of an endpoint operation. The
// first observation wins, so a later per-repository follow-up read that
// reuses an operation token never overwrites the target's own read.
func (r *conditionalReads) observe(operation string, observation readObservation) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, seen := r.observed[operation]; !seen {
		r.observed[operation] = observation
	}
}

// primaryOperations lists the endpoint operation tokens a target's own reads
// use, one per enabled alert family. Per-repository follow-up reads of an
// organization target use different tokens and never count here.
func primaryOperations(target TargetConfig) []string {
	if target.IsOrganizationScope() {
		ops := []string{dependabotOrganizationAlertsOperation}
		if target.CodeScanningAlerts {
			ops = append(ops, codeScanningOrganizationAlertsOperation)
		}
		if target.SecretScanningAlerts {
			ops = append(ops, secretScanningOrganizationAlertsOperation)
		}
		return ops
	}
	ops := []string{dependabotRepositoryAlertsOperation}
	if target.CodeScanningAlerts {
		ops = append(ops, codeScanningRepositoryAlertsOperation)
	}
	if target.SecretScanningAlerts {
		ops = append(ops, secretScanningRepositoryAlertsOperation)
	}
	return ops
}

// notModifiedCount counts how many of ops answered 304.
func (r *conditionalReads) notModifiedCount(ops []string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	count := 0
	for _, op := range ops {
		if r.observed[op].notModified {
			count++
		}
	}
	return count
}

// eligibleETags returns the validator of every operation in ops, only when
// every one answered 200 with a non-empty validator over a single complete
// page. Any multi-page, clamped, validator-less, or unobserved endpoint
// returns nil: a first-page validator never stands for a multi-page scope.
func (r *conditionalReads) eligibleETags(ops []string) map[string]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]string, len(ops))
	for _, op := range ops {
		observation, ok := r.observed[op]
		if !ok || observation.notModified || !observation.singlePage || observation.etag == "" {
			return nil
		}
		out[op] = observation.etag
	}
	return out
}
