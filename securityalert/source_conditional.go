// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/transport"
)

// CollectConditional is CollectWithWarnings that sends prior validators as
// HTTP If-None-Match on the first page of each enabled family's endpoint
// (prior maps the operation tokens of the target's own reads to validators).
// When every enabled family answers 304 the outcome is NotModified. When only
// some do, the claim has no body for those families, so the whole collection
// is re-read unconditionally; the result is then always a full collection.
// A prior that does not cover exactly the target's enabled families is
// ignored.
func (s *ClaimedSource) CollectConditional(
	ctx context.Context,
	claim collector.Claim,
	prior map[string]string,
) (CollectOutcome, error) {
	if strings.TrimSpace(claim.InstanceID) != s.collectorInstanceID {
		return CollectOutcome{}, fmt.Errorf(
			"security alert work item collector_instance_id %q does not match source %q",
			claim.InstanceID,
			s.collectorInstanceID,
		)
	}
	if claim.CollectorKind != "" && claim.CollectorKind != CollectorKind {
		return CollectOutcome{}, fmt.Errorf("security alert source cannot collect %q work items", claim.CollectorKind)
	}
	// Strict source_system binding: the SDK host validator requires every
	// fact's source_ref.source_system to equal the claim's, and this
	// producer only emits security_alert evidence. A foreign or blank value
	// can never be admitted, so it fails closed here instead of at commit.
	if claim.SourceSystem != CollectorKind {
		return CollectOutcome{}, fmt.Errorf("security alert source cannot collect %q source_system claims", claim.SourceSystem)
	}
	if strings.TrimSpace(claim.GenerationID) == "" {
		return CollectOutcome{}, fmt.Errorf("security alert work item generation_id is required")
	}
	target, ok := s.targets[strings.TrimSpace(claim.Scope.ID)]
	if !ok {
		return CollectOutcome{}, transport.NewProviderFailure(
			ProviderGitHubDependabot, transport.FailureRetryable, false,
			fmt.Errorf("security alert target scope_id is not configured"),
		)
	}

	ops := primaryOperations(target.config)
	if !priorCovers(prior, ops) {
		prior = nil
	}
	reads := newConditionalReads(prior)
	collection, err := s.collectRecorded(ctx, target, reads)
	if err != nil && prior != nil && conditionalPreconditionFailed(err) {
		// 410 or 412 on a conditional request is a validator problem, not a
		// provider verdict: drop the validators and read unconditionally. A
		// real 410 repeats on the unconditional read and fails as usual.
		reads = newConditionalReads(nil)
		collection, err = s.collectRecorded(ctx, target, reads)
	}
	if err != nil {
		return CollectOutcome{}, classifiedProviderFailure(err)
	}
	if notModified := reads.notModifiedCount(ops); notModified == len(ops) {
		return CollectOutcome{NotModified: true}, nil
	} else if notModified > 0 {
		// A 304 family returned no body, so a full collection needs a second,
		// unconditional read of the whole target.
		reads = newConditionalReads(nil)
		collection, err = s.collectRecorded(ctx, target, reads)
		if err != nil {
			return CollectOutcome{}, classifiedProviderFailure(err)
		}
	}

	observedAt := collection.observedAt.UTC()
	if observedAt.IsZero() {
		observedAt = s.now().UTC()
	}
	facts, err := s.envelopes(claim, target.config, collection)
	if err != nil {
		return CollectOutcome{}, err
	}
	scanningFacts, err := s.scanningEnvelopes(claim, target.config, collection, collection.warnings)
	if err != nil {
		return CollectOutcome{}, err
	}
	facts = append(facts, scanningFacts...)
	s.recordFacts(target.config, facts)
	return CollectOutcome{
		Result:   s.result(claim, target.config, collection, observedAt, facts),
		Warnings: collection.warnings,
		ETags:    reads.eligibleETags(ops),
	}, nil
}

// collectRecorded runs one collection of the target with reads attached and
// records the fetch metric. On error it returns the raw source error so the
// caller can both inspect its status and classify it for the host.
func (s *ClaimedSource) collectRecorded(
	ctx context.Context,
	target targetRuntime,
	reads *conditionalReads,
) (alertCollection, error) {
	startedAt := time.Now()
	collection, err := s.collectTarget(withConditionalReads(ctx, reads), target)
	if err != nil {
		failure := classifiedProviderFailure(err)
		s.recordFetch(target.config, string(failure.FailureClass()), startedAt)
		s.recordRateLimit(target.config, string(failure.FailureClass()))
		return alertCollection{}, err
	}
	s.recordFetch(target.config, "success", startedAt)
	return collection, nil
}

// conditionalPreconditionFailed reports whether err is a 410 or 412 answer,
// the statuses a conditional request can provoke without the provider having
// judged the claim.
func conditionalPreconditionFailed(err error) bool {
	var providerErr GitHubDependabotError
	if !isProviderError(err, &providerErr) {
		return false
	}
	return providerErr.StatusCode == http.StatusGone || providerErr.StatusCode == http.StatusPreconditionFailed
}

// priorCovers reports whether prior holds a validator for every operation in
// ops and nothing else, so a stale validator for a family the target no
// longer enables is never sent.
func priorCovers(prior map[string]string, ops []string) bool {
	if len(prior) != len(ops) {
		return false
	}
	for _, op := range ops {
		if strings.TrimSpace(prior[op]) == "" {
			return false
		}
	}
	return true
}
