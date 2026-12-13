// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"crypto/sha256"
	"strconv"
	"time"
)

// Fan-out cursor bounds. The rotation period is the wall-clock span one
// fan-out window stays current; it should match the claim cadence.
const (
	defaultFanoutRotation = time.Hour
	minFanoutRotation     = time.Minute
	maxFanoutRotation     = 7 * 24 * time.Hour
)

// fanoutCursor is the resumable position of one org fan-out across claims.
// The producer owns no durable store and the v1alpha1 claim carries no
// continuation, so the cursor is derived, not persisted: the fan-out set is
// split into aligned windows of the fan-out bound, and the wall clock picks
// the current window. Within one rotation period every claim (including a
// retry of the same work item) reads the same window, so retries are
// idempotent; each new period resumes at the next window, so every
// repository past the bound gets its own read within at most two cycles of
// windowCount periods (every window exactly once per aligned cycle) instead
// of never.
type fanoutCursor struct {
	// windowCount is the number of aligned windows the fan-out set splits
	// into; 1 means the whole set fits the bound and no rotation applies.
	windowCount int64
	// window is the zero-based window this claim reads.
	window int64
	// bound is the window size (the effective fan-out bound).
	bound int64
}

// newFanoutCursor derives the cursor for one claim. Window order inside a
// cycle is sequential from a per-cycle offset, so consecutive periods walk
// every window exactly once per cycle; the offset is a hash of the target
// scope and the cycle number, so a claim cadence that is a multiple of the
// rotation period cannot alias onto the same subset of windows forever.
func newFanoutCursor(scopeID string, repositories, bound int, rotation time.Duration, now time.Time) fanoutCursor {
	if bound <= 0 {
		bound = maxOrganizationFanoutRepositories
	}
	size := int64(bound)
	if repositories <= bound {
		return fanoutCursor{windowCount: 1, bound: size}
	}
	if rotation <= 0 {
		rotation = defaultFanoutRotation
	}
	windows := (int64(repositories) + size - 1) / size
	epoch := now.UTC().UnixNano() / int64(rotation)
	if epoch < 0 {
		epoch = 0
	}
	cycle := epoch / windows
	window := (epoch%windows + cycleOffset(scopeID, cycle, windows)) % windows
	return fanoutCursor{windowCount: windows, window: window, bound: size}
}

// cycleOffset returns a deterministic per-cycle window offset in
// [0, windows): the scope and cycle hash, reduced modulo windows.
func cycleOffset(scopeID string, cycle int64, windows int64) int64 {
	sum := sha256.Sum256([]byte(scopeID + "\x00" + strconv.FormatInt(cycle, 10)))
	var offset int64
	for _, b := range sum[:8] {
		offset = (offset*256 + int64(b)) % windows
	}
	return offset
}

// reads reports whether the repository at fan-out index i falls in the
// window this claim reads.
func (c fanoutCursor) reads(i int) bool {
	index := int64(i)
	if c.windowCount <= 1 {
		return index < c.bound
	}
	start := c.window * c.bound
	return index >= start && index < start+c.bound
}
