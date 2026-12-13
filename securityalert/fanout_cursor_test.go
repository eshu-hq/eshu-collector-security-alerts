// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"testing"
	"time"
)

func TestFanoutCursorFitsBoundWithoutRotation(t *testing.T) {
	t.Parallel()

	cursor := newFanoutCursor("scope", 3, 5, time.Hour, time.Date(2026, 5, 16, 11, 0, 0, 0, time.UTC))
	for i := 0; i < 3; i++ {
		if !cursor.reads(i) {
			t.Errorf("reads(%d) = false, want every repository read when the set fits the bound", i)
		}
	}
}

// TestFanoutCursorResumesAcrossRotationPeriods proves the cursor resumes:
// claims one rotation period apart walk every window, so every repository
// past the bound is read within two cycles of windows, and a retry inside
// the same period re-reads exactly the same window.
func TestFanoutCursorResumesAcrossRotationPeriods(t *testing.T) {
	t.Parallel()

	const repositories, bound = 10, 3
	start := time.Date(2026, 5, 16, 0, 0, 0, 0, time.UTC)
	readAt := func(now time.Time) []int {
		cursor := newFanoutCursor("security-alert:github:example-org", repositories, bound, time.Hour, now)
		var out []int
		for i := 0; i < repositories; i++ {
			if cursor.reads(i) {
				out = append(out, i)
			}
		}
		return out
	}
	windows := (repositories + bound - 1) / bound
	covered := map[int]bool{}
	for period := 0; period < 2*windows; period++ {
		now := start.Add(time.Duration(period) * time.Hour)
		first := readAt(now)
		retry := readAt(now.Add(59 * time.Minute))
		if fmt.Sprint(first) != fmt.Sprint(retry) {
			t.Fatalf("period %d: retry read %v, want the same window %v", period, retry, first)
		}
		if len(first) == 0 || len(first) > bound {
			t.Fatalf("period %d: window %v, want 1..%d repositories", period, first, bound)
		}
		for _, i := range first {
			covered[i] = true
		}
	}
	if len(covered) != repositories {
		t.Fatalf("two cycles covered %d of %d repositories, want all", len(covered), repositories)
	}
}

// TestFanoutCursorCadenceMultipleStillCovers proves a claim cadence that is
// an exact multiple of the window count (the aliasing case for a plain
// epoch-modulo cursor) still reaches every window.
func TestFanoutCursorCadenceMultipleStillCovers(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ repositories, bound, stride int }{
		{repositories: 4, bound: 2, stride: 2},
		{repositories: 9, bound: 3, stride: 3},
		{repositories: 12, bound: 3, stride: 8},
	} {
		windows := (tc.repositories + tc.bound - 1) / tc.bound
		seen := map[int64]bool{}
		start := time.Date(2026, 5, 16, 0, 0, 0, 0, time.UTC)
		for claim := 0; claim < 64*windows && len(seen) < windows; claim++ {
			now := start.Add(time.Duration(claim*tc.stride) * time.Hour)
			seen[newFanoutCursor("security-alert:github:example-org", tc.repositories, tc.bound, time.Hour, now).window] = true
		}
		if len(seen) != windows {
			t.Errorf("%+v: reached %d of %d windows", tc, len(seen), windows)
		}
	}
}

// recordingFanoutClient serves a truncated org window over many
// repositories and records which repositories the fan-out read.
type recordingFanoutClient struct {
	mu           sync.Mutex
	repositories []string
	read         []string
}

func (c *recordingFanoutClient) ListOrganizationAlertsPages(context.Context, string, int) (GitHubDependabotAlertResult, error) {
	alerts := make([]GitHubDependabotAlert, 0, len(c.repositories))
	for i, repository := range c.repositories {
		alerts = append(alerts, enumerateFixtureAlert(repository, i+1))
	}
	return GitHubDependabotAlertResult{Alerts: alerts, PagesFetched: 1, Truncated: true}, nil
}

func (c *recordingFanoutClient) ListRepositoryAlertsPages(_ context.Context, repository string, _ int) (GitHubDependabotAlertResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.read = append(c.read, repository)
	return GitHubDependabotAlertResult{PagesFetched: 1}, nil
}

func TestOrgFanoutReadsNextWindowOnNextPeriod(t *testing.T) {
	t.Parallel()

	repositories := []string{"example-org/a", "example-org/b", "example-org/c", "example-org/d", "example-org/e"}
	readFor := func(now time.Time) []string {
		client := &recordingFanoutClient{repositories: repositories}
		target := enumerateOrgTarget()
		target.MaxFanoutRepositories = 2
		source, err := NewClaimedSource(SourceConfig{
			CollectorInstanceID: "security-alert-primary",
			Targets:             []TargetConfig{target},
			ClientFactory:       func(TargetConfig) (RepositoryAlertClient, error) { return client, nil },
			Now:                 func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("NewClaimedSource() error = %v", err)
		}
		if _, err := source.Collect(context.Background(), collectOrgTestClaim()); err != nil {
			t.Fatalf("Collect() error = %v", err)
		}
		sort.Strings(client.read)
		return client.read
	}
	start := time.Date(2026, 5, 16, 0, 0, 0, 0, time.UTC)
	covered := map[string]bool{}
	for period := 0; period < 6; period++ {
		read := readFor(start.Add(time.Duration(period) * time.Hour))
		if len(read) == 0 || len(read) > 2 {
			t.Fatalf("period %d read %v, want 1..2 repositories", period, read)
		}
		for _, repository := range read {
			covered[repository] = true
		}
	}
	if len(covered) != len(repositories) {
		t.Fatalf("two cycles read %v, want every repository instead of restarting at index 0", covered)
	}
}

// firstWindowTime returns a wall-clock time whose fan-out window is window
// 0 for the given scope and set size, so a test can pin which repositories
// a capped fan-out reads.
func firstWindowTime(t *testing.T, scopeID string, repositories, bound int) time.Time {
	t.Helper()
	start := time.Date(2026, 5, 16, 0, 0, 0, 0, time.UTC)
	for period := 0; period < 1000; period++ {
		now := start.Add(time.Duration(period) * defaultFanoutRotation)
		if newFanoutCursor(scopeID, repositories, bound, defaultFanoutRotation, now).window == 0 {
			return now
		}
	}
	t.Fatal("no period selects window 0")
	return time.Time{}
}
