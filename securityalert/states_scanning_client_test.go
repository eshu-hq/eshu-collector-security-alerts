// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func TestNormalizeDependabotStates(t *testing.T) {
	t.Parallel()

	got, err := NormalizeDependabotStates(nil)
	if err != nil || !reflect.DeepEqual(got, DefaultDependabotStates) {
		t.Fatalf("NormalizeDependabotStates(nil) = %v, %v; want the default open and closed set", got, err)
	}
	got, err = NormalizeDependabotStates([]string{" Dismissed ", "open", "open"})
	if err != nil || !reflect.DeepEqual(got, []string{"open", "dismissed"}) {
		t.Fatalf("NormalizeDependabotStates(subset) = %v, %v; want canonical [open dismissed]", got, err)
	}
	if _, err := NormalizeDependabotStates([]string{"closed"}); err == nil {
		t.Fatal("NormalizeDependabotStates(closed) = nil, want unknown-state rejection")
	}
	if got := DependabotStateFilter([]string{"fixed", "open"}); got != "open,fixed" {
		t.Errorf("DependabotStateFilter = %q, want open,fixed", got)
	}
	if got := DependabotStateFilter(nil); got != "open,fixed,dismissed,auto_dismissed" {
		t.Errorf("DependabotStateFilter(nil) = %q, want every state", got)
	}
}

func TestValidateTargetDefaultsStatesPagesAndRotation(t *testing.T) {
	t.Parallel()

	target, err := validateTarget(TargetConfig{
		ScopeID:             "security-alert:github:example-org/example-repo",
		Repository:          "example-org/example-repo",
		Token:               "token-value",
		AllowedRepositories: []string{"example-org/example-repo"},
	})
	if err != nil {
		t.Fatalf("validateTarget() error = %v", err)
	}
	if !reflect.DeepEqual(target.DependabotStates, DefaultDependabotStates) {
		t.Errorf("DependabotStates = %v, want default", target.DependabotStates)
	}
	if target.MaxPages != defaultRepositoryAlertMaxPages || defaultRepositoryAlertMaxPages <= 1 {
		t.Errorf("MaxPages = %d, want raised default %d", target.MaxPages, defaultRepositoryAlertMaxPages)
	}
	if target.FanoutRotation != defaultFanoutRotation {
		t.Errorf("FanoutRotation = %s, want %s", target.FanoutRotation, defaultFanoutRotation)
	}
	bad := target
	bad.DependabotStates = []string{"opened"}
	if _, err := validateTarget(bad); err == nil {
		t.Error("validateTarget(unknown state) = nil, want rejection")
	}
	bad = target
	bad.FanoutRotation = 1
	if _, err := validateTarget(bad); err == nil {
		t.Error("validateTarget(rotation below minimum) = nil, want rejection")
	}
}

func TestDependabotClientSendsAndPinsConfiguredStates(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var queries []url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		queries = append(queries, r.URL.Query())
		page := len(queries)
		mu.Unlock()
		if page == 1 {
			// A hostile next link tries to widen the state filter.
			w.Header().Set("Link", "<http://"+r.Host+r.URL.Path+"?state=open&page=2>; rel=\"next\"")
		}
		_, _ = w.Write([]byte(testAlertJSON(page, "fixed")))
	}))
	t.Cleanup(server.Close)
	client := NewGitHubDependabotClient(GitHubDependabotClientConfig{
		BaseURL:             server.URL,
		Token:               "token-value",
		AllowedRepositories: []string{"example-org/example-repo"},
		States:              []string{"fixed", "dismissed"},
	})
	result, err := client.ListRepositoryAlertsPages(context.Background(), "example-org/example-repo", 2)
	if err != nil {
		t.Fatalf("ListRepositoryAlertsPages() error = %v", err)
	}
	if len(result.Alerts) != 2 || result.Truncated {
		t.Fatalf("alerts = %d truncated = %v, want 2 complete", len(result.Alerts), result.Truncated)
	}
	for i, query := range queries {
		if got := query.Get("state"); got != "fixed,dismissed" {
			t.Errorf("page %d state = %q, want the pinned fixed,dismissed filter", i+1, got)
		}
	}
}

func scanningTestClient(t *testing.T, handler http.HandlerFunc) GitHubDependabotClient {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return NewGitHubDependabotClient(GitHubDependabotClientConfig{
		BaseURL:             server.URL,
		Token:               "token-value",
		AllowedRepositories: []string{"example-org/example-repo"},
	})
}

func TestScanningClientEndpointsAndHideSecretPin(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	seen := map[string][]url.Values{}
	client := scanningTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Path] = append(seen[r.URL.Path], r.URL.Query())
		calls := len(seen[r.URL.Path])
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer token-value" {
			http.Error(w, `{"message":"bad credentials"}`, http.StatusUnauthorized)
			return
		}
		if calls == 1 && strings.Contains(r.URL.Path, "secret-scanning") {
			// A next link that tries to drop hide_secret.
			w.Header().Set("Link", "<http://"+r.Host+r.URL.Path+"?hide_secret=false&page=2>; rel=\"next\"")
		}
		_, _ = w.Write([]byte(`[{"number":1}]`))
	})
	ctx := context.Background()
	if _, err := client.ListRepositoryCodeScanningAlertsPages(ctx, "example-org/example-repo", 1); err != nil {
		t.Fatalf("repo code scanning error = %v", err)
	}
	if _, err := client.ListOrganizationCodeScanningAlertsPages(ctx, "example-org", 1); err != nil {
		t.Fatalf("org code scanning error = %v", err)
	}
	repoSecret, err := client.ListRepositorySecretScanningAlertsPages(ctx, "example-org/example-repo", 2)
	if err != nil {
		t.Fatalf("repo secret scanning error = %v", err)
	}
	if repoSecret.PagesFetched != 2 {
		t.Errorf("repo secret pages = %d, want 2", repoSecret.PagesFetched)
	}
	if _, err := client.ListOrganizationSecretScanningAlertsPages(ctx, "example-org", 1); err != nil {
		t.Fatalf("org secret scanning error = %v", err)
	}
	for _, path := range []string{
		"/repos/example-org/example-repo/code-scanning/alerts",
		"/orgs/example-org/code-scanning/alerts",
		"/repos/example-org/example-repo/secret-scanning/alerts",
		"/orgs/example-org/secret-scanning/alerts",
	} {
		if len(seen[path]) == 0 {
			t.Errorf("endpoint %s was never called", path)
		}
	}
	for _, path := range []string{"/repos/example-org/example-repo/secret-scanning/alerts", "/orgs/example-org/secret-scanning/alerts"} {
		for i, query := range seen[path] {
			if query.Get("hide_secret") != "true" {
				t.Errorf("%s page %d hide_secret = %q, want pinned true", path, i+1, query.Get("hide_secret"))
			}
		}
	}
	if _, err := client.ListRepositorySecretScanningAlertsPages(ctx, "example-org/not-allowed", 1); err == nil {
		t.Error("secret scanning read of a non-allowlisted repository = nil, want refusal")
	}
}

func TestScanningClientClassifiesDisabledSurfaceAsNotFound(t *testing.T) {
	t.Parallel()

	client := scanningTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"Advanced Security must be enabled for this repository to use code scanning."}`))
	})
	_, err := client.ListRepositoryCodeScanningAlertsPages(context.Background(), "example-org/example-repo", 1)
	var providerErr GitHubDependabotError
	if !errors.As(err, &providerErr) {
		t.Fatalf("error = %v, want GitHubDependabotError", err)
	}
	if !providerErr.AlertsDisabled || providerErr.FailureClass() != GitHubDependabotFailureNotFound {
		t.Errorf("class = %q disabled = %v, want not_found disabled surface", providerErr.FailureClass(), providerErr.AlertsDisabled)
	}
	if !surfaceUnavailable(err) {
		t.Error("surfaceUnavailable() = false, want true")
	}
	if providerErr.FailureOperation() != codeScanningRepositoryAlertsOperation {
		t.Errorf("operation = %q, want %q", providerErr.FailureOperation(), codeScanningRepositoryAlertsOperation)
	}
}
