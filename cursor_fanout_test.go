// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"net/http"
	"testing"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-collector-security-alerts/internal/scopecursor"
	"github.com/eshu-hq/eshu-collector-security-alerts/securityalert"
)

// fanoutClient serves an organization read that hit its page bound and one
// repository whose per-repository follow-up answers a disabled-alerts 403.
type fanoutClient struct{}

func orgAlert(repository string, number int) securityalert.GitHubDependabotAlert {
	alert := alertNumbered(number, "open")
	alert.Repository = securityalert.GitHubDependabotRepository{
		FullName: "example-org/" + repository,
		Name:     repository,
		Owner:    securityalert.GitHubDependabotRepositoryOwner{Login: "example-org"},
	}
	return alert
}

func (fanoutClient) ListOrganizationAlertsPages(
	context.Context, string, int,
) (securityalert.GitHubDependabotAlertResult, error) {
	result := readOf(2, orgAlert("repo-a", 1), orgAlert("repo-b", 2))
	result.Truncated = true
	return result, nil
}

func (fanoutClient) ListRepositoryAlertsPages(
	_ context.Context, repository string, _ int,
) (securityalert.GitHubDependabotAlertResult, error) {
	if repository == "example-org/repo-b" {
		return securityalert.GitHubDependabotAlertResult{}, securityalert.GitHubDependabotError{
			StatusCode:     http.StatusForbidden,
			Message:        "fetch github dependabot alerts",
			AlertsDisabled: true,
		}
	}
	return readOf(1, orgAlert("repo-a", 1)), nil
}

// TestOrgFanoutWithDisabledRepositoryAdvancesToUnconfirmedSentinel pins that
// incomplete coverage from a per-repository fan-out can never advance to a
// clean digest, confirm, or hold a prior clean cursor: every non-complete
// fan-out outcome makes the result partial, and a partial result advances to
// the unconfirmed sentinel.
func TestOrgFanoutWithDisabledRepositoryAdvancesToUnconfirmedSentinel(t *testing.T) {
	t.Parallel()

	target := hostMintedTarget()
	target["scope"] = "org"
	target["scope_id"] = hostMintedScope
	target["organization"] = "example-org"
	target["repository"] = ""
	target["allowed_repositories"] = []any{"example-org/repo-a", "example-org/repo-b"}
	config := hostMintedConfig(target, "host-minted-token", hostMintedScope)
	stored := storedCursor(t, scriptedClient{result: readOf(1, alertNumbered(1, "open"))})
	config[scopecursor.HostConfigKey] = stored

	out := runCursorClaimConfig(t, fanoutClient{}, config)

	if out.result.State != sdk.ResultPartial {
		t.Fatalf("state = %s, want partial for a fan-out with a disabled repository", out.result.State)
	}
	if out.result.Generation.FreshnessHint == stored["cursor_value"] {
		t.Fatalf("freshness_hint = %q, must not copy prior clean digest on partial fan-out", out.result.Generation.FreshnessHint)
	}
	assertUnconfirmedSentinel(t, out.result, out.update)
	decisionOf(t, out.log, "advanced")
}
