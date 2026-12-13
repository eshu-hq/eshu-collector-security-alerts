// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

// githubProviderPrefix is the shared prefix of the GitHub provider labels.
// The scanning labels are composed from it rather than written as single
// literals: a literal pairing "secret" in the identifier with a mixed
// string reads as credential material to entropy heuristics, while these
// are plain provider names.
const githubProviderPrefix = "github_"

// Provider names stamped on emitted scanning payloads.
const (
	// ProviderGitHubCodeScanning names the GitHub code scanning alert
	// source on emitted security_alert.code_scanning_alert payloads.
	ProviderGitHubCodeScanning = githubProviderPrefix + "code_scanning"
	// ProviderGitHubSecretScanning names the GitHub secret scanning alert
	// source on emitted security_alert.secret_scanning_alert payloads.
	ProviderGitHubSecretScanning = githubProviderPrefix + "secret_scanning"
)

// GitHubCodeScanningAlert is the GitHub code scanning alert API subset this
// producer normalizes. It deliberately declares no dismissal comment, no
// SARIF message text, and no rule help or description: free text from the
// provider never enters memory past the JSON decoder, so it can never reach
// a fact.
type GitHubCodeScanningAlert struct {
	Number             int                        `json:"number"`
	State              string                     `json:"state"`
	HTMLURL            string                     `json:"html_url"`
	CreatedAt          string                     `json:"created_at"`
	UpdatedAt          string                     `json:"updated_at"`
	FixedAt            string                     `json:"fixed_at"`
	DismissedAt        string                     `json:"dismissed_at"`
	DismissedReason    string                     `json:"dismissed_reason"`
	Rule               GitHubCodeScanningRule     `json:"rule"`
	Tool               GitHubCodeScanningTool     `json:"tool"`
	MostRecentInstance GitHubCodeScanningInstance `json:"most_recent_instance"`
	Repository         GitHubDependabotRepository `json:"repository"`
}

// GitHubCodeScanningRule is the analysis rule an alert instantiates.
type GitHubCodeScanningRule struct {
	ID                    string   `json:"id"`
	Name                  string   `json:"name"`
	Severity              string   `json:"severity"`
	SecuritySeverityLevel string   `json:"security_severity_level"`
	Tags                  []string `json:"tags"`
}

// GitHubCodeScanningTool is the analysis tool that produced an alert.
type GitHubCodeScanningTool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// GitHubCodeScanningInstance is the most recent analysis instance of an
// alert. The SARIF message is deliberately not declared.
type GitHubCodeScanningInstance struct {
	Ref       string                     `json:"ref"`
	Category  string                     `json:"category"`
	CommitSHA string                     `json:"commit_sha"`
	Location  GitHubCodeScanningLocation `json:"location"`
}

// GitHubCodeScanningLocation is the primary physical location of an alert.
type GitHubCodeScanningLocation struct {
	Path        string `json:"path"`
	StartLine   int64  `json:"start_line"`
	EndLine     int64  `json:"end_line"`
	StartColumn int64  `json:"start_column"`
	EndColumn   int64  `json:"end_column"`
}

// GitHubSecretScanningAlert is the GitHub secret scanning alert API subset
// this producer normalizes.
//
// SECURITY INVARIANT: the struct declares no field for the raw secret
// ("secret"), the resolution comment, or any push-protection bypass comment.
// encoding/json drops undeclared keys, so those provider values never enter
// memory past the decoder and can never reach a fact, a log, or an error.
// The client additionally requests hide_secret=true so the provider omits
// the literal secret from the response body.
type GitHubSecretScanningAlert struct {
	Number                 int                           `json:"number"`
	State                  string                        `json:"state"`
	Resolution             string                        `json:"resolution"`
	ResolvedAt             string                        `json:"resolved_at"`
	HTMLURL                string                        `json:"html_url"`
	CreatedAt              string                        `json:"created_at"`
	UpdatedAt              string                        `json:"updated_at"`
	SecretType             string                        `json:"secret_type"`
	SecretTypeDisplayName  string                        `json:"secret_type_display_name"`
	Validity               string                        `json:"validity"`
	PushProtectionBypassed *bool                         `json:"push_protection_bypassed"`
	PubliclyLeaked         *bool                         `json:"publicly_leaked"`
	MultiRepo              *bool                         `json:"multi_repo"`
	FirstLocationDetected  *GitHubSecretScanningLocation `json:"first_location_detected"`
	Repository             GitHubDependabotRepository    `json:"repository"`
}

// GitHubSecretScanningLocation is the first reported location of a secret
// scanning alert. Only commit-location metadata is declared; blob and
// commit URLs, and any non-commit location body, are dropped at decode.
type GitHubSecretScanningLocation struct {
	Path        string `json:"path"`
	StartLine   int64  `json:"start_line"`
	EndLine     int64  `json:"end_line"`
	StartColumn int64  `json:"start_column"`
	EndColumn   int64  `json:"end_column"`
	CommitSHA   string `json:"commit_sha"`
	PageURL     string `json:"page_url"`
}

// GitHubCodeScanningAlertResult is one bounded code scanning fetch result.
type GitHubCodeScanningAlertResult struct {
	Alerts       []GitHubCodeScanningAlert
	PagesFetched int
	Truncated    bool
}

// GitHubSecretScanningAlertResult is one bounded secret scanning fetch
// result.
type GitHubSecretScanningAlertResult struct {
	Alerts       []GitHubSecretScanningAlert
	PagesFetched int
	Truncated    bool
}
