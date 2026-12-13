// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"fmt"
	"strings"
)

// Dependabot alert states GitHub's alert listing accepts in its state
// filter.
const (
	// DependabotStateOpen selects alerts that still need action.
	DependabotStateOpen = githubDependabotOpenAlertState
	// DependabotStateFixed selects alerts the provider closed as fixed.
	DependabotStateFixed = "fixed"
	// DependabotStateDismissed selects alerts a person dismissed.
	DependabotStateDismissed = "dismissed"
	// DependabotStateAutoDismissed selects alerts an auto-triage rule
	// dismissed.
	DependabotStateAutoDismissed = "auto_dismissed"
)

// DefaultDependabotStates is the state set a target collects when it names
// none: every open and closed state, so fixed and dismissed alerts reach
// the reducer as source evidence instead of silently disappearing.
var DefaultDependabotStates = []string{
	DependabotStateOpen,
	DependabotStateFixed,
	DependabotStateDismissed,
	DependabotStateAutoDismissed,
}

// NormalizeDependabotStates lowercases, de-duplicates, and validates a
// configured state list, returning it in the canonical DefaultDependabotStates
// order. An empty list selects the default set; an unknown state fails
// closed so a typo can never silently narrow collection.
func NormalizeDependabotStates(states []string) ([]string, error) {
	if len(states) == 0 {
		return append([]string(nil), DefaultDependabotStates...), nil
	}
	selected := make(map[string]struct{}, len(states))
	for _, state := range states {
		state = strings.ToLower(strings.TrimSpace(state))
		if state == "" {
			continue
		}
		if !knownDependabotState(state) {
			return nil, fmt.Errorf("dependabot state %q is unsupported", state)
		}
		selected[state] = struct{}{}
	}
	if len(selected) == 0 {
		return append([]string(nil), DefaultDependabotStates...), nil
	}
	out := make([]string, 0, len(selected))
	for _, state := range DefaultDependabotStates {
		if _, ok := selected[state]; ok {
			out = append(out, state)
		}
	}
	return out, nil
}

// DependabotStateFilter returns the provider state filter for a configured
// state list: the canonical comma-joined form GitHub's state parameter and
// the collection_state_filter payload field both carry. Unknown entries are
// dropped (validation rejects them first); an empty or fully unknown list
// selects the default set.
func DependabotStateFilter(states []string) string {
	selected := make(map[string]struct{}, len(states))
	for _, state := range states {
		state = strings.ToLower(strings.TrimSpace(state))
		if knownDependabotState(state) {
			selected[state] = struct{}{}
		}
	}
	if len(selected) == 0 {
		return strings.Join(DefaultDependabotStates, ",")
	}
	out := make([]string, 0, len(selected))
	for _, state := range DefaultDependabotStates {
		if _, ok := selected[state]; ok {
			out = append(out, state)
		}
	}
	return strings.Join(out, ",")
}

func knownDependabotState(state string) bool {
	for _, known := range DefaultDependabotStates {
		if state == known {
			return true
		}
	}
	return false
}
