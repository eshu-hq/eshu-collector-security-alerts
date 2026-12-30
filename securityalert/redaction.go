// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"github.com/eshu-hq/eshu-sdk/collector/urlredact"
)

// sanitizeURL strips credentials from a source or provider URL before it
// reaches a persisted envelope: userinfo and fragments are removed,
// sensitive query keys are deleted, and a value that cannot be taken apart
// (or that carries userinfo without a hierarchical authority) drops to "".
// Benign parameters survive. It delegates to the canonical
// eshu-sdk/collector/urlredact rule; the golden test pins the envelope
// behavior built on it.
func sanitizeURL(raw string) string {
	return urlredact.SanitizeURL(raw)
}
