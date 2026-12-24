// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package securityalert is the provider security-alert producer. Emission
// half only: it fetches bounded live GitHub Dependabot alert metadata, plus
// opt-in GitHub code scanning and metadata-only secret scanning alert
// metadata, and returns a collector-sdk/v1alpha1 Result per host claim. Core
// keeps admission, projection, persistence, claim mutation, fencing, and the
// status read.
//
// Secret scanning is metadata only: requests pin hide_secret=true, the
// decode type declares no raw-secret, snippet, or comment field, and the
// payload is built only through the factschema encoder, so no raw secret
// value can reach a fact, a log, or an error.
//
// The producer preserves stable keys, wire payloads, URL sanitization,
// bounded REST behavior, and fail-closed hostile-input handling. The host
// owns durable continuation, shard planning, grant issuance, and credential
// minting.
package securityalert
