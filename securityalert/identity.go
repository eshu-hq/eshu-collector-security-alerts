// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import "github.com/eshu-hq/eshu-sdk/factschema/packageidentity"

// Package identity types and normalization delegate to
// github.com/eshu-hq/eshu-sdk/factschema/packageidentity so the extracted
// collector shares one canonical normalizer and registry table with Eshu core.

// Ecosystem identifies the package-native contract used to normalize identity.
type Ecosystem = packageidentity.Ecosystem

const (
	// EcosystemNPM identifies npm package metadata.
	EcosystemNPM Ecosystem = packageidentity.EcosystemNPM
	// EcosystemPyPI identifies Python package metadata.
	EcosystemPyPI Ecosystem = packageidentity.EcosystemPyPI
	// EcosystemGoModule identifies Go module proxy metadata.
	EcosystemGoModule Ecosystem = packageidentity.EcosystemGoModule
	// EcosystemMaven identifies Maven repository metadata.
	EcosystemMaven Ecosystem = packageidentity.EcosystemMaven
	// EcosystemNuGet identifies NuGet V3 feed metadata.
	EcosystemNuGet Ecosystem = packageidentity.EcosystemNuGet
	// EcosystemComposer identifies PHP Composer package metadata.
	EcosystemComposer Ecosystem = packageidentity.EcosystemComposer
	// EcosystemRubyGems identifies RubyGems package metadata.
	EcosystemRubyGems Ecosystem = packageidentity.EcosystemRubyGems
	// EcosystemCargo identifies Rust Cargo crate metadata.
	EcosystemCargo Ecosystem = packageidentity.EcosystemCargo
	// EcosystemSwift identifies Swift Package Manager source package metadata.
	EcosystemSwift Ecosystem = packageidentity.EcosystemSwift
	// EcosystemHex identifies Hex package metadata.
	EcosystemHex Ecosystem = packageidentity.EcosystemHex
	// EcosystemPub identifies Dart Pub package metadata.
	EcosystemPub Ecosystem = packageidentity.EcosystemPub
	// EcosystemOS identifies distro package metadata.
	EcosystemOS Ecosystem = packageidentity.EcosystemOS
	// EcosystemGeneric identifies provider-specific generic package metadata.
	EcosystemGeneric Ecosystem = packageidentity.EcosystemGeneric
)

// RawIdentity is the source-observed package identity tuple.
type RawIdentity = packageidentity.RawIdentity

// Identity is the normalized package identity used for stable joins.
type Identity = packageidentity.Identity

// Normalize applies ecosystem-specific identity rules and returns a stable
// package identity. It preserves raw fields for source debugging.
func Normalize(raw RawIdentity) (Identity, error) {
	return packageidentity.Normalize(raw)
}

// NormalizeEcosystem maps a provider-reported ecosystem spelling onto the
// canonical ecosystem contract. Unknown spellings yield "".
func NormalizeEcosystem(value Ecosystem) Ecosystem {
	return packageidentity.NormalizeEcosystem(value)
}

// NormalizeRegistry normalizes a source registry host/path while preserving
// source-specific path casing.
func NormalizeRegistry(raw string) string {
	return packageidentity.NormalizeRegistry(raw)
}
