// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"testing"

	"github.com/eshu-hq/eshu-sdk/factschema/packageidentity"
)

// TestNormalizeDelegatesToSDK covers every ecosystem through the exported
// Normalize, NormalizeEcosystem, and NormalizeRegistry surface backed by
// factschema/packageidentity.
func TestNormalizeDelegatesToSDK(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name          string
		raw           RawIdentity
		wantName      string
		wantNamespace string
		wantPackageID string
		wantErr       bool
	}{
		{
			name:          "npm scoped",
			raw:           RawIdentity{Ecosystem: EcosystemNPM, Registry: "registry.npmjs.org", RawName: "@Scope/Name"},
			wantName:      "@scope/name",
			wantNamespace: "scope",
			wantPackageID: "npm://registry.npmjs.org/@scope/name",
		},
		{
			name:          "npm bare",
			raw:           RawIdentity{Ecosystem: EcosystemNPM, Registry: "registry.npmjs.org", RawName: "Lodash"},
			wantName:      "lodash",
			wantPackageID: "npm://registry.npmjs.org/lodash",
		},
		{
			name:    "npm bad scope",
			raw:     RawIdentity{Ecosystem: EcosystemNPM, Registry: "registry.npmjs.org", RawName: "@/"},
			wantErr: true,
		},
		{
			name:          "pypi separators",
			raw:           RawIdentity{Ecosystem: EcosystemPyPI, Registry: "pypi.org/simple", RawName: "My_Package.Name"},
			wantName:      "my-package-name",
			wantPackageID: "pypi://pypi.org/simple/my-package-name",
		},
		{
			name:          "gomod keeps path",
			raw:           RawIdentity{Ecosystem: EcosystemGoModule, Registry: "proxy.golang.org", RawName: "example.com/mod/v2"},
			wantName:      "example.com/mod/v2",
			wantNamespace: "example.com/mod",
			wantPackageID: "gomod://proxy.golang.org/example.com/mod/v2",
		},
		{
			name:    "maven needs group",
			raw:     RawIdentity{Ecosystem: EcosystemMaven, Registry: "repo.maven.apache.org/maven2", RawName: "artifact"},
			wantErr: true,
		},
		{
			name:          "maven with group",
			raw:           RawIdentity{Ecosystem: EcosystemMaven, Registry: "repo.maven.apache.org/maven2", RawName: "artifact", Namespace: "org.example"},
			wantName:      "artifact",
			wantNamespace: "org.example",
			wantPackageID: "maven://repo.maven.apache.org/maven2/org.example:artifact",
		},
		{
			name:          "composer split",
			raw:           RawIdentity{Ecosystem: EcosystemComposer, Registry: "repo.packagist.org", RawName: "Vendor/Package"},
			wantName:      "vendor/package",
			wantNamespace: "vendor",
			wantPackageID: "composer://repo.packagist.org/vendor/package",
		},
		{
			name:    "composer missing",
			raw:     RawIdentity{Ecosystem: EcosystemComposer, Registry: "repo.packagist.org", RawName: "lonely"},
			wantErr: true,
		},
		{
			name:          "nuget lower",
			raw:           RawIdentity{Ecosystem: EcosystemNuGet, Registry: "api.nuget.org/v3/index.json", RawName: "Newtonsoft.Json"},
			wantName:      "newtonsoft.json",
			wantPackageID: "nuget://api.nuget.org/v3/index.json/newtonsoft.json",
		},
		{
			name:          "nuget non-ascii lookalike does not fold to ascii",
			raw:           RawIdentity{Ecosystem: EcosystemNuGet, Registry: "api.nuget.org/v3/index.json", RawName: "Ser\u0130log"},
			wantName:      "ser\u0130log",
			wantPackageID: "nuget://api.nuget.org/v3/index.json/ser\u0130log",
		},
		{
			name:          "os package",
			raw:           RawIdentity{Ecosystem: EcosystemOS, Registry: packageidentity.DefaultRegistry(EcosystemOS), RawName: "OpenSSL"},
			wantName:      "openssl",
			wantPackageID: "os://os/openssl",
		},
		{
			name:          "rubygems lower",
			raw:           RawIdentity{Ecosystem: EcosystemRubyGems, Registry: "rubygems.org", RawName: "Rails"},
			wantName:      "rails",
			wantPackageID: "rubygems://rubygems.org/rails",
		},
		{
			name:          "cargo lower",
			raw:           RawIdentity{Ecosystem: EcosystemCargo, Registry: "crates.io", RawName: "Serde"},
			wantName:      "serde",
			wantPackageID: "cargo://crates.io/serde",
		},
		{
			name:          "swift trims git",
			raw:           RawIdentity{Ecosystem: EcosystemSwift, Registry: "swift-package-manager", RawName: "org/Package.git", Namespace: "https://github.com/org"},
			wantName:      "package",
			wantNamespace: "github.com/org",
			wantPackageID: "swift://github.com/org/package",
		},
		{
			name:    "swift blank name",
			raw:     RawIdentity{Ecosystem: EcosystemSwift, Registry: "swift-package-manager", RawName: "/", Namespace: "https://github.com/org"},
			wantErr: true,
		},
		{
			name:    "swift no namespace",
			raw:     RawIdentity{Ecosystem: EcosystemSwift, Registry: "swift-package-manager", RawName: "pkg"},
			wantErr: true,
		},
		{
			name:          "hex trims ns",
			raw:           RawIdentity{Ecosystem: EcosystemHex, Registry: "hex.pm", RawName: "Phoenix", Namespace: "  Org "},
			wantName:      "phoenix",
			wantNamespace: "org",
			wantPackageID: "hex://hex.pm/org/phoenix",
		},
		{
			name:          "pub canonical registry",
			raw:           RawIdentity{Ecosystem: EcosystemPub, Registry: "pub.dartlang.org", RawName: "HTTP"},
			wantName:      "http",
			wantPackageID: "pub://pub.dev/http",
		},
		{
			name:          "generic passthrough",
			raw:           RawIdentity{Ecosystem: EcosystemGeneric, Registry: "custom.example", RawName: "Name", Namespace: "ns"},
			wantName:      "Name",
			wantNamespace: "ns",
			wantPackageID: "generic://custom.example/Name",
		},
		{
			name:    "unknown errors",
			raw:     RawIdentity{Ecosystem: Ecosystem("brew"), Registry: "formulae.brew.sh", RawName: "wget"},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := Normalize(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("Normalize(%+v) = %+v, nil; want error", tc.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("Normalize(%+v) error = %v", tc.raw, err)
			}
			if got.NormalizedName != tc.wantName || got.Namespace != tc.wantNamespace || got.PackageID != tc.wantPackageID {
				t.Fatalf("Normalize(%+v) = (name=%q, ns=%q, id=%q), want (name=%q, ns=%q, id=%q)",
					tc.raw, got.NormalizedName, got.Namespace, got.PackageID,
					tc.wantName, tc.wantNamespace, tc.wantPackageID)
			}
		})
	}
}

func TestNormalizeEcosystemAndRegistryDelegates(t *testing.T) {
	t.Parallel()

	if got := NormalizeEcosystem("pip"); got != packageidentity.EcosystemPyPI {
		t.Fatalf("NormalizeEcosystem(pip) = %q, want %q", got, packageidentity.EcosystemPyPI)
	}
	if got := NormalizeEcosystem("unknown-ecosystem"); got != "" {
		t.Fatalf("NormalizeEcosystem(unknown) = %q, want empty", got)
	}
	if got := NormalizeRegistry("HTTPS://Registry.NPMJS.org/"); got != "registry.npmjs.org" {
		t.Fatalf("NormalizeRegistry() = %q, want registry.npmjs.org", got)
	}
}

// TestDependabotDefaultRegistriesMatchSDK proves that Dependabot envelope
// assembly derives package_id values using packageidentity.DefaultRegistry,
// including ecosystems (hex, pub) that the old local switch dropped to "unknown".
func TestDependabotDefaultRegistriesMatchSDK(t *testing.T) {
	t.Parallel()

	cases := []struct {
		ecosystem     string
		packageName   string
		wantPackageID string
	}{
		{ecosystem: "npm", packageName: "@scope/left-pad", wantPackageID: "npm://registry.npmjs.org/@scope/left-pad"},
		{ecosystem: "pip", packageName: "My_Package", wantPackageID: "pypi://pypi.org/simple/my-package"},
		{ecosystem: "go", packageName: "example.com/mod/v2", wantPackageID: "gomod://proxy.golang.org/example.com/mod/v2"},
		{ecosystem: "maven", packageName: "org.example:artifact", wantPackageID: "maven://repo.maven.apache.org/maven2/org.example:artifact"},
		{ecosystem: "nuget", packageName: "Newtonsoft.Json", wantPackageID: "nuget://api.nuget.org/v3/index.json/newtonsoft.json"},
		{ecosystem: "composer", packageName: "vendor/pkg", wantPackageID: "composer://repo.packagist.org/vendor/pkg"},
		{ecosystem: "rubygems", packageName: "rails", wantPackageID: "rubygems://rubygems.org/rails"},
		{ecosystem: "rust", packageName: "serde", wantPackageID: "cargo://crates.io/serde"},
		{ecosystem: "hex", packageName: "phoenix", wantPackageID: "hex://hex.pm/phoenix"},
		{ecosystem: "pub", packageName: "http", wantPackageID: "pub://pub.dev/http"},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.ecosystem, func(t *testing.T) {
			t.Parallel()
			alert := goldenFixtureAlert()
			alert.Dependency.Package = GitHubDependabotPackage{Ecosystem: tc.ecosystem, Name: tc.packageName}
			fact, err := NewRepositoryAlertFact(goldenFixtureContext(), alert)
			if err != nil {
				t.Fatalf("NewRepositoryAlertFact(%s) error = %v", tc.ecosystem, err)
			}
			if got := fact.Payload["package_id"]; got != tc.wantPackageID {
				t.Fatalf("package_id = %v, want %q", got, tc.wantPackageID)
			}
		})
	}
}

func TestAllDigits(t *testing.T) {
	t.Parallel()

	for value, want := range map[string]bool{"199": true, "": false, "v2": false, "2a": false} {
		if got := allDigits(value); got != want {
			t.Fatalf("allDigits(%q) = %v, want %v", value, got, want)
		}
	}
}
