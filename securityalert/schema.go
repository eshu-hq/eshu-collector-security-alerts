// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"fmt"
	"strings"

	"github.com/eshu-hq/eshu-sdk/factschema"
)

// SchemaVersionV1 is the schema version every emitted security_alert kind
// carries today: repository_alert, code_scanning_alert, secret_scanning_alert,
// and scanning_coverage are all at 1.0.0.
//
// SDK GAP (carried): the published factschema module exposes the fact kind
// strings and the contract payload encoders, but no per-kind schema-version
// map and no ValidateSchemaVersion admission helper. Until the SDK gains that
// helper, this producer carries the locked version locally and fails closed
// on anything else. Do NOT widen this map without a core-qualified SDK pin.
const SchemaVersionV1 = "1.0.0"

// KindRepositoryAlert identifies one repository-scoped provider dependency
// security alert (GitHub Dependabot).
const KindRepositoryAlert = factschema.FactKindSecurityAlertRepositoryAlert

// KindCodeScanningAlert identifies one repository-scoped static analysis
// alert (GitHub code scanning).
const KindCodeScanningAlert = factschema.FactKindSecurityAlertCodeScanningAlert

// KindSecretScanningAlert identifies one repository-scoped leaked-credential
// alert (GitHub secret scanning). Its payload is metadata only: no raw
// secret value, snippet, or free-text comment ever rides on it.
const KindSecretScanningAlert = factschema.FactKindSecurityAlertSecretScanningAlert

// KindScanningCoverage identifies one per-(alert_kind, provider) scanning
// collection coverage verdict for a generation (eshu-hq/eshu#13065). It is
// emitted for every enabled scanning surface, including a proven-complete
// zero-alert read, so the host can tell an empty census from no evidence.
const KindScanningCoverage = factschema.FactKindSecurityAlertScanningCoverage

// EmittedKinds returns every fact kind this producer may emit, in the order
// the manifest declares them.
func EmittedKinds() []string {
	return []string{KindRepositoryAlert, KindCodeScanningAlert, KindSecretScanningAlert, KindScanningCoverage}
}

// SchemaVersionForKind returns the locked schema version for an emitted
// kind. Kinds this producer does not emit are absent.
func SchemaVersionForKind(kind string) (string, bool) {
	switch kind {
	case KindRepositoryAlert, KindCodeScanningAlert, KindSecretScanningAlert, KindScanningCoverage:
		return SchemaVersionV1, true
	default:
		return "", false
	}
}

// CheckSchemaVersion admits only the locked 1.0.0 version for an emitted
// kind and fails closed on unknown kinds and foreign versions.
func CheckSchemaVersion(kind, version string) error {
	locked, ok := SchemaVersionForKind(kind)
	if !ok {
		return fmt.Errorf("security_alert fact kind %q is not emitted by this producer", kind)
	}
	if strings.TrimSpace(version) != locked {
		return fmt.Errorf(
			"fact kind %q schema_version %q is unsupported; producer supports %q",
			kind,
			strings.TrimSpace(version),
			locked,
		)
	}
	return nil
}
