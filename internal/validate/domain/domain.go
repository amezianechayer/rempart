// Package domain holds the pure types of the IaC validation chain (ADR 0014
// D6): stages, their status and the report, readable by the workflow of L3.
package domain

import loopsdomain "github.com/amezianechayer/rempart/internal/loops/domain"

// Stage is one stage of the chain, in the order of D6.
type Stage string

// The stages, from the cheapest to the most expensive.
const (
	StageComposition Stage = "composition" // L3 only, before the render
	StageStatic      Stage = "static"
	StageFmt         Stage = "fmt"
	StageInit        Stage = "init"
	StageValidate    Stage = "validate"
	StageTflint      Stage = "tflint"
	StageCheckov     Stage = "checkov"
	StageTrivy       Stage = "trivy"
	StagePlan        Stage = "plan"
	StagePolicy      Stage = "policy"
	StageEquivalence Stage = "equivalence"
	StageCost        Stage = "cost"
)

// StageStatus is the outcome of a stage.
type StageStatus string

// The outcomes of a stage.
const (
	StatusOK           StageStatus = "ok"
	StatusFindings     StageStatus = "findings"
	StatusFailed       StageStatus = "failed"
	StatusSkipped      StageStatus = "skipped"
	StatusNotEvaluated StageStatus = "not_evaluated"
)

// StageResult is the outcome of one stage; Root names the root of the bundle
// for the stages rendered root by root (plan, policy, equivalence).
type StageResult struct {
	Stage   Stage       `json:"stage"`
	Status  StageStatus `json:"status"`
	Tool    string      `json:"tool,omitempty"`
	Version string      `json:"version,omitempty"`
	Root    string      `json:"root,omitempty"`
}

// Report is the outcome of the chain: the most severe findings (at most
// MaxFindings), the number omitted, the fingerprint and the score of all of
// them, and the stages. Complete tells that every stage the run asked for was
// evaluated (cost aside, Q6 of M3); OK requires it (obligation (iq)).
// Excepted lists the findings covered by a central exception (D16), out of OK
// and of the fingerprint.
type Report struct {
	Findings     []loopsdomain.Finding `json:"findings"`
	Omitted      int                   `json:"omitted"`
	Fingerprint  string                `json:"fingerprint"`
	Score        int                   `json:"score"`
	OK           bool                  `json:"ok"`
	Complete     bool                  `json:"complete"`
	Stages       []StageResult         `json:"stages"`
	BundleSHA256 string                `json:"bundle_sha256,omitempty"`
	Excepted     []loopsdomain.Finding `json:"excepted,omitempty"`
	Toolchain    *ToolchainInfo        `json:"toolchain,omitempty"`
	// Isolation is the level the probe measured before the tools (ADR 0015,
	// verification 12); absent when no tool was due (static refusal).
	Isolation *IsolationInfo `json:"isolation,omitempty"`
}

// IsolationInfo is the isolation of the tools of a report: "full", or empty
// when unavailable (every tool then refused, ADR 0015 D1).
type IsolationInfo struct {
	Level       string `json:"level"`
	LandlockABI int    `json:"landlock_abi"`
}

// ToolchainInfo identifies the toolchain of a report (obligations (ir) and
// (jb)): the SHA-256 of the lock, and the minor and SHA-256 of the copied
// interpreter that ran Checkov (ADR 0016 D3).
type ToolchainInfo struct {
	LockSHA256   string `json:"lock_sha256"`
	PythonMinor  string `json:"python_minor,omitempty"`
	PythonSHA256 string `json:"python_sha256,omitempty"`
}
