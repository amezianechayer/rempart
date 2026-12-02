package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/amezianechayer/rempart/internal/validate/toolexec"
)

// isolationReport is the part of the JSON output of rempart check this test
// reads.
type isolationReport struct {
	OK        bool `json:"ok"`
	Isolation *struct {
		Level string `json:"level"`
	} `json:"isolation"`
	Findings []struct {
		Code string `json:"code"`
	} `json:"findings"`
	Stages []struct {
		Stage  string `json:"stage"`
		Status string `json:"status"`
	} `json:"stages"`
}

// TestCheckRefusesWithoutIsolation is verification 12 of ADR 0015 for
// M3-T03: without the full isolation, rempart check refuses the good tree
// before any tool, and its report says the level measured. The refusal is
// proved through the execution port of the chain (the probe it is given),
// never through a global switch of toolexec; toolexec probes again before
// every tool, so an injected probe can only refuse.
func TestCheckRefusesWithoutIsolation(t *testing.T) {
	saved := checkIsolation
	t.Cleanup(func() { checkIsolation = saved })
	checkIsolation = func(context.Context) toolexec.Isolation {
		return toolexec.Isolation{Reason: "user namespaces unavailable"}
	}
	code, out, _ := runCheck(t, "--json", filepath.Join(validateTestdata, "good"))
	var r isolationReport
	if err := json.NewDecoder(strings.NewReader(out)).Decode(&r); err != nil {
		t.Fatalf("JSON output %q: %v", out, err)
	}
	if code != 1 || r.OK {
		t.Errorf("exit %d, ok %v; want 1, false", code, r.OK)
	}
	if r.Isolation == nil || r.Isolation.Level != "" {
		t.Errorf("isolation %+v, want present with an empty level", r.Isolation)
	}
	if !slices.ContainsFunc(r.Findings, func(f struct {
		Code string `json:"code"`
	},
	) bool {
		return f.Code == "TOOL_ISOLATION_UNAVAILABLE"
	}) {
		t.Errorf("findings %+v, want TOOL_ISOLATION_UNAVAILABLE", r.Findings)
	}
	for _, s := range r.Stages {
		if s.Stage != "static" && s.Stage != "fmt" && s.Status != "skipped" {
			t.Errorf("stage %s %s ran without isolation, want skipped", s.Stage, s.Status)
		}
	}
}

// TestCheckReportsFullIsolation: with the full isolation, the report carries
// its level (the probe is injected: no tool needed).
func TestCheckReportsFullIsolation(t *testing.T) {
	saved := checkIsolation
	t.Cleanup(func() { checkIsolation = saved })
	checkIsolation = func(context.Context) toolexec.Isolation {
		return toolexec.Isolation{Level: toolexec.LevelFull, LandlockABI: 7}
	}
	t.Setenv("REMPART_IAC_CACHE", t.TempDir()) // no tool: the chain fails closed after the probe
	_, out, _ := runCheck(t, "--json", filepath.Join(validateTestdata, "good"))
	var r isolationReport
	if err := json.NewDecoder(strings.NewReader(out)).Decode(&r); err != nil {
		t.Fatalf("JSON output %q: %v", out, err)
	}
	if r.Isolation == nil || r.Isolation.Level != "full" {
		t.Errorf("isolation %+v, want level full", r.Isolation)
	}
}
