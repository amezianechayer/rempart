//go:build integration

package validate

import (
	"context"
	"testing"
	"time"

	loopsdomain "github.com/amezianechayer/rempart/internal/loops/domain"
	vdomain "github.com/amezianechayer/rempart/internal/validate/domain"
)

// TestChainImplicitProviderFailsClosed proves obligation (iw): a root that
// uses a provider without declaring it gets no rendered lock file, and the
// real tofu init (-lockfile=readonly) fails closed; nothing is installed.
func TestChainImplicitProviderFailsClosed(t *testing.T) {
	tc := loadRepoToolchain(t)
	files := map[string]string{"infra/main.tf": "resource \"aws_vpc\" \"this\" {\n  cidr_block = \"10.0.0.0/16\"\n}\n"}
	r, err := Run(context.Background(), tc, bundleFS(files), Options{Mode: ModeBundle, Timeout: 5 * time.Minute, MaxOutputBytes: 32 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if !hasCode(r, CodeToolFailed, "tofu", loopsdomain.SeverityCritical) || r.OK {
		t.Errorf("implicit provider: %+v, want TOOL_FAILED from tofu", r.Findings)
	}
	wantStatuses(t, r, map[vdomain.Stage]vdomain.StageStatus{vdomain.StageInit: stX, vdomain.StageValidate: stS})
}
