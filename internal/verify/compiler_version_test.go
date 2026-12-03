package verify

import (
	"crypto/sha256"
	"fmt"
	"os"
	"testing"
)

// D7 binds the model tables, lowering and encoding templates to a version.
// Use exact source bytes in a fixed order; neither embeds the other.
func TestModelCompilerVersion(t *testing.T) {
	files := []string{
		"../plan/accessors.go", "../plan/facts.go", "../plan/transition.go", "../plan/iam_facts.go", "../plan/iam_grammar.go", "../plan/policy_document.go",
		"invariants.go", "network.go", "encode.go", "iam_model.go", "iam/actions.go", "iam/permissions.go", "smt/smt.go",
		// Review of P2b, finding 6: resolution, decoding and status mapping.
		"../plan/references.go", "../plan/decode.go", "../plan/state.go", "engine.go",
		// P3: the canonical form of D10 hashes the invariant set.
		"../evidence/canonical/canonical.go",
	}
	h := sha256.New()
	for _, file := range files {
		data, err := os.ReadFile(file) //nolint:gosec // G304: fixed source files of the model compiler.
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fmt.Fprintf(h, "%d:%s,%d:", len(file), file, len(data)); err != nil {
			t.Fatal(err)
		}
		h.Write(data)
		h.Write([]byte(","))
	}
	pins := map[string]string{"rempart-formal/2": "d9dadf46ccea63ff12d4447ca7ef25c78014e1e57effc380360f478bc50303d5"}
	if got := fmt.Sprintf("%x", h.Sum(nil)); got != pins[ModelCompilerVersion] {
		t.Fatalf("compiler %s, table/template fingerprint %s", ModelCompilerVersion, got)
	}
	r := verifyWith(t, &fakeSolver{}, "14", scenarioInvariants(t, "14"))
	if r.ModelCompilerVersion != ModelCompilerVersion {
		t.Fatalf("report compiler %q, want %q", r.ModelCompilerVersion, ModelCompilerVersion)
	}
}
