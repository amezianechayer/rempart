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
	pins := map[string]string{"rempart-formal/1": "38f25cb5c529dc030a56a9a49419d2cccfb87dd4a6fe67c7927ae85c5cd1431d"}
	if got := fmt.Sprintf("%x", h.Sum(nil)); got != pins[ModelCompilerVersion] {
		t.Fatalf("compiler %s, table/template fingerprint %s", ModelCompilerVersion, got)
	}
	r := verifyWith(t, &fakeSolver{}, "14", scenarioInvariants(t, "14"))
	if r.ModelCompilerVersion != ModelCompilerVersion {
		t.Fatalf("report compiler %q, want %q", r.ModelCompilerVersion, ModelCompilerVersion)
	}
}
