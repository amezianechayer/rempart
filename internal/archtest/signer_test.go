package archtest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"
)

// TestSignerNoLLM checks each command's full build dependency set, including
// dependencies introduced through packages outside this module.
func TestSignerNoLLM(t *testing.T) {
	const signing = modulePath + "/internal/secrets/adapters/openbao/signing"
	const llm = modulePath + "/internal/llm"
	for _, tc := range []struct {
		name string
		deps []string
		want bool
	}{
		{"both", []string{llm, signing}, true},
		{"subpackages", []string{signing + "/client", llm + "/redact"}, true},
		{"signer alone", []string{signing}, false},
		{"envelope and llm", []string{modulePath + "/internal/secrets/adapters/openbao", llm}, false},
		{"similar names", []string{signing + "test", llm}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := linksSignerAndLLM(modulePath, tc.deps); got != tc.want {
				t.Errorf("linksSignerAndLLM = %t, want %t", got, tc.want)
			}
		})
	}

	dir, fsys := repoRoot(t)
	trackSources(t, fsys)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "list", "-json=Name,ImportPath,Deps", "./cmd/...")
	cmd.Dir = dir
	cmd.Env = goListEnv(os.Environ())
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	var commands int
	for {
		var p struct {
			Name, ImportPath string
			Deps             []string
		}
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if p.Name != "main" {
			continue
		}
		commands++
		if len(p.Deps) == 0 {
			t.Fatalf("no dependency information for %s", p.ImportPath)
		}
		if linksSignerAndLLM(modulePath, p.Deps) {
			t.Errorf("%s links both the Transit signer and internal/llm", p.ImportPath)
		}
	}
	if commands == 0 {
		t.Fatal("no command packages found")
	}
}
