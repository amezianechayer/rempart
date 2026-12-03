package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/amezianechayer/rempart/internal/evidence"
)

func TestProofInspectLabels(t *testing.T) {
	// This signature is all zeroes. Inspection can describe the claim without
	// possessing any tenant key, but must label it as unverified.
	const fixture = "testdata/unverified-rpa.json"
	raw, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	if err := evidence.ValidateRPA(raw); err != nil {
		t.Fatalf("invalid fixture: %v", err)
	}
	var out, diag bytes.Buffer
	if code := run([]string{"proof", "inspect", fixture}, &out, &diag); code != exitOK || diag.Len() != 0 {
		t.Fatalf("inspect: code %d, stderr %q", code, &diag)
	}
	for _, label := range []string{"Attestation non vérifiée", "Résultat agrégé déclaré : VERIFIED", "Certificat de preuve : absent"} {
		if !strings.Contains(out.String(), label) {
			t.Errorf("missing %q in %q", label, &out)
		}
	}
	for name, data := range map[string][]byte{
		"duplicate": bytes.Replace(raw, []byte(`"aggregate":`), []byte(`"aggregate":"ERROR","aggregate":`), 1),
		"unknown":   bytes.Replace(raw, []byte("{"), []byte(`{"input_marker":0,`), 1),
		"trailing":  append(bytes.Clone(raw), []byte("{}")...),
		"oversize":  append(bytes.Clone(raw), bytes.Repeat([]byte{' '}, evidence.MaxRPABytes)...),
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "input_marker.json")
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			var out, diag bytes.Buffer
			if code := run([]string{"proof", "inspect", path}, &out, &diag); code != exitRefused || out.Len() != 0 || diag.Len() == 0 || strings.Contains(diag.String(), "input_marker") {
				t.Errorf("invalid input: code %d, stdout %q, stderr %q", code, &out, &diag)
			}
		})
	}
}
