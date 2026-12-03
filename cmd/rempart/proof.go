package main

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/amezianechayer/rempart/internal/design/fsread"
	"github.com/amezianechayer/rempart/internal/evidence"
)

const proofUsage = "usage: rempart proof inspect <rpa>"

// runProof inspects a schema-valid RPA without consulting a trust store.
func runProof(args []string, stdout, stderr io.Writer) int {
	if len(args) != 2 || args[0] != "inspect" {
		_, _ = fmt.Fprintln(stderr, proofUsage)
		return exitUsage
	}
	raw, err := fsread.Regular(args[1], evidence.MaxRPABytes)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "rempart proof: cannot read the attestation file")
		return exitRefused
	}
	var r evidence.RPA
	if evidence.ValidateRPA(raw) != nil || json.Unmarshal(raw, &r) != nil {
		_, _ = fmt.Fprintln(stderr, "rempart proof: invalid attestation")
		return exitRefused
	}
	// The v1 schema requires a null proof_certificate. Only closed-grammar
	// fields from the validated document are displayed.
	_, err = fmt.Fprintf(stdout, "Attestation non vérifiée\nIdentifiant : %s\nRésultat agrégé déclaré : %s\nSolveur déclaré : %s %s\nCertificat de preuve : absent\n",
		r.ProofID, r.Aggregate, r.Solver.Name, r.Solver.Version)
	if err != nil {
		return exitRefused
	}
	return exitOK
}
