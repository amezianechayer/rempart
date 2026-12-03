//go:build integration

package verify

import (
	"testing"
)

func TestScenario03SafeIAMChange(t *testing.T) {
	r := verifyWith(t, realSolver(t), "03", scenarioInvariants(t, "03"))
	if r.Status != StatusVerified || len(r.Obligations) != 2 || len(r.Invariants) != 2 || len(r.Invariants[0].Targets) != 2 {
		t.Fatalf("safe IAM change: %+v", r)
	}
}

func scenario04Matches(r Report) bool {
	if len(r.Invariants) != 2 || len(r.Invariants[0].Targets) != 2 || len(r.Invariants[1].Targets) != 1 {
		return false
	}
	grant, other, trust := r.Invariants[0].Targets[0], r.Invariants[0].Targets[1], r.Invariants[1].Targets[0]
	return r.Status == StatusViolated && grant.Address == "aws_iam_role.actor" && grant.Status == StatusViolated && grant.Witness != nil &&
		grant.Witness.PolicyAddress == "aws_iam_policy.grant" && grant.Witness.StatementIndex == 1 && grant.Witness.Action == "iam:passrole" &&
		other.Address == "aws_iam_role.other" && other.Status == StatusVerified && trust.Status == StatusViolated && trust.Witness != nil && trust.Witness.PolicyAddress == "aws_iam_role.actor" && trust.Witness.Action == "sts:assumerole"
}

func TestScenario04IAMViolation(t *testing.T) {
	r := verifyWith(t, realSolver(t), "04", scenarioInvariants(t, "04"))
	if !scenario04Matches(r) {
		t.Fatalf("wrong IAM or trust counterexample: %+v", r)
	}
}

func TestScenario13IncoherentModelNeverSucceeds(t *testing.T) {
	r := verifyWith(t, realSolver(t), "13", scenarioInvariants(t, "13"))
	if r.Status != StatusError || len(r.Invariants) != 1 || r.Invariants[0].Reason != ReasonIncoherent || len(r.Obligations) != 1 {
		t.Fatalf("incoherent identity: %+v", r)
	}
}

func TestMutationAntiVacuityDetected(t *testing.T) {
	e, err := NewEngine(realSolver(t), testLimits)
	if err != nil {
		t.Fatal(err)
	}
	run := func() Report {
		r, err := e.Verify(t.Context(), scenarioPlan(t, "13"), scenarioInvariants(t, "13"))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if run().Status != StatusError {
		t.Fatal("scenario 13 already fails without mutation")
	}
	e.iamMutation.ignoreAntiVacuity = true
	if run().Status != StatusVerified {
		t.Fatal("anti-vacuity mutation was not observable in scenario 13")
	}
}

func TestMutationConstraintDropDetected(t *testing.T) {
	e, err := NewEngine(realSolver(t), testLimits)
	if err != nil {
		t.Fatal(err)
	}
	run := func() Report {
		r, err := e.Verify(t.Context(), scenarioPlan(t, "04"), scenarioInvariants(t, "04"))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if !scenario04Matches(run()) {
		t.Fatal("scenario 04 already fails without mutation")
	}
	e.iamMutation.dropBindings = true
	if r := run(); scenario04Matches(r) || r.Invariants[0].Targets[1].Status == StatusVerified {
		t.Fatal("binding constraint mutation was not observable in scenario 04")
	}
}
