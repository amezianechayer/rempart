// Package verify verifies the security invariants of a change formally
// (ADR 0017): deterministic SMT-LIB2 obligations from the facts of a plan,
// a confined solver, statuses that never read an unknown, unsupported,
// timeout or error as verified, and counterexamples in resource addresses.
// It imports neither internal/llm nor any cloud API.
//
// Subpackages: smt (writing and strict reading of obligations), adapters/z3
// (the pinned Z3 binary run through toolexec).
package verify
