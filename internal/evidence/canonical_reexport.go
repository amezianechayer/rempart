package evidence

import "github.com/amezianechayer/rempart/internal/evidence/canonical"

// The canonical form of D10 (ADR 0017), from the leaf package canonical.
var (
	// ErrNotCanonical: a value outside the subset of D10.
	ErrNotCanonical = canonical.ErrNotCanonical
	// Canonical renders a generic JSON value.
	Canonical = canonical.Canonical
	// CanonicalJSON decodes one JSON value strictly and renders it.
	CanonicalJSON = canonical.CanonicalJSON
	// CanonicalOf renders a Go value through its JSON encoding.
	CanonicalOf = canonical.CanonicalOf
)
