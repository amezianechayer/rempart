package ports

import (
	"context"
	"crypto/ed25519"

	"github.com/amezianechayer/rempart/internal/tenancy"
)

// Signature is a signature over canonical bytes (ADR 0017 D11): algorithm,
// key identifier (key name and version), raw value.
type Signature struct {
	Alg, KeyID string
	Value      []byte
}

// Signer signs payloads with the RPA key of a tenant. The private key never
// leaves its store (OpenBao Transit, D11); the implementation checks tenant
// again (tenancy.ParseID) before any I/O.
type Signer interface {
	Sign(ctx context.Context, tenant tenancy.ID, payload []byte) (Signature, error)
}

// PublicKeys reads the public key of a version of the RPA key of a tenant.
type PublicKeys interface {
	PublicKey(ctx context.Context, tenant tenancy.ID, keyID string) (ed25519.PublicKey, error)
}
