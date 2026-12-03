// Package schemas embeds the versioned JSON Schemas of Rempart.
package schemas

import (
	"bytes"
	"embed"
	"errors"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// FS holds the schemas, read-only, compiled into the binary.
//
//go:embed intent/v1.json intent/draft-v1.json graph/v1.json policy/design-input-v1.json policy/iac-input-v1.json threat/v1.json invariants/v1.json evidence/rpa/v1.json
var FS embed.FS

// Paths of the schemas inside FS.
const (
	IntentIR    = "intent/v1.json"
	IntentDraft = "intent/draft-v1.json"
	Graph       = "graph/v1.json"
	// PolicyDesignInput is the input of the design policies (ADR 0011 D3, D5),
	// draft-07 for the type checker of OPA.
	PolicyDesignInput = "policy/design-input-v1.json"
	// PolicyIaCInput is the input of the iac pack (ADR 0014 D9), draft-07.
	PolicyIaCInput = "policy/iac-input-v1.json"
	// ThreatModel and ThreatDelta are the documents of the threat model
	// (ADR 0010 D11), two fragments of one file.
	ThreatModel = "threat/v1.json#/$defs/model"
	ThreatDelta = "threat/v1.json#/$defs/delta"
	// Invariants are the security invariants of a tenant (ADR 0017 D6).
	Invariants = "invariants/v1.json"
	// RPA is the Rempart Proof Artifact (ADR 0017 D9).
	RPA = "evidence/rpa/v1.json"
)

// ErrUnknownSchema: the path is not one of the embedded schemas.
var ErrUnknownSchema = errors.New("schemas: unknown schema")

const resourceBase = "https://rempart.invalid/schemas/"

type denyLoader struct{}

func (denyLoader) Load(string) (any, error) {
	return nil, errors.New("schemas: resource loading is denied")
}

// compiled holds one lazy compilation per embedded schema. The map is never
// written after package initialization.
var compiled = map[string]func() (*jsonschema.Schema, error){
	IntentIR:          sync.OnceValues(func() (*jsonschema.Schema, error) { return compile(IntentIR) }),
	IntentDraft:       sync.OnceValues(func() (*jsonschema.Schema, error) { return compile(IntentDraft) }),
	Graph:             sync.OnceValues(func() (*jsonschema.Schema, error) { return compile(Graph) }),
	PolicyDesignInput: sync.OnceValues(func() (*jsonschema.Schema, error) { return compile(PolicyDesignInput) }),
	PolicyIaCInput:    sync.OnceValues(func() (*jsonschema.Schema, error) { return compile(PolicyIaCInput) }),
	ThreatModel:       sync.OnceValues(func() (*jsonschema.Schema, error) { return compile(ThreatModel) }),
	ThreatDelta:       sync.OnceValues(func() (*jsonschema.Schema, error) { return compile(ThreatDelta) }),
	Invariants:        sync.OnceValues(func() (*jsonschema.Schema, error) { return compile(Invariants) }),
	RPA:               sync.OnceValues(func() (*jsonschema.Schema, error) { return compile(RPA) }),
}

// Compile compiles an embedded schema (Draft 2020-12, loader that denies any
// access), once per path. Used by intent.ValidateIR and graph.ValidateSchema.
func Compile(path string) (*jsonschema.Schema, error) {
	f, ok := compiled[path]
	if !ok {
		return nil, ErrUnknownSchema
	}
	return f()
}

// compile reads the file of path, which may name a fragment after "#".
func compile(path string) (*jsonschema.Schema, error) {
	file, fragment, _ := strings.Cut(path, "#")
	raw, err := FS.ReadFile(file)
	if err != nil {
		return nil, err
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	c.UseLoader(denyLoader{})
	if err := c.AddResource(resourceBase+file, doc); err != nil {
		return nil, err
	}
	if fragment != "" {
		return c.Compile(resourceBase + file + "#" + fragment)
	}
	return c.Compile(resourceBase + file)
}
