// Package iam decides bounded IAM wildcard languages for the formal model.
package iam

import (
	"encoding/binary"
	"errors"
	"slices"
	"strings"
)

// Patterns is the union of Globs. Except complements that union (NotAction).
type Patterns struct {
	Globs  []string
	Except bool
}

var (
	ErrLimit   = errors.New("IAM automaton exceeds its bound")
	ErrPattern = errors.New("IAM pattern outside the modeled grammar")
)

const (
	actionAlphabet     = "-0123456789:abcdefghijklmnopqrstuvwxyz"
	maxPositions       = 8192
	maxStates          = 4096
	maxStoredPositions = 1 << 20
	maxTransitionsWork = 16 << 20
)

// ActionWitness returns the shortest concrete action in the intersection of
// the invariant and the Allow, minus the union of applicable Denies. An empty
// string with nil error proves emptiness. Ties use alphabet order.
func ActionWitness(invariant []string, allow Patterns, denies []Patterns) (string, error) {
	return shortestAction(invariant, allow, denies, actionAlphabet, maxStates)
}

func shortestAction(invariant []string, allow Patterns, denies []Patterns, alphabet string, limit int) (string, error) {
	if len(denies) > maxPositions {
		return "", ErrLimit
	}
	sets := append([]Patterns{{Globs: invariant}, allow}, denies...)
	m := machine{terminal: map[int]int{}, sets: sets}
	for i, set := range sets {
		if len(set.Globs) == 0 {
			return "", ErrPattern
		}
		for _, p := range set.Globs {
			if len(p) >= maxPositions-len(m.tape) {
				return "", ErrLimit
			}
			if !actionPattern(p) {
				return "", ErrPattern
			}
			m.add(strings.ToLower(p), i)
		}
	}
	return m.search(alphabet, limit)
}

func actionPattern(p string) bool {
	if p == "*" {
		return true
	}
	service, name, ok := strings.Cut(p, ":")
	if !ok || service == "" || name == "" {
		return false
	}
	for i := range len(p) {
		c := p[i]
		if i == len(service) || c == '?' || c == '*' || (i < len(service) && c == '-') ||
			(c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			continue
		}
		return false
	}
	return true
}

// Each offset is an NFA position: a literal or '?' advances, '*' loops
// and also has an epsilon edge to its successor. A NUL is terminal and
// carries its pattern-set index. The vector of live positions is the
// deterministic product state of all patterns.
type machine struct {
	tape     []byte
	start    []int
	terminal map[int]int
	sets     []Patterns
}

func (m *machine) add(p string, group int) {
	start := len(m.tape)
	for i := range len(p) {
		if i > 0 && p[i] == '*' && p[i-1] == '*' {
			continue
		}
		m.tape = append(m.tape, p[i])
	}
	m.terminal[len(m.tape)] = group
	m.tape = append(m.tape, 0)
	m.start = append(m.start, start)
	if m.tape[start] == '*' {
		m.start = append(m.start, start+1)
	}
}

func (m *machine) step(dst, live []int, c byte) []int {
	dst = dst[:0]
	last := -1
	for _, p := range live {
		switch m.tape[p] {
		case '*':
		case '?', c:
			p++
		default:
			continue
		}
		if p > last {
			dst = append(dst, p)
			last = p
		}
		if m.tape[p] == '*' && p+1 > last {
			dst = append(dst, p+1)
			last = p + 1
		}
	}
	return dst
}

func (m *machine) accepts(live []int, matched []bool) bool {
	clear(matched)
	for _, p := range live {
		if m.tape[p] == 0 {
			matched[m.terminal[p]] = true
		}
	}
	for i, hit := range matched {
		if (hit != m.sets[i].Except) != (i < 2) {
			return false
		}
	}
	return true
}

// Intersect with the language of concrete actions: a nonempty service,
// one colon, and a nonempty alphanumeric action. No wildcard is a witness.
func actionStep(state, c byte) (byte, bool) {
	switch c {
	case ':':
		return 2, state == 1
	case '-':
		return 1, state < 2
	default:
		if state < 2 {
			return 1, true
		}
		return 3, true
	}
}

type node struct {
	live           []int
	parent         int
	domain, letter byte
}

func word(nodes []node, index int) string {
	var result []byte
	for index > 0 {
		n := nodes[index]
		result = append(result, n.letter)
		index = n.parent
	}
	slices.Reverse(result)
	return string(result)
}

func stateKey(live []int, domain byte) string {
	b := make([]byte, 1, 1+2*len(live))
	b[0] = domain
	for _, p := range live {
		// Positions are in [0,maxPositions), well within uint16.
		b = binary.LittleEndian.AppendUint16(b, uint16(p)) //nolint:gosec // G115: bounded by maxPositions when building the tape.
	}
	return string(b)
}

func (m *machine) search(alphabet string, limit int) (string, error) {
	nodes := []node{{live: m.start}}
	seen := map[string]bool{stateKey(m.start, 0): true}
	matched := make([]bool, len(m.sets))
	var next []int
	work, stored := 0, len(m.start)
	for i := 0; i < len(nodes); i++ {
		n := nodes[i]
		if n.domain == 3 && m.accepts(n.live, matched) {
			return word(nodes, i), nil
		}
		for j := range len(alphabet) {
			c := alphabet[j]
			state, ok := actionStep(n.domain, c)
			if !ok {
				continue
			}
			work += len(n.live) + 1
			if work > maxTransitionsWork {
				return "", ErrLimit
			}
			next = m.step(next, n.live, c)
			// The invariant has positive polarity; a dead product state
			// can never become a violation.
			if len(next) == 0 {
				continue
			}
			key := stateKey(next, state)
			if seen[key] {
				continue
			}
			stored += len(next)
			if len(nodes) >= limit || stored > maxStoredPositions {
				return "", ErrLimit
			}
			seen[key] = true
			nodes = append(nodes, node{live: slices.Clone(next), parent: i, domain: state, letter: c})
		}
	}
	return "", nil
}
