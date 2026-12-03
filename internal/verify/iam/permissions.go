package iam

import (
	"strings"

	"github.com/amezianechayer/rempart/internal/plan"
)

// Permission describes a statement's Cartesian product of actions and resources.
type Permission struct{ Actions, Resources Patterns }

// Role restricts an escalation to a role. Empty fields denote unknown parts.
type Role struct{ ARN, Name, Path string }

const roleNameChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_+=,.@-"

// PermissionWitness finds the shortest action for which a single resource
// satisfies the Allow and every applicable Deny is false on the same pair.
func PermissionWitness(invariant []string, allow Permission, denies []Permission, role *Role) (string, error) {
	if len(denies) > maxPositions {
		return "", ErrLimit
	}
	as := []Patterns{{Globs: invariant}, allow.Actions}
	rs := []Patterns{{Globs: roleScopes(role)}, allow.Resources}
	for _, d := range denies {
		as = append(as, d.Actions)
		rs = append(rs, d.Resources)
	}
	a, err := actionMachine(as)
	if err != nil {
		return "", err
	}
	r := machine{terminal: map[int]int{}, sets: rs}
	for i, set := range rs {
		if len(set.Globs) == 0 {
			return "", ErrPattern
		}
		for _, p := range set.Globs {
			if len(p) >= maxPositions-len(r.tape) {
				return "", ErrLimit
			}
			if i > 0 {
				if !plan.ValidIAMResourcePattern(p) {
					return "", ErrPattern
				}
				p = resourceGlob(p)
			}
			r.add(p, i)
		}
	}
	b := &searchBudget{states: maxStates, positions: maxStoredPositions, work: maxTransitionsWork}
	cache := map[string]bool{}
	return a.search(actionAlphabet, actionStep, 3, b, func(action []bool) (bool, error) {
		if !action[0] || !action[1] {
			return false, nil
		}
		mask := make([]byte, len(action)-2)
		for i, yes := range action[2:] {
			if yes {
				mask[i] = 1
			}
		}
		key := string(mask)
		if yes, ok := cache[key]; ok {
			return yes, nil
		}
		w, err := r.search(roleNameChars+"/:!", resourceStep, 1, b, func(hit []bool) (bool, error) {
			if !hit[0] || !hit[1] {
				return false, nil
			}
			for i, denied := range hit[2:] {
				if denied && action[i+2] {
					return false, nil
				}
			}
			return true, nil
		})
		cache[key] = w != ""
		return w != "", err
	})
}

func resourceStep(_, _ byte) (byte, bool) { return 1, true }

// Only a trailing star of an ARN segment may expand beyond the colon.
// The resource-id component may itself contain colons.
func resourceGlob(p string) string {
	if p == "*" {
		return p
	}
	b := make([]byte, 0, len(p))
	for i := range len(p) {
		if p[i] == '*' && i > 0 && p[i-1] == '*' {
			continue
		}
		b = append(b, p[i])
	}
	segment := 0
	for i, c := range b {
		if c == ':' {
			segment++
			continue
		}
		if segment < 5 {
			switch c {
			case '?':
				b[i] = segmentAny
			case '*':
				if i+1 < len(b) && b[i+1] != ':' {
					b[i] = segmentStar
				}
			}
		}
	}
	return string(b)
}

func roleScopes(role *Role) []string {
	if role == nil {
		return []string{"*"}
	}
	if role.ARN != "" {
		return []string{role.ARN}
	}
	prefix := "arn:aws:iam::" + strings.Repeat(string(digitToken), 12) + ":role"
	name := role.Name
	if name == "" {
		name = string([]byte{nameToken, nameStar})
	}
	if role.Path != "" {
		return []string{prefix + role.Path + name}
	}
	// An unknown path can be the root or end in a slash before the name.
	return []string{prefix + "/" + name, prefix + "/" + string(pathStar) + "/" + name}
}
