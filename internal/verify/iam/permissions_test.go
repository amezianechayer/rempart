package iam

import (
	"errors"
	"strings"
	"testing"
)

func TestIAMResourceDifference(t *testing.T) {
	const prefix = "arn:aws:s3:::example/"
	all := Patterns{Globs: []string{"*"}}
	read := Patterns{Globs: []string{"s3:read"}}
	scope := func(ss ...string) Patterns { return Patterns{Globs: ss} }
	for _, tc := range []struct {
		name   string
		allow  Patterns
		denies []Permission
		want   string
	}{
		{"disjoint", scope(prefix + "x"), []Permission{{read, scope(prefix + "y")}}, "s3:read"},
		{"deny covers allow", scope(prefix + "a*"), []Permission{{all, scope(prefix + "*")}}, ""},
		{"exclude resource", scope(prefix + "x"), []Permission{{read, Patterns{Globs: []string{prefix + "x"}, Except: true}}}, "s3:read"},
		{"deny union covers allow", scope(prefix+"x", prefix+"y"), []Permission{{read, scope(prefix + "x")}, {read, scope(prefix + "y")}}, ""},
		{"allow complement", Patterns{Globs: []string{prefix + "x"}, Except: true}, []Permission{{read, Patterns{Globs: []string{prefix + "x"}, Except: true}}}, ""},
		{"case sensitive", scope(prefix + "X"), []Permission{{read, scope(prefix + "x")}}, "s3:read"},
		{"same pair", scope(prefix+"x", prefix+"y"), []Permission{{read, scope(prefix + "x")}, {Patterns{Globs: []string{"s3:write"}}, scope(prefix + "y")}}, "s3:read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := PermissionWitness(read.Globs, Permission{read, tc.allow}, tc.denies, nil)
			if err != nil || got != tc.want {
				t.Fatalf("witness %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestIAMEscalationRoleScope(t *testing.T) {
	const prefix = "arn:aws:iam::"
	action := Patterns{Globs: []string{"iam:PassRole"}}
	role := Role{Name: "app", Path: "/prod/"}
	for _, tc := range []struct {
		pattern string
		role    Role
		want    bool
	}{
		{prefix + "123456789012:role/prod/app", role, true},
		{prefix + "123:role/prod/app", role, false},
		{prefix + "123456789012:role/dev/app", role, false},
		{prefix + "123456789012:role/prod/APP", role, false},
		{prefix + "123456789012:role/prod/x/app", Role{Name: "app"}, true},
		{prefix + "123456789012:role/pineapp", Role{Name: "app"}, false},
		{prefix + "123456789012:role/app", Role{Name: "app"}, true},
		{prefix + "123456789012:role/app", Role{ARN: prefix + "222222222222:role/app"}, false},
	} {
		got, err := PermissionWitness(action.Globs, Permission{action, Patterns{Globs: []string{tc.pattern}}}, nil, &tc.role)
		if err != nil || (got != "") != tc.want {
			t.Errorf("%+v on %s: %q, %v", tc.role, tc.pattern, got, err)
		}
	}
	huge := Patterns{Globs: []string{strings.Repeat("x", maxPositions+1)}}
	if w, err := PermissionWitness(action.Globs, Permission{action, huge}, nil, nil); w != "" || !errors.Is(err, ErrLimit) {
		t.Errorf("overlarge permission: %q, %v", w, err)
	}
}
