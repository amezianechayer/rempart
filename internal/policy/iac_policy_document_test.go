package policy

import "testing"

func TestPolicyWildcardProjection(t *testing.T) {
	for _, c := range []struct {
		document         string
		action, resource bool
	}{
		{`{"Statement":{"Effect":"Allow","Action":"*:*","Resource":"bucket"}}`, true, false},
		{`{"Statement":{"Effect":"Deny","Action":"*","Resource":"*"}}`, false, false},
		{`{"Statement":{"Effect":"Allow","NotAction":"s3:read","NotResource":"bucket"}}`, true, true},
		{`{"Statement":{"Effect":"Allow","Action":["s3:GetObject",5],"Resource":"*"}}`, false, true},
		{`{"Statement":null}`, false, false},
		{`{"Statement":[null]}`, false, false},
		{`{"Statement":[{"Effect":"Allow","action":"s3:GetObject"}]}`, true, true},
		{`{"Statement":[],"Statement":[]}`, true, true},
	} {
		a, r := policyWildcards(c.document, true)
		if a != c.action || r != c.resource {
			t.Errorf("%s: got (%v, %v), want (%v, %v)", c.document, a, r, c.action, c.resource)
		}
	}
}
