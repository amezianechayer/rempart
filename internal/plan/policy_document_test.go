package plan

import (
	"slices"
	"strings"
	"testing"
)

func TestPolicyDocumentStrict(t *testing.T) {
	const allow = `{"Sid":"untrusted","Effect":"Allow","Action":["s3:GetObject","iam:PassRole"],"Resource":"*","Principal":{"AWS":["123456789012"],"Service":"ec2.amazonaws.com"},"Condition":{"StringEquals":{"aws:PrincipalTag/team":["ops","dev"]}}}`
	const deny = `{"Effect":"Deny","NotAction":"s3:GetObject","NotResource":["arn:aws:s3:::example/*"],"NotPrincipal":"*"}`
	for _, document := range []string{
		`{"Statement":` + allow + `}`,
		`{"Version":"2012-10-17","Statement":[` + allow + `,` + deny + `]}`,
	} {
		p, err := ParsePolicyDocument(document)
		if err != nil || len(p.Statements) == 0 {
			t.Fatalf("read document: %v", err)
		}
		s := p.Statements[0]
		if s.Effect != "Allow" || !slices.Equal(s.Action, []string{"s3:GetObject", "iam:PassRole"}) ||
			!slices.Equal(s.Resource, []string{"*"}) || !slices.Equal(s.Principal["AWS"], []string{"123456789012"}) ||
			!slices.Equal(s.Principal["Service"], []string{"ec2.amazonaws.com"}) || len(s.Condition["StringEquals"]["aws:PrincipalTag/team"]) != 2 {
			t.Errorf("incorrect typed Allow: %+v", s)
		}
		if strings.Contains(document, deny) {
			if len(p.Statements) != 2 {
				t.Fatal("lost statement")
			}
			s = p.Statements[1]
			if s.Effect != "Deny" || !slices.Equal(s.NotAction, []string{"s3:GetObject"}) ||
				!slices.Equal(s.NotResource, []string{"arn:aws:s3:::example/*"}) || !slices.Equal(s.NotPrincipal["AWS"], []string{"*"}) || s.Action != nil {
				t.Errorf("incorrect typed Deny: %+v", s)
			}
		}
	}
	for name, input := range map[string]string{
		"missing": `{}`, "null": `{"Statement":null}`, "extra value": `{"Statement":[]}{}`,
		"document key": `{"statement":[]}`, "case alias": `{"Statement":[],"statement":[]}`,
		"escaped duplicate":  `{"Statement":[],"\u0053tatement":[]}`,
		"statement key":      strings.Replace(allow, "Effect", "effect", 1),
		"principal key":      strings.Replace(allow, "AWS", "aws", 1),
		"nested duplicate":   strings.Replace(allow, `"ops","dev"]`, `"ops"],"aws:PrincipalTag/team":"dev"`, 1),
		"mixed list":         strings.Replace(allow, `"iam:PassRole"`, "false", 1),
		"action conflict":    strings.Replace(allow, `"Action":`, `"NotAction":"*","Action":`, 1),
		"resource conflict":  strings.Replace(allow, `"Resource":`, `"NotResource":"*","Resource":`, 1),
		"principal conflict": strings.Replace(allow, `"Principal":`, `"NotPrincipal":"*","Principal":`, 1),
		"effect":             strings.Replace(allow, "Allow", "allow", 1),
		"condition shape":    strings.Replace(allow, `["ops","dev"]`, `{"value":"ops"}`, 1),
		"null value":         strings.Replace(allow, `"ec2.amazonaws.com"`, "null", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if strings.Contains(input, "untrusted") {
				input = `{"Statement":[` + deny + "," + input + "]}"
			}
			got, err := ParsePolicyDocument(input)
			if err == nil || len(got.Statements) != 0 || strings.Contains(err.Error(), "untrusted") {
				t.Fatalf("expected fixed error and no partial statements, got %v, %v", got, err)
			}
		})
	}
}
