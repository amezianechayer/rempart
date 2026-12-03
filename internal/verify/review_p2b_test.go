package verify

import (
	"regexp"
	"strings"
	"testing"

	"github.com/amezianechayer/rempart/internal/plan"
)

// TestIAMObligationHasNoPlanText (finding 7 of the review of P2b, T210): the
// IAM obligations hold the same closed vocabulary as the network ones, token
// by token, and only a<k> identifiers.
func TestIAMObligationHasNoPlanText(t *testing.T) {
	allowed := regexp.MustCompile(`^(set-option|:produce-models|:random-seed|set-logic|QF_BV|declare-const|Bool|assert|push|pop|check-sat|` +
		`and|or|not|=|=>|true|false|[0-9]+|a[0-9]+)$`)
	ident := regexp.MustCompile(`^a[0-9]+$`)
	checked := 0
	for _, name := range []string{"03", "04", "05", "13"} {
		prior, cand, err := plan.Transition(scenarioPlan(t, name))
		if err != nil {
			t.Fatal(err)
		}
		obs, _, err := Compile(scenarioInvariants(t, name), prior, cand)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range obs {
			text := string(o.Text)
			for _, d := range declRe.FindAllStringSubmatch(text, -1) {
				if !ident.MatchString(d[1]) {
					t.Errorf("%s: identifier %q outside a<k>", name, d[1])
				}
			}
			for _, tok := range strings.FieldsFunc(text, func(r rune) bool { return r == ' ' || r == '\n' || r == '(' || r == ')' }) {
				if !allowed.MatchString(tok) {
					t.Errorf("%s: token %q outside the vocabulary", name, tok)
				}
			}
			checked++
		}
	}
	if checked == 0 {
		t.Fatal("no obligation checked")
	}
}
