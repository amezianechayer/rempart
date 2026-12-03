package validate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	loopsdomain "github.com/amezianechayer/rempart/internal/loops/domain"
)

// Mode is the form of the tree the gate and the chain judge (ADR 0014 D6):
// a Rempart bundle (manifest required) or an internal module.
type Mode string

// The two forms of M3; third-party IaC belongs to the import (M6).
const (
	ModeBundle Mode = "bundle"
	ModeModule Mode = "module"
)

// ManifestName is the manifest of a bundle, at its top (D5): the SHA-256 of
// every other file.
const ManifestName = "rempart-bundle.json"

// Codes of the static gate (D7); every finding of the gate is critical.
const (
	CodeForbiddenException = "FORBIDDEN_EXCEPTION"
	CodeStaticFile         = "STATIC_FILE"
	CodeStaticParse        = "STATIC_PARSE"
	CodeStaticBlock        = "STATIC_BLOCK"
	CodeStaticAttribute    = "STATIC_ATTRIBUTE"
	CodeStaticDataSource   = "STATIC_DATA_SOURCE"
	CodeStaticResource     = "STATIC_RESOURCE"
	CodeStaticFunction     = "STATIC_FUNCTION"
	CodeStaticModuleSource = "STATIC_MODULE_SOURCE"
	CodeModuleTampered     = "MODULE_TAMPERED"
)

const (
	maxFileBytes = 1 << 20
	maxFiles     = 4096
	maxTreeBytes = 64 << 20 // obligation (iz): a total budget for the tree
)

// The closed lists of D7: literals of this package, under CODEOWNERS; any
// addition goes through review.
var (
	// bundleRoots are the roots of a bundle, in their order of apply (D5).
	bundleRoots = []string{"infra", "cluster"}

	// scannerConfigs are the configuration files of the scanners: each is an
	// exception mechanism.
	scannerConfigs = []string{".tflint.hcl", ".checkov.yaml", ".checkov.yml", ".trivyignore", ".trivyignore.yaml", "trivy.yaml", "trivy.yml"}

	// annotations are the exception annotations of the scanners, searched in
	// the whole text of each HCL file whatever the case: Checkov reads its
	// annotations on raw lines, strings included.
	annotations = []string{"checkov:skip", "bridgecrew:skip", "trivy:ignore", "tflint-ignore", "tfsec:ignore", "#nosec"}

	// topBlocks are the blocks admitted at the top of a file.
	topBlocks = []string{"terraform", "provider", "variable", "locals", "output", "module", "resource", "data"}

	// providerSources are the providers of the lock (scripts/iac-tools.lock.json).
	providerSources = []string{"hashicorp/aws", "hashicorp/azurerm", "hashicorp/helm"}

	// providerBodies are the attributes and nested blocks admitted in each
	// provider block; credentials, endpoints and roles never are.
	providerBodies = map[string]struct{ attrs, blocks []string }{
		"aws": {
			attrs:  []string{"alias", "region", "skip_credentials_validation", "skip_requesting_account_id", "skip_metadata_api_check", "skip_region_validation", "allowed_account_ids"},
			blocks: []string{"default_tags"},
		},
		"azurerm": {
			attrs:  []string{"alias", "subscription_id", "tenant_id", "resource_provider_registrations", "storage_use_azuread", "use_cli", "use_msi"},
			blocks: []string{"features"},
		},
		// helm 3.x: kubernetes is an attribute holding an object (obligation
		// (jj)), its keys in providerObjects.
		"helm": {attrs: []string{"alias", "kubernetes"}},
	}

	// providerNested are the attributes admitted in a nested block of a
	// provider; a nil list admits the whole body (azurerm features).
	providerNested = map[string][]string{
		"default_tags": {"tags"},
		"features":     nil,
	}

	// providerObjects are the provider attributes that hold an object, with
	// the closed list of its keys: no kubeconfig of the host, no token, no
	// exec (obligation (jj)).
	providerObjects = map[string][]string{"kubernetes": {"host", "cluster_ca_certificate"}}

	// providerForcedFalse are the attributes a provider block must set to the
	// literal false (obligation (it), T177): azurerm never authenticates
	// through the CLI of the host nor through a managed identity.
	providerForcedFalse = map[string][]string{"azurerm": {"use_cli", "use_msi"}}

	// helmReleaseAttrs are the attributes of a helm_release (obligation
	// (it), T177): no postrender, no repository, no file of the host; the
	// chart is an archive of ./charts of the root (helmChartRe).
	helmReleaseAttrs = []string{
		"name", "namespace", "chart", "version", "values", "set", "set_list", "set_sensitive",
		"create_namespace", "atomic", "wait", "wait_for_jobs", "timeout", "max_history", "cleanup_on_fail",
		"description", "force_update", "recreate_pods", "reset_values", "reuse_values", "skip_crds",
		"disable_webhooks", "disable_openapi_validation", "replace", "lint",
		"count", "for_each", "depends_on", "provider", "lifecycle",
	}
	helmChartRe = regexp.MustCompile(`^"(\./|\$\{path\.module\}/)charts/[a-z0-9][a-z0-9_.-]*\.tgz"$`)

	// dataSources are the data sources computed locally, without any API call.
	dataSources = []string{"aws_iam_policy_document"}

	// refusedResources write to the host that runs the plan.
	refusedResources = []string{"local_file", "local_sensitive_file"}

	// functions are the pure and deterministic functions admitted.
	functions = []string{
		"abs", "ceil", "floor", "log", "max", "min", "parseint", "pow", "signum",
		"chomp", "endswith", "format", "formatlist", "indent", "join", "lower", "regex", "regexall", "replace",
		"split", "startswith", "strcontains", "strrev", "substr", "title", "trim", "trimprefix", "trimsuffix", "trimspace", "upper",
		"alltrue", "anytrue", "chunklist", "coalesce", "coalescelist", "compact", "concat", "contains", "distinct",
		"element", "flatten", "index", "keys", "length", "lookup", "matchkeys", "merge", "one", "range", "reverse",
		"setintersection", "setproduct", "setsubtract", "setunion", "slice", "sort", "sum", "transpose", "values", "zipmap",
		"base64decode", "base64encode", "csvdecode", "jsondecode", "jsonencode", "textdecodebase64", "textencodebase64",
		"urlencode", "yamldecode", "yamlencode",
		"cidrhost", "cidrnetmask", "cidrsubnet", "cidrsubnets",
		"base64sha256", "base64sha512", "md5", "sha1", "sha256", "sha512",
		"can", "try", "sensitive", "nonsensitive", "issensitive", "tobool", "tolist", "tomap", "tonumber", "toset", "tostring",
	}

	tfName        = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*\.tf$`)
	testName      = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*\.tftest\.hcl$`)
	chartName     = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]*\.tgz$`)
	moduleName    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
	moduleSource  = regexp.MustCompile(`^\./modules/([a-z0-9][a-z0-9_-]*)$`)
	exactVersion  = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// kind is the role of an admitted file.
type kind int

const (
	kindRefused kind = iota
	kindManifest
	kindDoc
	kindLock
	kindChart
	kindRootTF    // a root of a bundle, or the example of a module
	kindModuleTF  // the code of a module, vendored or judged
	kindModuleTst // the tests of a module
)

// entry is one file of the tree.
type entry struct {
	path string
	data []byte
	kind kind
}

// gate accumulates the findings of one run of the gate.
type gate struct {
	mode     Mode
	findings []loopsdomain.Finding
	modules  map[string]bool // root/modules/name present in the bundle
}

func (g *gate) add(code, file string, line int, resource, message string) {
	g.findings = append(g.findings, finding(code, "rempart", loopsdomain.SeverityCritical, resource, file, line, message))
}

// Snapshot is the tree as the gate read it, each admitted file read once: the
// chain copies these bytes, never the tree again (review of M3-T03a, T172).
type Snapshot struct {
	entries []entry
}

// Digest is the digest of D5: the SHA-256 of the netstrings (path, content)
// of every file read, sorted by path.
func (s Snapshot) Digest() string {
	var buf []byte
	for _, e := range s.entries {
		buf = appendNetstring(appendNetstring(buf, e.path), string(e.data))
	}
	sum := sha256.Sum256(buf)
	return hex.EncodeToString(sum[:])
}

func appendNetstring(buf []byte, s string) []byte {
	buf = strconv.AppendInt(buf, int64(len(s)), 10)
	buf = append(buf, ':')
	buf = append(buf, s...)
	return append(buf, ',')
}

// Static is the static gate of D7 on the tree fsys in mode m (see Judge).
func Static(fsys fs.FS, m Mode) []loopsdomain.Finding {
	_, f := Judge(fsys, m)
	return f
}

// Judge is the static gate of D7 on the tree fsys in mode m: files, blocks,
// provider attributes, data sources and functions in closed lists, the test
// files of a module in a closed list of their own, exception annotations and
// scanner configuration files refused, the manifest of a bundle checked. It
// returns the snapshot of the files it read and every violation, sorted, all
// critical; nil when the tree is admitted. No tool may run on a tree it
// refuses, nor on other bytes than the snapshot.
func Judge(fsys fs.FS, m Mode) (Snapshot, []loopsdomain.Finding) {
	g := &gate{mode: m, modules: map[string]bool{}}
	if m != ModeBundle && m != ModeModule {
		g.add(CodeStaticFile, ".", 0, "", "unknown mode of the tree")
		return Snapshot{}, g.findings
	}
	entries := g.walk(fsys)
	// Obligation (ja), T179: a tree without any IaC is refused, never judged
	// by tools that would find nothing in it.
	code := kindRootTF
	if m == ModeModule {
		code = kindModuleTF
	}
	if !slices.ContainsFunc(entries, func(e entry) bool { return e.kind == code }) {
		g.add(CodeStaticFile, ".", 0, "", "tree without any IaC file")
	}
	if m == ModeBundle {
		g.checkManifest(entries)
	}
	for _, e := range entries {
		switch e.kind {
		case kindRootTF, kindModuleTF, kindModuleTst:
			g.checkHCL(e)
		case kindChart:
			g.checkChart(e)
		}
	}
	slices.SortFunc(entries, func(a, b entry) int { return strings.Compare(a.path, b.path) })
	snap := Snapshot{entries: entries}
	if len(g.findings) == 0 {
		return snap, nil
	}
	return snap, loopsdomain.Sort(g.findings)
}

// walk lists the tree, refuses what is not an admitted regular file and reads
// the rest.
func (g *gate) walk(fsys fs.FS) []entry {
	var out []entry
	files := 0
	var total int64
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			g.add(CodeStaticFile, p, 0, "", "unreadable entry")
			return nil //nolint:nilerr // the error is a finding of the gate, which returns every violation
		case p == ".":
			return nil
		case d.Type()&fs.ModeSymlink != 0:
			g.add(CodeStaticFile, p, 0, "", "symbolic link")
			return nil
		case d.IsDir():
			if d.Name() == ".terraform" {
				g.add(CodeStaticFile, p, 0, "", "directory .terraform")
				return fs.SkipDir
			}
			return nil
		case !d.Type().IsRegular():
			g.add(CodeStaticFile, p, 0, "", "not a regular file")
			return nil
		}
		if files++; files > maxFiles {
			g.add(CodeStaticFile, p, 0, "", "too many files")
			return fs.SkipAll
		}
		if slices.Contains(scannerConfigs, d.Name()) {
			g.add(CodeForbiddenException, p, 0, "", "scanner configuration file")
			return nil
		}
		k := g.classify(p)
		if k == kindRefused {
			g.add(CodeStaticFile, p, 0, "", "file outside the closed list")
			return nil
		}
		data, err := readBounded(fsys, p)
		switch {
		case errors.Is(err, errOverBound):
			g.add(CodeStaticFile, p, 0, "", "file over its bound")
			return nil
		case err != nil:
			g.add(CodeStaticFile, p, 0, "", "unreadable file, or not a regular file")
			return nil //nolint:nilerr // the error is a finding of the gate, which returns every violation
		}
		if total += int64(len(data)); total > maxTreeBytes {
			g.add(CodeStaticFile, ".", 0, "", "tree over its bound")
			return fs.SkipAll
		}
		switch {
		case k != kindChart && !utf8.Valid(data):
			g.add(CodeStaticFile, p, 0, "", "file not in UTF-8")
			return nil
		}
		out = append(out, entry{path: p, data: data, kind: k})
		return nil
	})
	if err != nil {
		g.add(CodeStaticFile, ".", 0, "", "unreadable tree")
	}
	return out
}

// errOverBound marks a file over maxFileBytes.
var errOverBound = errors.New("file over its bound")

// readBounded opens p, checks on the opened file that it is a regular file
// (a file swapped for a pipe after the listing is refused) and reads at most
// maxFileBytes of it (obligation (iz)).
func readBounded(fsys fs.FS, p string) ([]byte, error) {
	f, err := fsys.Open(p)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if info.Size() > maxFileBytes {
		return nil, errOverBound
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileBytes {
		return nil, errOverBound
	}
	return data, nil
}

// classify returns the role of the file at p, kindRefused outside the closed
// list of the mode.
func (g *gate) classify(p string) kind {
	parts := strings.Split(p, "/")
	base := parts[len(parts)-1]
	if base == "override.tf" || strings.HasSuffix(base, "_override.tf") {
		return kindRefused // an override file silently replaces the blocks of the root
	}
	doc := base == "README.md" || base == "SECURITY.md"
	if g.mode == ModeModule {
		switch {
		case len(parts) == 1 && tfName.MatchString(base):
			return kindModuleTF
		case len(parts) == 1 && (doc || base == ".terraform.lock.hcl"):
			return map[bool]kind{true: kindDoc, false: kindLock}[doc]
		case len(parts) == 2 && parts[0] == "tests" && testName.MatchString(base):
			return kindModuleTst
		case len(parts) == 3 && parts[0] == "examples" && parts[1] == "basic" && tfName.MatchString(base):
			return kindRootTF
		case len(parts) == 3 && parts[0] == "examples" && parts[1] == "basic" && base == ".terraform.lock.hcl":
			return kindLock
		}
		return kindRefused
	}
	switch {
	case p == ManifestName:
		return kindManifest
	case len(parts) == 1 && base == "README.md":
		return kindDoc
	case !slices.Contains(bundleRoots, parts[0]):
		return kindRefused
	case len(parts) == 2 && tfName.MatchString(base):
		return kindRootTF
	case len(parts) == 2 && base == ".terraform.lock.hcl":
		return kindLock
	case len(parts) == 2 && doc:
		return kindDoc
	case len(parts) == 3 && parts[1] == "charts" && chartName.MatchString(base):
		return kindChart
	case len(parts) == 4 && parts[1] == "modules" && moduleName.MatchString(parts[2]) && (tfName.MatchString(base) || doc):
		g.modules[parts[0]+"/modules/"+parts[2]] = true
		if doc {
			return kindDoc
		}
		return kindModuleTF
	}
	return kindRefused
}

// bundleManifest is the manifest of D5.
type bundleManifest struct {
	SchemaVersion string            `json:"schema_version"`
	Files         map[string]string `json:"files"`
}

// checkManifest refuses a bundle without a valid manifest, every file it does
// not list and every listed file absent or different; a vendored module that
// differs is MODULE_TAMPERED.
func (g *gate) checkManifest(entries []entry) {
	var raw []byte
	for _, e := range entries {
		if e.kind == kindManifest {
			raw = e.data
		}
	}
	var m bundleManifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if raw == nil || dec.Decode(&m) != nil || dec.More() || m.SchemaVersion != "1" || m.Files == nil {
		g.add(CodeStaticFile, ManifestName, 0, "", "manifest absent or invalid")
		return
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if e.kind == kindManifest {
			continue
		}
		seen[e.path] = true
		want, listed := m.Files[e.path]
		sum := sha256.Sum256(e.data)
		switch {
		case !listed:
			g.add(CodeStaticFile, e.path, 0, "", "file not in the manifest")
		case want != hex.EncodeToString(sum[:]):
			if strings.Contains(e.path, "/modules/") {
				g.add(CodeModuleTampered, e.path, 0, "", "vendored module differs from the manifest")
			} else {
				g.add(CodeStaticFile, e.path, 0, "", "file differs from the manifest")
			}
		}
	}
	for _, p := range slices.Sorted(func(yield func(string) bool) {
		for k := range m.Files {
			if !yield(k) {
				return
			}
		}
	}) {
		if !sha256Pattern.MatchString(m.Files[p]) || path.Clean(p) != p || path.IsAbs(p) || p == ManifestName {
			g.add(CodeStaticFile, ManifestName, 0, "", "invalid entry of the manifest")
			continue
		}
		if !seen[p] {
			g.add(CodeStaticFile, p, 0, "", "file of the manifest absent")
		}
	}
}

// checkHCL scans the annotations of e, parses it and judges its blocks and
// functions.
func (g *gate) checkHCL(e entry) {
	for i, line := range strings.Split(string(e.data), "\n") {
		lower := strings.ToLower(line)
		for _, a := range annotations {
			for range strings.Count(lower, a) {
				g.add(CodeForbiddenException, e.path, i+1, "", "exception annotation of a scanner")
			}
		}
	}
	f, diags := hclsyntax.ParseConfig(e.data, e.path, hcl.InitialPos)
	if diags.HasErrors() {
		line := 0
		if d := diags[0]; d.Subject != nil {
			line = d.Subject.Start.Line
		}
		g.add(CodeStaticParse, e.path, line, "", "HCL that does not parse")
		return
	}
	body, ok := f.Body.(*hclsyntax.Body)
	if !ok {
		g.add(CodeStaticParse, e.path, 0, "", "HCL that does not parse")
		return
	}
	g.checkFunctions(e.path, body)
	g.checkOfflineSwitch(e, body)
	if e.kind == kindModuleTst {
		g.checkTestFile(e.path, body)
		return
	}
	for _, a := range sortedAttributes(body) {
		g.add(CodeStaticAttribute, e.path, a.SrcRange.Start.Line, "", "attribute at the top of a file")
	}
	for _, b := range body.Blocks {
		g.checkTopBlock(e, b)
	}
}

func sortedAttributes(b *hclsyntax.Body) []*hclsyntax.Attribute {
	out := make([]*hclsyntax.Attribute, 0, len(b.Attributes))
	for _, a := range b.Attributes {
		out = append(out, a)
	}
	slices.SortFunc(out, func(a, b *hclsyntax.Attribute) int { return a.SrcRange.Start.Line - b.SrcRange.Start.Line })
	return out
}

// offlineSwitch is the variable of the offline plan (ADR 0014 D8).
const offlineSwitch = "rempart_offline_plan"

// offlineSkips are the attributes of a provider "aws" of a root the offline
// switch may be written into, as their whole expression.
var offlineSkips = []string{"skip_credentials_validation", "skip_requesting_account_id", "skip_metadata_api_check", "skip_region_validation"}

// checkOfflineSwitch applies the fix of the first high finding of the review
// of M3-T03b: the plan stage sets the switch to true, so a configuration that
// reads it elsewhere would be planned in a form other than the one applied.
// The switch is admitted only as the whole expression of a skip_* attribute
// of a provider "aws" of a root, declared there exactly as a bool defaulting
// to false.
func (g *gate) checkOfflineSwitch(e entry, body *hclsyntax.Body) {
	allowed := map[hclsyntax.Expression]bool{}
	for _, b := range body.Blocks {
		switch {
		case b.Type == "provider" && e.kind == kindRootTF && len(b.Labels) == 1 && b.Labels[0] == "aws":
			for _, name := range offlineSkips {
				if a, ok := b.Body.Attributes[name]; ok {
					allowed[a.Expr] = true
				}
			}
		case b.Type == "variable" && len(b.Labels) == 1 && b.Labels[0] == offlineSwitch:
			if e.kind != kindRootTF || !offlineVariable(b) {
				g.add(CodeStaticAttribute, e.path, b.TypeRange.Start.Line, "variable."+offlineSwitch, "offline switch declared otherwise than a bool defaulting to false in a root")
			}
		}
	}
	_ = hclsyntax.VisitAll(body, func(n hclsyntax.Node) hcl.Diagnostics {
		t, ok := n.(*hclsyntax.ScopeTraversalExpr)
		if !ok || t.Traversal.RootName() != "var" || len(t.Traversal) < 2 {
			return nil
		}
		if step, ok := t.Traversal[1].(hcl.TraverseAttr); !ok || step.Name != offlineSwitch {
			return nil
		}
		if len(t.Traversal) != 2 || !allowed[t] {
			g.add(CodeStaticAttribute, e.path, t.SrcRange.Start.Line, "", "offline switch read outside a skip_* attribute of the aws provider")
		}
		return nil
	})
}

// offlineVariable reports whether b is exactly
// variable "rempart_offline_plan" { type = bool, default = false }.
func offlineVariable(b *hclsyntax.Block) bool {
	if len(b.Body.Blocks) != 0 || len(b.Body.Attributes) != 2 {
		return false
	}
	typ, okT := b.Body.Attributes["type"]
	def, okD := b.Body.Attributes["default"]
	if !okT || !okD {
		return false
	}
	t, ok := typ.Expr.(*hclsyntax.ScopeTraversalExpr)
	if !ok || len(t.Traversal) != 1 || t.Traversal.RootName() != "bool" {
		return false
	}
	lit, ok := def.Expr.(*hclsyntax.LiteralValueExpr)
	return ok && lit.Val.Type() == cty.Bool && lit.Val.IsKnown() && lit.Val.False()
}

// ruleGroups names, per firewall rule type, the attribute that attaches the
// rule to its group, and the type and attribute of the group it reads.
var ruleGroups = map[string]struct{ attr, groupType, groupAttr string }{
	"aws_security_group_rule":             {"security_group_id", "aws_security_group", "id"},
	"aws_vpc_security_group_ingress_rule": {"security_group_id", "aws_security_group", "id"},
	"azurerm_network_security_rule":       {"network_security_group_name", "azurerm_network_security_group", "name"},
}

// checkRuleGroup applies the fix of the high finding of the third pass of
// the review of M3-T03b: the attachment of a rule is a bare reference to a
// group of the right type, a variable or a literal, so that the group the
// pack reads in the plan is the group the rule is applied to.
func (g *gate) checkRuleGroup(e entry, b *hclsyntax.Block, address string) {
	rg, ok := ruleGroups[b.Labels[0]]
	if !ok {
		return
	}
	a, ok := b.Body.Attributes[rg.attr]
	if !ok {
		return
	}
	if t, ok := a.Expr.(*hclsyntax.ScopeTraversalExpr); ok {
		tr := t.Traversal
		switch {
		case len(tr) == 2 && tr.RootName() == "var":
			if _, ok := tr[1].(hcl.TraverseAttr); ok {
				return
			}
		case len(tr) == 3 && tr.RootName() == rg.groupType:
			_, okName := tr[1].(hcl.TraverseAttr)
			if last, ok := tr[2].(hcl.TraverseAttr); okName && ok && last.Name == rg.groupAttr {
				return
			}
		}
	}
	if _, err := literalString(a); err == nil {
		return
	}
	g.add(CodeStaticAttribute, e.path, a.SrcRange.Start.Line, address, "attachment of a rule to its group outside a bare reference, a variable or a literal")
}

// objectKeysIn reports whether expr is an object constructor whose keys are
// bare names in keys.
func objectKeysIn(expr hclsyntax.Expression, keys []string) bool {
	obj, ok := expr.(*hclsyntax.ObjectConsExpr)
	if !ok {
		return false
	}
	for _, item := range obj.Items {
		k, ok := item.KeyExpr.(*hclsyntax.ObjectConsKeyExpr)
		if !ok || k.ForceNonLiteral {
			return false
		}
		name := hcl.ExprAsKeyword(k.Wrapped)
		if name == "" || !slices.Contains(keys, name) {
			return false
		}
	}
	return true
}

// dynamicRuleLists are the rule lists the iac pack reads, per resource type:
// a dynamic block is never in the configuration of the plan, it would read
// as a list the provider computes (obligation (jd)).
var dynamicRuleLists = map[string][]string{
	"aws_iam_role":                   {"inline_policy"},
	"aws_eks_node_group":             {"launch_template"},
	"aws_security_group":             {"ingress", "egress"},
	"azurerm_network_security_group": {"security_rule"},
}

// checkNodeGroupTemplate fixes the form of the launch_template block of a
// node group (review of (jd) (jf) (jj), T193 and T194): exactly
// id = aws_launch_template.<n>.id and version =
// aws_launch_template.<n>.latest_version, the same <n>, so the template the
// iac pack reads is the template the nodes run.
func (g *gate) checkNodeGroupTemplate(e entry, b *hclsyntax.Block, address string) {
	for _, nb := range b.Body.Blocks {
		if nb.Type != "launch_template" {
			continue
		}
		bad := func(line int) {
			g.add(CodeStaticAttribute, e.path, line, address, "launch_template outside id and latest_version of one launch template")
		}
		attrs := nb.Body.Attributes
		id, okID := attrs["id"]
		ver, okVer := attrs["version"]
		if len(attrs) != 2 || !okID || !okVer || len(nb.Body.Blocks) != 0 {
			bad(nb.TypeRange.Start.Line)
			continue
		}
		nameID, okI := templateTraversal(id.Expr, "id")
		nameVer, okV := templateTraversal(ver.Expr, "latest_version")
		if !okI || !okV || nameID != nameVer {
			bad(nb.TypeRange.Start.Line)
		}
	}
}

// configuredAttributes are the attributes the formal model may read from
// the configuration when their value is unknown at plan time
// (internal/plan, configured): network references and IAM bindings.
var configuredAttributes = []string{
	"db_subnet_group_name", "default_route_table_id", "gateway_id", "instance", "main_route_table_id",
	"managed_policy_arns", "policy_arn", "referenced_security_group_id", "role", "route_table_id",
	"security_group_id", "security_groups", "source_security_group_id", "subnet_id", "subnet_ids",
	"user", "vpc_id", "vpc_security_group_ids",
}

// checkConfiguredReferences is the change of approach of the second pass of
// the review of M3P P2b (T230, T234, T235): an attribute the formal model
// may read from the configuration holds a literal, a bare reference (also
// wrapped in "${...}"), or a list of these; never an expression
// that transforms the reference (function, interpolation with other text,
// conditional, for), so a value read from the configuration is the value of
// the resource named.
func (g *gate) checkConfiguredReferences(e entry, b *hclsyntax.Block, address string) {
	for _, a := range sortedAttributes(b.Body) {
		if !slices.Contains(configuredAttributes, a.Name) {
			continue
		}
		ok := bareReference(a.Expr)
		if t, isTuple := a.Expr.(*hclsyntax.TupleConsExpr); isTuple {
			// Every element bare, and either all literals or all references:
			// a literal beside a reference leaves no trace in the references
			// of the plan (fourth pass of the review of P2b, T240).
			literal := func(x hclsyntax.Expression) bool { return len(x.Variables()) == 0 }
			ok = !slices.ContainsFunc(t.Exprs, func(x hclsyntax.Expression) bool { return !bareReference(x) }) &&
				(!slices.ContainsFunc(t.Exprs, literal) || !slices.ContainsFunc(t.Exprs, func(x hclsyntax.Expression) bool { return !literal(x) }))
		}
		if !ok {
			g.add(CodeStaticAttribute, e.path, a.NameRange.Start.Line, address, "reference read by the formal model outside a literal or a bare reference")
		}
	}
}

// bareReference reports whether expr is a literal or a reference written
// bare: a traversal, or the same wrapped in "${...}".
func bareReference(expr hclsyntax.Expression) bool {
	if len(expr.Variables()) == 0 {
		return true
	}
	switch x := expr.(type) {
	case *hclsyntax.ScopeTraversalExpr:
		return true
	case *hclsyntax.TemplateWrapExpr:
		_, ok := x.Wrapped.(*hclsyntax.ScopeTraversalExpr)
		return ok
	}
	// A splat is refused whatever follows it: OpenTofu lists only its source
	// in the references of the plan (third pass of the review of P2b, T238).
	return false
}

// templateTraversal reads aws_launch_template.<n>.<attr> written bare and
// returns <n>.
func templateTraversal(expr hclsyntax.Expression, attr string) (string, bool) {
	t, ok := expr.(*hclsyntax.ScopeTraversalExpr)
	if !ok || len(t.Traversal) != 3 || t.Traversal.RootName() != "aws_launch_template" {
		return "", false
	}
	name, okName := t.Traversal[1].(hcl.TraverseAttr)
	last, okLast := t.Traversal[2].(hcl.TraverseAttr)
	if !okName || !okLast || last.Name != attr {
		return "", false
	}
	return name.Name, true
}

// checkFunctions refuses every call of a function outside the closed list,
// provider functions included.
func (g *gate) checkFunctions(file string, body *hclsyntax.Body) {
	_ = hclsyntax.VisitAll(body, func(n hclsyntax.Node) hcl.Diagnostics {
		if fc, ok := n.(*hclsyntax.FunctionCallExpr); ok && !slices.Contains(functions, fc.Name) {
			g.add(CodeStaticFunction, file, fc.NameRange.Start.Line, "", "function outside the closed list")
		}
		return nil
	})
}

func (g *gate) checkTopBlock(e entry, b *hclsyntax.Block) {
	line := b.TypeRange.Start.Line
	address := strings.Join(append([]string{b.Type}, b.Labels...), ".")
	if !slices.Contains(topBlocks, b.Type) {
		g.add(CodeStaticBlock, e.path, line, address, "block outside the closed list")
		return
	}
	switch b.Type {
	case "terraform":
		g.checkTerraform(e.path, b)
	case "provider":
		g.checkProvider(e, b, address)
	case "module":
		g.checkModule(e, b, address)
	case "resource":
		if len(b.Labels) > 0 && slices.Contains(refusedResources, b.Labels[0]) {
			g.add(CodeStaticResource, e.path, line, address, "resource that writes to the host")
		}
		if len(b.Labels) > 0 && b.Labels[0] == "helm_release" {
			g.checkHelmRelease(e, b, address)
		}
		if len(b.Labels) > 0 {
			g.checkRuleGroup(e, b, address)
			if b.Labels[0] == "aws_eks_node_group" {
				g.checkNodeGroupTemplate(e, b, address)
			}
			if strings.HasPrefix(b.Labels[0], "aws_") {
				g.checkConfiguredReferences(e, b, address)
			}
		}
		for _, nb := range b.Body.Blocks {
			name := nb.Type
			if name == "dynamic" && len(nb.Labels) > 0 {
				name = nb.Labels[0]
			}
			if name == "provisioner" || name == "connection" {
				g.add(CodeStaticBlock, e.path, nb.TypeRange.Start.Line, address, "provisioner or connection")
			}
			if nb.Type == "dynamic" && len(b.Labels) > 0 && slices.Contains(dynamicRuleLists[b.Labels[0]], name) {
				g.add(CodeStaticBlock, e.path, nb.TypeRange.Start.Line, address, "dynamic block of a rule list the iac pack reads")
			}
		}
	case "data":
		if len(b.Labels) == 0 || !slices.Contains(dataSources, b.Labels[0]) {
			g.add(CodeStaticDataSource, e.path, line, address, "data source outside the closed list")
		}
	}
}

// checkHelmRelease applies obligation (it) to a helm_release: attributes in
// a closed list, no nested block but lifecycle, a chart of ./charts.
func (g *gate) checkHelmRelease(e entry, b *hclsyntax.Block, address string) {
	for _, a := range sortedAttributes(b.Body) {
		if !slices.Contains(helmReleaseAttrs, a.Name) {
			g.add(CodeStaticAttribute, e.path, a.SrcRange.Start.Line, address, "helm_release attribute outside the closed list")
		}
	}
	for _, nb := range b.Body.Blocks {
		if nb.Type != "lifecycle" && nb.Type != "set" && nb.Type != "set_sensitive" && nb.Type != "set_list" {
			g.add(CodeStaticBlock, e.path, nb.TypeRange.Start.Line, address, "helm_release block outside the closed list")
		}
	}
	chart, ok := b.Body.Attributes["chart"]
	if !ok || !helmChartRe.Match(chart.Expr.Range().SliceBytes(e.data)) {
		g.add(CodeStaticAttribute, e.path, b.TypeRange.Start.Line, address, "helm_release chart not an archive of ./charts")
	}
}

// checkTerraform admits required_version and required_providers only, each
// provider with its source in the list and an exact version.
func (g *gate) checkTerraform(file string, b *hclsyntax.Block) {
	for _, a := range sortedAttributes(b.Body) {
		if a.Name != "required_version" {
			g.add(CodeStaticAttribute, file, a.SrcRange.Start.Line, "terraform", "attribute of terraform outside the closed list")
		}
	}
	for _, nb := range b.Body.Blocks {
		if nb.Type != "required_providers" {
			g.add(CodeStaticBlock, file, nb.TypeRange.Start.Line, "terraform."+nb.Type, "block of terraform outside the closed list")
			continue
		}
		for _, inner := range nb.Body.Blocks {
			g.add(CodeStaticBlock, file, inner.TypeRange.Start.Line, "terraform.required_providers", "block in required_providers")
		}
		for _, a := range sortedAttributes(nb.Body) {
			if !requiredProvider(a.Expr) {
				g.add(CodeStaticAttribute, file, a.SrcRange.Start.Line, "terraform.required_providers."+a.Name, "provider without a listed source and an exact version")
			}
		}
	}
}

// requiredProvider reports whether expr is exactly {source, version}, the
// source in the list, the version exact.
func requiredProvider(expr hclsyntax.Expression) bool {
	v, diags := expr.Value(nil)
	if diags.HasErrors() || !v.IsKnown() || v.IsNull() || !v.Type().IsObjectType() && !v.Type().IsMapType() {
		return false
	}
	m := v.AsValueMap()
	if len(m) != 2 {
		return false
	}
	src, ver := m["source"], m["version"]
	if src == cty.NilVal || ver == cty.NilVal || src.Type() != cty.String || ver.Type() != cty.String || !src.IsKnown() || !ver.IsKnown() || src.IsNull() || ver.IsNull() {
		return false
	}
	return slices.Contains(providerSources, src.AsString()) && exactVersion.MatchString(ver.AsString())
}

// checkProvider admits a provider block in a root only (never in a module),
// with its attributes and nested blocks in the closed list of the provider.
func (g *gate) checkProvider(e entry, b *hclsyntax.Block, address string) {
	line := b.TypeRange.Start.Line
	if e.kind != kindRootTF {
		g.add(CodeStaticBlock, e.path, line, address, "provider block in a module")
		return
	}
	body, ok := providerBodies[strings.Join(b.Labels, "")]
	if len(b.Labels) != 1 || !ok {
		g.add(CodeStaticBlock, e.path, line, address, "provider outside the closed list")
		return
	}
	for _, a := range sortedAttributes(b.Body) {
		if !slices.Contains(body.attrs, a.Name) {
			g.add(CodeStaticAttribute, e.path, a.SrcRange.Start.Line, address, "provider attribute outside the closed list")
			continue
		}
		if keys, ok := providerObjects[a.Name]; ok && !objectKeysIn(a.Expr, keys) {
			g.add(CodeStaticAttribute, e.path, a.SrcRange.Start.Line, address, "provider object attribute outside its closed keys")
		}
	}
	for _, name := range providerForcedFalse[b.Labels[0]] {
		a, ok := b.Body.Attributes[name]
		if !ok || strings.TrimSpace(string(a.Expr.Range().SliceBytes(e.data))) != "false" {
			g.add(CodeStaticAttribute, e.path, line, address, "provider attribute "+name+" not the literal false")
		}
	}
	for _, nb := range b.Body.Blocks {
		nested, known := providerNested[nb.Type]
		if !slices.Contains(body.blocks, nb.Type) || !known {
			g.add(CodeStaticAttribute, e.path, nb.TypeRange.Start.Line, address, "provider block outside the closed list")
			continue
		}
		if nested == nil {
			continue
		}
		for _, a := range sortedAttributes(nb.Body) {
			if !slices.Contains(nested, a.Name) {
				g.add(CodeStaticAttribute, e.path, a.SrcRange.Start.Line, address, "provider attribute outside the closed list")
			}
		}
		for _, inner := range nb.Body.Blocks {
			g.add(CodeStaticAttribute, e.path, inner.TypeRange.Start.Line, address, "provider block outside the closed list")
		}
	}
}

// checkModule admits, in a root of a bundle, a source ./modules/<name> of a
// module vendored in the same root; in the example of a module, the source
// ../.. only; nowhere a version.
func (g *gate) checkModule(e entry, b *hclsyntax.Block, address string) {
	line := b.TypeRange.Start.Line
	if _, has := b.Body.Attributes["version"]; has {
		g.add(CodeStaticModuleSource, e.path, line, address, "module with a version")
		return
	}
	src, err := literalString(b.Body.Attributes["source"])
	ok := false
	switch {
	case err != nil:
	case g.mode == ModeModule:
		ok = e.kind == kindRootTF && src == "../.."
	case e.kind == kindRootTF:
		if m := moduleSource.FindStringSubmatch(src); m != nil {
			ok = g.modules[strings.SplitN(e.path, "/", 2)[0]+"/modules/"+m[1]]
		}
	}
	if !ok {
		g.add(CodeStaticModuleSource, e.path, line, address, "module source outside the closed list")
	}
}

// Closed lists of the test files of a module (review of M3-T03a, T171).
var (
	testTopBlocks    = []string{"run", "variables", "mock_provider", "override_resource", "override_data", "override_module"}
	testRunAttrs     = []string{"command", "expect_failures", "providers"}
	testRunBlocks    = []string{"variables", "assert", "module"}
	testMockBlocks   = []string{"mock_resource", "mock_data", "override_resource", "override_data"}
	testModuleSource = "./examples/basic"
)

// checkTestFile judges a test file of a module: no provider block, every run
// with command = plan written out (apply is the default), a module of a run
// local to the module (its example), mock providers of the closed list
// without a source.
func (g *gate) checkTestFile(file string, body *hclsyntax.Body) {
	for _, a := range sortedAttributes(body) {
		g.add(CodeStaticAttribute, file, a.SrcRange.Start.Line, "", "attribute at the top of a test file")
	}
	for _, b := range body.Blocks {
		line := b.TypeRange.Start.Line
		address := strings.Join(append([]string{b.Type}, b.Labels...), ".")
		switch {
		case !slices.Contains(testTopBlocks, b.Type):
			g.add(CodeStaticBlock, file, line, address, "block of a test file outside the closed list")
		case b.Type == "run":
			g.checkRun(file, b, address)
		case b.Type == "mock_provider":
			if _, ok := providerBodies[strings.Join(b.Labels, "")]; len(b.Labels) != 1 || !ok {
				g.add(CodeStaticBlock, file, line, address, "mock provider outside the closed list")
			}
			for _, a := range sortedAttributes(b.Body) {
				if a.Name != "alias" {
					g.add(CodeStaticAttribute, file, a.SrcRange.Start.Line, address, "mock provider attribute outside the closed list")
				}
			}
			for _, nb := range b.Body.Blocks {
				if !slices.Contains(testMockBlocks, nb.Type) {
					g.add(CodeStaticBlock, file, nb.TypeRange.Start.Line, address, "mock provider block outside the closed list")
				}
			}
		}
	}
}

func (g *gate) checkRun(file string, b *hclsyntax.Block, address string) {
	command, ok := b.Body.Attributes["command"]
	if !ok || !isPlanTraversal(command.Expr) {
		g.add(CodeStaticAttribute, file, b.TypeRange.Start.Line, address, "run without command = plan")
	}
	for _, a := range sortedAttributes(b.Body) {
		if !slices.Contains(testRunAttrs, a.Name) {
			g.add(CodeStaticAttribute, file, a.SrcRange.Start.Line, address, "run attribute outside the closed list")
		}
	}
	for _, nb := range b.Body.Blocks {
		switch {
		case !slices.Contains(testRunBlocks, nb.Type):
			g.add(CodeStaticBlock, file, nb.TypeRange.Start.Line, address, "run block outside the closed list")
		case nb.Type == "module":
			src, err := literalString(nb.Body.Attributes["source"])
			if err != nil || src != testModuleSource || len(nb.Body.Attributes) != 1 || len(nb.Body.Blocks) != 0 {
				g.add(CodeStaticModuleSource, file, nb.TypeRange.Start.Line, address, "module of a run outside the example of the module")
			}
		}
	}
}

// isPlanTraversal reports whether expr is the bare keyword plan.
func isPlanTraversal(expr hclsyntax.Expression) bool {
	t, ok := expr.(*hclsyntax.ScopeTraversalExpr)
	return ok && len(t.Traversal) == 1 && t.Traversal.RootName() == "plan"
}

// literalString returns the value of an attribute holding a literal string.
func literalString(a *hclsyntax.Attribute) (string, error) {
	if a == nil {
		return "", errors.New("absent")
	}
	if len(a.Expr.Variables()) > 0 { // a function call does not evaluate without context either
		return "", errors.New("not a literal")
	}
	v, diags := a.Expr.Value(nil)
	if diags.HasErrors() || !v.IsKnown() || v.IsNull() || v.Type() != cty.String {
		return "", errors.New("not a literal string")
	}
	return v.AsString(), nil
}
