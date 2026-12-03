package plan

import "strings"

// ValidIAMActionPattern reports whether p belongs to the modeled action grammar.
func ValidIAMActionPattern(p string) bool {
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

const (
	letters   = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digits    = "0123456789"
	nameChars = letters + digits + "_+=,.@-"
)

func containsOnly(s, alphabet string) bool { return s != "" && strings.Trim(s, alphabet) == "" }
func iamAccount(s string) bool             { return len(s) == 12 && containsOnly(s, digits) }
func iamName(s string) bool                { return len(s) <= 128 && containsOnly(s, nameChars) }
func iamPath(s string) bool {
	return len(s) <= 512 && strings.HasPrefix(s, "/") && strings.HasSuffix(s, "/") && containsOnly(s, nameChars+"/")
}

func iamEntityARN(s, kind string) bool {
	p := strings.SplitN(s, ":", 6)
	if len(p) != 6 || p[0] != "arn" || p[1] != "aws" || p[2] != "iam" || p[3] != "" || !iamAccount(p[4]) {
		return false
	}
	path, ok := strings.CutPrefix(p[5], kind+"/")
	if !ok || path == "" || len(path) > 640 || !containsOnly(path, nameChars+"/") {
		return false
	}
	last := strings.LastIndexByte(path, '/')
	return iamName(path[last+1:])
}

func ValidIAMResourcePattern(s string) bool {
	if s == "*" {
		return true
	}
	parts := strings.SplitN(s, ":", 6)
	return len(s) <= 2048 && len(parts) == 6 && parts[0] == "arn" && parts[1] == "aws" &&
		containsOnly(parts[2], letters+digits+"-") && strings.Trim(parts[3], letters+digits+"-*?") == "" &&
		strings.Trim(parts[4], digits+"*?") == "" && containsOnly(parts[5], nameChars+"/:*?")
}

func iamPrincipal(kind, value string) (IAMPrincipal, bool) {
	switch kind {
	case "AWS":
		if value == "*" {
			return IAMPrincipal{Kind: "all", Value: "*"}, true
		}
		if iamAccount(value) {
			return IAMPrincipal{Kind: "account", Value: value}, true
		}
		if a, ok := strings.CutPrefix(value, "arn:aws:iam::"); ok {
			if account, root := strings.CutSuffix(a, ":root"); root && iamAccount(account) {
				return IAMPrincipal{Kind: "account", Value: account}, true
			}
		}
		if iamEntityARN(value, "role") || iamEntityARN(value, "user") {
			return IAMPrincipal{Kind: "identity", Value: value}, true
		}
	case "Service":
		service, ok := strings.CutSuffix(value, ".amazonaws.com")
		if ok && len(value) <= 253 && containsOnly(service, "abcdefghijklmnopqrstuvwxyz"+digits+".-") && !strings.Contains(service, "..") {
			return IAMPrincipal{Kind: "service", Value: value}, true
		}
	}
	return IAMPrincipal{}, false
}
