package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

type codeRule struct {
	ID    string   `json:"id"`
	Files []string `json:"files"`
	Regex string   `json:"regex"`
	re    *regexp.Regexp
}

type ruleSet struct {
	SecretPaths []string   `json:"secret_paths"`
	CodeRules   []codeRule `json:"code_rules"`
	Popular     []string   `json:"popular_packages"`
}

func parseRules(b []byte) (*ruleSet, error) {
	var r ruleSet
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	if len(r.CodeRules) == 0 || len(r.SecretPaths) == 0 {
		return nil, fmt.Errorf("rules: no code_rules or secret_paths")
	}
	for i := range r.CodeRules {
		re, err := regexp.Compile(r.CodeRules[i].Regex)
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", r.CodeRules[i].ID, err)
		}
		r.CodeRules[i].re = re
	}
	return &r, nil
}

func matchAny(patterns []string, name string) bool {
	for _, p := range patterns {
		if ok, _ := filepath.Match(p, name); ok {
			return true
		}
	}
	return false
}

type finding struct {
	Rule, Detail, text string
	Line               int
}

// key identifies a finding by its line's text, so moving a line is not a new finding.
func (f finding) key() string { return f.Rule + "|" + f.Detail + "|" + f.text }

func (r *ruleSet) scan(name, content string) []finding {
	var out []finding
	var section string
	for i, line := range strings.Split(content, "\n") {
		for _, c := range r.CodeRules {
			if matchAny(c.Files, name) && c.re.MatchString(line) {
				out = append(out, finding{Rule: c.ID, text: strings.TrimSpace(line), Line: i + 1})
			}
		}
		pkg := ""
		switch {
		case strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt"):
			pkg = pipName.FindString(line)
		case name == "package.json":
			if m := npmSection.FindStringSubmatch(line); m != nil {
				section = m[1]
			} else if m := npmDep.FindStringSubmatch(line); m != nil && strings.HasSuffix(strings.ToLower(section), "dependencies") {
				pkg = m[1]
			}
		}
		if like := r.imitates(strings.ToLower(strings.TrimSpace(pkg))); like != "" {
			out = append(out, finding{Rule: "lookalike_package", Detail: pkg + " looks like " + like, Line: i + 1})
		}
	}
	return out
}

var (
	pipName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*`)
	npmSection = regexp.MustCompile(`^\s*"([A-Za-z]+)"\s*:\s*\{`)
	npmDep     = regexp.MustCompile(`^\s*"([^"]+)"\s*:\s*"`)
)

func (r *ruleSet) imitates(pkg string) string {
	if len(pkg) < 5 {
		return ""
	}
	like := ""
	for _, p := range r.Popular {
		if pkg == p {
			return ""
		}
		if len(p) >= 5 && oneEditApart(pkg, p) {
			like = p
		}
	}
	return like
}

// oneEditApart reports one insertion, deletion, substitution or swap of neighbours.
func oneEditApart(a, b string) bool {
	if len(a) > len(b) {
		a, b = b, a
	}
	i := 0
	for i < len(a) && a[i] == b[i] {
		i++
	}
	switch len(b) - len(a) {
	case 0:
		if i == len(a) {
			return false
		}
		if a[i+1:] == b[i+1:] {
			return true
		}
		return i+1 < len(a) && a[i] == b[i+1] && a[i+1] == b[i] && a[i+2:] == b[i+2:]
	case 1:
		return a[i:] == b[i+1:]
	}
	return false
}
