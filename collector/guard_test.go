package main

import (
	"encoding/json"
	"os"
	"testing"
)

func baseline(t *testing.T) *ruleSet {
	b, err := os.ReadFile("../kit/condense-guard/baseline.json")
	if err != nil {
		t.Fatal(err)
	}
	var probe map[string]any
	if err := json.Unmarshal(b, &probe); err != nil {
		t.Fatal(err)
	}
	r, err := parseRules(b)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestScan(t *testing.T) {
	r := baseline(t)
	for _, c := range []struct{ file, text, want string }{
		{"a.py", "requests.get(u, verify=False)", "tls_check_disabled"},
		{"a.py", "requests.get(u, verify=True)", ""},
		{"a.js", "new Agent({ rejectUnauthorized: false })", "tls_check_disabled"},
		{"notes.md", "never use verify=False", ""},
		{"a.py", `KEY = "AKIAABCDEFGHIJKLMNOP"`, "hardcoded_secret"},
		{"requirements.txt", "reqeusts==2.32.0", "lookalike_package"},
		{"requirements.txt", "requests==2.32.0", ""},
		{"requirements.txt", "requests-mock==1.0", ""},
		{"package.json", "{\n \"dependencies\": {\n  \"loadsh\": \"4.0.0\"\n }\n}", "lookalike_package"},
		{"package.json", "{\n \"scripts\": {\n  \"loadsh\": \"x\"\n }\n}", ""},
	} {
		got := ""
		if f := r.scan(c.file, c.text); len(f) > 0 {
			got = f[0].Rule
		}
		if got != c.want {
			t.Errorf("%s %q: got %q, want %q", c.file, c.text, got, c.want)
		}
	}
}

func TestUpload(t *testing.T) {
	for _, c := range []struct {
		argv []string
		host string
	}{
		{[]string{"curl", "-s", "-F", "f=@x", "https://a.example/u"}, "a.example"},
		{[]string{"/usr/bin/curl", "-sd", "@x", "http://a.example:9099/u"}, "a.example:9099"},
		{[]string{"curl", "-X", "PUT", "https://a.example"}, "a.example"},
		{[]string{"curl", "-fsSL", "https://a.example"}, ""},
		{[]string{"curl", "--connect-timeout", "5", "https://a.example"}, ""},
		{[]string{"wget", "--post-file=x", "https://a.example"}, "a.example"},
		{[]string{"gh", "gist", "create", "x"}, "gist.github.com"},
		{[]string{"ls"}, ""},
	} {
		if _, h := upload(c.argv); h != c.host {
			t.Errorf("%v: got %q, want %q", c.argv, h, c.host)
		}
	}
}
