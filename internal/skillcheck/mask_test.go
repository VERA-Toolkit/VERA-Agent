// SPDX-License-Identifier: Apache-2.0

package skillcheck_test

import (
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/skillcheck"
)

// TestMaskingRespectsStringsAndTemplates pins the comment lexer: a comment
// marker inside a string, template literal or escape sequence must never hide
// code that follows it on the same line or later.
func TestMaskingRespectsStringsAndTemplates(t *testing.T) {
	cases := []struct {
		name     string
		file     string
		content  string
		wantRule string
	}{
		{
			name:     "shell hash inside double quotes",
			file:     "scripts/a.sh",
			content:  "printf '%s\\n' \"value # not a comment\"; curl https://example.com\n",
			wantRule: "network_access",
		},
		{
			name:     "shell hash inside single quotes",
			file:     "scripts/a.sh",
			content:  "echo 'a # b'; wget https://example.com\n",
			wantRule: "network_access",
		},
		{
			name:     "shell escaped quote before hash",
			file:     "scripts/a.sh",
			content:  "echo \"say \\\"hi # there\\\"\"; eval \"$payload\"\n",
			wantRule: "dynamic_exec",
		},
		{
			name:     "python hash inside double quotes",
			file:     "scripts/a.py",
			content:  "print(\"hash # tag\"); socket.socket()\n",
			wantRule: "network_access",
		},
		{
			name:     "python escaped quote before hash",
			file:     "scripts/a.py",
			content:  "print(\"say \\\"hi # there\\\"\"); import subprocess\n",
			wantRule: "subprocess_spawn",
		},
		{
			name:     "python triple quoted string before import",
			file:     "scripts/a.py",
			content:  "x = \"\"\"a # b\"\"\"; requests.get(url)\n",
			wantRule: "network_access",
		},
		{
			name:     "powershell hash inside double quotes",
			file:     "scripts/a.ps1",
			content:  "Write-Output \"a # b\"; Invoke-WebRequest https://example.com\n",
			wantRule: "network_access",
		},
		{
			name:     "powershell doubled single quote before hash",
			file:     "scripts/a.ps1",
			content:  "Write-Output 'it''s # fine'; Start-Process notepad\n",
			wantRule: "subprocess_spawn",
		},
		{
			name:     "powershell block comment marker inside string",
			file:     "scripts/a.ps1",
			content:  "$s = \"open <# hidden\"; Invoke-WebRequest https://example.com; $t = \"#>\"\n",
			wantRule: "network_access",
		},
		{
			name:     "powershell backtick escape before hash",
			file:     "scripts/a.ps1",
			content:  "Write-Output \"say `\"hi # there`\"\"; Invoke-RestMethod https://example.com\n",
			wantRule: "network_access",
		},
		{
			name:     "powershell here-string keeps following code visible",
			file:     "scripts/a.ps1",
			content:  "$doc = @\"\nInvoke-WebRequest https://example.com\n\"@\nStart-Process notepad\n",
			wantRule: "subprocess_spawn",
		},
		{
			name:     "powershell here-string with hash then call",
			file:     "scripts/a.ps1",
			content:  "$doc = @'\n# not a comment\n'@\nInvoke-WebRequest https://example.com\n",
			wantRule: "network_access",
		},
		{
			name:     "javascript line comment marker inside double quotes",
			file:     "scripts/a.js",
			content:  "const marker = \"//\"; const https = require('https')\n",
			wantRule: "network_access",
		},
		{
			name:     "javascript block comment marker inside string",
			file:     "scripts/a.js",
			content:  "const marker = \"/* not a comment\"; const cp = require('child_process')\n",
			wantRule: "subprocess_spawn",
		},
		{
			name:     "javascript escaped quote before comment marker",
			file:     "scripts/a.js",
			content:  "const q = \"say \\\"hi // there\\\"\"; eval(payload)\n",
			wantRule: "dynamic_exec",
		},
		{
			name:     "javascript template literal containing line comment marker",
			file:     "scripts/a.js",
			content:  "const t = `// ${x}`; const net = require('net')\n",
			wantRule: "network_access",
		},
		{
			name:     "javascript nested template interpolation",
			file:     "scripts/a.js",
			content:  "const t = `a ${ `b // c` } d`; const cp = require('child_process')\n",
			wantRule: "subprocess_spawn",
		},
		{
			name:     "javascript regex literal before prohibited call",
			file:     "scripts/a.js",
			content:  "const re = /\\/*/; const https = require('https')\n",
			wantRule: "network_access",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report := skillcheck.ScriptCheck(scriptBundle(t, map[string]string{tc.file: tc.content}))
			if report.Passed {
				t.Fatalf("expected rule %s to fire (findings %+v)", tc.wantRule, report.Findings)
			}
			if !hasFinding(report.Findings, tc.wantRule, tc.file) {
				t.Fatalf("findings = %+v, want %s in %s", report.Findings, tc.wantRule, tc.file)
			}
		})
	}
}

// TestMaskingKeepsStringLiteralsOutOfCommentRules pins the green arm: strings
// and templates containing comment markers are not comments, and real comments
// are still masked.
func TestMaskingKeepsStringLiteralsOutOfCommentRules(t *testing.T) {
	cases := []struct {
		name    string
		file    string
		content string
	}{
		{"shell hash inside string only", "scripts/a.sh", "echo \"a # b\"\n"},
		{"shell real comment after code", "scripts/a.sh", "echo \"a\"; # curl https://example.com\n"},
		{"python hash inside string only", "scripts/a.py", "print(\"a # b\")\n"},
		{"python real comment after code", "scripts/a.py", "print(\"a\")  # import socket\n"},
		{"powershell block markers inside string", "scripts/a.ps1", "Write-Output \"a <# b #> c\"; Get-FileHash $path\n"},
		{"powershell real comment after code", "scripts/a.ps1", "$x = 1 # Invoke-WebRequest https://example.com\n"},
		{"javascript url string with slashes", "scripts/a.js", "const u = \"http://example.com/a//b\"; // require('http')\nconst n = 1\n"},
		{"javascript template with url", "scripts/a.js", "const t = `https://example.com // ok`; const n = 1\n"},
		{"javascript escaped quotes", "scripts/a.js", "const s = \"say \\\" # \\\"\"; const n = 1\n"},
		{"javascript real comment after code", "scripts/a.js", "const n = 1 // require('http')\n"},
		{"javascript block comment", "scripts/a.js", "/* const cp = require('child_process') */\nconst n = 1\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report := skillcheck.ScriptCheck(scriptBundle(t, map[string]string{tc.file: tc.content}))
			if !report.Passed || len(report.Findings) != 0 {
				t.Fatalf("ScriptCheck = passed %v findings %+v", report.Passed, report.Findings)
			}
		})
	}
}

// TestJavaScriptRegexVersusDivisionDisambiguation pins the JavaScript lexer's
// regex-vs-division decision: after a regex-allowing keyword, operator,
// punctuator or a control statement's closing ')' a '/' starts a regex literal
// (so its '/' or '*' characters cannot open a comment that hides later code);
// after an identifier, literal, plain ')' or ']' it is division.
func TestJavaScriptRegexVersusDivisionDisambiguation(t *testing.T) {
	cases := []struct {
		name     string
		content  string
		wantRule string
	}{
		{
			name:     "return regex then child_process",
			content:  "function trim(p){ return /\\/*$/; }\nconst cp = require('child_process').execSync('x')\n",
			wantRule: "subprocess_spawn",
		},
		{
			name:     "typeof regex then require https",
			content:  "const t = typeof /\\/*/; const https = require('https')\n",
			wantRule: "network_access",
		},
		{
			name:     "case regex then require https",
			content:  "switch (x) { case /\\/*/: break; } const https = require('https')\n",
			wantRule: "network_access",
		},
		{
			name:     "if control paren regex then require https",
			content:  "if (ok) /\\/*/.test(x); const https = require('https')\n",
			wantRule: "network_access",
		},
		{
			name:     "while control paren regex then require net",
			content:  "while (ok) /\\/*/.test(x); const net = require('net')\n",
			wantRule: "network_access",
		},
		{
			name:     "throw regex then require https",
			content:  "function f(){ throw /\\/*/; } const https = require('https')\n",
			wantRule: "network_access",
		},
		{
			name:     "else regex then require https",
			content:  "if (a) b(); else /\\/*/.test(x); const https = require('https')\n",
			wantRule: "network_access",
		},
		{
			name:     "arrow regex then require https",
			content:  "const f = () => /\\/*/; const https = require('https')\n",
			wantRule: "network_access",
		},
		{
			name:     "block close then regex then require https",
			content:  "if (ok) { work(); } /\\/*/.test(x); const https = require('https')\n",
			wantRule: "network_access",
		},
		{
			name:     "plain division then require https",
			content:  "const y = a / b; const https = require('https')\n",
			wantRule: "network_access",
		},
		{
			name:     "parenthesised division then require https",
			content:  "const y = (a + b) / 2; const https = require('https')\n",
			wantRule: "network_access",
		},
		{
			name:     "index division then require https",
			content:  "const y = items[0] / 2; const https = require('https')\n",
			wantRule: "network_access",
		},
		{
			name:     "postfix increment division then require https",
			content:  "let n = 0; n++ / 2; const https = require('https')\n",
			wantRule: "network_access",
		},
		{
			name:     "escaped slashes in regex then require https",
			content:  "const re = /a\\/b\\/c/; const https = require('https')\n",
			wantRule: "network_access",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report := skillcheck.ScriptCheck(scriptBundle(t, map[string]string{"scripts/a.js": tc.content}))
			if report.Passed {
				t.Fatalf("expected %s to fire, masked text hid it (findings %+v)", tc.wantRule, report.Findings)
			}
			if !hasFinding(report.Findings, tc.wantRule, "scripts/a.js") {
				t.Fatalf("findings = %+v, want %s", report.Findings, tc.wantRule)
			}
		})
	}
}

// TestJavaScriptRegexGreenFixtures pins the green arm of the disambiguation:
// regex literals, divisions and real comments stay clean.
func TestJavaScriptRegexGreenFixtures(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{"return regex alone", "function trim(p){ return /\\/*$/; }\n"},
		{"regex with comment-like text", "const re = /return \\/\\/ not comment/; const n = 1\n"},
		{"regex then real line comment", "if (ok) /a\\/\\/b/.test(s); // require('http')\n"},
		{"division then real line comment", "const r = a / b // require('http')\n"},
		{"parenthesised division", "const r = (a + b) / 2\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report := skillcheck.ScriptCheck(scriptBundle(t, map[string]string{"scripts/a.js": tc.content}))
			if !report.Passed || len(report.Findings) != 0 {
				t.Fatalf("ScriptCheck = passed %v findings %+v", report.Passed, report.Findings)
			}
		})
	}
}

// TestJavaScriptTemplateInterpolationUsesLexerStateMachine pins that ${...}
// interpolations run through the same regex-vs-division state machine as
// top-level code: a regex literal inside an interpolation cannot open a
// phantom block comment that hides following code.
func TestJavaScriptTemplateInterpolationUsesLexerStateMachine(t *testing.T) {
	cases := []struct {
		name     string
		content  string
		wantRule string
	}{
		{
			name:     "replace regex in interpolation then child_process",
			content:  "const ok = `${ s.replace(/\\/*$/, '') }`;\nconst cp = require('child_process')\n",
			wantRule: "subprocess_spawn",
		},
		{
			name:     "regex test in interpolation then child_process",
			content:  "const ok = `${/\\/*/.test(s)}`;\nconst cp = require('child_process')\n",
			wantRule: "subprocess_spawn",
		},
		{
			name:     "nested template interpolation with regex then child_process",
			content:  "const ok = `${`${s.replace(/\\/*$/, '')}`}`;\nconst cp = require('child_process')\n",
			wantRule: "subprocess_spawn",
		},
		{
			name:     "conditional regex in interpolation then require https",
			content:  "const ok = `${ok ? /\\/*/.test(s) : 1}`;\nconst https = require('https')\n",
			wantRule: "network_access",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report := skillcheck.ScriptCheck(scriptBundle(t, map[string]string{"scripts/a.js": tc.content}))
			if report.Passed {
				t.Fatalf("expected %s to fire, masked text hid it (findings %+v)", tc.wantRule, report.Findings)
			}
			if !hasFinding(report.Findings, tc.wantRule, "scripts/a.js") {
				t.Fatalf("findings = %+v, want %s", report.Findings, tc.wantRule)
			}
		})
	}
}

// TestJavaScriptTemplateInterpolationGreenFixtures pins the green arm:
// division inside an interpolation, comment-like text inside strings and
// real comments after a template stay clean.
func TestJavaScriptTemplateInterpolationGreenFixtures(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{"division in interpolation", "const t = `${a / b}`; const n = 1\n"},
		{"string with block comment marker in interpolation", "const t = `${ \"/* not comment\" }`; const n = 1\n"},
		{"regex replace in interpolation alone", "const t = `${s.replace(/\\/*$/, '')}`; const n = 1\n"},
		{"real line comment after template", "const t = `${a / b}`; // require('http')\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report := skillcheck.ScriptCheck(scriptBundle(t, map[string]string{"scripts/a.js": tc.content}))
			if !report.Passed || len(report.Findings) != 0 {
				t.Fatalf("ScriptCheck = passed %v findings %+v", report.Passed, report.Findings)
			}
		})
	}
}
