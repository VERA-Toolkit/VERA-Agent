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
