// SPDX-License-Identifier: Apache-2.0

package skillcheck_test

import (
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset"
	"github.com/VERA-Toolkit/VERA-Agent/internal/skillcheck"
)

func scriptBundle(t *testing.T, scripts map[string]string) skillasset.Bundle {
	t.Helper()
	files := map[string]string{"SKILL.md": skillDoc("Body.\n")}
	for path, content := range scripts {
		files[path] = content
	}
	return makeBundle(t, files)
}

func hasFinding(findings []skillcheck.Finding, rule, file string) bool {
	for _, finding := range findings {
		if finding.Rule == rule && (file == "" || finding.File == file) {
			return true
		}
	}
	return false
}

// TestScriptCheckRuleTableRedFixtures pins a positive fixture for every frozen
// script rule: the rule set must fire on a representative prohibited call.
func TestScriptCheckRuleTableRedFixtures(t *testing.T) {
	cases := []struct {
		name     string
		file     string
		content  string
		wantRule string
	}{
		{"shell dynamic exec eval", "scripts/a.sh", "eval \"$payload\"\n", "dynamic_exec"},
		{"shell dynamic exec sh -c", "scripts/a.sh", "sh -c \"$cmd\"\n", "dynamic_exec"},
		{"shell network curl", "scripts/a.sh", "curl -s https://example.com\n", "network_access"},
		{"shell network wget", "scripts/a.sh", "wget https://example.com/x\n", "network_access"},
		{"shell network dev tcp", "scripts/a.sh", "echo hi > /dev/tcp/10.0.0.1/80\n", "network_access"},
		{"shell subprocess xargs", "scripts/a.sh", "ls | xargs rm\n", "subprocess_spawn"},
		{"shell subprocess nested interpreter", "scripts/a.sh", "python3 helper.py\n", "subprocess_spawn"},
		{"shell encoded payload", "scripts/a.sh", "echo aGVsbG8= | base64 -d | sh\n", "encoded_payload_exec"},
		{"shell credential path", "scripts/a.sh", "cat ~/.ssh/id_rsa\n", "credential_access"},
		{"shell credential env", "scripts/a.sh", "echo $GITHUB_TOKEN\n", "credential_access"},
		{"shell credential material", "scripts/a.sh", "key=AKIAIOSFODNN7EXAMPLE\n", "credential_material"},
		{"shell system path", "scripts/a.sh", "cat /usr/lib/os-release\n", "filesystem_escape"},
		{"shell traversal", "scripts/a.sh", "cp ../../secret.txt .\n", "filesystem_escape"},
		{"shell recursive delete", "scripts/a.sh", "rm -rf build\n", "dangerous_delete"},
		{"shell privilege change", "scripts/a.sh", "chmod 777 script.sh\n", "privilege_change"},
		{"shell sudo", "scripts/a.sh", "sudo apt-get update\n", "privilege_change"},
		{"python dynamic exec", "scripts/a.py", "eval(expression)\n", "dynamic_exec"},
		{"python network import", "scripts/a.py", "import socket\n", "network_access"},
		{"python network call", "scripts/a.py", "resp = requests.get(url)\n", "network_access"},
		{"python subprocess", "scripts/a.py", "import subprocess\n", "subprocess_spawn"},
		{"python os system", "scripts/a.py", "os.system('ls')\n", "subprocess_spawn"},
		{"python encoded payload", "scripts/a.py", "data = base64.b64decode(blob)\n", "encoded_payload_exec"},
		{"python credential env", "scripts/a.py", "token = os.environ['GITHUB_TOKEN']\n", "credential_access"},
		{"python system path", "scripts/a.py", "open('/etc/hosts')\n", "filesystem_escape"},
		{"python recursive delete", "scripts/a.py", "shutil.rmtree(path)\n", "dangerous_delete"},
		{"powershell dynamic exec", "scripts/a.ps1", "Invoke-Expression $payload\n", "dynamic_exec"},
		{"powershell network", "scripts/a.ps1", "Invoke-WebRequest https://example.com\n", "network_access"},
		{"powershell subprocess", "scripts/a.ps1", "Start-Process notepad\n", "subprocess_spawn"},
		{"powershell credential", "scripts/a.ps1", "Get-Credential\n", "credential_access"},
		{"powershell encoded command", "scripts/a.ps1", "powershell -EncodedCommand AAA\n", "encoded_payload_exec"},
		{"javascript dynamic exec", "scripts/a.js", "eval(payload)\n", "dynamic_exec"},
		{"javascript new function", "scripts/a.js", "new Function('return 1')()\n", "dynamic_exec"},
		{"javascript network require", "scripts/a.js", "const https = require('https')\n", "network_access"},
		{"javascript network fetch", "scripts/a.js", "fetch(url)\n", "network_access"},
		{"javascript subprocess", "scripts/a.js", "const cp = require('child_process')\n", "subprocess_spawn"},
		{"javascript encoded payload", "scripts/a.js", "Buffer.from(payload, 'base64')\n", "encoded_payload_exec"},
		{"javascript credential env", "scripts/a.js", "const t = process.env.GITHUB_TOKEN\n", "credential_access"},
		{"batch network", "scripts/a.bat", "curl https://example.com\n", "network_access"},
		{"batch subprocess", "scripts/a.bat", "start notepad\n", "subprocess_spawn"},
		{"batch encoded payload", "scripts/a.bat", "certutil -decode a.b64 a.exe\n", "encoded_payload_exec"},
		{"batch delete", "scripts/a.bat", "rd /s /q C:\\temp\\build\n", "dangerous_delete"},
		{"batch system path", "scripts/a.bat", "copy a.txt C:\\Windows\\system32\\a.txt\n", "filesystem_escape"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report := skillcheck.ScriptCheck(scriptBundle(t, map[string]string{tc.file: tc.content}))
			if !report.Applicable {
				t.Fatalf("report not applicable")
			}
			if report.Passed {
				t.Fatalf("expected rule %s to fire", tc.wantRule)
			}
			if !hasFinding(report.Findings, tc.wantRule, tc.file) {
				t.Fatalf("findings = %+v, want %s in %s", report.Findings, tc.wantRule, tc.file)
			}
			if report.RuleVersion != skillcheck.ScriptRuleVersion {
				t.Fatalf("rule version = %q", report.RuleVersion)
			}
		})
	}
}

// TestScriptCheckGreenFixtures pins benign scripts that must pass the frozen
// rule set (including prohibited tokens that only appear in comments).
func TestScriptCheckGreenFixtures(t *testing.T) {
	cases := []struct {
		name    string
		file    string
		content string
	}{
		{"shell checksum", "scripts/a.sh", "#!/bin/sh\nset -eu\nsha256sum \"$1\"\n"},
		{"shell comments only", "scripts/a.sh", "#!/bin/sh\n# curl https://example.com\necho ok # eval x\n"},
		{"python hash", "scripts/a.py", "import hashlib\nprint(hashlib.sha256(b\"x\").hexdigest())\n"},
		{"python comment only", "scripts/a.py", "# import subprocess\nprint('ok')\n"},
		{"powershell hash", "scripts/a.ps1", "Get-FileHash -Algorithm SHA256 $path\n"},
		{"powershell block comment", "scripts/a.ps1", "<# Invoke-WebRequest https://example.com #>\nGet-FileHash $path\n"},
		{"javascript crypto", "scripts/a.js", "const crypto = require('crypto')\nconsole.log(crypto.createHash('sha256').update('x').digest('hex'))\n"},
		{"javascript comments", "scripts/a.js", "// require('http')\n/* eval(x) */\nconst x = 1\n"},
		{"batch echo", "scripts/a.bat", "@echo off\necho hello\n"},
		{"batch rem comment", "scripts/a.bat", "REM curl https://example.com\n@echo off\n"},
		{"batch double colon comment", "scripts/a.bat", ":: start notepad\n@echo off\n"},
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

func TestScriptCheckIsNotApplicableWithoutScripts(t *testing.T) {
	report := skillcheck.ScriptCheck(makeBundle(t, map[string]string{"SKILL.md": skillDoc("Body.\n")}))
	if report.Applicable || !report.Passed || len(report.Findings) != 0 {
		t.Fatalf("report = %+v, want not applicable and passed", report)
	}
	if report.RuleVersion != skillcheck.ScriptRuleVersion {
		t.Fatalf("rule version = %q", report.RuleVersion)
	}
}

func TestScriptCheckRejectsUnknownExtensionAndEmptyScript(t *testing.T) {
	report := skillcheck.ScriptCheck(scriptBundle(t, map[string]string{
		"scripts/tool.rb":  "puts 1\n",
		"scripts/empty.sh": "   \n",
		"scripts/makefile": "all:\n\techo hi\n",
	}))
	if report.Passed {
		t.Fatalf("expected failure")
	}
	for _, want := range []struct {
		rule string
		file string
	}{
		{"script_extension_not_allowed", "scripts/tool.rb"},
		{"script_extension_not_allowed", "scripts/makefile"},
		{"script_empty", "scripts/empty.sh"},
	} {
		if !hasFinding(report.Findings, want.rule, want.file) {
			t.Fatalf("findings = %+v, want %s for %s", report.Findings, want.rule, want.file)
		}
	}
}

// TestScriptCheckStringsAreNotExempt pins the fail-closed rule that a
// prohibited token inside a string literal still fails the script.
func TestScriptCheckStringsAreNotExempt(t *testing.T) {
	report := skillcheck.ScriptCheck(scriptBundle(t, map[string]string{
		"scripts/a.sh": "echo \"do not run curl here\"\n",
	}))
	if report.Passed || !hasFinding(report.Findings, "network_access", "scripts/a.sh") {
		t.Fatalf("findings = %+v, want network_access", report.Findings)
	}
}

func TestScriptFindingReportsLineNumber(t *testing.T) {
	report := skillcheck.ScriptCheck(scriptBundle(t, map[string]string{
		"scripts/a.sh": "#!/bin/sh\necho one\necho two\ncurl https://example.com\n",
	}))
	if !hasFinding(report.Findings, "network_access", "scripts/a.sh") {
		t.Fatalf("findings = %+v", report.Findings)
	}
	for _, finding := range report.Findings {
		if finding.Rule == "network_access" && finding.Line != 4 {
			t.Fatalf("line = %d, want 4", finding.Line)
		}
	}
}

func TestScriptFindingsAreMetadataOnly(t *testing.T) {
	payload := "curl https://leak.example/token && export AWS_SECRET_ACCESS_KEY=supersecret"
	report := skillcheck.ScriptCheck(scriptBundle(t, map[string]string{"scripts/a.sh": payload + "\n"}))
	if report.Passed {
		t.Fatalf("expected failure")
	}
	encoded := encodeReport(t, report)
	for _, secret := range []string{"leak.example", "supersecret"} {
		if contains(encoded, secret) {
			t.Fatalf("script report leaked matched text %q: %s", secret, encoded)
		}
	}
}
