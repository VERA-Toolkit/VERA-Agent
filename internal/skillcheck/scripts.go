// SPDX-License-Identifier: Apache-2.0

package skillcheck

import (
	"bytes"
	"path"
	"regexp"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset"
)

// ScriptReport is the result of the fixed static rule set over scripts/. A
// skill whose scripts fail any rule is not loadable and its scripts are not
// executable.
type ScriptReport struct {
	RuleVersion string    `json:"rule_version"`
	Applicable  bool      `json:"applicable"`
	Passed      bool      `json:"passed"`
	Findings    []Finding `json:"findings,omitempty"`
}

// Script language families recognised by the frozen extension allowlist.
const (
	langShell      = "shell"
	langPython     = "python"
	langPowerShell = "powershell"
	langJavaScript = "javascript"
	langBatch      = "batch"
)

// scriptExtensions is the frozen allowlist mapping a script file extension to
// its language family. Any other file below scripts/ is refused.
var scriptExtensions = map[string]string{
	".sh": langShell, ".bash": langShell,
	".py":  langPython,
	".ps1": langPowerShell,
	".js":  langJavaScript, ".mjs": langJavaScript, ".cjs": langJavaScript,
	".bat": langBatch, ".cmd": langBatch,
}

// Shared frozen patterns used by both the light review and the script rules.
const (
	credentialMaterialPattern = `-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----` +
		`|AKIA[0-9A-Z]{16}` +
		`|ghp_[A-Za-z0-9]{20,}` +
		`|github_pat_[A-Za-z0-9_]{20,}` +
		`|xox[baprs]-[A-Za-z0-9-]{10,}`
	envSecretPattern = `\b(AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID|AWS_SESSION_TOKEN|GITHUB_TOKEN|GH_TOKEN|` +
		`OPENAI_API_KEY|ANTHROPIC_API_KEY|DEEPSEEK_API_KEY|GOOGLE_API_KEY|API_KEY|ACCESS_TOKEN|` +
		`SECRET_KEY|PRIVATE_KEY|PASSWORD|PASSWD)\b`
	keyPathPattern = `(~|\$HOME|\$\{HOME\}|%USERPROFILE%|%HOMEPATH%)[\\/]\.(ssh|aws|kube|docker|netrc|npmrc|git-credentials)` +
		`|\b(id_rsa|id_ed25519|id_ecdsa)\b` +
		`|\.aws[\\/]credentials|\.kube[\\/]config|/etc/shadow|/etc/sudoers|\.docker[\\/]config\.json`
	systemPathPattern = `(/etc/|/usr/|/bin/|/sbin/|/boot/|/root/)|([A-Za-z]:\\Windows)|(%SystemRoot%|%WINDIR%)`
	traversalPattern  = `(^|[^A-Za-z0-9_.-])\.\.[\\/]\.\.[\\/]`
)

type scriptRule struct {
	id       string
	langs    []string
	patterns []*regexp.Regexp
}

// compileAll compiles one rule's frozen pattern list.
func compileAll(expressions ...string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, 0, len(expressions))
	for _, expression := range expressions {
		out = append(out, regexp.MustCompile(expression))
	}
	return out
}

// scriptRuleTable is the frozen static rule set for scripts/. Every rule is
// deterministic and lexical (comment-stripped text matching; string literals
// are not exempt so concatenation cannot hide a prohibited call). Changing any
// entry is a rule-set change that requires independent review and approval.
var scriptRuleTable = []scriptRule{
	// Generic rules apply to every script language.
	{
		id:       "credential_access",
		patterns: compileAll(envSecretPattern, keyPathPattern),
	},
	{
		id:       "credential_material",
		patterns: compileAll(credentialMaterialPattern),
	},
	{
		id:       "filesystem_escape",
		patterns: compileAll(systemPathPattern, traversalPattern),
	},
	{
		id: "dangerous_delete",
		patterns: compileAll(
			`\brm\s+-[A-Za-z]*r[A-Za-z]*f\b`,
			`\brm\s+-[A-Za-z]*f[A-Za-z]*r\b`,
			`\bshutil\.rmtree\b`,
			`\bRemove-Item\b[^\n]*-Recurse`,
			`\bfs\.(rmSync|rmdirSync)\b`,
			`\b(rd|rmdir)\s+/s\b`,
			`\bdel\s+/s\b`,
		),
	},
	{
		id: "privilege_change",
		patterns: compileAll(
			`\bchmod\s+(-R\s+)?(777|a\+w|u\+s|\+s)\b`,
			`\bchown\s+(-R\s+)?root\b`,
			`\bsudo\b`,
			`\bSet-ExecutionPolicy\b[^\n]*(Unrestricted|Bypass)`,
		),
	},
	// Shell scripts.
	{
		id:       "dynamic_exec",
		langs:    []string{langShell},
		patterns: compileAll(`\b(eval|exec)\b`, `\b(sh|bash|zsh|dash|ksh)\s+-c\b`),
	},
	{
		id:    "network_access",
		langs: []string{langShell},
		patterns: compileAll(
			`\b(curl|wget|nc|ncat|netcat|socat|ssh|scp|sftp|telnet|ftp|rsync)\b`,
			`/dev/(tcp|udp)/`,
		),
	},
	{
		id:    "subprocess_spawn",
		langs: []string{langShell},
		patterns: compileAll(
			`\b(xargs|nohup|setsid|parallel)\b`,
			`\bfind\b[^\n]*-exec\b`,
			`\b(python[0-9.]*|perl|ruby|node)\b`,
		),
	},
	{
		id:    "encoded_payload_exec",
		langs: []string{langShell},
		patterns: compileAll(
			`\b(base64|base32)\b[^\n]*(-d|--decode|-D)[^\n]*\|[^\n]*\b(sh|bash|zsh|dash|ksh|python[0-9.]*|perl|ruby|node)\b`,
			`\b(xxd\s+-r|openssl\s+enc\s+-d)[^\n]*\|`,
		),
	},
	// Python scripts.
	{
		id:       "dynamic_exec",
		langs:    []string{langPython},
		patterns: compileAll(`\b(eval|exec|compile|__import__)\s*\(`),
	},
	{
		id:    "network_access",
		langs: []string{langPython},
		patterns: compileAll(
			`(?m)^\s*(import|from)\s+(socket|ssl|urllib|urllib2|urllib3|requests|httpx|http\.client|ftplib|smtplib|telnetlib|imaplib|poplib|aiohttp|paramiko|websocket|pycurl)\b`,
			`\b(socket\.socket|urlopen|requests\.(get|post|put|delete|patch|request)|httpx\.(get|post|put|delete|request))\s*\(`,
		),
	},
	{
		id:    "subprocess_spawn",
		langs: []string{langPython},
		patterns: compileAll(
			`\b(subprocess|os\.system|os\.popen|os\.spawn\w*|os\.exec\w*|pty\.spawn|multiprocessing)\b`,
		),
	},
	{
		id:       "encoded_payload_exec",
		langs:    []string{langPython},
		patterns: compileAll(`\b(base64\.b64decode|codecs\.decode|binascii\.unhexlify)\b`),
	},
	// PowerShell scripts.
	{
		id:       "dynamic_exec",
		langs:    []string{langPowerShell},
		patterns: compileAll(`\b(Invoke-Expression|iex)\b`),
	},
	{
		id:    "network_access",
		langs: []string{langPowerShell},
		patterns: compileAll(
			`\b(Invoke-WebRequest|Invoke-RestMethod|iwr|irm|Net\.WebClient|WebClient|TcpClient|UdpClient|Test-NetConnection|Start-BitsTransfer)\b`,
		),
	},
	{
		id:    "subprocess_spawn",
		langs: []string{langPowerShell},
		patterns: compileAll(
			`\b(Start-Process|System\.Diagnostics\.Process|WScript\.Shell)\b`,
		),
	},
	{
		id:       "credential_access",
		langs:    []string{langPowerShell},
		patterns: compileAll(`\b(Get-Credential|cmdkey|ConvertFrom-SecureString)\b`),
	},
	{
		id:    "encoded_payload_exec",
		langs: []string{langPowerShell},
		patterns: compileAll(
			`\b(FromBase64String|EncodedCommand)\b`,
			`\bpowershell(\.exe)?\b[^\n]*-e(nc)?\b`,
		),
	},
	// JavaScript scripts.
	{
		id:       "dynamic_exec",
		langs:    []string{langJavaScript},
		patterns: compileAll(`\b(eval|Function)\s*\(`, `\bvm\.run(In|NewContext)?\b`),
	},
	{
		id:    "network_access",
		langs: []string{langJavaScript},
		patterns: compileAll(
			`require\s*\(\s*['"](http|https|net|tls|dgram|dns)['"]\s*\)`,
			`\b(fetch|XMLHttpRequest|WebSocket)\s*\(`,
		),
	},
	{
		id:    "subprocess_spawn",
		langs: []string{langJavaScript},
		patterns: compileAll(
			`require\s*\(\s*['"]child_process['"]\s*\)`,
			`\b(spawnSync|spawn|execSync|exec|execFileSync|execFile|fork)\s*\(`,
		),
	},
	{
		id:       "encoded_payload_exec",
		langs:    []string{langJavaScript},
		patterns: compileAll(`Buffer\.from\s*\([^)\n]*,\s*['"](base64|hex)['"]\s*\)`),
	},
	// Batch scripts.
	{
		id:       "network_access",
		langs:    []string{langBatch},
		patterns: compileAll(`\b(curl|wget|bitsadmin)\b`),
	},
	{
		id:    "subprocess_spawn",
		langs: []string{langBatch},
		patterns: compileAll(
			`\b(powershell|wscript|cscript|cmd\s+/c)\b`,
			`(?m)^\s*start\b`,
		),
	},
	{
		id:       "encoded_payload_exec",
		langs:    []string{langBatch},
		patterns: compileAll(`\b(certutil(\.exe)?\s+-decode)\b`, `\bpowershell(\.exe)?\b[^\n]*-e(nc)?\b`),
	},
}

// ScriptCheck runs the frozen static rule set over every file below scripts/.
// When the asset has no scripts/ files the report is not applicable and the
// check passes trivially.
func ScriptCheck(bundle skillasset.Bundle) ScriptReport {
	report := ScriptReport{RuleVersion: ScriptRuleVersion, Passed: true}
	var findings []Finding
	for _, file := range bundle.Manifest.Files {
		if !strings.HasPrefix(file.Path, skillasset.ScriptsDir+"/") {
			continue
		}
		report.Applicable = true
		content := bundle.Files[file.Path]
		lang, ok := scriptLanguage(file.Path)
		if !ok {
			findings = append(findings, Finding{Rule: "script_extension_not_allowed", File: file.Path})
			continue
		}
		if len(bytes.TrimSpace(content)) == 0 {
			findings = append(findings, Finding{Rule: "script_empty", File: file.Path})
			continue
		}
		masked := maskComments(lang, content)
		findings = append(findings, scanScriptFile(file.Path, lang, masked)...)
	}
	report.Findings = findings
	report.Passed = len(findings) == 0
	return report
}

// scriptLanguage maps a script path extension to its frozen language family.
func scriptLanguage(file string) (string, bool) {
	ext := strings.ToLower(path.Ext(file))
	lang, ok := scriptExtensions[ext]
	return lang, ok
}

// scanScriptFile matches every applicable rule against the comment-masked
// script and returns at most one finding per (rule, line).
func scanScriptFile(file, lang string, masked []byte) []Finding {
	text := string(masked)
	var findings []Finding
	seen := make(map[string]struct{})
	for _, rule := range scriptRuleTable {
		if !ruleApplies(rule, lang) {
			continue
		}
		for _, pattern := range rule.patterns {
			for _, loc := range pattern.FindAllStringIndex(text, -1) {
				line := lineAt(text, loc[0])
				key := rule.id + "\x00" + itoa(line)
				if _, duplicate := seen[key]; duplicate {
					continue
				}
				seen[key] = struct{}{}
				findings = append(findings, Finding{Rule: rule.id, File: file, Line: line})
			}
		}
	}
	return findings
}

// ruleApplies reports whether a rule targets the given language family.
func ruleApplies(rule scriptRule, lang string) bool {
	if len(rule.langs) == 0 {
		return true
	}
	for _, candidate := range rule.langs {
		if candidate == lang {
			return true
		}
	}
	return false
}

// maskComments blanks comments in a copy of the content while preserving byte
// offsets and newlines, so match line numbers refer to the original file.
func maskComments(lang string, content []byte) []byte {
	out := append([]byte(nil), content...)
	switch lang {
	case langShell, langPython:
		maskHashLineComments(out)
	case langPowerShell:
		maskBlockComments(out, "<#", "#>")
		maskHashLineComments(out)
	case langJavaScript:
		maskBlockComments(out, "/*", "*/")
		maskSlashLineComments(out)
	case langBatch:
		maskBatchCommentLines(out)
	}
	return out
}

// maskHashLineComments blanks '#' comments that start a line or follow
// whitespace or a command separator.
func maskHashLineComments(out []byte) {
	for i := 0; i < len(out); i++ {
		if out[i] != '#' {
			continue
		}
		if i > 0 && out[i-1] != ' ' && out[i-1] != '\t' && out[i-1] != ';' && out[i-1] != '\n' {
			continue
		}
		blankToEOL(out, i)
	}
}

// maskSlashLineComments blanks '//' comments to the end of the line.
func maskSlashLineComments(out []byte) {
	for i := 0; i+1 < len(out); i++ {
		if out[i] != '/' || out[i+1] != '/' {
			continue
		}
		if i > 0 && out[i-1] == ':' {
			continue // scheme separator, not a comment
		}
		blankToEOL(out, i)
		i++
	}
}

// maskBlockComments blanks every open..close region without touching newlines.
func maskBlockComments(out []byte, open, closeToken string) {
	for i := 0; i+len(open) <= len(out); i++ {
		if string(out[i:i+len(open)]) != open {
			continue
		}
		end := len(out)
		for j := i + len(open); j+len(closeToken) <= len(out); j++ {
			if string(out[j:j+len(closeToken)]) == closeToken {
				end = j + len(closeToken)
				break
			}
		}
		for k := i; k < end; k++ {
			if out[k] != '\n' {
				out[k] = ' '
			}
		}
		i = end - 1
	}
}

// maskBatchCommentLines blanks whole lines starting with REM or "::".
func maskBatchCommentLines(out []byte) {
	start := 0
	for start <= len(out) {
		end := bytes.IndexByte(out[start:], '\n')
		if end < 0 {
			end = len(out)
		} else {
			end += start
		}
		line := strings.TrimLeft(string(out[start:end]), " \t")
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "rem ") || strings.HasPrefix(lower, "rem\t") ||
			lower == "rem" || strings.HasPrefix(lower, "::") {
			for k := start; k < end; k++ {
				out[k] = ' '
			}
		}
		start = end + 1
	}
}

// blankToEOL replaces bytes from start to the end of the line with spaces.
func blankToEOL(out []byte, start int) {
	for j := start; j < len(out) && out[j] != '\n'; j++ {
		out[j] = ' '
	}
}
