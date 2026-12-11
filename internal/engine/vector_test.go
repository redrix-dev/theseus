package engine

import (
	"encoding/json"
	"strings"
	"testing"
)

// The first live plan draft was refused by the parser twice over: the
// reply truncated at the 8,192-token drafting cap AND the naive brace
// counter broke on the first '{' inside a script string (PowerShell and
// C# are full of them). The scanner must be string-aware, and truncation
// must say so instead of blaming the model.
func TestParseDraftPlanSurvivesBracesAndDetectsTruncation(t *testing.T) {
	plan := `{"title": "probe the pipe", "hypotheses": [{"claim": "the gate holds", "class": "REASONED", "target_class": "VERIFIED", "poe_level": 1, "grounded_in": [1]}], "steps": [{"description": "open and read", "script": "$c = New-Object System.Text.StringBuilder; if ($true) { $c.Append(\"}\") | Out-Null }; class P { [DllImport(\"kernel32\")] public static extern int f(); }", "tool": "powershell", "expected": "ok", "promotes": "the gate holds"}], "no_go": "none"}`
	got, err := parseDraftPlan("prose before\n" + plan + "\nprose after")
	if err != nil {
		t.Fatalf("brace-heavy scripts must parse: %v", err)
	}
	if got.Title != "probe the pipe" || len(got.Steps) != 1 || !strings.Contains(got.Steps[0].Script, "class P {") {
		t.Fatalf("parsed wrong: %+v", got)
	}

	// Truncated mid-script: the error must name truncation, not blame the
	// model's competence.
	cut := plan[:len(plan)-40]
	_, err = parseDraftPlan(cut)
	if err == nil {
		t.Fatal("a truncated plan must not parse")
	}
	if !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("the error must say truncated: %v", err)
	}

	// Genuinely no JSON at all: the old wording.
	_, err = parseDraftPlan("the model declined to plan")
	if err == nil || strings.Contains(err.Error(), "truncated") {
		t.Fatalf("no-brace text should give the plain refusal: %v", err)
	}
}

// Live failure 2026-11-22: a COMPLETE, balanced plan JSON rejected because
// a claim string carried a Windows path with single backslashes
// ("\DosDevices\..." - "\D" is not a valid JSON escape). Every plan that
// names a path hits this; the sanitizer doubles invalid in-string escapes
// deterministically before unmarshal.
func TestParseDraftPlanToleratesWindowsPathsInStrings(t *testing.T) {
	plan := `{"title": "probe", "hypotheses": [{"claim": "a handle on the driver's \DosDevices\ control device", "class": "REASONED", "target_class": "VERIFIED", "poe_level": 1, "grounded_in": [1]}], "steps": [{"description": "open the \Device\ object", "script": "x", "tool": "powershell", "expected": "C:\path\to result", "promotes": "c"}], "no_go": "none"}`
	got, err := parseDraftPlan(plan)
	if err != nil {
		t.Fatalf("single-backslash paths must parse: %v", err)
	}
	if !strings.Contains(got.Hypotheses[0].Claim, `\DosDevices\`) {
		t.Fatalf("the path must survive verbatim: %q", got.Hypotheses[0].Claim)
	}
	if !strings.Contains(got.Steps[0].Expected, `C:\path`) {
		t.Fatalf("the illegal \\p escape must be repaired: %q", got.Steps[0].Expected)
	}
	if strings.Contains(got.Steps[0].Expected, `\to`) {
		t.Fatalf("legal escapes stay legal (\\t is a tab, by JSON semantics): %q", got.Steps[0].Expected)
	}
	// Valid escapes are untouched: \n stays an escape, not a doubled backslash.
	fixed := sanitizeJSONEscapes(`{"a": "line\nbreak", "b": "quote \" inside"}`)
	var probe map[string]any
	if err := json.Unmarshal([]byte(fixed), &probe); err != nil {
		t.Fatalf("valid escapes must still parse: %v", err)
	}
	if probe["a"] != "line\nbreak" || probe["b"] != `quote " inside` {
		t.Fatalf("valid escapes must be preserved verbatim: %v", probe)
	}
}
