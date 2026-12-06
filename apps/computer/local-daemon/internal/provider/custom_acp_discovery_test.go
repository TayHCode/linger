package provider

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/simplexai-labs/linger/apps/computer/local-daemon/internal/protocol"
	"github.com/simplexai-labs/linger/apps/computer/local-daemon/internal/provider/native"
)

func writeFakeCustomACPBinary(t *testing.T, dir, name string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX script fixture")
	}
	script := `#!/bin/sh
if [ "$1" = "--version" ]; then
  echo 'opencode 1.18.12'
  exit 0
fi
if [ "$1" != "acp" ]; then
  echo "unexpected arg: $1" >&2
  exit 2
fi
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{"sessionCapabilities":{"list":{},"resume":{}}}}}\n'
      ;;
    *'"method":"session/new"'*)
      printf '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"oc-1","configOptions":[{"id":"model","category":"model","currentValue":"opencode/free-v1","options":[{"value":"opencode/free-v1","name":"Free v1"},{"value":"opencode/pro-v2","name":"Pro v2"}]},{"id":"mode","category":"mode","currentValue":"build","options":[{"value":"build","name":"Build"},{"value":"plan","name":"Plan"}]}]}}\n'
      ;;
    *'"method":"session/prompt"'*)
      id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      printf '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"oc-1","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"OK"}}}}\n'
      printf '{"jsonrpc":"2.0","id":%s,"result":{"stopReason":"end_turn"}}\n' "$id"
      ;;
  esac
done
`
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDiscoverCustomACPHarnessAndRemoval(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX script fixture")
	}
	home := t.TempDir()
	binDir := filepath.Join(home, "bin")
	harnessDir := filepath.Join(home, ".linger", "harnesses")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(harnessDir, 0o700); err != nil {
		t.Fatal(err)
	}
	fakeBin := writeFakeCustomACPBinary(t, binDir, "opencode")

	descPath := filepath.Join(harnessDir, "opencode.json")
	descRaw, err := json.Marshal(native.ACPDescriptor{
		ID:                "opencode",
		Name:              "OpenCode",
		Protocol:          native.ACPProtocolName,
		Command:           "opencode",
		Args:              []string{"acp"},
		ModelConfigOption: "model",
		ModeConfigOption:  "mode",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(descPath, descRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	env := map[string]string{
		"HOME": home,
		"PATH": binDir + ":/usr/bin:/bin",
	}
	result, err := Discover(t.Context(), DiscoveryOptions{
		Environment: env,
		Runtimes:    []string{"opencode"},
		Timeout:     10 * time.Second,
	})
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}
	diag, ok := result.Installations["opencode"]
	if !ok {
		t.Fatalf("expected opencode in installations, got %+v", result.Diagnostics)
	}
	if diag.Status != "ready" || diag.Protocol != "acp" || diag.ExecutablePath != fakeBin {
		t.Fatalf("unexpected diagnostic: %+v", diag)
	}
	if diag.Descriptor == nil || diag.Descriptor.ID != "opencode" {
		t.Fatalf("expected Descriptor attached to diagnostic, got %+v", diag.Descriptor)
	}
	if len(diag.Models) != 2 || diag.Models[0].ID != "opencode/free-v1" || !diag.Models[0].IsDefault {
		t.Fatalf("unexpected discovered models: %+v", diag.Models)
	}

	// GatewayDiagnostics must omit non-built-in harnesses until the wire schema allows them,
	// including when only custom harnesses are present.
	codexDiag := RuntimeDiagnostic{Type: "codex", Status: "not_installed", Protocol: "app-server", Models: []RuntimeModel{}}
	gateway := GatewayDiagnostics([]RuntimeDiagnostic{codexDiag, diag})
	if len(gateway) != 1 || gateway[0].Type != "codex" {
		t.Fatalf("GatewayDiagnostics = %+v, want only built-in codex", gateway)
	}
	if customOnly := GatewayDiagnostics([]RuntimeDiagnostic{diag}); len(customOnly) != 0 {
		t.Fatalf("GatewayDiagnostics(custom-only) = %+v, want empty", customOnly)
	}

	// Removing the descriptor removes the harness without affecting built-ins.
	if err := os.Remove(descPath); err != nil {
		t.Fatal(err)
	}
	afterRemoval, err := Discover(t.Context(), DiscoveryOptions{
		Environment: env,
		Runtimes:    []string{"codex"},
		Timeout:     5 * time.Second,
	})
	if err != nil {
		t.Fatalf("Discover after removal failed: %v", err)
	}
	if _, exists := afterRemoval.Installations["opencode"]; exists {
		t.Fatalf("expected removed opencode harness to disappear from discovery")
	}
	if len(afterRemoval.Diagnostics) != 1 || afterRemoval.Diagnostics[0].Type != "codex" {
		t.Fatalf("expected built-in discovery unaffected, got %+v", afterRemoval.Diagnostics)
	}
}

func TestDiscoverCustomACPMissingBinaryReportsNotInstalled(t *testing.T) {
	home := t.TempDir()
	harnessDir := filepath.Join(home, ".linger", "harnesses")
	if err := os.MkdirAll(harnessDir, 0o700); err != nil {
		t.Fatal(err)
	}
	missingExe := filepath.Join(home, "missing", "opencode")
	descRaw, err := json.Marshal(native.ACPDescriptor{
		ID:       "opencode",
		Name:     "OpenCode",
		Protocol: native.ACPProtocolName,
		Command:  missingExe,
		Args:     []string{"acp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(harnessDir, "opencode.json"), descRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	result, err := Discover(t.Context(), DiscoveryOptions{
		Environment: map[string]string{"HOME": home, "PATH": ""},
		Runtimes:    []string{"opencode"},
		Timeout:     5 * time.Second,
	})
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}
	if len(result.Diagnostics) != 1 {
		t.Fatalf("expected 1 diagnostic, got %+v", result.Diagnostics)
	}
	diag := result.Diagnostics[0]
	if diag.Type != "opencode" || diag.Status != "not_installed" || diag.Error == nil || diag.Error.Code != "RUNTIME_NOT_INSTALLED" {
		t.Fatalf("unexpected missing binary diagnostic: %+v", diag)
	}
}

func TestValidateRuntimeSelectionWithCustom(t *testing.T) {
	custom := []native.ACPDescriptor{{
		ID:       "opencode",
		Name:     "OpenCode",
		Protocol: native.ACPProtocolName,
		Command:  "opencode",
	}}
	if err := ValidateRuntimeSelectionWithCustom([]string{"codex", "opencode"}, custom); err != nil {
		t.Fatalf("expected built-in + custom selection valid, got %v", err)
	}
	if err := ValidateRuntimeSelectionWithCustom([]string{"opencode", "opencode"}, custom); err == nil {
		t.Fatal("expected duplicate custom selection rejected")
	}
	if err := ValidateRuntimeSelectionWithCustom([]string{"unknown"}, custom); err == nil {
		t.Fatal("expected unknown runtime rejected")
	}
}

func TestExecutorStartCustomACPEmitsSingleRunStarted(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX script fixture")
	}
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	workDir := filepath.Join(root, "work")
	for _, dir := range []string{binDir, workDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	fakeBin := writeFakeCustomACPBinary(t, binDir, "opencode")
	desc := native.ACPDescriptor{
		ID:       "opencode",
		Name:     "OpenCode",
		Protocol: native.ACPProtocolName,
		Command:  fakeBin,
		Args:     []string{"acp"},
	}
	executor := &Executor{}
	var runStartedCount int
	execHandle, err := executor.Start(t.Context(), OperationSpec{
		OperationKind:    "run.start",
		TaskID:           "task-custom-1",
		Provider:         "opencode",
		ExecutablePath:   fakeBin,
		ACPDescriptor:    &desc,
		WorkingDirectory: workDir,
		Prompt:           "Say OK",
		Timeout:          10 * time.Second,
		Environment:      map[string]string{"HOME": root, "PATH": binDir + ":/usr/bin:/bin"},
	}, func(_ context.Context, event protocol.Event) error {
		if event.Type != protocol.EventOperationEvent {
			return nil
		}
		var payload struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(event.Payload, &payload) == nil && payload.Type == "run.started" {
			runStartedCount++
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Executor.Start failed: %v", err)
	}
	res := <-execHandle.Result
	if res.Status != "completed" || res.Output != "OK" {
		t.Fatalf("unexpected executor result: %+v", res)
	}
	if runStartedCount != 1 {
		t.Fatalf("run.started count = %d, want 1", runStartedCount)
	}
}

func TestDiscoverLiveAndSameRuntimeDiagnosticsCustomACP(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX script fixture")
	}
	home := t.TempDir()
	binDir := filepath.Join(home, "bin")
	harnessDir := filepath.Join(home, ".linger", "harnesses")
	for _, dir := range []string{binDir, harnessDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeFakeCustomACPBinary(t, binDir, "opencode")
	descRaw, err := json.Marshal(native.ACPDescriptor{
		ID:       "opencode",
		Name:     "OpenCode",
		Protocol: native.ACPProtocolName,
		Command:  "opencode",
		Args:     []string{"acp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(harnessDir, "opencode.json"), descRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"HOME": home, "PATH": binDir + ":/usr/bin:/bin"}
	_, checks := DiscoverLive(t.Context(), DiscoveryOptions{
		Environment: env,
		Runtimes:    []string{"opencode"},
		Timeout:     10 * time.Second,
	}, 10*time.Second)
	check, ok := checks["opencode"]
	if !ok || !check.Passed || check.Reply != "OK" {
		t.Fatalf("DiscoverLive custom ACP check = %+v (present=%v), want passed with reply OK", check, ok)
	}

	leftDesc := native.ACPDescriptor{ID: "opencode", Name: "OpenCode", Protocol: native.ACPProtocolName, Command: "opencode", Args: []string{"acp"}}
	rightDesc := native.ACPDescriptor{ID: "opencode", Name: "OpenCode", Protocol: native.ACPProtocolName, Command: "opencode", Args: []string{"acp", "--verbose"}}
	left := []RuntimeDiagnostic{{Type: "opencode", Status: "ready", Protocol: "acp", Descriptor: &leftDesc}}
	right := []RuntimeDiagnostic{{Type: "opencode", Status: "ready", Protocol: "acp", Descriptor: &rightDesc}}
	if sameRuntimeDiagnostics(left, right) {
		t.Fatal("sameRuntimeDiagnostics must return false when ACPDescriptor changes")
	}
}
