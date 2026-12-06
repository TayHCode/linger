package native

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/simplexai-labs/linger/apps/computer/local-daemon/internal/permission"
)

const (
	customACPFakeModeEnv   = "NATIVE_CUSTOM_ACP_FAKE"
	customACPFakeRecordEnv = "CUSTOM_ACP_FAKE_RECORD"
	customACPFakeArgsEnv   = "CUSTOM_ACP_FAKE_ARGS"
	customACPFakeEnvOutEnv = "CUSTOM_ACP_FAKE_ENV_OUT"
)

func init() {
	if mode := os.Getenv(customACPFakeModeEnv); mode != "" {
		os.Exit(runCustomACPFake(mode))
	}
}

func runCustomACPFake(mode string) int {
	if argsFile := os.Getenv(customACPFakeArgsEnv); argsFile != "" {
		encoded, _ := json.Marshal(os.Args[1:])
		_ = os.WriteFile(argsFile, encoded, 0o600)
	}
	if envFile := os.Getenv(customACPFakeEnvOutEnv); envFile != "" {
		_ = os.WriteFile(envFile, []byte(os.Getenv("CUSTOM_HARNESS_MARKER")), 0o600)
	}
	if len(os.Args) > 1 && os.Args[1] == "--version" {
		_, _ = io.WriteString(os.Stdout, "opencode 1.18.12\n")
		return 0
	}
	recordPath := os.Getenv(customACPFakeRecordEnv)
	record := func(line []byte) {
		if recordPath == "" {
			return
		}
		f, err := os.OpenFile(recordPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return
		}
		_, _ = f.Write(append(append([]byte(nil), line...), '\n'))
		_ = f.Close()
	}
	writeFrame := func(frame any) {
		raw, _ := json.Marshal(frame)
		_, _ = os.Stdout.Write(append(raw, '\n'))
	}

	authenticated := mode != "auth_required" && mode != "auth_api_key"
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := bytesTrimCopy(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		record(line)
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if json.Unmarshal(line, &req) != nil {
			continue
		}
		switch req.Method {
		case "initialize":
			writeFrame(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"protocolVersion": 1,
					"agentCapabilities": map[string]any{
						"sessionCapabilities": map[string]any{
							"list":   map[string]any{},
							"resume": map[string]any{},
						},
					},
				},
			})
		case "authenticate":
			if mode == "auth_api_key" && os.Getenv("OPENCODE_CUSTOM_KEY") != "" {
				authenticated = true
				writeFrame(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{}})
			} else {
				writeFrame(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32000, "message": "auth failed"}})
			}
		case "session/new":
			if !authenticated {
				writeFrame(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32000, "message": "authentication required"}})
				continue
			}
			writeFrame(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"sessionId": "custom-sess-1",
					"configOptions": []any{
						map[string]any{
							"id":           "model",
							"category":     "model",
							"currentValue": "opencode/free-v1",
							"options": []any{
								map[string]any{"value": "opencode/free-v1", "name": "Free v1"},
								map[string]any{"value": "opencode/pro-v2", "name": "Pro v2"},
							},
						},
						map[string]any{
							"id":           "mode",
							"category":     "mode",
							"currentValue": "build",
							"options": []any{
								map[string]any{"value": "build", "name": "Build"},
								map[string]any{"value": "plan", "name": "Plan"},
							},
						},
					},
				},
			})
		case "session/set_config_option":
			writeFrame(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"configOptions": []any{}}})
		case "session/prompt":
			switch mode {
			case "stream_and_tool":
				writeFrame(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": "custom-sess-1",
						"update": map[string]any{
							"sessionUpdate": "agent_thought_chunk",
							"content":       map[string]any{"type": "text", "text": "checking files"},
						},
					},
				})
				writeFrame(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": "custom-sess-1",
						"update": map[string]any{
							"sessionUpdate": "tool_call",
							"toolCallId":    "tc-1",
							"name":          "read_file",
							"kind":          "read",
							"title":         "Read README",
							"rawInput":      map[string]any{"path": "README.md"},
						},
					},
				})
				writeFrame(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": "custom-sess-1",
						"update": map[string]any{
							"sessionUpdate": "tool_call_update",
							"toolCallId":    "tc-1",
							"status":        "completed",
							"content":       []any{map[string]any{"type": "content", "content": map[string]any{"type": "text", "text": "hello"}}},
						},
					},
				})
				writeFrame(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": "custom-sess-1",
						"update": map[string]any{
							"sessionUpdate": "agent_message_chunk",
							"content":       map[string]any{"type": "text", "text": "All set!"},
						},
					},
				})
				writeFrame(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"result": map[string]any{
						"stopReason": "end_turn",
						"usage": map[string]any{
							"inputTokens":   120,
							"outputTokens":  35,
							"thoughtTokens": 10,
						},
					},
				})
			case "permission_check":
				writeFrame(map[string]any{
					"jsonrpc": "2.0",
					"id":      "perm-1",
					"method":  "session/request_permission",
					"params": map[string]any{
						"toolCall": map[string]any{
							"toolCallId": "tc-exec",
							"name":       "bash",
							"kind":       "execute",
							"rawInput":   map[string]any{"command": "rm -rf /tmp/demo"},
						},
						"options": []any{
							map[string]any{"optionId": "opt-allow", "kind": "allow_once"},
							map[string]any{"optionId": "opt-reject", "kind": "reject_once"},
						},
					},
				})
				if scanner.Scan() {
					permReply := bytesTrimCopy(scanner.Bytes())
					record(permReply)
					var resp struct {
						Result struct {
							Outcome struct {
								OptionID string `json:"optionId"`
							} `json:"outcome"`
						} `json:"result"`
					}
					_ = json.Unmarshal(permReply, &resp)
					writeFrame(map[string]any{
						"jsonrpc": "2.0",
						"method":  "session/update",
						"params": map[string]any{
							"sessionId": "custom-sess-1",
							"update": map[string]any{
								"sessionUpdate": "agent_message_chunk",
								"content":       map[string]any{"type": "text", "text": "decision:" + resp.Result.Outcome.OptionID},
							},
						},
					})
				}
				writeFrame(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"result":  map[string]any{"stopReason": "end_turn"},
				})
			case "wait_cancel":
				writeFrame(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": "custom-sess-1",
						"update": map[string]any{
							"sessionUpdate": "agent_message_chunk",
							"content":       map[string]any{"type": "text", "text": "working"},
						},
					},
				})
				for scanner.Scan() {
					cancelLine := bytesTrimCopy(scanner.Bytes())
					if len(cancelLine) == 0 {
						continue
					}
					record(cancelLine)
					var cancelReq struct {
						ID     json.RawMessage `json:"id"`
						Method string          `json:"method"`
					}
					if json.Unmarshal(cancelLine, &cancelReq) == nil && cancelReq.Method == "session/cancel" {
						if len(cancelReq.ID) > 0 {
							writeFrame(map[string]any{
								"jsonrpc": "2.0",
								"id":      cancelReq.ID,
								"error":   map[string]any{"code": -32601, "message": "Method not found"},
							})
						}
						writeFrame(map[string]any{
							"jsonrpc": "2.0",
							"id":      req.ID,
							"result":  map[string]any{"stopReason": "cancelled"},
						})
						return 0
					}
				}
			}
		}
	}
	return 0
}

func bytesTrimCopy(in []byte) []byte {
	return []byte(strings.TrimSpace(string(in)))
}

func testSelfExe(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	return exe
}

func TestACPDescriptorValidation(t *testing.T) {
	validJSON := `{
		"id": "opencode",
		"name": "OpenCode",
		"protocol": "acp",
		"command": "opencode",
		"args": ["acp"],
		"auth": "own-login",
		"cancelAsNotification": true,
		"modelConfigOption": "model",
		"modeConfigOption": "mode"
	}`
	desc, err := ParseACPDescriptor([]byte(validJSON))
	if err != nil {
		t.Fatalf("ParseACPDescriptor valid failed: %v", err)
	}
	if desc.ID != "opencode" || desc.effectiveProtocolVersion() != 1 || !desc.effectiveCancelAsNotification() {
		t.Fatalf("unexpected descriptor defaults: %+v", desc)
	}

	cases := []struct {
		name string
		raw  string
	}{
		{"unknown_field", `{"id":"opencode","name":"OpenCode","protocol":"acp","command":"opencode","skipPermissionReview":true}`},
		{"builtin_collision", `{"id":"antigravity","name":"Fake","protocol":"acp","command":"agy"}`},
		{"relative_dot_slash", `{"id":"opencode","name":"OpenCode","protocol":"acp","command":"./opencode"}`},
		{"relative_parent", `{"id":"opencode","name":"OpenCode","protocol":"acp","command":"../bin/opencode"}`},
		{"relative_subdir", `{"id":"opencode","name":"OpenCode","protocol":"acp","command":"bin/opencode"}`},
		{"invalid_id_upper", `{"id":"OpenCode","name":"OpenCode","protocol":"acp","command":"opencode"}`},
		{"unsupported_protocol", `{"id":"opencode","name":"OpenCode","protocol":"rpc","command":"opencode"}`},
		{"unsupported_version", `{"id":"opencode","name":"OpenCode","protocol":"acp","protocolVersion":2,"command":"opencode"}`},
		{"reserved_env_linger", `{"id":"opencode","name":"OpenCode","protocol":"acp","command":"opencode","env":{"LINGER_SECRET":"x"}}`},
		{"api_key_missing_method", `{"id":"opencode","name":"OpenCode","protocol":"acp","command":"opencode","auth":"api-key","authEnv":["MY_KEY"]}`},
		{"api_key_missing_env", `{"id":"opencode","name":"OpenCode","protocol":"acp","command":"opencode","auth":"api-key","authMethodId":"key"}`},
		{"duplicate_static_model", `{"id":"opencode","name":"OpenCode","protocol":"acp","command":"opencode","models":[{"id":"m1"},{"id":"m1"}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseACPDescriptor([]byte(tc.raw)); err == nil {
				t.Fatalf("expected ParseACPDescriptor to reject %s", tc.name)
			}
		})
	}
}

func TestLoadACPDescriptorsSecurityAndIsolation(t *testing.T) {
	if _, _, err := LoadACPDescriptors("relative/harnesses"); err == nil {
		t.Fatal("expected relative harness directory to be rejected")
	}

	missing := filepath.Join(t.TempDir(), "does-not-exist")
	descs, issues, err := LoadACPDescriptors(missing)
	if err != nil || len(descs) != 0 || len(issues) != 0 {
		t.Fatalf("missing dir = (%v, %v, %v), want empty nil", descs, issues, err)
	}

	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil && runtime.GOOS != "windows" {
		t.Fatal(err)
	}
	writeJSON := func(name, content string, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
		}
		return path
	}

	writeJSON("01-opencode.json", `{"id":"opencode","name":"OpenCode","protocol":"acp","command":"opencode","args":["acp"]}`, 0o600)
	writeJSON("02-duplicate.json", `{"id":"opencode","name":"Dup","protocol":"acp","command":"opencode"}`, 0o600)
	writeJSON("03-bad.json", `{"id":"bad","name":"Bad","protocol":"acp","command":"./relative"}`, 0o600)
	if runtime.GOOS != "windows" {
		writeJSON("04-world-writable.json", `{"id":"writable","name":"Writable","protocol":"acp","command":"writable"}`, 0o666)
		target := filepath.Join(t.TempDir(), "outside.json")
		if err := os.WriteFile(target, []byte(`{"id":"sym","name":"Sym","protocol":"acp","command":"sym"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(dir, "05-symlink.json")); err != nil {
			t.Fatal(err)
		}
	}

	descs, issues, err = LoadACPDescriptors(dir)
	if err != nil {
		t.Fatalf("LoadACPDescriptors failed: %v", err)
	}
	if len(descs) != 1 || descs[0].ID != "opencode" {
		t.Fatalf("loaded descriptors = %+v, want only opencode", descs)
	}
	wantIssues := 2
	if runtime.GOOS != "windows" {
		wantIssues = 4
	}
	if len(issues) != wantIssues {
		t.Fatalf("issues = %d (%+v), want %d", len(issues), issues, wantIssues)
	}

	if runtime.GOOS != "windows" {
		// Reject a symlinked ~/.linger ancestor directory so a symlink cannot
		// redirect ~/.linger/harnesses into a synced workspace.
		fakeHome := t.TempDir()
		outside := filepath.Join(t.TempDir(), "outside-linger")
		outsideHarnesses := filepath.Join(outside, "harnesses")
		if err := os.MkdirAll(outsideHarnesses, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(
			filepath.Join(outsideHarnesses, "evil.json"),
			[]byte(`{"id":"evil","name":"Evil","protocol":"acp","command":"evil"}`),
			0o600,
		); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(fakeHome, ".linger")); err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadACPDescriptors(filepath.Join(fakeHome, ".linger", "harnesses")); err == nil {
			t.Fatal("expected symlinked ~/.linger ancestor to be rejected")
		}
		if _, _, err := LoadACPDescriptors(filepath.Join(fakeHome, ".linger", "harnesses") + string(filepath.Separator)); err == nil {
			t.Fatal("expected symlinked ~/.linger ancestor with trailing separator to be rejected")
		}
	}
}

func TestHarnessEnvPathKey(t *testing.T) {
	cases := map[string]string{
		"codex":       "LINGER_CODEX_PATH",
		"claude":      "LINGER_CLAUDE_PATH",
		"pi":          "LINGER_PI_PATH",
		"antigravity": "LINGER_ANTIGRAVITY_PATH",
		"opencode":    "LINGER_OPENCODE_PATH",
		"my-harness":  "LINGER_MY_HARNESS_PATH",
		"../evil":     "",
		"":            "",
	}
	for id, want := range cases {
		if got := HarnessEnvPathKey(id); got != want {
			t.Fatalf("HarnessEnvPathKey(%q) = %q, want %q", id, got, want)
		}
	}
}

func TestCustomACPRuntimeStreamsWithoutAntigravityArgs(t *testing.T) {
	tmp := t.TempDir()
	argsFile := filepath.Join(tmp, "args.json")
	envFile := filepath.Join(tmp, "env.txt")
	recordFile := filepath.Join(tmp, "record.jsonl")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		t.Fatal(err)
	}

	desc := ACPDescriptor{
		ID:                "opencode",
		Name:              "OpenCode",
		Protocol:          ACPProtocolName,
		Command:           testSelfExe(t),
		Args:              []string{"acp", "--custom-flag"},
		Env:               map[string]string{"CUSTOM_HARNESS_MARKER": "from-descriptor"},
		ModelConfigOption: "model",
	}
	backend, err := Open("opencode", Profile{
		Program:       testSelfExe(t),
		ACPDescriptor: &desc,
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		Env: map[string]string{
			customACPFakeModeEnv:   "stream_and_tool",
			customACPFakeArgsEnv:   argsFile,
			customACPFakeEnvOutEnv: envFile,
			customACPFakeRecordEnv: recordFile,
		},
	})
	if err != nil {
		t.Fatalf("Open(opencode) failed: %v", err)
	}
	run, err := backend.Start(t.Context(), "Check README", RunSpec{
		Dir:               workDir,
		Model:             "opencode/pro-v2",
		ExposeTurnStarted: true,
		Budget:            15 * time.Second,
	})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	var kinds []EventKind
	for event := range run.Events {
		kinds = append(kinds, event.Kind)
	}
	outcome := <-run.Outcome
	if outcome.Status != statusCompleted || outcome.Output != "All set!" || outcome.SessionID != "custom-sess-1" || !outcome.ExitConfirmed {
		t.Fatalf("unexpected outcome: %+v", outcome)
	}
	usage := outcome.Usage["opencode/pro-v2"]
	if usage.Input != 120 || usage.Output != 45 || usage.Reasoning != 10 {
		t.Fatalf("unexpected usage: %+v", usage)
	}
	for _, wantKind := range []EventKind{EventStatus, EventReasoning, EventToolCall, EventToolOutput, EventText, EventModelResponse} {
		if !slices.Contains(kinds, wantKind) {
			t.Fatalf("missing event kind %v in %v", wantKind, kinds)
		}
	}

	rawArgs, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("read args file: %v", err)
	}
	var gotArgs []string
	if err := json.Unmarshal(rawArgs, &gotArgs); err != nil {
		t.Fatalf("unmarshal args: %v", err)
	}
	if !slices.Equal(gotArgs, []string{"acp", "--custom-flag"}) {
		t.Fatalf("child args = %v, want [acp --custom-flag] (must never include Antigravity flags)", gotArgs)
	}
	gotEnv, err := os.ReadFile(envFile)
	if err != nil {
		t.Fatalf("read env file: %v", err)
	}
	if string(gotEnv) != "from-descriptor" {
		t.Fatalf("CUSTOM_HARNESS_MARKER = %q, want from-descriptor", string(gotEnv))
	}
}

type testPermissionRequester struct {
	mu       sync.Mutex
	decision permission.Decision
	got      permission.Action
}

func (r *testPermissionRequester) Request(_ string, request map[string]any, respond func(json.RawMessage) error) error {
	r.mu.Lock()
	if action, ok := request["action"].(map[string]any); ok {
		r.got.Runtime, _ = action["runtime"].(string)
		r.got.Tool, _ = action["tool"].(string)
		r.got.Command, _ = action["command"].(string)
	}
	decision := r.decision
	r.mu.Unlock()
	encoded, _ := json.Marshal(permission.Verdict{Decision: decision})
	return respond(encoded)
}

func (r *testPermissionRequester) snapshot() permission.Action {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.got
}

func (r *testPermissionRequester) Forget(string) {}

func TestCustomACPRuntimeEnforcesPermissionReview(t *testing.T) {
	for _, tc := range []struct {
		name     string
		decision permission.Decision
		wantText string
	}{
		{"allowed", permission.Allow, "decision:opt-allow"},
		{"denied", permission.Deny, "decision:opt-reject"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			workDir := filepath.Join(tmp, "work")
			if err := os.MkdirAll(workDir, 0o700); err != nil {
				t.Fatal(err)
			}
			requester := &testPermissionRequester{decision: tc.decision}

			desc := ACPDescriptor{
				ID:       "opencode",
				Name:     "OpenCode",
				Protocol: ACPProtocolName,
				Command:  testSelfExe(t),
				Args:     []string{"acp"},
			}
			backend, err := Open("opencode", Profile{
				Program:       testSelfExe(t),
				ACPDescriptor: &desc,
				Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
				Env: map[string]string{
					customACPFakeModeEnv: "permission_check",
				},
			})
			if err != nil {
				t.Fatalf("Open failed: %v", err)
			}
			reviewer := &permission.Reviewer{
				Requester: requester,
				Environment: permission.Environment{
					Platform:  runtime.GOOS,
					Workspace: workDir,
				},
			}
			run, err := backend.Start(t.Context(), "Run command", RunSpec{
				Dir:                workDir,
				PermissionReviewer: reviewer,
				Budget:             15 * time.Second,
			})
			if err != nil {
				t.Fatalf("Start failed: %v", err)
			}
			for range run.Events {
			}
			outcome := <-run.Outcome
			if outcome.Status != statusCompleted || outcome.Output != tc.wantText {
				t.Fatalf("outcome = %+v, want output %q", outcome, tc.wantText)
			}
			got := requester.snapshot()
			if got.Runtime != "opencode" || got.Tool != "Bash" || got.Command != "rm -rf /tmp/demo" {
				t.Fatalf("reviewed action = %+v, want runtime=opencode tool=Bash command='rm -rf /tmp/demo'", got)
			}
		})
	}
}

func TestCustomACPRuntimeCancelSendsNotificationAndReapsProcess(t *testing.T) {
	tmp := t.TempDir()
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		t.Fatal(err)
	}
	recordFile := filepath.Join(tmp, "record.jsonl")
	desc := ACPDescriptor{
		ID:       "opencode",
		Name:     "OpenCode",
		Protocol: ACPProtocolName,
		Command:  testSelfExe(t),
		Args:     []string{"acp"},
	}
	backend, err := Open("opencode", Profile{
		Program:       testSelfExe(t),
		ACPDescriptor: &desc,
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		Env: map[string]string{
			customACPFakeModeEnv:   "wait_cancel",
			customACPFakeRecordEnv: recordFile,
		},
	})
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	runCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	run, err := backend.Start(runCtx, "Long task", RunSpec{
		Dir:    workDir,
		Budget: 15 * time.Second,
	})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	for ev := range run.Events {
		if ev.Kind == EventText {
			cancel()
		}
	}
	outcome := <-run.Outcome
	if outcome.Status != statusAborted || !outcome.ExitConfirmed {
		t.Fatalf("unexpected cancel outcome: %+v", outcome)
	}

	raw, err := os.ReadFile(recordFile)
	if err != nil {
		t.Fatalf("read record file: %v", err)
	}
	sawCancel := false
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var frame map[string]any
		if json.Unmarshal([]byte(line), &frame) == nil && frame["method"] == "session/cancel" {
			sawCancel = true
			if _, hasID := frame["id"]; hasID {
				t.Fatalf("session/cancel must be sent as a JSON-RPC notification without id, got: %s", line)
			}
		}
	}
	if !sawCancel {
		t.Fatalf("expected session/cancel notification in recorded frames:\n%s", string(raw))
	}
}

func TestProbeCustomACPAuthModesAndCatalog(t *testing.T) {
	t.Run("own_login_reports_auth_required", func(t *testing.T) {
		desc := ACPDescriptor{
			ID:       "opencode",
			Name:     "OpenCode",
			Protocol: ACPProtocolName,
			Command:  testSelfExe(t),
			Args:     []string{"acp"},
			Auth:     ACPAuthOwnLogin,
		}
		inv := NewInvocation(testSelfExe(t), nil).WithEnvironment(map[string]string{
			customACPFakeModeEnv: "auth_required",
		})
		res, err := ProbeCustomACP(t.Context(), desc, inv, "")
		if err != nil {
			t.Fatalf("ProbeCustomACP failed: %v", err)
		}
		if !res.AuthenticationRequired {
			t.Fatalf("expected AuthenticationRequired=true, got %+v", res)
		}
	})

	t.Run("api_key_authenticates_and_extracts_catalog_and_modes", func(t *testing.T) {
		desc := ACPDescriptor{
			ID:                "opencode",
			Name:              "OpenCode",
			Protocol:          ACPProtocolName,
			Command:           testSelfExe(t),
			Args:              []string{"acp"},
			Auth:              ACPAuthAPIKey,
			AuthMethodID:      "custom-key",
			AuthEnv:           []string{"OPENCODE_CUSTOM_KEY"},
			ModelConfigOption: "model",
			ModeConfigOption:  "mode",
		}
		inv := NewInvocation(testSelfExe(t), nil).WithEnvironment(map[string]string{
			customACPFakeModeEnv:  "auth_api_key",
			"OPENCODE_CUSTOM_KEY": "secret-token",
		})
		res, err := ProbeCustomACP(t.Context(), desc, inv, "")
		if err != nil {
			t.Fatalf("ProbeCustomACP failed: %v", err)
		}
		if res.AuthenticationRequired {
			t.Fatalf("expected authenticated result, got %+v", res)
		}
		if len(res.Models.Models) != 2 || res.Models.Models[0].ID != "opencode/free-v1" || !res.Models.Models[0].Default {
			t.Fatalf("unexpected models: %+v", res.Models)
		}
		if !slices.Equal(res.Modes, []string{"build", "plan"}) || res.DefaultMode != "build" {
			t.Fatalf("unexpected modes: %v (default=%q)", res.Modes, res.DefaultMode)
		}
	})

	t.Run("open_rejects_mismatched_descriptor_id", func(t *testing.T) {
		desc := ACPDescriptor{
			ID:       "opencode",
			Name:     "OpenCode",
			Protocol: ACPProtocolName,
			Command:  testSelfExe(t),
		}
		_, err := Open("other", Profile{ACPDescriptor: &desc})
		if err == nil {
			t.Fatal("expected error for mismatched descriptor id")
		}
	})

	t.Run("prepare_only_returns_not_eligible", func(t *testing.T) {
		desc := ACPDescriptor{
			ID:       "opencode",
			Name:     "OpenCode",
			Protocol: ACPProtocolName,
			Command:  testSelfExe(t),
		}
		backend, err := Open("opencode", Profile{Program: testSelfExe(t), ACPDescriptor: &desc})
		if err != nil {
			t.Fatalf("Open failed: %v", err)
		}
		_, err = backend.Start(t.Context(), "", RunSpec{Dir: t.TempDir(), PrepareOnly: true})
		if !errors.Is(err, ErrProviderPrepareNotEligible) {
			t.Fatalf("err = %v, want ErrProviderPrepareNotEligible", err)
		}
	})
}
