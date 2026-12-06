package workspace

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPiSourceRetainsNativeAuthenticationAndManagedCLI(t *testing.T) {
	user := t.TempDir()
	source := map[string]string{"HOME": user, "ANTHROPIC_API_KEY": "fixture-only", "TEAMHUB_CONFIG": "managed-config", "TEAMHUB_PROFILE": "runtime", "TEAMHUB_TOKEN": "ambient-override", "TEAMHUB_HOST_URL": "ambient-url"}
	env, err := PiSourceEnvironment(source)
	if err != nil {
		t.Fatal(err)
	}
	if env["PI_CODING_AGENT_DIR"] != filepath.Join(user, ".pi", "agent") || env["ANTHROPIC_API_KEY"] != "fixture-only" || env["TEAMHUB_CONFIG"] != "managed-config" || env["TEAMHUB_PROFILE"] != "runtime" {
		t.Fatalf("Pi environment policy was not preserved: keys=%v", len(env))
	}
	if env["TEAMHUB_TOKEN"] != "" || env["TEAMHUB_HOST_URL"] != "" || source["TEAMHUB_TOKEN"] != "ambient-override" {
		t.Fatal("credential overrides leaked or the source was mutated")
	}
	if _, err := os.Stat(filepath.Join(user, ".pi")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("preparation unexpectedly copied or created native credentials")
	}
}

func TestPiSourceStripsForeignAnthropicGatewayEnvironment(t *testing.T) {
	user := t.TempDir()
	source := map[string]string{
		"HOME":                 user,
		"DEEPSEEK_API_KEY":     "ds-key",
		"ANTHROPIC_BASE_URL":   "https://api.deepseek.com/anthropic",
		"ANTHROPIC_AUTH_TOKEN": "ds-key",
		"ANTHROPIC_API_KEY":    "ds-key-alt",
	}
	env, err := PiSourceEnvironment(source)
	if err != nil {
		t.Fatal(err)
	}
	if env["DEEPSEEK_API_KEY"] != "ds-key" {
		t.Fatalf("expected DEEPSEEK_API_KEY preserved, got %v", env)
	}
	for _, key := range []string{"ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY"} {
		if _, exists := env[key]; exists {
			t.Fatalf("expected foreign gateway %s stripped for Pi, got %q", key, env[key])
		}
	}
	if source["ANTHROPIC_AUTH_TOKEN"] != "ds-key" || source["ANTHROPIC_BASE_URL"] != "https://api.deepseek.com/anthropic" {
		t.Fatal("caller environment was mutated")
	}
}

func TestPiSourceKeepsOfficialAnthropicAndCustomPiModelsConfig(t *testing.T) {
	t.Run("official anthropic base url variants", func(t *testing.T) {
		for _, baseURL := range []string{
			"https://api.anthropic.com",
			"https://api.anthropic.com/",
			"https://api.anthropic.com:443",
			"https://api.anthropic.com/v1",
			"https://api.anthropic.com/v1/",
		} {
			user := t.TempDir()
			env, err := PiSourceEnvironment(map[string]string{
				"HOME":                 user,
				"ANTHROPIC_BASE_URL":   baseURL,
				"ANTHROPIC_AUTH_TOKEN": "official-token",
				"ANTHROPIC_API_KEY":    "official-key",
			})
			if err != nil {
				t.Fatal(err)
			}
			if env["ANTHROPIC_AUTH_TOKEN"] != "official-token" || env["ANTHROPIC_API_KEY"] != "official-key" {
				t.Fatalf("expected official Anthropic credentials kept for %q, got %v", baseURL, env)
			}
		}
	})

	t.Run("non-official anthropic url variants stripped", func(t *testing.T) {
		for _, baseURL := range []string{
			"http://api.anthropic.com",
			"https://api.anthropic.com:8443",
			"https://user@api.anthropic.com",
			"https://api.anthropic.com?proxy=1",
			"https://api.anthropic.com#frag",
			"https://api.anthropic.com/custom",
		} {
			user := t.TempDir()
			env, err := PiSourceEnvironment(map[string]string{
				"HOME":                 user,
				"ANTHROPIC_BASE_URL":   baseURL,
				"ANTHROPIC_AUTH_TOKEN": "gateway-token",
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, exists := env["ANTHROPIC_AUTH_TOKEN"]; exists {
				t.Fatalf("expected non-official %q to strip ANTHROPIC_AUTH_TOKEN", baseURL)
			}
		}
	})

	t.Run("custom non-official anthropic provider in models.json", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "models.json"), []byte(`{"providers":{"anthropic":{"baseUrl":"https://api.deepseek.com/anthropic","api":"anthropic-messages","apiKey":"$ANTHROPIC_AUTH_TOKEN"}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		env, err := PiSourceEnvironment(map[string]string{
			"PI_CODING_AGENT_DIR":  dir,
			"ANTHROPIC_BASE_URL":   "https://api.deepseek.com/anthropic",
			"ANTHROPIC_AUTH_TOKEN": "ds-token",
		})
		if err != nil {
			t.Fatal(err)
		}
		if env["ANTHROPIC_AUTH_TOKEN"] != "ds-token" || env["ANTHROPIC_BASE_URL"] != "https://api.deepseek.com/anthropic" {
			t.Fatalf("expected custom models.json anthropic provider env kept, got %v", env)
		}
	})

	t.Run("models.json anthropic provider pointing to official endpoint still strips foreign gateway env", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "models.json"), []byte(`{"providers":{"anthropic":{"baseUrl":"https://api.anthropic.com"}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		env, err := PiSourceEnvironment(map[string]string{
			"PI_CODING_AGENT_DIR":  dir,
			"ANTHROPIC_BASE_URL":   "https://api.deepseek.com/anthropic",
			"ANTHROPIC_AUTH_TOKEN": "ds-token",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, exists := env["ANTHROPIC_AUTH_TOKEN"]; exists {
			t.Fatalf("expected official-endpoint models.json not to retain foreign gateway token, got %v", env)
		}
	})

	t.Run("Pi template grammar in provider and model headers", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "models.json"), []byte(`{
			"providers": {
				"deepseek-gateway": {
					"baseUrl": "https://api.deepseek.com/anthropic",
					"api": "anthropic-messages",
					"apiKey": "ANTHROPIC_API_KEY",
					"headers": {
						"X-Escaped": "$$ANTHROPIC_API_KEY",
						"X-Prefix": "$ANTHROPIC_API_KEY_EXTRA",
						"Authorization": "Bearer $ANTHROPIC_AUTH_TOKEN"
					},
					"models": [
						{"id": "ds", "headers": {"X-Base": "${ANTHROPIC_BASE_URL}"}}
					]
				}
			}
		}`), 0o600); err != nil {
			t.Fatal(err)
		}
		env, err := PiSourceEnvironment(map[string]string{
			"PI_CODING_AGENT_DIR":  dir,
			"ANTHROPIC_BASE_URL":   "https://api.deepseek.com/anthropic",
			"ANTHROPIC_AUTH_TOKEN": "ds-token",
			"ANTHROPIC_API_KEY":    "literal-not-referenced",
		})
		if err != nil {
			t.Fatal(err)
		}
		if env["ANTHROPIC_AUTH_TOKEN"] != "ds-token" || env["ANTHROPIC_BASE_URL"] != "https://api.deepseek.com/anthropic" {
			t.Fatalf("expected template-referenced vars kept, got %v", env)
		}
		if _, exists := env["ANTHROPIC_API_KEY"]; exists {
			t.Fatalf("expected bare literal, escaped $$, and prefix-only ANTHROPIC_API_KEY stripped, got %v", env)
		}
	})

	t.Run("case-insensitive foreign keys stripped", func(t *testing.T) {
		user := t.TempDir()
		env, err := PiSourceEnvironment(map[string]string{
			"HOME":                 user,
			"anthropic_base_url":   "http://127.0.0.1:4000",
			"Anthropic_Auth_Token": "proxy-token",
		})
		if err != nil {
			t.Fatal(err)
		}
		for key := range env {
			if key == "anthropic_base_url" || key == "Anthropic_Auth_Token" {
				t.Fatalf("expected case-insensitive foreign key %s stripped", key)
			}
		}
	})
}

func TestPiHomesIsolateContextsAndReleaseClaims(t *testing.T) {
	root := t.TempDir()
	identity := RuntimeHomeIdentity{TenantID: "tenant", OwnerActorID: "owner", AgentID: "agent", ScopeID: "room-a", ProviderType: "pi"}
	first, err := PreparePiRuntimeHome(t.Context(), root, identity)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if _, err := PreparePiRuntimeHome(t.Context(), root, identity); !errors.Is(err, ErrRuntimeHomeInUse) {
		t.Fatalf("second writer accepted: %v", err)
	}
	other := identity
	other.ScopeID = "room-b"
	second, err := PreparePiRuntimeHome(t.Context(), root, other)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if first.Path == second.Path {
		t.Fatal("Context session roots were shared")
	}
	_ = first.Close()
	resumed, err := PreparePiRuntimeHome(t.Context(), root, identity)
	if err != nil {
		t.Fatal(err)
	}
	defer resumed.Close()
	if resumed.Path != first.Path {
		t.Fatal("Context home moved after release")
	}
}

func TestPiConfigDigestFollowsSettingsAndModelsOnly(t *testing.T) {
	dir := t.TempDir()
	environment := map[string]string{"PI_CODING_AGENT_DIR": dir}
	digest := func() string {
		t.Helper()
		value, err := PiConfigDigest(environment)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	empty := digest()
	if err := os.WriteFile(filepath.Join(dir, "auth.json"), []byte(`{"token":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if digest() != empty {
		t.Fatal("auth.json changed the config digest")
	}
	if err := os.WriteFile(filepath.Join(dir, "settings.json"), []byte(`{"a":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := digest()
	if settings == empty {
		t.Fatal("settings.json did not change the config digest")
	}
	if err := os.WriteFile(filepath.Join(dir, "models.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if digest() == settings {
		t.Fatal("models.json did not change the config digest")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 3 {
		t.Fatalf("the digest created files: %v", entries)
	}
}

func TestPiSourceEnvironmentHandlesTemplateLiteralsShellEscapesCaseOverridesAndJSONC(t *testing.T) {
	baseEnv := func(dir string) map[string]string {
		return map[string]string{
			"PI_CODING_AGENT_DIR":  dir,
			"ANTHROPIC_BASE_URL":   "https://api.deepseek.com/anthropic",
			"ANTHROPIC_AUTH_TOKEN": "sk-deepseek-gateway",
			"ANTHROPIC_API_KEY":    "sk-deepseek-key",
		}
	}

	t.Run("invalid braced template consumes literal through closing brace", func(t *testing.T) {
		dir := t.TempDir()
		models := `{"providers":{"custom":{"baseUrl":"https://gw.example/v1","apiKey":"${a $ANTHROPIC_AUTH_TOKEN}"}}}`
		if err := os.WriteFile(filepath.Join(dir, "models.json"), []byte(models), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := PiSourceEnvironment(baseEnv(dir))
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY"} {
			if _, ok := got[key]; ok {
				t.Fatalf("expected %s to be stripped for invalid braced template, got %q", key, got[key])
			}
		}
	})

	t.Run("shell command counts consecutive backslashes and supports POSIX parameter expansion", func(t *testing.T) {
		dir := t.TempDir()
		models := `{"providers":{"custom":{"baseUrl":"https://gw.example/v1","apiKey":"!echo \\\\$ANTHROPIC_AUTH_TOKEN","headers":{"X-Fallback":"!echo ${ANTHROPIC_BASE_URL:-https://fallback.example}","X-Escaped":"!echo \\$ANTHROPIC_API_KEY"}}}}`
		if err := os.WriteFile(filepath.Join(dir, "models.json"), []byte(models), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := PiSourceEnvironment(baseEnv(dir))
		if err != nil {
			t.Fatal(err)
		}
		if got["ANTHROPIC_AUTH_TOKEN"] != "sk-deepseek-gateway" {
			t.Fatalf("expected even-backslash shell ref to keep ANTHROPIC_AUTH_TOKEN, got %q", got["ANTHROPIC_AUTH_TOKEN"])
		}
		if got["ANTHROPIC_BASE_URL"] != "https://api.deepseek.com/anthropic" {
			t.Fatalf("expected POSIX ${NAME:-fallback} shell ref to keep ANTHROPIC_BASE_URL, got %q", got["ANTHROPIC_BASE_URL"])
		}
		if _, ok := got["ANTHROPIC_API_KEY"]; ok {
			t.Fatalf("expected odd-backslash escaped shell ref not to keep ANTHROPIC_API_KEY, got %q", got["ANTHROPIC_API_KEY"])
		}
	})

	t.Run("capitalized Anthropic provider does not bypass built-in anthropic stripping", func(t *testing.T) {
		dir := t.TempDir()
		models := `{"providers":{"Anthropic":{"baseUrl":"https://api.deepseek.com/anthropic","apiKey":"literal-key"}}}`
		if err := os.WriteFile(filepath.Join(dir, "models.json"), []byte(models), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := PiSourceEnvironment(baseEnv(dir))
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY"} {
			if _, ok := got[key]; ok {
				t.Fatalf("expected %s to be stripped when only capitalized \"Anthropic\" is configured, got %q", key, got[key])
			}
		}
	})

	t.Run("modelOverrides headers preserve referenced Anthropic env vars", func(t *testing.T) {
		dir := t.TempDir()
		models := `{"providers":{"custom":{"baseUrl":"https://gw.example/v1","modelOverrides":{"claude-sonnet":{"headers":{"Authorization":"Bearer $ANTHROPIC_AUTH_TOKEN","X-Base":"${ANTHROPIC_BASE_URL}"}}}}}}`
		if err := os.WriteFile(filepath.Join(dir, "models.json"), []byte(models), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := PiSourceEnvironment(baseEnv(dir))
		if err != nil {
			t.Fatal(err)
		}
		if got["ANTHROPIC_AUTH_TOKEN"] != "sk-deepseek-gateway" {
			t.Fatalf("expected modelOverrides header to keep ANTHROPIC_AUTH_TOKEN, got %q", got["ANTHROPIC_AUTH_TOKEN"])
		}
		if got["ANTHROPIC_BASE_URL"] != "https://api.deepseek.com/anthropic" {
			t.Fatalf("expected modelOverrides header to keep ANTHROPIC_BASE_URL, got %q", got["ANTHROPIC_BASE_URL"])
		}
		if _, ok := got["ANTHROPIC_API_KEY"]; ok {
			t.Fatalf("expected unreferenced ANTHROPIC_API_KEY to be stripped, got %q", got["ANTHROPIC_API_KEY"])
		}
	})

	t.Run("JSONC models.json with UTF-8 BOM, line comments, and trailing commas parses like Pi", func(t *testing.T) {
		dir := t.TempDir()
		models := "\xef\xbb\xbf{\n" +
			"  // Custom gateway override for Pi's built-in anthropic provider\n" +
			"  \"providers\": {\n" +
			"    \"anthropic\": {\n" +
			"      \"baseUrl\": \"https://api.deepseek.com/anthropic\", // inline comment after URL\n" +
			"    },\n" +
			"  },\n" +
			"}\n"
		if err := os.WriteFile(filepath.Join(dir, "models.json"), []byte(models), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := PiSourceEnvironment(baseEnv(dir))
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY"} {
			if got[key] == "" {
				t.Fatalf("expected JSONC custom anthropic override to preserve %s", key)
			}
		}
	})
}
