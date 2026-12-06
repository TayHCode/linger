package workspace

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

const maxPiModelsConfigBytes = 1 << 20

// PiSourceEnvironment preserves one real auth.json path across Contexts, so
// Pi's native API-key/OAuth resolution and refresh locks remain authoritative.
// When ambient ANTHROPIC_BASE_URL points to a non-Anthropic endpoint (such as
// a Claude Code third-party gateway), it also strips ambient Anthropic gateway
// variables unless Pi's models.json overrides the anthropic provider or
// explicitly references them, because Pi's built-in anthropic provider ignores
// ANTHROPIC_BASE_URL and would send those credentials to api.anthropic.com.
func PiSourceEnvironment(environment map[string]string) (map[string]string, error) {
	result := make(map[string]string, len(environment)+1)
	for key, value := range environment {
		if strings.HasPrefix(strings.ToUpper(key), "TEAMHUB_") && key != "TEAMHUB_CONFIG" && key != "TEAMHUB_PROFILE" {
			continue
		}
		result[key] = value
	}
	root := strings.TrimSpace(result["PI_CODING_AGENT_DIR"])
	if root == "" {
		if result["HOME"] == "" {
			return nil, errors.New("Pi source directory requires Computer user HOME")
		}
		root = filepath.Join(result["HOME"], ".pi", "agent")
	}
	if !filepath.IsAbs(root) {
		return nil, errors.New("Pi source directory must be absolute")
	}
	// Resolve existing aliases once; never create per-Context auth symlinks.
	if canonical, err := filepath.EvalSymlinks(root); err == nil {
		root = canonical
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	result["PI_CODING_AGENT_DIR"] = filepath.Clean(root)
	stripForeignAnthropicGatewayEnv(result, result["PI_CODING_AGENT_DIR"])
	return result, nil
}

func stripForeignAnthropicGatewayEnv(env map[string]string, agentDir string) {
	hasForeignBase := false
	for key, value := range env {
		if strings.EqualFold(key, "ANTHROPIC_BASE_URL") && strings.TrimSpace(value) != "" && !isOfficialAnthropicBaseURL(value) {
			hasForeignBase = true
			break
		}
	}
	if !hasForeignBase {
		return
	}
	customAnthropic, referenced := piModelsAnthropicUsage(agentDir)
	if customAnthropic {
		return
	}
	for key := range env {
		upper := strings.ToUpper(key)
		switch upper {
		case "ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY":
			if !referenced[upper] {
				delete(env, key)
			}
		}
	}
}

func isOfficialAnthropicBaseURL(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return true
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") {
		return false
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	host := strings.TrimRight(strings.ToLower(parsed.Hostname()), ".")
	if host != "api.anthropic.com" {
		return false
	}
	if port := parsed.Port(); port != "" && port != "443" {
		return false
	}
	switch parsed.Path {
	case "", "/", "/v1", "/v1/":
		return true
	default:
		return false
	}
}

func piModelsAnthropicUsage(agentDir string) (bool, map[string]bool) {
	modelsPath := filepath.Join(agentDir, "models.json")
	// Stat before opening so a symlink to a FIFO or device never blocks the probe.
	info, err := os.Stat(modelsPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxPiModelsConfigBytes {
		return false, nil
	}
	file, err := os.Open(modelsPath)
	if err != nil {
		return false, nil
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxPiModelsConfigBytes+1))
	if err != nil || len(data) > maxPiModelsConfigBytes {
		return false, nil
	}
	var doc struct {
		Providers map[string]struct {
			BaseURL string            `json:"baseUrl"`
			APIKey  string            `json:"apiKey"`
			Headers map[string]string `json:"headers"`
			Models  []struct {
				Headers map[string]string `json:"headers"`
			} `json:"models"`
			ModelOverrides map[string]struct {
				Headers map[string]string `json:"headers"`
			} `json:"modelOverrides"`
		} `json:"providers"`
	}
	if json.Unmarshal(normalizePiJSONC(data), &doc) != nil || len(doc.Providers) == 0 {
		return false, nil
	}
	referenced := map[string]bool{}
	customAnthropic := false
	for name, entry := range doc.Providers {
		if name == "anthropic" &&
			strings.TrimSpace(entry.BaseURL) != "" &&
			!isOfficialAnthropicBaseURL(entry.BaseURL) {
			customAnthropic = true
		}
		recordPiAnthropicEnvRefs(entry.APIKey, referenced)
		for _, headerValue := range entry.Headers {
			recordPiAnthropicEnvRefs(headerValue, referenced)
		}
		for _, model := range entry.Models {
			for _, headerValue := range model.Headers {
				recordPiAnthropicEnvRefs(headerValue, referenced)
			}
		}
		for _, override := range entry.ModelOverrides {
			for _, headerValue := range override.Headers {
				recordPiAnthropicEnvRefs(headerValue, referenced)
			}
		}
	}
	return customAnthropic, referenced
}

// normalizePiJSONC strips a leading UTF-8 BOM, // line comments, and trailing
// commas outside string literals so Go's json.Unmarshal accepts the same
// JSONC subset that Pi's ModelConfig.load parses.
func normalizePiJSONC(data []byte) []byte {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	noComments := make([]byte, 0, len(data))
	inString := false
	escaped := false
	for i := 0; i < len(data); i++ {
		ch := data[i]
		if inString {
			noComments = append(noComments, ch)
			if escaped {
				escaped = false
			} else if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inString = false
			}
			continue
		}
		if ch == '"' {
			inString = true
			noComments = append(noComments, ch)
			continue
		}
		if ch == '/' && i+1 < len(data) && data[i+1] == '/' {
			i += 2
			for i < len(data) && data[i] != '\n' {
				i++
			}
			if i < len(data) {
				noComments = append(noComments, '\n')
			}
			continue
		}
		noComments = append(noComments, ch)
	}

	out := make([]byte, 0, len(noComments))
	inString = false
	escaped = false
	for i := 0; i < len(noComments); i++ {
		ch := noComments[i]
		if inString {
			out = append(out, ch)
			if escaped {
				escaped = false
			} else if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inString = false
			}
			continue
		}
		if ch == '"' {
			inString = true
			out = append(out, ch)
			continue
		}
		if ch == ',' {
			j := i + 1
			for j < len(noComments) && (noComments[j] == ' ' || noComments[j] == '\t' || noComments[j] == '\n' || noComments[j] == '\r') {
				j++
			}
			if j < len(noComments) && (noComments[j] == '}' || noComments[j] == ']') {
				continue
			}
		}
		out = append(out, ch)
	}
	return out
}

func isEnvIdentStartByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || b == '_'
}

func isEnvIdentByte(b byte) bool {
	return isEnvIdentStartByte(b) || (b >= '0' && b <= '9')
}

func isPiEnvName(name string) bool {
	if name == "" || !isEnvIdentStartByte(name[0]) {
		return false
	}
	for i := 1; i < len(name); i++ {
		if !isEnvIdentByte(name[i]) {
			return false
		}
	}
	return true
}

func isAnthropicGatewayEnvName(name string) bool {
	switch name {
	case "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL":
		return true
	default:
		return false
	}
}

// walkPiConfigValueTemplate walks Pi's non-command config-value template
// grammar ($NAME and ${NAME} read the environment, $$ and $! escape a literal
// character, and everything else — including invalid ${...} through its
// closing '}' — is literal), matching @earendil-works/pi-coding-agent's
// parseConfigValueTemplate. Returns false for "!command" values.
func walkPiConfigValueTemplate(value string, visit func(text string, isEnvVar bool) bool) bool {
	if strings.HasPrefix(value, "!") {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] != '$' || i+1 == len(value) {
			if !visit(value[i:i+1], false) {
				return true
			}
			continue
		}
		next := value[i+1]
		switch {
		case next == '$' || next == '!':
			if !visit(value[i+1:i+2], false) {
				return true
			}
			i++
		case next == '{':
			closing := strings.IndexByte(value[i+2:], '}')
			if closing < 0 {
				if !visit("$", false) {
					return true
				}
				continue
			}
			end := i + 2 + closing
			name := value[i+2 : end]
			if !isPiEnvName(name) {
				if !visit(value[i:end+1], false) {
					return true
				}
				i = end
				continue
			}
			if !visit(name, true) {
				return true
			}
			i = end
		default:
			if !isEnvIdentStartByte(next) {
				if !visit("$", false) {
					return true
				}
				continue
			}
			end := i + 2
			for end < len(value) && isEnvIdentByte(value[end]) {
				end++
			}
			if !visit(value[i+1:end], true) {
				return true
			}
			i = end - 1
		}
	}
	return true
}

// ExpandPiConfigValue expands Pi's config-value template against environment.
// A missing variable or a "!command" value yields an empty string.
func ExpandPiConfigValue(value string, environment map[string]string) string {
	var resolved strings.Builder
	missing := false
	ok := walkPiConfigValueTemplate(value, func(text string, isEnvVar bool) bool {
		if !isEnvVar {
			resolved.WriteString(text)
			return true
		}
		variable := environment[text]
		if variable == "" {
			missing = true
			return false
		}
		resolved.WriteString(variable)
		return true
	})
	if !ok || missing {
		return ""
	}
	return resolved.String()
}

// recordPiAnthropicEnvRefs records any Anthropic gateway environment variables
// referenced by a Pi config value, using Pi's template grammar for regular
// values and POSIX shell variable scanning for "!command" values.
func recordPiAnthropicEnvRefs(value string, referenced map[string]bool) {
	if strings.HasPrefix(value, "!") {
		recordShellAnthropicEnvRefs(value[1:], referenced)
		return
	}
	walkPiConfigValueTemplate(value, func(text string, isEnvVar bool) bool {
		if isEnvVar && isAnthropicGatewayEnvName(text) {
			referenced[text] = true
		}
		return true
	})
}

func recordShellAnthropicEnvRefs(command string, referenced map[string]bool) {
	for i := 0; i < len(command); i++ {
		if command[i] != '$' || i+1 == len(command) {
			continue
		}
		backslashes := 0
		for j := i - 1; j >= 0 && command[j] == '\\'; j-- {
			backslashes++
		}
		if backslashes%2 == 1 {
			continue
		}
		next := command[i+1]
		if next == '{' {
			start := i + 2
			if start < len(command) && (command[start] == '#' || command[start] == '!') {
				start++
			}
			if start >= len(command) || !isEnvIdentStartByte(command[start]) {
				continue
			}
			end := start + 1
			for end < len(command) && isEnvIdentByte(command[end]) {
				end++
			}
			if end < len(command) && !isEnvIdentByte(command[end]) && strings.IndexByte(command[end:], '}') >= 0 {
				name := command[start:end]
				if isAnthropicGatewayEnvName(name) {
					referenced[name] = true
				}
			}
			continue
		}
		if !isEnvIdentStartByte(next) {
			continue
		}
		end := i + 2
		for end < len(command) && isEnvIdentByte(command[end]) {
			end++
		}
		name := command[i+1 : end]
		if isAnthropicGatewayEnvName(name) {
			referenced[name] = true
		}
		i = end - 1
	}
}

// PiConfigDigest identifies the user's Pi settings.json and models.json in
// the agent directory PiSourceEnvironment chose. The Daemon reads them once
// while it prepares an Operation, so a parked Pi serves later Operations until
// the user's own edit changes them; auth.json is never read or moved.
func PiConfigDigest(environment map[string]string) (string, error) {
	dir := environment["PI_CODING_AGENT_DIR"]
	if dir == "" {
		return "", errors.New("Pi source directory is unavailable")
	}
	sum := sha256.New()
	for _, name := range []string{"settings.json", "models.json"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("Pi settings could not be read: %w", err)
		}
		// Length-prefixed records keep adjacent files from blurring.
		for _, value := range []string{name, string(data)} {
			var size [8]byte
			binary.BigEndian.PutUint64(size[:], uint64(len(value)))
			sum.Write(size[:])
			sum.Write([]byte(value))
		}
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

func PreparePiRuntimeHome(ctx context.Context, root string, identity RuntimeHomeIdentity) (*RuntimeHome, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if identity.ProviderType != "pi" {
		return nil, errors.New("Pi Runtime home identity is invalid")
	}
	home, err := claimRuntimeHome(root, identity)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(home.Path, "sessions"), 0o700); err != nil {
		_ = home.Close()
		return nil, err
	}
	return home, nil
}
