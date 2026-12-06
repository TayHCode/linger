package native

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/simplexai-labs/linger/apps/computer/local-daemon/internal/permission"
	"github.com/simplexai-labs/linger/apps/computer/local-daemon/internal/platform/privatefs"
	localworkspace "github.com/simplexai-labs/linger/apps/computer/local-daemon/internal/workspace"
)

const (
	// ACPProtocolName is the protocol identifier for Agent Client Protocol harnesses.
	ACPProtocolName = "acp"
	// ACPAuthOwnLogin leaves authentication to the harness's own local login state.
	ACPAuthOwnLogin = "own-login"
	// ACPAuthAPIKey enables ACP authenticate calls when a configured API key env is set.
	ACPAuthAPIKey = "api-key"

	maxACPDescriptorBytes      = 64 * 1024
	maxACPDescriptorNameRunes  = 120
	maxACPDescriptorIconRunes  = 256
	maxACPDescriptorModels     = 100
	customACPEventBuffer       = 256
	customACPProbeCatalogWait  = 250 * time.Millisecond
	customACPCancelCallTimeout = 2 * time.Second
)

var (
	acpHarnessIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

	// ErrACPProbePrepare marks failures preparing the isolated temporary
	// directory for a custom ACP harness probe.
	ErrACPProbePrepare = errors.New("ACP harness diagnostic environment could not be prepared")
)

// ACPStaticModel declares a static model entry in a user ACP harness descriptor.
type ACPStaticModel struct {
	ID                     string   `json:"id"`
	Label                  string   `json:"label,omitempty"`
	Default                bool     `json:"default,omitempty"`
	AllowedReasoningEffort []string `json:"allowed_reasoning_effort,omitempty"`
	DefaultReasoningEffort string   `json:"default_reasoning_effort,omitempty"`
	ContextWindow          int      `json:"context_window,omitempty"`
}

// ACPDescriptor defines a user-registered Agent Client Protocol harness loaded
// from ~/.linger/harnesses/*.json.
type ACPDescriptor struct {
	ID                   string            `json:"id"`
	Name                 string            `json:"name"`
	Icon                 string            `json:"icon,omitempty"`
	Protocol             string            `json:"protocol"`
	ProtocolVersion      int               `json:"protocolVersion,omitempty"`
	Command              string            `json:"command"`
	Args                 []string          `json:"args,omitempty"`
	Env                  map[string]string `json:"env,omitempty"`
	Auth                 string            `json:"auth,omitempty"`
	AuthMethodID         string            `json:"authMethodId,omitempty"`
	AuthEnv              []string          `json:"authEnv,omitempty"`
	CancelAsNotification *bool             `json:"cancelAsNotification,omitempty"`
	ModelConfigOption    string            `json:"modelConfigOption,omitempty"`
	EffortConfigOption   string            `json:"effortConfigOption,omitempty"`
	ModeConfigOption     string            `json:"modeConfigOption,omitempty"`
	Models               []ACPStaticModel  `json:"models,omitempty"`
}

// ACPDescriptorIssue records a per-file descriptor load or validation failure.
type ACPDescriptorIssue struct {
	Path string
	Err  error
}

// ACPProbeResult reports what probing a custom ACP harness observed during
// initialize and session/new.
type ACPProbeResult struct {
	AuthenticationRequired bool
	Models                 ModelList
	Modes                  []string
	DefaultMode            string
	Capabilities           acpCapabilities
}

// ValidHarnessID reports whether id is a valid runtime/harness identifier.
func ValidHarnessID(id string) bool {
	return acpHarnessIDPattern.MatchString(id)
}

// HarnessEnvPathKey returns the LINGER_<ID>_PATH environment variable name for
// any valid runtime or custom harness identifier, or "" when id is invalid.
func HarnessEnvPathKey(id string) string {
	if !ValidHarnessID(id) {
		return ""
	}
	normalized := strings.ToUpper(strings.ReplaceAll(id, "-", "_"))
	return "LINGER_" + normalized + "_PATH"
}

// DefaultHarnessDir returns the user-scoped custom harness directory
// (<home>/.linger/harnesses) derived from environment, or "" when no absolute
// home directory is present.
func DefaultHarnessDir(env map[string]string) string {
	home := strings.TrimSpace(localworkspace.EnvLookup(env, "HOME"))
	if home == "" && runtime.GOOS == "windows" {
		home = strings.TrimSpace(localworkspace.EnvLookup(env, "USERPROFILE"))
	}
	if home == "" || !filepath.IsAbs(home) {
		return ""
	}
	return filepath.Join(home, ".linger", "harnesses")
}

// Clone returns a deep copy of the descriptor.
func (d ACPDescriptor) Clone() ACPDescriptor {
	copied := d
	if d.Args != nil {
		copied.Args = slices.Clone(d.Args)
	}
	if d.Env != nil {
		copied.Env = maps.Clone(d.Env)
	}
	if d.AuthEnv != nil {
		copied.AuthEnv = slices.Clone(d.AuthEnv)
	}
	if d.CancelAsNotification != nil {
		value := *d.CancelAsNotification
		copied.CancelAsNotification = &value
	}
	if d.Models != nil {
		copied.Models = make([]ACPStaticModel, len(d.Models))
		for i, model := range d.Models {
			copied.Models[i] = model
			if model.AllowedReasoningEffort != nil {
				copied.Models[i].AllowedReasoningEffort = slices.Clone(model.AllowedReasoningEffort)
			}
		}
	}
	return copied
}

func (d ACPDescriptor) effectiveProtocolVersion() int {
	if d.ProtocolVersion <= 0 {
		return acpProtocolVersion
	}
	return d.ProtocolVersion
}

func (d ACPDescriptor) effectiveCancelAsNotification() bool {
	if d.CancelAsNotification == nil {
		return true
	}
	return *d.CancelAsNotification
}

func (d ACPDescriptor) effectiveModelConfigOption() string {
	if strings.TrimSpace(d.ModelConfigOption) != "" {
		return strings.TrimSpace(d.ModelConfigOption)
	}
	return "model"
}

func (d ACPDescriptor) effectiveAuthMode() string {
	if strings.TrimSpace(d.Auth) == "" {
		return ACPAuthOwnLogin
	}
	return strings.TrimSpace(d.Auth)
}

func (d ACPDescriptor) displayName() string {
	if strings.TrimSpace(d.Name) != "" {
		return strings.TrimSpace(d.Name)
	}
	return d.ID
}

// Validate checks every structural and safety invariant of a custom ACP
// descriptor.
func (d ACPDescriptor) Validate() error {
	if !ValidHarnessID(d.ID) {
		return fmt.Errorf("harness id %q must match %s", d.ID, acpHarnessIDPattern.String())
	}
	if Supports(d.ID) {
		return fmt.Errorf("harness id %q conflicts with a built-in runtime", d.ID)
	}
	name := strings.TrimSpace(d.Name)
	if name == "" || len([]rune(name)) > maxACPDescriptorNameRunes {
		return errors.New("harness name must be non-empty and at most 120 characters")
	}
	if len([]rune(d.Icon)) > maxACPDescriptorIconRunes || strings.ContainsRune(d.Icon, 0) {
		return errors.New("harness icon is invalid")
	}
	if d.Protocol != ACPProtocolName {
		return fmt.Errorf("harness protocol %q is unsupported (must be %q)", d.Protocol, ACPProtocolName)
	}
	if d.ProtocolVersion != 0 && d.ProtocolVersion != acpProtocolVersion {
		return fmt.Errorf("harness protocolVersion %d is unsupported (must be %d)", d.ProtocolVersion, acpProtocolVersion)
	}
	if err := validateDescriptorCommand(d.Command); err != nil {
		return err
	}
	for _, arg := range d.Args {
		if strings.ContainsRune(arg, 0) {
			return errors.New("harness args must not contain NUL bytes")
		}
	}
	for key, val := range d.Env {
		if err := validateDescriptorEnvKey(key); err != nil {
			return err
		}
		if strings.ContainsRune(val, 0) {
			return fmt.Errorf("harness env %q value must not contain NUL bytes", key)
		}
	}
	switch d.effectiveAuthMode() {
	case ACPAuthOwnLogin:
	case ACPAuthAPIKey:
		if strings.TrimSpace(d.AuthMethodID) == "" {
			return errors.New("harness authMethodId is required when auth is api-key")
		}
		if len(d.AuthEnv) == 0 {
			return errors.New("harness authEnv must list at least one environment variable when auth is api-key")
		}
		for _, envKey := range d.AuthEnv {
			if err := validateDescriptorEnvKey(envKey); err != nil {
				return fmt.Errorf("harness authEnv: %w", err)
			}
		}
	default:
		return fmt.Errorf("harness auth %q is unsupported (must be %q or %q)", d.Auth, ACPAuthOwnLogin, ACPAuthAPIKey)
	}
	if len(d.Models) > maxACPDescriptorModels {
		return fmt.Errorf("harness models exceeds maximum of %d", maxACPDescriptorModels)
	}
	seenModels := make(map[string]struct{}, len(d.Models))
	for _, model := range d.Models {
		id := strings.TrimSpace(model.ID)
		if id == "" || id != model.ID {
			return errors.New("harness static model id must be non-empty without surrounding whitespace")
		}
		if _, dup := seenModels[id]; dup {
			return fmt.Errorf("harness static model id %q is duplicated", id)
		}
		seenModels[id] = struct{}{}
		if model.ContextWindow < 0 {
			return fmt.Errorf("harness static model %q has negative context_window", id)
		}
		for _, effort := range model.AllowedReasoningEffort {
			if !ValidEffortToken(effort) {
				return fmt.Errorf("harness static model %q has invalid reasoning effort %q", id, effort)
			}
		}
		if model.DefaultReasoningEffort != "" && !slices.Contains(model.AllowedReasoningEffort, model.DefaultReasoningEffort) {
			return fmt.Errorf("harness static model %q default_reasoning_effort %q is not in allowed_reasoning_effort", id, model.DefaultReasoningEffort)
		}
	}
	return nil
}

func validateDescriptorCommand(command string) error {
	if command == "" || strings.TrimSpace(command) != command || strings.ContainsRune(command, 0) {
		return errors.New("harness command must be non-empty without surrounding whitespace")
	}
	if filepath.IsAbs(command) {
		return nil
	}
	// Reject relative paths (including "./cli", "../cli", "dir/cli", and
	// Windows drive-relative paths like "C:cli"): descriptors must name either
	// an absolute executable path or a bare command name resolved via PATH.
	if command == "." || command == ".." || strings.ContainsAny(command, "/\\") || filepath.VolumeName(command) != "" {
		return fmt.Errorf("harness command %q must be an absolute path or a bare executable name", command)
	}
	return nil
}

func validateDescriptorEnvKey(key string) error {
	if key == "" || strings.TrimSpace(key) != key || strings.ContainsAny(key, "=\x00") {
		return fmt.Errorf("invalid environment variable name %q", key)
	}
	upper := strings.ToUpper(key)
	for _, reserved := range []string{"LINGER_", "TEAMHUB_", "RUNNER_GATEWAY_", "MIRROR_"} {
		if strings.HasPrefix(upper, reserved) {
			return fmt.Errorf("harness env %q cannot set reserved prefix %s", key, reserved)
		}
	}
	if upper == "SERVICE_TOKEN" {
		return fmt.Errorf("harness env %q cannot set reserved variable SERVICE_TOKEN", key)
	}
	return nil
}

// ParseACPDescriptor decodes and validates one JSON harness descriptor.
func ParseACPDescriptor(raw []byte) (ACPDescriptor, error) {
	if len(raw) == 0 || len(raw) > maxACPDescriptorBytes {
		return ACPDescriptor{}, fmt.Errorf("harness descriptor size must be between 1 and %d bytes", maxACPDescriptorBytes)
	}
	var descriptor ACPDescriptor
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&descriptor); err != nil {
		return ACPDescriptor{}, fmt.Errorf("decode harness descriptor: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return ACPDescriptor{}, errors.New("harness descriptor contains trailing content")
	}
	if err := descriptor.Validate(); err != nil {
		return ACPDescriptor{}, err
	}
	return descriptor, nil
}

// LoadACPDescriptors loads user-scoped *.json ACP harness descriptors from
// dir. Missing directories return no descriptors and no error. Directory-level
// scope or safety violations return an error; individual invalid descriptor
// files are reported in issues without blocking valid sibling descriptors.
func LoadACPDescriptors(dir string) ([]ACPDescriptor, []ACPDescriptorIssue, error) {
	cleaned := strings.TrimSpace(dir)
	if cleaned == "" {
		return nil, nil, nil
	}
	if !filepath.IsAbs(cleaned) {
		return nil, nil, errors.New("harness descriptor directory must be an absolute path")
	}
	cleaned = filepath.Clean(cleaned)
	if err := checkHarnessDirAncestors(cleaned); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil
		}
		return nil, nil, fmt.Errorf("harness descriptor directory is unsafe: %w", err)
	}
	entries, err := os.ReadDir(cleaned)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(strings.ToLower(name), ".json") {
			continue
		}
		names = append(names, name)
	}
	slices.Sort(names)

	descriptors := make([]ACPDescriptor, 0, len(names))
	var issues []ACPDescriptorIssue
	seen := make(map[string]string, len(names))
	for _, name := range names {
		fullPath := filepath.Join(cleaned, name)
		raw, readErr := readDescriptorFile(fullPath)
		if readErr != nil {
			issues = append(issues, ACPDescriptorIssue{Path: fullPath, Err: readErr})
			continue
		}
		descriptor, parseErr := ParseACPDescriptor(raw)
		if parseErr != nil {
			issues = append(issues, ACPDescriptorIssue{Path: fullPath, Err: parseErr})
			continue
		}
		if prev, dup := seen[descriptor.ID]; dup {
			issues = append(issues, ACPDescriptorIssue{
				Path: fullPath,
				Err:  fmt.Errorf("duplicate harness id %q (already defined in %s)", descriptor.ID, filepath.Base(prev)),
			})
			continue
		}
		seen[descriptor.ID] = fullPath
		descriptors = append(descriptors, descriptor)
	}
	return descriptors, issues, nil
}

func checkHarnessDirAncestors(cleaned string) error {
	parent := filepath.Dir(cleaned)
	if filepath.Base(parent) == ".linger" {
		if err := privatefs.CheckPath(parent, "directory", false); err != nil {
			return err
		}
	}
	return privatefs.CheckPath(cleaned, "directory", false)
}

func readDescriptorFile(path string) ([]byte, error) {
	file, err := privatefs.OpenRead(path, false)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxACPDescriptorBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxACPDescriptorBytes {
		return nil, fmt.Errorf("harness descriptor exceeds %d bytes", maxACPDescriptorBytes)
	}
	return data, nil
}

func mergeDescriptorEnv(base, overlay map[string]string) map[string]string {
	merged := make(map[string]string, len(base)+len(overlay))
	for key, val := range base {
		merged[key] = val
	}
	for key, val := range overlay {
		if runtime.GOOS == "windows" {
			for existing := range merged {
				if strings.EqualFold(existing, key) {
					delete(merged, existing)
				}
			}
		}
		merged[key] = val
	}
	return merged
}

// ProbeCustomACP launches a custom ACP harness inside a private temporary
// directory, runs initialize and session/new, extracts its advertised models
// and modes, and confirms process-tree exit before returning.
func ProbeCustomACP(ctx context.Context, descriptor ACPDescriptor, inv Invocation, tempBase string) (ACPProbeResult, error) {
	if err := descriptor.Validate(); err != nil {
		return ACPProbeResult{}, err
	}
	workDir, removeRoot, err := localworkspace.PrivateTempRoot(tempBase, "linger-acp-probe-")
	if err != nil {
		return ACPProbeResult{}, fmt.Errorf("%w: %w", ErrACPProbePrepare, err)
	}
	defer func() { _ = removeRoot() }()

	env := mergeDescriptorEnv(invocationEnvironment(inv), descriptor.Env)
	mergedInv := inv.WithEnvironment(env)
	observer := newCustomACPProbeObserver(descriptor.effectiveModelConfigOption())
	proc, err := startACPWithArgs(mergedInv, descriptor.ID, workDir, nil, observer.handle, descriptor.Args...)
	if err != nil {
		return ACPProbeResult{}, err
	}

	var result ACPProbeResult
	exchangeErr := func() error {
		caps, err := acpInitializeFor(ctx, proc.conn, descriptor.displayName(), descriptor.effectiveProtocolVersion())
		if err != nil {
			return err
		}
		result.Capabilities = caps

		authMethod := ""
		var authEnv []string
		if descriptor.effectiveAuthMode() == ACPAuthAPIKey {
			authMethod = descriptor.AuthMethodID
			authEnv = descriptor.AuthEnv
		}
		raw, err := acpOpenSessionWithAuth(ctx, proc.conn, env, authMethod, authEnv, func() (json.RawMessage, error) {
			return proc.conn.call(ctx, "session/new", map[string]any{"cwd": workDir, "mcpServers": []any{}})
		})
		if acpNeedsAuth(err) {
			result.AuthenticationRequired = true
			return nil
		}
		if err != nil {
			return err
		}
		var session acpSession
		if json.Unmarshal(raw, &session) != nil || session.SessionID == "" {
			return fmt.Errorf("%s session/new returned no session", descriptor.displayName())
		}
		if len(customACPModelsFromSession(descriptor, session).Models) == 0 {
			if updated, ok := observer.waitConfigOptions(ctx, session.SessionID, customACPProbeCatalogWait); ok {
				session.ConfigOptions = updated
			}
		}
		result.Models = customACPCatalog(descriptor, session)
		result.Modes, result.DefaultMode = customACPModes(descriptor, session)
		return nil
	}()
	if !proc.stop() && exchangeErr == nil {
		exchangeErr = fmt.Errorf("%s probe process did not exit", descriptor.displayName())
	}
	return result, exchangeErr
}

type customACPProbeObserver struct {
	modelOptionID string
	mu            sync.Mutex
	options       map[string][]acpConfigOption
	notifyCh      chan struct{}
}

func newCustomACPProbeObserver(modelOptionID string) *customACPProbeObserver {
	return &customACPProbeObserver{
		modelOptionID: modelOptionID,
		options:       map[string][]acpConfigOption{},
		notifyCh:      make(chan struct{}, 1),
	}
}

func (o *customACPProbeObserver) handle(frame acpFrame) {
	if frame.Method != "session/update" {
		return
	}
	var envelope struct {
		SessionID string `json:"sessionId"`
		Update    struct {
			SessionUpdate string            `json:"sessionUpdate"`
			ConfigOptions []acpConfigOption `json:"configOptions"`
		} `json:"update"`
	}
	if json.Unmarshal(frame.Params, &envelope) != nil || envelope.SessionID == "" {
		return
	}
	if envelope.Update.SessionUpdate != "config_option_update" {
		return
	}
	if findACPConfigOption(envelope.Update.ConfigOptions, o.modelOptionID, "model") == nil {
		return
	}
	o.mu.Lock()
	o.options[envelope.SessionID] = envelope.Update.ConfigOptions
	o.mu.Unlock()
	select {
	case o.notifyCh <- struct{}{}:
	default:
	}
}

func (o *customACPProbeObserver) waitConfigOptions(ctx context.Context, sessionID string, wait time.Duration) ([]acpConfigOption, bool) {
	check := func() ([]acpConfigOption, bool) {
		o.mu.Lock()
		defer o.mu.Unlock()
		opts := o.options[sessionID]
		return opts, len(opts) > 0
	}
	if opts, ok := check(); ok {
		return opts, true
	}
	if wait <= 0 {
		return nil, false
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		select {
		case <-o.notifyCh:
			if opts, ok := check(); ok {
				return opts, true
			}
		case <-timer.C:
			return check()
		case <-ctx.Done():
			return check()
		}
	}
}

func findACPConfigOption(options []acpConfigOption, id, category string) *acpConfigOption {
	if id != "" {
		for i := range options {
			if options[i].ID == id {
				return &options[i]
			}
		}
	}
	if category != "" {
		for i := range options {
			if options[i].Category == category {
				return &options[i]
			}
		}
	}
	return nil
}

func customACPCatalog(descriptor ACPDescriptor, session acpSession) ModelList {
	discovered := customACPModelsFromSession(descriptor, session)
	if len(discovered.Models) > 0 {
		return discovered
	}
	return customACPStaticCatalog(descriptor)
}

func customACPModelsFromSession(descriptor ACPDescriptor, session acpSession) ModelList {
	var catalog catalogModels
	effortSupport := customACPEffortSupport(descriptor, session.ConfigOptions)
	if opt := findACPConfigOption(session.ConfigOptions, descriptor.effectiveModelConfigOption(), "model"); opt != nil && len(opt.Options) > 0 {
		for _, entry := range opt.Options {
			catalog.add(ModelOption{
				ID:       entry.Value,
				Label:    entry.Name,
				Provider: descriptor.ID,
				Default:  entry.Value == opt.CurrentValue,
				Effort:   effortSupport,
			})
		}
		return catalog.list()
	}
	if session.Models != nil && len(session.Models.AvailableModels) > 0 {
		for _, entry := range session.Models.AvailableModels {
			catalog.add(ModelOption{
				ID:       entry.ModelID,
				Label:    entry.Name,
				Provider: descriptor.ID,
				Default:  entry.ModelID == session.Models.CurrentModelID,
				Effort:   effortSupport,
			})
		}
	}
	return catalog.list()
}

func customACPEffortSupport(descriptor ACPDescriptor, options []acpConfigOption) *EffortSupport {
	optionID := strings.TrimSpace(descriptor.EffortConfigOption)
	if optionID == "" {
		return nil
	}
	opt := findACPConfigOption(options, optionID, "")
	if opt == nil || len(opt.Options) == 0 {
		return nil
	}
	var efforts effortCatalog
	for _, entry := range opt.Options {
		if ValidEffortToken(entry.Value) {
			efforts.add(entry.Value, entry.Name)
		}
	}
	return efforts.support(opt.CurrentValue)
}

func customACPStaticCatalog(descriptor ACPDescriptor) ModelList {
	var catalog catalogModels
	for _, entry := range descriptor.Models {
		var efforts effortCatalog
		for _, level := range entry.AllowedReasoningEffort {
			efforts.add(level, "")
		}
		catalog.add(ModelOption{
			ID:            entry.ID,
			Label:         entry.Label,
			Provider:      descriptor.ID,
			Default:       entry.Default,
			Effort:        efforts.support(entry.DefaultReasoningEffort),
			ContextWindow: entry.ContextWindow,
		})
	}
	return catalog.list()
}

func customACPModes(descriptor ACPDescriptor, session acpSession) ([]string, string) {
	optionID := strings.TrimSpace(descriptor.ModeConfigOption)
	if optionID == "" {
		return nil, ""
	}
	opt := findACPConfigOption(session.ConfigOptions, optionID, "")
	if opt == nil || len(opt.Options) == 0 {
		return nil, ""
	}
	modes := make([]string, 0, len(opt.Options))
	for _, entry := range opt.Options {
		if trimmed := strings.TrimSpace(entry.Value); trimmed != "" && !slices.Contains(modes, trimmed) {
			modes = append(modes, trimmed)
		}
	}
	return modes, strings.TrimSpace(opt.CurrentValue)
}

type customACPRuntime struct {
	profile    Profile
	descriptor ACPDescriptor
}

func newCustomACPRuntime(profile Profile, descriptor ACPDescriptor) Runtime {
	return &customACPRuntime{
		profile:    profile,
		descriptor: descriptor.Clone(),
	}
}

func (r *customACPRuntime) resolveProgram() (string, error) {
	program := strings.TrimSpace(r.profile.Program)
	if program == "" {
		program = r.descriptor.Command
	}
	if filepath.IsAbs(program) {
		return program, nil
	}
	return exec.LookPath(program)
}

func (r *customACPRuntime) Start(ctx context.Context, prompt string, spec RunSpec) (*Run, error) {
	if spec.AssignSessionID != "" {
		return nil, fmt.Errorf("%s names its own sessions", r.descriptor.displayName())
	}
	if len(spec.ComputerArgs) > 0 || len(spec.AgentArgs) > 0 {
		return nil, fmt.Errorf("%s accepts no custom launch arguments", r.descriptor.displayName())
	}
	if spec.Dir == "" || !filepath.IsAbs(spec.Dir) {
		return nil, fmt.Errorf("%s requires an absolute working directory", r.descriptor.displayName())
	}
	if spec.PrepareOnly {
		return nil, ErrProviderPrepareNotEligible
	}
	if strings.TrimSpace(prompt) == "" {
		return nil, fmt.Errorf("%s requires a non-empty prompt", r.descriptor.displayName())
	}
	mcpConfig := mcpNamespace(spec.MCPServers)
	servers, err := acpMCPServers(mcpConfig)
	if err != nil {
		return nil, err
	}
	program, err := r.resolveProgram()
	if err != nil {
		return nil, err
	}
	var releaseTemp func() error
	if r.profile.RetainProcessTemp != nil {
		if releaseTemp, err = r.profile.RetainProcessTemp(); err != nil {
			return nil, fmt.Errorf("%s process temp directory could not be retained: %w", r.descriptor.displayName(), err)
		}
	}
	runCtx, cancel := budgetContext(ctx, spec.Budget)
	childEnv := mergeDescriptorEnv(r.profile.Env, r.descriptor.Env)
	turn := &customACPTurn{
		descriptor: r.descriptor,
		profile:    r.profile,
		spec:       spec,
		env:        childEnv,
		runCtx:     runCtx,
		cancel:     cancel,
		turnID:     r.descriptor.ID + "-turn-" + piRandomHex(12),
		procReady:  make(chan struct{}),
		events:     make(chan Event, customACPEventBuffer),
		outcome:    make(chan Outcome, 1),
		tools:      map[string]BackgroundTool{},
		requests:   newModelRequestClock(GranularityDelta),
	}
	proc, err := startACPWithArgs(profileInvocation(program, nil, childEnv), r.descriptor.ID, spec.Dir, r.profile.Logger, turn.handle, r.descriptor.Args...)
	if err != nil {
		cancel()
		if releaseTemp != nil {
			_ = releaseTemp()
		}
		return nil, err
	}
	proc.releaseTemp = releaseTemp
	turn.proc = proc
	close(turn.procReady)
	spec.Readiness.spawned()
	spec.Readiness.session(spec.ResumeID != "")
	go turn.drive(prompt, servers)
	return &Run{Events: turn.events, Outcome: turn.outcome}, nil
}

type customACPTurn struct {
	descriptor ACPDescriptor
	profile    Profile
	spec       RunSpec
	env        map[string]string
	proc       *acpProcess
	procReady  chan struct{}
	runCtx     context.Context
	cancel     context.CancelFunc
	turnID     string

	events       chan Event
	outcome      chan Outcome
	emitMu       sync.RWMutex
	eventsClosed bool
	requests     *modelRequestClock

	mu              sync.Mutex
	prompting       bool
	replayedPrompts int
	sessionID       string
	textID          string
	output          strings.Builder
	tools           map[string]BackgroundTool
}

func (t *customACPTurn) emit(event Event) {
	t.emitMu.RLock()
	defer t.emitMu.RUnlock()
	if t.eventsClosed {
		return
	}
	select {
	case t.events <- event:
	case <-t.runCtx.Done():
	}
}

func (t *customACPTurn) finish(outcome Outcome) {
	t.cancel()
	t.emitMu.Lock()
	if !t.eventsClosed {
		t.eventsClosed = true
		close(t.events)
	}
	t.emitMu.Unlock()
	t.outcome <- outcome
	close(t.outcome)
}

func (t *customACPTurn) drive(prompt string, servers []any) {
	outcome := t.exchange(prompt, servers)
	if status := interruptedStatus(t.runCtx); status != "" && outcome.Status != statusCompleted {
		outcome.Status, outcome.FailureCode, outcome.Diagnostics = status, "", RuntimeFailureDiagnostics{}
		if outcome.Error == "" {
			outcome.Error = t.descriptor.displayName() + " turn was " + status
		}
		if outcome.PublicDetail == "" {
			outcome.PublicDetail = outcome.Error
		}
	}
	t.mu.Lock()
	outcome.SessionID = t.sessionID
	t.mu.Unlock()
	exitedBeforeStop := !t.proc.alive()
	confirmed := t.proc.stop()
	outcome.ExitConfirmed = confirmed
	outcome.ExitUnconfirmed = !confirmed
	if outcome.Status == statusFailed && exitedBeforeStop && t.proc.cmd.ProcessState != nil {
		mergeProcessExitDiagnostics(&outcome.Diagnostics, t.proc.cmd.ProcessState)
	}
	t.finish(outcome)
}

func (t *customACPTurn) exchange(prompt string, servers []any) Outcome {
	started := time.Now()
	conn, spec := t.proc.conn, t.spec
	label := t.descriptor.displayName()
	failed := func(code, message string) Outcome {
		return Outcome{
			Status:       statusFailed,
			FailureCode:  code,
			Error:        message,
			PublicDetail: message,
			ElapsedMs:    time.Since(started).Milliseconds(),
		}
	}
	resumed := spec.ResumeID != ""
	startedEarly := resumed && spec.ExposeTurnStarted
	if startedEarly {
		t.emitStarted(spec.ResumeID, started)
	}

	caps, err := acpInitializeFor(t.runCtx, conn, label, t.descriptor.effectiveProtocolVersion())
	if err != nil {
		return failed("protocol_incompatible", label+" ACP handshake failed: "+err.Error())
	}

	method := "session/new"
	if resumed {
		if caps.SessionResume {
			method = "session/resume"
		} else {
			method = "session/load"
		}
	}
	params := map[string]any{"cwd": spec.Dir, "mcpServers": servers}
	if resumed {
		params["sessionId"] = spec.ResumeID
	}

	authMethod := ""
	var authEnv []string
	if t.descriptor.effectiveAuthMode() == ACPAuthAPIKey {
		authMethod = t.descriptor.AuthMethodID
		authEnv = t.descriptor.AuthEnv
	}
	raw, err := acpOpenSessionWithAuth(t.runCtx, conn, t.env, authMethod, authEnv, func() (json.RawMessage, error) {
		return conn.call(t.runCtx, method, params)
	})
	if acpNeedsAuth(err) {
		return failed("authentication_required", label+" sign-in is required")
	}
	var refused *acpError
	switch {
	case resumed && errors.As(err, &refused):
		outcome := failed("session_not_found", label+" could not load session "+spec.ResumeID+": "+err.Error())
		outcome.ResumeRefused = true
		return outcome
	case err != nil:
		return failed("", label+" "+method+" failed: "+err.Error())
	case method == "session/load":
		t.mu.Lock()
		replayed := t.replayedPrompts
		t.mu.Unlock()
		if replayed == 0 {
			outcome := failed("session_not_found", label+" has no stored session "+spec.ResumeID)
			outcome.ResumeRefused = true
			return outcome
		}
	}
	var session acpSession
	if json.Unmarshal(raw, &session) != nil || session.SessionID == "" {
		if !resumed {
			return failed("", label+" "+method+" returned no session")
		}
		session.SessionID = spec.ResumeID
	}
	sessionID := session.SessionID
	t.mu.Lock()
	t.sessionID = sessionID
	t.mu.Unlock()

	modelConfigID := t.descriptor.effectiveModelConfigOption()
	if opt := findACPConfigOption(session.ConfigOptions, modelConfigID, "model"); opt != nil && opt.ID != "" {
		modelConfigID = opt.ID
	}
	if spec.Model != "" {
		if _, err := conn.call(t.runCtx, "session/set_config_option", map[string]any{
			"sessionId": sessionID,
			"configId":  modelConfigID,
			"value":     spec.Model,
		}); err != nil {
			return failed(acpOptionFailure(err), label+" model "+spec.Model+" could not be selected: "+err.Error())
		}
	}
	if spec.Effort != "" && strings.TrimSpace(t.descriptor.EffortConfigOption) != "" {
		if _, err := conn.call(t.runCtx, "session/set_config_option", map[string]any{
			"sessionId": sessionID,
			"configId":  strings.TrimSpace(t.descriptor.EffortConfigOption),
			"value":     spec.Effort,
		}); err != nil {
			return failed(acpOptionFailure(err), label+" reasoning effort "+spec.Effort+" could not be selected: "+err.Error())
		}
	}

	t.mu.Lock()
	t.prompting = true
	t.mu.Unlock()
	dispatched := time.Now()
	if !startedEarly {
		t.emitStarted(sessionID, dispatched)
	}

	promptBlocks := make([]any, 0, 2)
	if !resumed && strings.TrimSpace(spec.SystemPrompt) != "" {
		promptBlocks = append(promptBlocks, map[string]any{"type": "text", "text": spec.SystemPrompt})
	}
	promptBlocks = append(promptBlocks, map[string]any{"type": "text", "text": prompt})

	if t.runCtx.Err() != nil {
		return failed("", label+" session/prompt failed: "+t.runCtx.Err().Error())
	}
	t.requests.begin("", time.Now())
	promptRaw, promptErr := acpCallCtx(t.runCtx, conn, "session/prompt", map[string]any{
		"sessionId": sessionID,
		"prompt":    promptBlocks,
	})
	if promptErr != nil {
		if t.runCtx.Err() != nil {
			t.sendCancel(sessionID)
			return failed("", label+" session/prompt failed: "+t.runCtx.Err().Error())
		}
		if errors.Is(promptErr, errACPClosed) {
			return failed("", label+" exited before the turn finished")
		}
		code, diag := acpErrorFailure(promptErr)
		outcome := failed(code, label+" session/prompt failed: "+promptErr.Error())
		outcome.Diagnostics = diag
		return outcome
	}

	modelName := spec.Model
	if modelName == "" {
		modelName = acpConfigValue(session.ConfigOptions, t.descriptor.effectiveModelConfigOption())
	}
	if modelName == "" {
		modelName = t.descriptor.ID + "-default"
	}

	var result struct {
		StopReason string             `json:"stopReason"`
		Usage      *antigravityTokens `json:"usage"`
	}
	_ = json.Unmarshal(promptRaw, &result)

	outcome := Outcome{ElapsedMs: time.Since(started).Milliseconds()}
	if result.Usage != nil {
		count := result.Usage.count()
		outcome.Usage = map[string]TokenCount{modelName: count}
		outcome.LastUsage = map[string]TokenCount{modelName: count}
		now := time.Now()
		response := t.requests.respond(ModelResponse{Model: modelName, Usage: count}, now)
		t.emit(Event{Kind: EventModelResponse, ObservedAt: now, Response: &response})
	}

	t.mu.Lock()
	outcome.Output = t.output.String()
	t.mu.Unlock()

	switch result.StopReason {
	case "end_turn", "":
		outcome.Status = statusCompleted
	case "cancelled":
		outcome.Status = statusAborted
		outcome.Error = label + " turn was cancelled"
	default:
		outcome.Status = statusFailed
		outcome.Error = label + " stopped the turn: " + result.StopReason
		outcome.PublicDetail = outcome.Error
	}
	return outcome
}

// acpCallCtx runs conn.call off the caller goroutine so a stalled child whose
// stdin pipe is full cannot block cancellation before proc.stop closes stdin.
func acpCallCtx(ctx context.Context, conn *acpConn, method string, params any) (json.RawMessage, error) {
	type callResult struct {
		raw json.RawMessage
		err error
	}
	done := make(chan callResult, 1)
	go func() {
		raw, err := conn.call(ctx, method, params)
		done <- callResult{raw: raw, err: err}
	}()
	select {
	case res := <-done:
		return res.raw, res.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (t *customACPTurn) sendCancel(sessionID string) {
	params := map[string]any{"sessionId": sessionID}
	done := make(chan struct{})
	budget := customACPCancelCallTimeout
	if t.descriptor.effectiveCancelAsNotification() {
		budget = 500 * time.Millisecond
		go func() {
			defer close(done)
			_ = t.proc.conn.notify("session/cancel", params)
		}()
	} else {
		go func() {
			defer close(done)
			cancelCtx, cancel := context.WithTimeout(context.Background(), customACPCancelCallTimeout)
			defer cancel()
			_, _ = t.proc.conn.call(cancelCtx, "session/cancel", params)
		}()
	}
	timer := time.NewTimer(budget)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

func (t *customACPTurn) emitStarted(sessionID string, at time.Time) {
	if !t.spec.ExposeTurnStarted {
		return
	}
	reused := false
	t.emit(Event{Kind: EventStatus, Status: "running", TurnID: t.turnID, SessionID: sessionID, ProcessReused: &reused, SentAt: at})
}

func (t *customACPTurn) handle(frame acpFrame) {
	<-t.procReady
	switch frame.Method {
	case "session/update":
		t.handleUpdate(frame.Params, time.Now())
	case "session/request_permission":
		go t.handlePermission(frame)
	default:
		if len(frame.ID) > 0 {
			_ = t.proc.conn.respondError(frame.ID, -32601, "method not supported by Linger")
		}
	}
}

func (t *customACPTurn) handleUpdate(params json.RawMessage, observed time.Time) {
	var envelope struct {
		Update acpUpdate `json:"update"`
	}
	if json.Unmarshal(params, &envelope) != nil {
		return
	}
	update := envelope.Update
	t.mu.Lock()
	prompting := t.prompting
	if !prompting && update.SessionUpdate == "user_message_chunk" {
		t.replayedPrompts++
	}
	t.mu.Unlock()
	if !prompting {
		return
	}
	switch update.SessionUpdate {
	case "agent_message_chunk":
		text := acpContentText(update.Content)
		if text == "" {
			return
		}
		t.requests.item("", observed)
		t.mu.Lock()
		if t.textID == "" {
			t.textID = t.descriptor.ID + "-text-" + piRandomHex(12)
			t.output.Reset()
		}
		id := t.textID
		t.output.WriteString(text)
		t.mu.Unlock()
		t.emit(Event{Kind: EventText, ObservedAt: observed, ID: id, ModelMessageID: update.MessageID, Body: text})
	case "agent_thought_chunk":
		if text := acpContentText(update.Content); text != "" {
			t.requests.item("", observed)
			t.emit(Event{Kind: EventReasoning, ObservedAt: observed, ModelMessageID: update.MessageID, Body: text})
		}
	case "tool_call":
		toolName := antigravityToolName(update)
		callID := acpInvocationID(t.descriptor.ID, update.ToolCallID)
		t.mu.Lock()
		t.textID = ""
		t.tools[update.ToolCallID] = BackgroundTool{CallID: callID, ToolName: toolName, StartedAt: observed}
		t.mu.Unlock()
		t.emit(Event{
			Kind:          EventToolCall,
			ObservedAt:    observed,
			ToolName:      toolName,
			InvocationID:  callID,
			Input:         antigravityInput(update.RawInput),
			ActivityKind:  antigravityActivity(update.Kind),
			ActivityTitle: update.Title,
		})
		t.emitToolResult(update, observed)
	case "tool_call_update":
		t.emitToolResult(update, observed)
	case "plan":
		steps := make([]any, 0, len(update.Entries))
		for _, entry := range update.Entries {
			if entry.Content == "" {
				continue
			}
			status := entry.Status
			if status != "in_progress" && status != "completed" {
				status = "pending"
			}
			steps = append(steps, map[string]any{"content": entry.Content, "status": status})
		}
		t.emit(Event{Kind: EventPlan, Input: map[string]any{"steps": steps}})
	}
}

func (t *customACPTurn) emitToolResult(update acpUpdate, observed time.Time) {
	if update.Status != "completed" && update.Status != "failed" {
		return
	}
	t.mu.Lock()
	_, open := t.tools[update.ToolCallID]
	delete(t.tools, update.ToolCallID)
	t.mu.Unlock()
	if !open {
		return
	}
	t.requests.ready("", observed)
	output := acpToolOutput(update.Content)
	if output == "" && len(update.RawOutput) > 0 && string(update.RawOutput) != "null" {
		output = piText(update.RawOutput)
	}
	t.emit(Event{
		Kind:         EventToolOutput,
		ObservedAt:   observed,
		Status:       antigravityToolStatus(update),
		InvocationID: acpInvocationID(t.descriptor.ID, update.ToolCallID),
		Output:       output,
	})
}

// handlePermission enforces the Run's permission reviewer on every
// session/request_permission callback; custom descriptors cannot disable tool
// review.
func (t *customACPTurn) handlePermission(frame acpFrame) {
	answerACPPermission(t.runCtx, t.proc.conn, frame, t.spec.PermissionReviewer, t.descriptor.ID, t.spec.Dir, true)
}

// answerACPPermission answers a session/request_permission callback using
// reviewer when present, falling back to allowDefault when no reviewer is set.
func answerACPPermission(
	ctx context.Context,
	conn *acpConn,
	frame acpFrame,
	reviewer *permission.Reviewer,
	runtimeID string,
	workspace string,
	allowDefault bool,
) {
	var request struct {
		ToolCall acpUpdate `json:"toolCall"`
		Options  []struct {
			OptionID string `json:"optionId"`
			Kind     string `json:"kind"`
		} `json:"options"`
	}
	if json.Unmarshal(frame.Params, &request) != nil {
		_ = conn.respondError(frame.ID, -32602, "invalid permission request")
		return
	}
	allow := allowDefault
	if allow && reviewer != nil {
		req := toolReview(runtimeID, antigravityToolName(request.ToolCall), request.ToolCall.Kind == "execute", antigravityInput(request.ToolCall.RawInput), workspace)
		allow = reviewer.Review(ctx, req).Decision == permission.Allow
	}
	wanted := []string{"reject_once", "reject_always"}
	if allow {
		wanted = []string{"allow_once", "allow_always"}
	}
	for _, kind := range wanted {
		for _, option := range request.Options {
			if option.Kind == kind {
				_ = conn.respond(frame.ID, map[string]any{"outcome": map[string]any{"outcome": "selected", "optionId": option.OptionID}})
				return
			}
		}
	}
	_ = conn.respond(frame.ID, map[string]any{"outcome": map[string]any{"outcome": "cancelled"}})
}

func acpInvocationID(harnessID, nativeID string) string {
	sum := sha256.Sum256([]byte(nativeID))
	return harnessID + "-call-" + hex.EncodeToString(sum[:])
}
