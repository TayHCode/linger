package provider

import (
	"context"
	"errors"
	"maps"
	"os"
	"reflect"
	"runtime"
	"slices"
	"time"

	localworkspace "github.com/simplexai-labs/linger/apps/computer/local-daemon/internal/workspace"
)

// RuntimeMonitorOptions configures periodic Runtime diagnostic monitoring.
type RuntimeMonitorOptions struct {
	Initial   DiscoveryResult
	Discovery DiscoveryOptions
	// ResolveDiscovery returns the live DiscoveryOptions when Runtime profile
	// environments or executable paths can change without restarting the Daemon.
	ResolveDiscovery      func() DiscoveryOptions
	RefreshInterval       time.Duration
	FullRefreshEveryTicks int
	OnChanged             func(DiscoveryResult) error
	OnError               func(error)
	Discover              func(context.Context, DiscoveryOptions) (DiscoveryResult, error)
	// TerminalEnvironment caches the login-shell PATH across full discovery
	// ticks when Discover is nil. When nil, the monitor creates its own cache.
	TerminalEnvironment *TerminalEnvironmentCache
	// Shape projects each DiscoveryResult after full discovery or
	// authentication refresh (for example applying a persisted BYOK catalog
	// overlay) before diffing against current diagnostics or publishing.
	Shape func(DiscoveryResult) DiscoveryResult
	// RefreshAllowed reports whether periodic discovery and authentication
	// refreshes should run. Nil means allowed.
	RefreshAllowed     func() bool
	FullRefreshAllowed func() bool
	// RuntimeBusy reports an active operation. A running operation proves its
	// Runtime works, so an inconclusive auth probe then keeps the ready state.
	RuntimeBusy func() bool
	// Refresh asks for a full discovery before the next scheduled one, for
	// example after a local model load changed Pi's model list. The request
	// waits while FullRefreshAllowed is false.
	Refresh <-chan struct{}
	// InitialPublished is what the caller already published for Initial,
	// such as the hello's diagnostics; nil publishes Shape(Initial).
	InitialPublished *DiscoveryResult
	// BackfillRuntimes names Runtime types deferred from startup discovery so the
	// monitor probes and merges them immediately after startup without waiting
	// for the first periodic refresh tick.
	BackfillRuntimes []string
}

const transientRuntimeFailureThreshold = 3

// MonitorRuntimeDiagnostics periodically refreshes Runtime authentication and
// full discovery state until ctx ends or OnChanged/OnError aborts.
func MonitorRuntimeDiagnostics(ctx context.Context, options RuntimeMonitorOptions) error {
	if options.RefreshInterval <= 0 || options.FullRefreshEveryTicks < 1 || options.OnChanged == nil {
		return errors.New("Runtime diagnostic monitor options are invalid")
	}
	resolveDiscovery := func() DiscoveryOptions {
		if options.ResolveDiscovery != nil {
			return options.ResolveDiscovery()
		}
		return options.Discovery
	}
	// current is what discovery and the authentication probes found, the
	// input of the next probe and of the retain rules, which compare a
	// Runtime's own status and probe provenance. published is current after
	// Shape, which adds catalog entries and statuses no probe produced (a
	// BYOK catalog, the local models Pi lists only while loaded): it is what
	// OnChanged reports and what the next result is compared against.
	// Feeding a shaped result back into a probe would keep those entries
	// after the condition that added them is gone.
	shape := func(result DiscoveryResult) DiscoveryResult {
		if options.Shape == nil {
			return result
		}
		return options.Shape(result)
	}
	current := options.Initial
	published := shape(current)
	if options.InitialPublished != nil {
		published = *options.InitialPublished
	}
	activeDiscovery := resolveDiscovery()
	prevEnv := maps.Clone(activeDiscovery.Environment)
	prevPaths := maps.Clone(activeDiscovery.ConfiguredPaths)
	prevManaged := maps.Clone(activeDiscovery.ManagedPaths)
	prevBundled := maps.Clone(activeDiscovery.BundledPaths)
	transientFailures := make(map[string]int)
	termCache := options.TerminalEnvironment
	if termCache == nil && options.Discover == nil {
		termCache = NewTerminalEnvironmentCache()
	}
	discover := func(ctx context.Context, discoverOptions DiscoveryOptions, forceTerminalCapture bool) (DiscoveryResult, error) {
		if options.Discover != nil {
			return options.Discover(ctx, discoverOptions)
		}
		resolved := discoverOptions
		resolved.Environment = termCache.Resolve(ctx, discoverOptions.Environment, forceTerminalCapture)
		return discoverResolved(ctx, resolved), nil
	}
	requested := false
	if len(options.BackfillRuntimes) > 0 {
		if err := ctx.Err(); err != nil {
			return context.Cause(ctx)
		}
		if options.RefreshAllowed == nil || options.RefreshAllowed() {
			targeted := activeDiscovery
			targeted.Runtimes = slices.Clone(options.BackfillRuntimes)
			found, err := discover(ctx, targeted, false)
			if err != nil {
				if ctx.Err() != nil {
					return context.Cause(ctx)
				}
				if options.OnError != nil {
					options.OnError(err)
					requested = true
				} else {
					return err
				}
			} else {
				merged := MergeRuntimeDiagnostics(current.Diagnostics, found.Diagnostics)
				shaped := shape(merged)
				if err := options.OnChanged(shaped); err != nil {
					if options.OnError != nil {
						options.OnError(err)
						requested = true
					} else {
						return err
					}
				} else {
					current, published = merged, shaped
				}
			}
		} else {
			requested = true
		}
	}
	ticker := time.NewTicker(options.RefreshInterval)
	defer ticker.Stop()
	for tick := 0; ; {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-ticker.C:
			tick++
		case <-options.Refresh:
			requested = true
		}
		if options.RefreshAllowed != nil && !options.RefreshAllowed() {
			continue
		}
		activeDiscovery = resolveDiscovery()
		envChanged := !maps.Equal(prevEnv, activeDiscovery.Environment) ||
			!maps.Equal(prevPaths, activeDiscovery.ConfiguredPaths) ||
			!maps.Equal(prevManaged, activeDiscovery.ManagedPaths) ||
			!maps.Equal(prevBundled, activeDiscovery.BundledPaths)
		executablesChanged := runtimeExecutablesChanged(current.Diagnostics)
		var next DiscoveryResult
		var err error
		if (requested || envChanged || tick%options.FullRefreshEveryTicks == 0 || executablesChanged) &&
			(options.FullRefreshAllowed == nil || options.FullRefreshAllowed()) {
			next, err = discover(ctx, activeDiscovery, executablesChanged)
			if err == nil {
				requested = false
				prevEnv = maps.Clone(activeDiscovery.Environment)
				prevPaths = maps.Clone(activeDiscovery.ConfiguredPaths)
				prevManaged = maps.Clone(activeDiscovery.ManagedPaths)
				prevBundled = maps.Clone(activeDiscovery.BundledPaths)
				next = retainReadyRuntimesDuringTransientFailures(current, published, next, transientFailures, envChanged)
			}
		} else {
			next, err = refreshRuntimeAuthentication(ctx, current, activeDiscovery, tick%options.FullRefreshEveryTicks == 0)
			if err == nil {
				if options.RuntimeBusy != nil && options.RuntimeBusy() {
					next = retainReadyRuntimesDuringInconclusiveProbes(current, published, next)
				}
				next = retainReadyRuntimesDuringTransientFailures(current, published, next, transientFailures, envChanged)
			}
			// No Operation runs on a Runtime that is not installed or too old,
			// so its rediscovery waits neither for the full cadence nor for
			// active Operations to finish.
			if err == nil {
				if changed := changedInstallations(ctx, next.Diagnostics, activeDiscovery, termCache); len(changed) > 0 {
					targeted := activeDiscovery
					targeted.Runtimes = changed
					var found DiscoveryResult
					if found, err = discover(ctx, targeted, false); err == nil {
						next = withRuntimeDiagnostics(next, found.Diagnostics, changed)
					}
				}
			}
		}
		if err != nil {
			if options.OnError != nil {
				options.OnError(err)
				continue
			}
			return err
		}
		shaped := shape(next)
		if !envChanged && sameRuntimeDiagnostics(published.Diagnostics, shaped.Diagnostics) {
			// Retain internal probe provenance even when the public status did not
			// change; only this provenance permits a safe auth-only recovery.
			current = next
			continue
		}
		if err := options.OnChanged(shaped); err != nil {
			if options.OnError != nil {
				options.OnError(err)
				continue
			}
			return err
		}
		current, published = next, shaped
	}
}

// publishedReady reports whether runtimeType was published ready. The
// retain rules restore the previous unshaped diagnostic but decide on what
// was published: a Shape can report a Runtime ready that its own probe did
// not (Pi made ready by the Computer's local models), and a failed probe of
// that Runtime must be retained just as one of a natively ready Runtime.
func publishedReady(current, published DiscoveryResult, runtimeType string) bool {
	for _, result := range []DiscoveryResult{current, published} {
		if previous := findRuntimeDiagnostic(result.Diagnostics, runtimeType); previous != nil && previous.Status == "ready" {
			return true
		}
	}
	return false
}

func retainReadyRuntimesDuringTransientFailures(current, published, next DiscoveryResult, failures map[string]int, envChanged bool) DiscoveryResult {
	diagnostics := append([]RuntimeDiagnostic(nil), next.Diagnostics...)
	for index := range diagnostics {
		previous := findRuntimeDiagnostic(current.Diagnostics, diagnostics[index].Type)
		if previous == nil {
			delete(failures, diagnostics[index].Type)
			continue
		}
		sameExecutable := !runtimeExecutableChanged(*previous) && previous.ExecutablePath == diagnostics[index].ExecutablePath
		transient := false
		if publishedReady(current, published, diagnostics[index].Type) {
			switch diagnostics[index].Status {
			case "not_installed":
				// A CLI self-update can briefly unlink the executable; wait for
				// consecutive misses before publishing not_installed.
				transient = true
			case "incompatible", "error":
				transient = sameExecutable && (diagnostics[index].Type != "codex" || diagnostics[index].ModelCatalogError == "")
			case "ready":
				// Never let a transient empty catalog refresh wipe a previously
				// populated ready model list while environment and executable
				// are unchanged.
				transient = !envChanged && sameExecutable && previous.Status == "ready" &&
					len(previous.Models) > 0 && len(diagnostics[index].Models) == 0
			}
		}
		if transient {
			failures[diagnostics[index].Type]++
			if failures[diagnostics[index].Type] < transientRuntimeFailureThreshold {
				diagnostics[index] = *previous
				continue
			}
			delete(failures, diagnostics[index].Type)
		} else {
			delete(failures, diagnostics[index].Type)
		}
		// Keep the last known model list when a non-catalog error (such as an
		// auth probe timeout during full discovery) fails for the same
		// executable, so cached models are not wiped to zero and auth-only
		// recovery restores the full catalog.
		if !envChanged && sameExecutable && diagnostics[index].Status == "error" &&
			diagnostics[index].ModelCatalogError == "" && len(diagnostics[index].Models) == 0 && len(previous.Models) > 0 {
			diagnostics[index].Models = slices.Clone(previous.Models)
		}
	}
	return DiscoveryResult{Diagnostics: diagnostics, Installations: InstallationsFromDiagnostics(diagnostics)}
}

// retainReadyRuntimesDuringInconclusiveProbes keeps a ready Runtime ready
// when its auth probe neither succeeded nor reported a logout, which a busy
// machine causes by timing the probe out. A real logout still goes through.
func retainReadyRuntimesDuringInconclusiveProbes(current, published, next DiscoveryResult) DiscoveryResult {
	diagnostics := append([]RuntimeDiagnostic(nil), next.Diagnostics...)
	changed := false
	for index := range diagnostics {
		previous := findRuntimeDiagnostic(current.Diagnostics, diagnostics[index].Type)
		if previous == nil || !publishedReady(current, published, diagnostics[index].Type) || !diagnostics[index].authProbeFailed {
			continue
		}
		diagnostics[index] = *previous
		changed = true
	}
	if !changed {
		return next
	}
	return DiscoveryResult{Diagnostics: diagnostics, Installations: InstallationsFromDiagnostics(diagnostics)}
}

func findRuntimeDiagnostic(diagnostics []RuntimeDiagnostic, runtimeType string) *RuntimeDiagnostic {
	for index := range diagnostics {
		if diagnostics[index].Type == runtimeType {
			return &diagnostics[index]
		}
	}
	return nil
}

func RefreshRuntimeAuthentication(ctx context.Context, current DiscoveryResult, options DiscoveryOptions) (DiscoveryResult, error) {
	return refreshRuntimeAuthentication(ctx, current, options, false)
}

// A full discovery cannot run during an active operation. Retry only previously
// verified executables whose authentication probe failed, at the slower full
// discovery cadence, so a transient error can recover without restarting.
func refreshRuntimeAuthentication(ctx context.Context, current DiscoveryResult, options DiscoveryOptions, retryFailed bool) (DiscoveryResult, error) {
	diagnostics := append([]RuntimeDiagnostic(nil), current.Diagnostics...)
	for index := range diagnostics {
		if err := ctx.Err(); err != nil {
			return DiscoveryResult{}, context.Cause(ctx)
		}
		diagnostic := diagnostics[index]
		if runtimeExecutableChanged(diagnostic) {
			// Active operations keep their process. Only full discovery can
			// validate a replacement executable, never an auth-only probe.
			continue
		}
		if (diagnostic.Type == "codex" || diagnostic.Type == "pi" || diagnostic.Type == "antigravity") && diagnostic.Status == "error" && diagnostic.ModelCatalogError != "" {
			continue
		}
		if diagnostic.ExecutablePath == "" || (diagnostic.Status != "ready" && diagnostic.Status != "authentication_required" &&
			!(retryFailed && diagnostic.Status == "error" && diagnostic.Version != "" && diagnostic.authProbeFailed && diagnostic.Error != nil && diagnostic.Error.Code == "RUNTIME_DIAGNOSTIC_FAILED")) {
			continue
		}
		policy := runtimeDetectionPolicies[diagnostic.Type]
		if !policy.authenticationRefresh || policy.authenticationProbe == nil {
			continue
		}
		environment := maps.Clone(options.Environment)
		if diagnostic.ExecutionPath != "" {
			if environment == nil {
				environment = make(map[string]string)
			}
			environment["PATH"] = diagnostic.ExecutionPath
		}
		outcome := refreshAuthenticationProbe(ctx, diagnostic, environment, options)
		diagnostic.Status = outcome.Status
		diagnostic.authProbeFailed = outcome.Status == "error" && outcome.Code == "RUNTIME_DIAGNOSTIC_FAILED"
		diagnostic.CheckedAt = time.Now().UTC()
		if outcome.Status == "ready" {
			diagnostic.Error = nil
		} else {
			diagnostic.Error = &DiagnosticError{Code: outcome.Code, Message: outcome.Message}
		}
		if (diagnostic.Type == "pi" || diagnostic.Type == "antigravity") && diagnostic.Status == "ready" {
			previousModels := diagnostic.Models
			catalogCtx, cancel := context.WithTimeout(ctx, boundedAuthTimeout(options.Timeout))
			diagnostic.Models, diagnostic.ModelCatalogError = probedRuntimeModels(catalogCtx, diagnostic.Type, diagnostic.ExecutablePath, environment, outcome, options.TempBase)
			if diagnostic.ModelCatalogError == "" {
				carryOrResolveModelLinks(catalogCtx, diagnostic.Type, environment, previousModels, diagnostic.Models)
			}
			cancel()
			if diagnostic.ModelCatalogError != "" {
				diagnostic.Status, diagnostic.authProbeFailed = "error", false
				diagnostic.Error = &DiagnosticError{Code: "RUNTIME_DIAGNOSTIC_FAILED", Message: diagnostic.ModelCatalogError}
			}
		}
		diagnostics[index] = diagnostic
	}
	return DiscoveryResult{Diagnostics: diagnostics, Installations: InstallationsFromDiagnostics(diagnostics)}, nil
}

// carryOrResolveModelLinks reuses Link and ContextWindow from previousModels by
// ID so steady-state authentication refreshes do not re-query a gateway's
// /models endpoint every tick, while newly observed models (such as after
// recovering from authentication_required) still resolve their link and window.
func carryOrResolveModelLinks(ctx context.Context, kind string, environment map[string]string, previousModels, models []RuntimeModel) {
	known := make(map[string]RuntimeModel, len(previousModels))
	for _, model := range previousModels {
		if model.Link != "" {
			known[model.ID] = model
		}
	}
	var getModelLink func(RuntimeModel) modelLink
	for i := range models {
		if prev, ok := known[models[i].ID]; ok {
			models[i].Link = prev.Link
			if prev.ContextWindow > 0 {
				models[i].ContextWindow = prev.ContextWindow
			}
			continue
		}
		if getModelLink == nil {
			getModelLink = newGetModelLink(ctx, kind, environment)
		}
		link := getModelLink(models[i])
		models[i].Link, models[i].ContextWindow = link.link, link.window
	}
}

func hasResolvedModelLinks(models []RuntimeModel) bool {
	if len(models) == 0 {
		return false
	}
	for _, model := range models {
		if model.Link == "" {
			return false
		}
	}
	return true
}

func refreshAuthenticationProbe(ctx context.Context, diagnostic RuntimeDiagnostic, environment map[string]string, options DiscoveryOptions) runtimeProbeOutcome {
	budget := boundedAuthTimeout(options.Timeout)
	probeOpts := probeOptions{
		runtimeHomeRoot: options.RuntimeHomeRoot,
		tempBase:        options.TempBase,
		skipAntigravityContextWindows: diagnostic.Type == "antigravity" &&
			diagnostic.Status == "ready" &&
			hasResolvedModelLinks(diagnostic.Models),
	}
	if diagnostic.Type != "codex" {
		return probeRuntimeAuthentication(ctx, diagnostic.Type, diagnostic.ExecutablePath, environment, budget, probeOpts)
	}
	probe, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	// An authentication probe lists no models, so its home needs no cache.
	prepared, release, err := localworkspace.CodexProbeEnvironment(probe, environment, diagnostic.Version, nil, options.TempBase)
	if err != nil {
		return runtimeProbeOutcome{Status: "error", Code: "RUNTIME_DIAGNOSTIC_FAILED", Message: "Codex diagnostic home could not be prepared"}
	}
	defer release()
	return probeRuntimeAuthentication(probe, diagnostic.Type, diagnostic.ExecutablePath, prepared, budget, probeOpts)
}

// changedInstallations names the Runtimes discovery found not installed or
// too old whose executable has since appeared or been replaced, by searching
// the PATH that discovery searched. It only stats files, so it runs on every
// tick; the rediscovery it asks for runs the probes.
func changedInstallations(ctx context.Context, diagnostics []RuntimeDiagnostic, options DiscoveryOptions, termCache *TerminalEnvironmentCache) []string {
	environment := platformEnvironment(maps.Clone(options.Environment))
	if runtime.GOOS == "windows" && termCache != nil {
		environment = termCache.Resolve(ctx, environment, false)
	}
	if environment == nil {
		environment = make(map[string]string)
	}
	refreshedWindowsPath := environment["PATH"]
	var changed []string
	for _, diagnostic := range diagnostics {
		if diagnostic.Status != "not_installed" && diagnostic.Status != "incompatible" {
			continue
		}
		searchPath := diagnostic.searchPath
		if runtime.GOOS == "windows" && refreshedWindowsPath != "" {
			searchPath = mergeWindowsSearchPath(refreshedWindowsPath, "", diagnostic.searchPath)
		}
		if searchPath == "" {
			continue
		}
		definition := slices.IndexFunc(runtimeDefinitions, func(definition runtimeDefinition) bool { return definition.Type == diagnostic.Type })
		if definition < 0 {
			continue
		}
		diagnosticEnv := maps.Clone(environment)
		diagnosticEnv["PATH"] = searchPath
		candidates := resolveExecutableCandidates(ctx, diagnostic.Type, runtimeDefinitions[definition].Command,
			DiscoveryOptions{
				ConfiguredPaths: options.ConfiguredPaths,
				ManagedPaths:    options.ManagedPaths,
				BundledPaths:    options.BundledPaths,
				Environment:     diagnosticEnv,
			})
		if len(candidates) == 0 {
			// A removed executable turns a Runtime that was too old into one
			// that is not installed.
			if diagnostic.Status == "incompatible" {
				changed = append(changed, diagnostic.Type)
			}
			continue
		}
		if diagnostic.Status == "not_installed" {
			changed = append(changed, diagnostic.Type)
			continue
		}
		if len(diagnostic.candidatePaths) > 0 {
			if candidateSetChanged(candidates, diagnostic.candidatePaths, diagnostic.candidateInfos) {
				changed = append(changed, diagnostic.Type)
			}
			continue
		}
		canonical := candidates[0].canonical
		if canonical != diagnostic.ExecutablePath {
			changed = append(changed, diagnostic.Type)
			continue
		}
		// An upgrade in place (npm replaces the package, an installer rewrites
		// the binary) keeps the path but not the file.
		info, err := os.Stat(canonical)
		if previous := diagnostic.executable; err == nil && previous != nil && fileInfoChanged(info, previous) {
			changed = append(changed, diagnostic.Type)
		}
	}
	return changed
}

func candidateSetChanged(candidates []executableCandidate, previousPaths []string, previousInfos []os.FileInfo) bool {
	if len(candidates) != len(previousPaths) {
		return true
	}
	for i, candidate := range candidates {
		if candidate.canonical != previousPaths[i] {
			return true
		}
		info, err := os.Stat(candidate.canonical)
		if err != nil {
			return true
		}
		if i < len(previousInfos) && previousInfos[i] != nil && fileInfoChanged(info, previousInfos[i]) {
			return true
		}
	}
	return false
}

func fileInfoChanged(current, previous os.FileInfo) bool {
	return !os.SameFile(current, previous) || !current.ModTime().Equal(previous.ModTime()) || current.Size() != previous.Size()
}

// withRuntimeDiagnostics replaces the diagnostics of types with those found.
func withRuntimeDiagnostics(result DiscoveryResult, found []RuntimeDiagnostic, types []string) DiscoveryResult {
	diagnostics := slices.Clone(result.Diagnostics)
	for _, replacement := range found {
		if !slices.Contains(types, replacement.Type) {
			continue
		}
		if index := slices.IndexFunc(diagnostics, func(diagnostic RuntimeDiagnostic) bool { return diagnostic.Type == replacement.Type }); index >= 0 {
			diagnostics[index] = replacement
		}
	}
	return DiscoveryResult{Diagnostics: diagnostics, Installations: InstallationsFromDiagnostics(diagnostics)}
}

func runtimeExecutableChanged(diagnostic RuntimeDiagnostic) bool {
	return diagnostic.EntryPath != "" && diagnostic.ExecutablePath != "" &&
		ValidateRuntimeExecutable(diagnostic.EntryPath, diagnostic.ExecutablePath) != nil
}

func runtimeExecutablesChanged(diagnostics []RuntimeDiagnostic) bool {
	for _, diagnostic := range diagnostics {
		if (diagnostic.Status == "ready" || diagnostic.Status == "authentication_required") && runtimeExecutableChanged(diagnostic) {
			return true
		}
	}
	return false
}

// InstallationsFromDiagnostics indexes ready and authentication-required
// Runtimes with a resolved executable path by Runtime type.
func InstallationsFromDiagnostics(diagnostics []RuntimeDiagnostic) map[string]RuntimeDiagnostic {
	installations := make(map[string]RuntimeDiagnostic)
	for _, diagnostic := range diagnostics {
		if diagnostic.ExecutablePath != "" && (diagnostic.Status == "ready" || diagnostic.Status == "authentication_required") {
			installations[diagnostic.Type] = diagnostic
		}
	}
	return installations
}

func sameRuntimeDiagnostics(left, right []RuntimeDiagnostic) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index].Type != right[index].Type || left[index].Status != right[index].Status ||
			left[index].ModelCatalogError != right[index].ModelCatalogError || !reflect.DeepEqual(left[index].Models, right[index].Models) ||
			left[index].Protocol != right[index].Protocol || left[index].Version != right[index].Version ||
			left[index].EntryPath != right[index].EntryPath || left[index].ExecutionPath != right[index].ExecutionPath ||
			left[index].ExecutablePath != right[index].ExecutablePath || !sameDiagnosticError(left[index].Error, right[index].Error) ||
			!reflect.DeepEqual(left[index].Descriptor, right[index].Descriptor) {
			return false
		}
	}
	return true
}

func sameDiagnosticError(left, right *DiagnosticError) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return left.Code == right.Code && left.Message == right.Message
}
