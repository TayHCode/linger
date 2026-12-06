package provider

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/simplexai-labs/linger/apps/computer/local-daemon/internal/provider/native"
	"github.com/simplexai-labs/linger/apps/computer/local-daemon/internal/provider/redact"
)

func resolveDiscoveryCustomHarnesses(options DiscoveryOptions) []native.ACPDescriptor {
	if options.CustomHarnesses != nil {
		valid := make([]native.ACPDescriptor, 0, len(options.CustomHarnesses))
		seen := make(map[string]struct{}, len(options.CustomHarnesses))
		for _, descriptor := range options.CustomHarnesses {
			if err := descriptor.Validate(); err != nil {
				slog.Warn("runner.runtime_discovery.descriptor_invalid", "runtime_type", descriptor.ID, "error", redact.Text(err.Error()))
				continue
			}
			if _, dup := seen[descriptor.ID]; dup {
				continue
			}
			seen[descriptor.ID] = struct{}{}
			valid = append(valid, descriptor.Clone())
		}
		return valid
	}
	dir := strings.TrimSpace(options.HarnessDir)
	if dir == "" {
		dir = native.DefaultHarnessDir(options.Environment)
	}
	if dir == "" {
		return nil
	}
	descriptors, issues, err := native.LoadACPDescriptors(dir)
	if err != nil {
		slog.Warn("runner.runtime_discovery.harness_dir_skipped", "dir", redactCandidatePath(dir, options.Environment), "error", redact.Text(err.Error()))
		return nil
	}
	for _, issue := range issues {
		slog.Warn("runner.runtime_discovery.descriptor_invalid", "path", redactCandidatePath(issue.Path, options.Environment), "error", redact.Text(issue.Err.Error()))
	}
	return descriptors
}

func resolveCustomExecutableCandidates(descriptor native.ACPDescriptor, options DiscoveryOptions) []executableCandidate {
	seen := make(map[string]struct{})
	var candidates []executableCandidate
	add := func(entry, source string) {
		if entry == "" {
			return
		}
		canonical, err := canonicalExecutable(entry)
		if err != nil {
			return
		}
		key := candidateKey(canonical)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		candidates = append(candidates, executableCandidate{
			entry:     entry,
			canonical: canonical,
			source:    source,
		})
	}
	if selected := strings.TrimSpace(options.ConfiguredPaths[descriptor.ID]); selected != "" {
		add(selected, "configured")
		return candidates
	}
	if filepath.IsAbs(descriptor.Command) {
		add(descriptor.Command, "descriptor")
		return candidates
	}
	env := platformEnvironment(options.Environment)
	pathValue := env["PATH"]
	if pathValue == "" {
		pathValue = os.Getenv("PATH")
	}
	for _, candidate := range executableCandidates(descriptor.Command, pathValue, env) {
		add(candidate, "path")
	}
	return candidates
}

func diagnoseCustomACP(ctx context.Context, descriptor native.ACPDescriptor, options DiscoveryOptions, budget time.Duration) RuntimeDiagnostic {
	copied := descriptor.Clone()
	base := RuntimeDiagnostic{
		Type:       descriptor.ID,
		Protocol:   native.ACPProtocolName,
		CheckedAt:  time.Now().UTC(),
		Models:     []RuntimeModel{},
		Descriptor: &copied,
		searchPath: options.Environment["PATH"],
	}
	candidates := resolveCustomExecutableCandidates(descriptor, options)
	if len(candidates) == 0 {
		base.Status = "not_installed"
		base.Error = &DiagnosticError{
			Code:    "RUNTIME_NOT_INSTALLED",
			Message: "Custom harness executable not found",
		}
		return base
	}
	candidatePaths := make([]string, len(candidates))
	candidateInfos := make([]os.FileInfo, len(candidates))
	for i, candidate := range candidates {
		candidatePaths[i] = candidate.canonical
		candidateInfos[i], _ = os.Stat(candidate.canonical)
	}
	walk, cancel := context.WithTimeout(ctx, candidateWalkStages*budget)
	defer cancel()
	var firstFailure *RuntimeDiagnostic
	for index, candidate := range candidates {
		attempt, definitive := diagnoseCustomACPCandidate(walk, copied, candidate, options, budget)
		attempt.searchPath = base.searchPath
		attempt.candidatePaths = candidatePaths
		attempt.candidateInfos = candidateInfos
		if attempt.Status == "ready" || attempt.Status == "authentication_required" {
			return attempt
		}
		if firstFailure == nil {
			copyFailure := attempt
			firstFailure = &copyFailure
		}
		if !definitive && walk.Err() == nil {
			return attempt
		}
		if walk.Err() != nil || index+1 >= len(candidates) {
			break
		}
	}
	return *firstFailure
}

func diagnoseCustomACPCandidate(ctx context.Context, descriptor native.ACPDescriptor, candidate executableCandidate, options DiscoveryOptions, budget time.Duration) (_ RuntimeDiagnostic, definitive bool) {
	copied := descriptor.Clone()
	observation := RuntimeDiagnostic{
		Type:           descriptor.ID,
		Protocol:       native.ACPProtocolName,
		CheckedAt:      time.Now().UTC(),
		Models:         []RuntimeModel{},
		EntryPath:      candidate.entry,
		ExecutablePath: candidate.canonical,
		ExecutionPath:  options.Environment["PATH"],
		Descriptor:     &copied,
	}
	observation.executable, _ = os.Stat(candidate.canonical)
	reject := func(status, code, message string) RuntimeDiagnostic {
		observation.Status = status
		observation.Error = &DiagnosticError{Code: code, Message: message}
		return observation
	}

	inv := native.NewInvocation(candidate.canonical, nil).WithEnvironment(options.Environment)
	// Best-effort version read: custom harnesses do not enforce MinimumVersions
	// and may not implement --version.
	versionCtx, versionCancel := context.WithTimeout(ctx, min(budget, 5*time.Second))
	if version, err := native.ProbeVersion(versionCtx, inv); err == nil {
		observation.Version = version
	}
	versionCancel()

	probeCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	probe, err := native.ProbeCustomACP(probeCtx, descriptor, inv, options.TempBase)
	if err != nil {
		if errors.Is(err, native.ErrACPProbePrepare) {
			slog.Warn("runner.runtime_probe.prepare_failed", "runtime_type", descriptor.ID, "error", redact.Text(err.Error()))
			return reject("error", "RUNTIME_DIAGNOSTIC_FAILED", "Custom harness diagnostic environment could not be prepared"), false
		}
		if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return reject("error", "RUNTIME_DIAGNOSTIC_FAILED", "Runtime protocol handshake could not be completed within its deadline"), false
		}
		slog.Warn("runner.runtime_probe.handshake_failed", "runtime_type", descriptor.ID, "error", redact.Text(err.Error()))
		return reject("incompatible", "RUNTIME_INCOMPATIBLE", "Runtime protocol handshake failed"), true
	}
	if probe.AuthenticationRequired {
		return reject("authentication_required", "RUNTIME_AUTHENTICATION_REQUIRED", "Custom harness authentication is required"), false
	}
	observation.Status = "ready"
	if !options.SkipModelCatalog {
		models, catalogErr := catalogModels(probe.Models, nil)
		if catalogErr != "" {
			observation.Models = []RuntimeModel{}
			return reject("error", "RUNTIME_DIAGNOSTIC_FAILED", catalogErr), false
		}
		observation.Models = models
	}
	return observation, false
}
