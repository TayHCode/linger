package computerconfig

import (
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"time"

	"github.com/simplexai-labs/linger/apps/computer/local-daemon/internal/provider"
	"github.com/simplexai-labs/linger/apps/computer/local-daemon/internal/provider/native"
)

var allRuntimeTypes = []string{"codex", "claude", "pi", "antigravity"}

// SelectedRuntimePath returns the executable path selected by LINGER_<TYPE>_PATH
// in the source environment for any built-in Runtime or valid custom harness ID.
func SelectedRuntimePath(environment map[string]string, runtimeType string) string {
	switch runtimeType {
	case "codex":
		return environment["LINGER_CODEX_PATH"]
	case "claude":
		return environment["LINGER_CLAUDE_PATH"]
	case "pi":
		return environment["LINGER_PI_PATH"]
	case "antigravity":
		return environment["LINGER_ANTIGRAVITY_PATH"]
	default:
		key := native.HarnessEnvPathKey(runtimeType)
		if key == "" {
			return ""
		}
		return environment[key]
	}
}

// RuntimeDiscoveryRequest configures a single-shot Runtime discovery call
// shared between the local control CLI (`linger-computer`) and the daemon's
// stateless `probe-runtimes` command.
type RuntimeDiscoveryRequest struct {
	ConfiguredPaths  map[string]string
	ManagedPaths     map[string]string
	BundledPaths     map[string]string
	Environment      map[string]string
	Runtimes         []string
	SkipModelCatalog bool
	Timeout          time.Duration
	// TempBase holds per-probe temporary directories inside a private state
	// directory; when non-empty it must be absolute, and empty falls back to
	// the OS temporary directory.
	TempBase string
	// RequireAbsolutePaths rejects relative paths in ConfiguredPaths and ignores
	// relative LINGER_<TYPE>_PATH values.
	RequireAbsolutePaths bool
	// HarnessDir overrides the user-scoped custom ACP harness directory
	// (~/.linger/harnesses). Ignored when CustomHarnesses is non-nil.
	HarnessDir string
	// CustomHarnesses supplies pre-loaded custom ACP harness descriptors. When
	// nil, RuntimeDiscoveryOptions loads descriptors from HarnessDir or
	// ~/.linger/harnesses.
	CustomHarnesses []native.ACPDescriptor
}

// RuntimeDiscoveryOptions resolves explicit and LINGER_<TYPE>_PATH overrides,
// validates any Runtime selection, and scrubs internal/sensitive variables via
// RuntimeEnvironment before constructing provider.DiscoveryOptions.
func RuntimeDiscoveryOptions(request RuntimeDiscoveryRequest) (provider.DiscoveryOptions, error) {
	customHarnesses, err := resolveRequestCustomHarnesses(request)
	if err != nil {
		return provider.DiscoveryOptions{}, err
	}
	if len(request.Runtimes) > 0 {
		if err := provider.ValidateRuntimeSelectionWithCustom(request.Runtimes, customHarnesses); err != nil {
			return provider.DiscoveryOptions{}, err
		}
	}
	tempBase := strings.TrimSpace(request.TempBase)
	if tempBase != "" && !filepath.IsAbs(tempBase) {
		return provider.DiscoveryOptions{}, errors.New("TempBase must be absolute")
	}
	runtimeTypes := make([]string, 0, len(allRuntimeTypes)+len(customHarnesses))
	runtimeTypes = append(runtimeTypes, allRuntimeTypes...)
	for _, descriptor := range customHarnesses {
		runtimeTypes = append(runtimeTypes, descriptor.ID)
	}
	selected := map[string]string{}
	for _, runtimeType := range runtimeTypes {
		explicit := strings.TrimSpace(request.ConfiguredPaths[runtimeType])
		if explicit != "" {
			if request.RequireAbsolutePaths && !filepath.IsAbs(explicit) {
				return provider.DiscoveryOptions{}, fmt.Errorf("--%s-path must be absolute", runtimeType)
			}
			selected[runtimeType] = explicit
			continue
		}
		if fromEnv := strings.TrimSpace(SelectedRuntimePath(request.Environment, runtimeType)); fromEnv != "" {
			if !request.RequireAbsolutePaths || filepath.IsAbs(fromEnv) {
				selected[runtimeType] = fromEnv
			}
		}
	}
	return provider.DiscoveryOptions{
		ConfiguredPaths:  selected,
		ManagedPaths:     request.ManagedPaths,
		BundledPaths:     request.BundledPaths,
		Environment:      RuntimeEnvironment(request.Environment, ""),
		Runtimes:         request.Runtimes,
		SkipModelCatalog: request.SkipModelCatalog,
		Timeout:          request.Timeout,
		TempBase:         tempBase,
		CustomHarnesses:  customHarnesses,
	}, nil
}

func resolveRequestCustomHarnesses(request RuntimeDiscoveryRequest) ([]native.ACPDescriptor, error) {
	if request.CustomHarnesses != nil {
		valid := make([]native.ACPDescriptor, 0, len(request.CustomHarnesses))
		seen := make(map[string]struct{}, len(request.CustomHarnesses))
		for _, descriptor := range request.CustomHarnesses {
			if err := descriptor.Validate(); err != nil {
				return nil, fmt.Errorf("custom harness %q: %w", descriptor.ID, err)
			}
			if _, dup := seen[descriptor.ID]; dup {
				return nil, fmt.Errorf("duplicate custom harness id %q", descriptor.ID)
			}
			seen[descriptor.ID] = struct{}{}
			valid = append(valid, descriptor.Clone())
		}
		return valid, nil
	}
	dir := strings.TrimSpace(request.HarnessDir)
	explicitDir := dir != ""
	if !explicitDir {
		dir = native.DefaultHarnessDir(request.Environment)
	}
	if dir == "" {
		return []native.ACPDescriptor{}, nil
	}
	if !filepath.IsAbs(dir) {
		return nil, errors.New("harness directory must be absolute")
	}
	descriptors, issues, err := native.LoadACPDescriptors(dir)
	if err != nil {
		if explicitDir {
			return nil, err
		}
		slog.Warn("runner.runtime_discovery.harness_dir_skipped", "error", err.Error())
		return []native.ACPDescriptor{}, nil
	}
	for _, issue := range issues {
		slog.Warn("runner.runtime_discovery.descriptor_invalid", "file", filepath.Base(issue.Path), "error", issue.Err.Error())
	}
	if descriptors == nil {
		descriptors = []native.ACPDescriptor{}
	}
	return descriptors, nil
}
