import { arch, homedir } from "node:os";
import path from "node:path";
import type { InstallerEvent } from "./events.js";
import {
  parseSetupInspect,
  runDaemonSetup,
  type DaemonSetupRun,
} from "./daemon-setup.js";

import {
  probeRuntimesWithDaemon,
  recommendRuntimeFromDaemon,
  type DaemonRuntimeObservation,
  type DaemonRuntimeStatus,
} from "./daemon-runtime-probe.js";
import { DEFAULT_GPU_SHARING } from "./setup-selection.js";
import {
  isLibraryModel,
  setupModelsFromDocuments,
  type SetupModelOption,
  type SetupModels,
} from "./setup-models.js";
import { windowsPrivateRefusal } from "./windows-private.js";

export type SetupChoice = "local-models" | "codex" | "claude" | "pi";
export type RuntimeChoice = Exclude<SetupChoice, "local-models">;
/**
 * Runtime and model source are separate: local models also run behind a
 * runtime, and only they need the local stack's gateway. The stored choice
 * names one combination per runtime; "local-models" is the local source served
 * by Pi, the only runtime the local stack binds today.
 */
export type ModelSource = "local" | "runtime" | "byok";
export interface SetupSelection {
  runtime: RuntimeChoice;
  modelSource: ModelSource;
}
export function setupSelection(
  choice: SetupChoice | SetupSelection,
): SetupSelection {
  if (typeof choice !== "string") return choice;
  return choice === "local-models"
    ? { runtime: "pi", modelSource: "local" }
    : { runtime: choice, modelSource: "runtime" };
}
export type SetupGpuVendor = "amd" | "intel" | "none" | "unknown";
/**
 * One upstream stack reason. Clients pick their copy by `code` and its counts;
 * `message` is upstream diagnostic text for logs, never shown or matched on.
 */
export interface SetupReason {
  code: string;
  message: string;
  /** On gpu-memory-required: the card other programs hold memory on. */
  gpuIndex?: number;
  /** Memory free now: that card's VRAM, or RAM on free-memory-required. */
  freeBytes?: number;
  /** The memory the install needs free, for the same resource. */
  requiredBytes?: number;
  /** On cuda-driver-update-required: the CUDA version the installed driver supports. */
  detectedCudaVersion?: string;
  /** On CUDA driver reasons: the minimum CUDA version the pinned engine needs. */
  requiredCudaVersion?: string;
  /** On CUDA driver reasons: the installed NVIDIA driver version when known. */
  driverVersion?: string;
  /** On gpu-unsupported: the detected non-supported GPU vendor class. */
  gpuVendor?: SetupGpuVendor;
}
/** Whether local models can install now, as the localmodels tool says. */
export type LocalModelsState = "ready" | "blocked-now" | "unavailable";
/** Memory free now against what the plan needs, from the localmodels tool. */
export interface SetupMemory {
  ramAvailableBytes: number;
  ramRequiredBytes: number;
  vramFreeBytes?: number;
  vramRequiredBytes?: number;
}
export interface SetupGpu {
  index: number;
  name: string;
  totalMemoryBytes: number;
  freeMemoryBytes: number;
  busy: boolean;
}
export interface SetupEstimate {
  downloadBytes: number | null;
  diskBytes: number | null;
  memoryBytes: number | null;
  durationSeconds: { min: number; max: number } | null;
  assumption: string;
}
/** One closeable GPU process reported on an upstream `stack.upgrade` hint. */
export interface SetupUpgradeGpuApp {
  name: string;
  pids: number[];
  bytes: number;
}
/**
 * Upstream `stack.upgrade`: a stronger local model unlocked when other
 * programs release memory, with the quantitative reasons blocking it now.
 */
export interface SetupUpgrade {
  modelName?: string;
  selectedGpuIndex: number | null;
  estimate: SetupEstimate & { model: string };
  reasons: SetupReason[];
  gpuApps?: SetupUpgradeGpuApp[];
}
export interface SetupReport {
  hardware: {
    platform: string;
    arch: string;
    totalMemoryBytes: number;
    diskFreeBytes: number | null;
    gpus: SetupGpu[];
  };
  choices: SetupChoice[];
  localModels: {
    eligible: boolean;
    /**
     * Upstream `stack.state`. "blocked-now": the hardware can run the plan,
     * but installing now would stop until other programs free memory (or quit
     * another inference app). A tool without the field reports the same case
     * with basis "capacity" or reason free-memory-required.
     */
    state: LocalModelsState;
    /** Upstream `stack.hardwareCapable`, when the tool reports it. */
    hardwareCapable?: boolean | null;
    /** Upstream `stack.memory`, when the tool reports it. */
    memory?: SetupMemory;
    reasons: SetupReason[];
    /**
     * "capacity": the plan fits this computer's hardware only once other
     * programs release memory (upstream basis "capacity" or reason
     * free-memory-required); the install plans again against the memory free
     * then.
     */
    basis?: "capacity";
    selectedGpuIndex: number | null;
    estimate: SetupEstimate & { model: string };
    /**
     * The planned model as a model library id (`<catalog id>:<quant>`), when
     * the plan names its quantization. Setup downloads it in the background
     * with `library download` while another model source runs.
     */
    libraryModel?: string;
    /**
     * Upstream `stack.upgrade`, when freeing memory unlocks a stronger local
     * model than the currently selected plan.
     */
    upgrade?: SetupUpgrade;
    /**
     * Every model the kit's catalog offers here, fitting or not, with its
     * estimates (`setup-models.ts`), for the setup page's model picker.
     */
    models?: SetupModelOption[];
    /** This computer's memory, from the same library report. */
    totalMemoryBytes?: number;
    /** The memory free now, from the same library report. */
    availableMemoryBytes?: number;
  };
  runtimes: {
    choice: RuntimeChoice;
    installed: boolean;
    auth: "unknown" | "authenticated" | "unauthenticated";
    status?: DaemonRuntimeStatus;
    version?: string | null;
    requiredVersion?: string;
    estimate: SetupEstimate;
  }[];
  recommendation: SetupChoice;
}
export interface SetupOptions {
  shareGpu?: boolean;
  home?: string;
  targetHome?: string;
  userHome?: string;
  env?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
  daemonExecutable?: string;
  daemonStateDirectory?: string;
  signal?: AbortSignal;
  runDaemon?: DaemonSetupRun;
  probeRuntimes?: typeof probeRuntimesWithDaemon;
  onEvent?: (event: InstallerEvent) => void;
}
interface UpstreamPlan {
  llm: {
    model: { id: string; quant?: unknown };
    placement: { gpus: { index: number }[] };
  };
  budget: {
    download_bytes: number;
    disk_needed_bytes: number;
    ram_needed_bytes: number;
  };
}
interface UpstreamUpgrade {
  plan?: {
    llm?: {
      model?: { id?: unknown };
      placement?: { gpus?: { index?: unknown }[] };
    };
    budget?: {
      download_bytes?: unknown;
      disk_needed_bytes?: unknown;
      ram_needed_bytes?: unknown;
    };
  } | null;
  summary?: {
    llm?: unknown;
    llmName?: unknown;
    downloadBytes?: unknown;
    diskBytes?: unknown;
    memoryBytes?: unknown;
  } | null;
  reasons?: unknown;
  gpuApps?: unknown;
}
interface UpstreamReport {
  schema: string;
  facts: {
    platform: string;
    arch: string;
    gpu_vendor_class?: unknown;
    ram: { total_bytes: number };
    disk: { free_bytes: number | null };
    gpus: {
      index: number;
      uuid?: string;
      name: string;
      total_bytes: number;
      free_bytes: number;
    }[];
    services?: { compute_processes?: { gpu_uuid: string }[] | null };
  };
  stack: {
    available: boolean;
    state?: LocalModelsState;
    hardwareCapable?: boolean | null;
    basis?: "capacity" | null;
    memory?: SetupMemory | null;
    reasons: SetupReason[];
    plan: UpstreamPlan | null;
    upgrade?: UpstreamUpgrade | null;
  };
}
export { LIBRARY_MODEL_ID } from "./setup-models.js";

const SETUP_GPU_VENDORS = new Set<SetupGpuVendor>([
  "amd",
  "intel",
  "none",
  "unknown",
]);

export function parseGpuVendor(value: unknown): SetupGpuVendor | undefined {
  return typeof value === "string" &&
    SETUP_GPU_VENDORS.has(value as SetupGpuVendor)
    ? (value as SetupGpuVendor)
    : undefined;
}

function hasSupportedGpuHardware(facts: UpstreamReport["facts"]): boolean {
  return (
    facts.gpus.length > 0 ||
    (facts.platform === "darwin" && facts.arch === "arm64")
  );
}

function unsupportedGpuVendorFromLibrary(
  library: Record<string, unknown> | undefined,
): SetupGpuVendor | undefined {
  if (
    library?.schema !== "localmodels.library-status/v1" ||
    !Array.isArray(library.models) ||
    library.models.length === 0
  ) {
    return undefined;
  }
  let gpuVendor: SetupGpuVendor | undefined;
  for (const raw of library.models) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return undefined;
    const model = raw as Record<string, unknown>;
    const modelState = typeof model.state === "string" ? model.state : "";
    const availability =
      model.availability &&
      typeof model.availability === "object" &&
      !Array.isArray(model.availability)
        ? (model.availability as Record<string, unknown>)
        : undefined;
    if (
      availability?.downloadable === true ||
      modelState === "loaded" ||
      modelState === "loading" ||
      modelState === "downloading"
    ) {
      return undefined;
    }
    const reason =
      availability?.reason &&
      typeof availability.reason === "object" &&
      !Array.isArray(availability.reason)
        ? (availability.reason as Record<string, unknown>)
        : undefined;
    const code = typeof reason?.code === "string" ? reason.code : "";
    if (code === "PLATFORM_UNSUPPORTED") continue;
    if (code !== "GPU_UNSUPPORTED") return undefined;
    const rowVendor = parseGpuVendor(reason?.gpu_vendor) ?? "unknown";
    if (
      gpuVendor === undefined ||
      (gpuVendor === "unknown" && rowVendor !== "unknown")
    ) {
      gpuVendor = rowVendor;
    }
  }
  return gpuVendor;
}

function unsupportedGpuVendorFromFacts(
  facts: UpstreamReport["facts"],
): SetupGpuVendor | undefined {
  if (hasSupportedGpuHardware(facts)) return undefined;
  const vendor = parseGpuVendor(facts.gpu_vendor_class);
  return vendor && vendor !== "unknown" ? vendor : undefined;
}

function modelsFromInspectPayload(payload: {
  library?: Record<string, unknown>;
  hardware?: Record<string, unknown>;
}): SetupModels {
  return setupModelsFromDocuments(payload.library, payload.hardware);
}
function planLibraryModel(plan: UpstreamPlan): string | undefined {
  const { id, quant } = plan.llm.model;
  if (typeof id !== "string" || typeof quant !== "string") return undefined;
  const trimmedId = id.trim();
  const trimmedQuant = quant.trim();
  if (!trimmedId || !trimmedQuant) return undefined;
  const value = `${trimmedId}:${trimmedQuant}`;
  return isLibraryModel(value) ? value : undefined;
}
export const setupChoices: readonly SetupChoice[] = [
  "local-models",
  "codex",
  "claude",
  "pi",
];

function defaultEstimate(budget?: SetupEstimate): SetupEstimate {
  return {
    downloadBytes: budget?.downloadBytes ?? null,
    diskBytes: budget?.diskBytes ?? null,
    memoryBytes: budget?.memoryBytes ?? null,
    durationSeconds: budget?.durationSeconds ?? null,
    assumption:
      budget?.assumption ??
      "Resource estimates are unavailable from localmodels.",
  };
}

function buildReportedRuntimes(
  observations: readonly DaemonRuntimeObservation[] | null,
): SetupReport["runtimes"] {
  return (["codex", "claude", "pi"] as const).map((choice) => {
    const obs = observations?.find((item) => item.type === choice);
    const status: DaemonRuntimeStatus = obs?.status ?? "not_installed";
    return {
      choice,
      installed: obs?.installed ?? false,
      auth:
        status === "ready"
          ? ("authenticated" as const)
          : status === "error"
            ? ("unknown" as const)
            : ("unauthenticated" as const),
      status,
      ...(obs?.version ? { version: obs.version } : {}),
      ...(obs?.requiredVersion ? { requiredVersion: obs.requiredVersion } : {}),
      estimate: defaultEstimate(),
    };
  });
}

function setupReportWithoutDaemon(
  observations: readonly DaemonRuntimeObservation[] | null,
  host: NodeJS.Platform,
): SetupReport {
  const runtimes = buildReportedRuntimes(observations);
  return {
    hardware: {
      platform: host,
      arch: arch(),
      totalMemoryBytes: 0,
      diskFreeBytes: null,
      gpus: [],
    },
    choices: [...setupChoices],
    localModels: {
      eligible: false,
      state: "unavailable",
      reasons: [],
      selectedGpuIndex: null,
      estimate: {
        ...defaultEstimate(),
        model: "",
        assumption:
          "The Computer daemon cannot inspect local models yet, so inspection waits until a current daemon is installed.",
      },
    },
    runtimes,
    recommendation: observations
      ? recommendRuntimeFromDaemon(observations, "claude")
      : "claude",
  };
}
/**
 * Combines local-model hardware evaluation from `localmodels setup inspect`
 * with authoritative CLI Runtime discovery, minimum-version checks, and
 * authentication probing from `linger-computer-daemon probe-runtimes --json`.
 *
 * Ownership boundary:
 * - `localmodels` owns hardware facts, resource budgets, upgrade hints, and
 *   local-model eligibility (`ready` | `blocked-now` | `unavailable`).
 * - `local-daemon` owns CLI Runtime discovery, version compatibility, auth
 *   status, and non-local Runtime recommendation (matching
 *   `apps/web/src/features/local-computer/computer-readiness.ts`:
 *   `ready` -> `authentication_required` -> `incompatible` -> `installed`,
 *   ordered `claude` -> `codex` -> `pi`, falling back to `claude` when none is
 *   installed).
 * - Recommendation picks `"local-models"` when local models are `ready` and
 *   `available`; otherwise it delegates to `local-daemon` observations (or
 *   defaults to `"claude"` when no daemon binary is available).
 */
export async function inspectSetup(
  options: SetupOptions = {},
): Promise<SetupReport> {
  options.signal?.throwIfAborted();
  const home = path.resolve(
    options.home ?? path.join(options.userHome ?? homedir(), ".simplexai"),
  );
  const targetHome = path.resolve(options.targetHome ?? home);
  let failure: string | undefined;
  try {
    const probeEnv = options.env ?? process.env;
    const probeRuntimes = options.probeRuntimes ?? probeRuntimesWithDaemon;
    const host = options.platform ?? process.platform;
    const [inspected, daemonObservations] = await Promise.all([
      runDaemonSetup(["setup-inspect", "--json"], {
        home,
        baseDir: path.join(targetHome, "runtime", "localmodels", "models"),
        signal: options.signal,
        ...(options.env ? { env: options.env } : {}),
        ...(options.daemonExecutable
          ? { daemonExecutable: options.daemonExecutable }
          : {}),
        ...(options.platform ? { platform: options.platform } : {}),
        shareGpu: options.shareGpu ?? DEFAULT_GPU_SHARING,
        ...(options.runDaemon ? { run: options.runDaemon } : {}),
        ...(options.onEvent ? { onEvent: options.onEvent } : {}),
        ...(options.daemonStateDirectory
          ? { daemonStateDirectory: options.daemonStateDirectory }
          : {}),
        timeoutMs: 120000,
      }),
      // Omit includeBundled during setup inspection so non-local machines
      // without Claude or Codex do not recommend bundled Pi.
      probeRuntimes({
        runtimes: ["codex", "claude", "pi"],
        env: probeEnv,
        daemonExecutable: options.daemonExecutable,
        platform: options.platform,
        signal: options.signal,
      }),
    ]);
    options.signal?.throwIfAborted();
    if (!inspected) {
      return setupReportWithoutDaemon(daemonObservations, host);
    }
    const payload = parseSetupInspect(inspected.stdout ?? "");
    if (inspected.code !== 0 || !payload?.ok || !payload.report) {
      const cause = payload?.error?.message;
      if (cause)
        options.onEvent?.({
          kind: "log",
          message: `localmodels setup inspect failed: ${cause}`,
        });
      failure = cause;
      throw new Error("Upstream setup failed");
    }
    const choices = modelsFromInspectPayload(payload);
    const value = payload.report as unknown as UpstreamReport;
    if (
      value.schema !== "localmodels.setup-report/v1" ||
      typeof value.stack?.available !== "boolean"
    )
      throw new Error("Invalid upstream report");
    const plan = value.stack.plan;
    if (value.stack.available && !plan)
      throw new Error("Missing upstream plan");
    const estimate = defaultEstimate;
    // Either structured mark means the plan needs memory other programs
    // hold now, which the install-time plan refuses.
    const capacity =
      value.stack.basis === "capacity" ||
      value.stack.reasons.some(
        (reason) => reason.code === "free-memory-required",
      );
    // The tool's own state when it reports one; an older tool marks the
    // blocked case only by the capacity basis or reason.
    const states: readonly string[] = ["ready", "blocked-now", "unavailable"];
    const state: LocalModelsState =
      value.stack.state && states.includes(value.stack.state)
        ? value.stack.state
        : capacity
          ? "blocked-now"
          : value.stack.available
            ? "ready"
            : "unavailable";
    const ok = (bytes: unknown): bytes is number =>
      typeof bytes === "number" && Number.isFinite(bytes) && bytes >= 0;
    const version = (text: unknown): text is string =>
      typeof text === "string" && /^\d+(?:\.\d+){0,2}$/.test(text);
    const counts = (memory: SetupMemory) => {
      if (!ok(memory.ramAvailableBytes) || !ok(memory.ramRequiredBytes))
        return undefined;
      return {
        ramAvailableBytes: memory.ramAvailableBytes,
        ramRequiredBytes: memory.ramRequiredBytes,
        ...(ok(memory.vramFreeBytes) && ok(memory.vramRequiredBytes)
          ? {
              vramFreeBytes: memory.vramFreeBytes,
              vramRequiredBytes: memory.vramRequiredBytes,
            }
          : {}),
      };
    };
    const sanitizeReason = ({
      code,
      message,
      gpuIndex,
      freeBytes,
      requiredBytes,
      detectedCudaVersion,
      requiredCudaVersion,
      driverVersion,
      gpuVendor,
    }: SetupReason): SetupReason => {
      const parsedGpuVendor = parseGpuVendor(gpuVendor);
      return {
        code,
        message,
        ...(ok(gpuIndex) ? { gpuIndex } : {}),
        ...(ok(freeBytes) ? { freeBytes } : {}),
        ...(ok(requiredBytes) ? { requiredBytes } : {}),
        ...(version(detectedCudaVersion) ? { detectedCudaVersion } : {}),
        ...(version(requiredCudaVersion) ? { requiredCudaVersion } : {}),
        ...(version(driverVersion) ? { driverVersion } : {}),
        ...(parsedGpuVendor ? { gpuVendor: parsedGpuVendor } : {}),
      };
    };
    const parseUpgrade = (
      raw: UpstreamUpgrade | null | undefined,
    ): SetupUpgrade | undefined => {
      if (!raw || typeof raw !== "object") return undefined;
      const planModel =
        typeof raw.plan?.llm?.model?.id === "string"
          ? raw.plan.llm.model.id.trim()
          : "";
      const summaryModel =
        typeof raw.summary?.llm === "string" ? raw.summary.llm.trim() : "";
      const model = planModel || summaryModel;
      if (!model) return undefined;
      const reasons = Array.isArray(raw.reasons)
        ? raw.reasons
            .filter(
              (entry): entry is SetupReason =>
                Boolean(entry) &&
                typeof entry === "object" &&
                typeof (entry as { code?: unknown }).code === "string" &&
                (entry as { code: string }).code.length > 0 &&
                typeof (entry as { message?: unknown }).message === "string",
            )
            .map(sanitizeReason)
        : [];
      if (reasons.length === 0) return undefined;
      const modelName =
        typeof raw.summary?.llmName === "string" && raw.summary.llmName.trim()
          ? raw.summary.llmName.trim()
          : undefined;
      const firstGpu = raw.plan?.llm?.placement?.gpus?.[0]?.index;
      const selectedGpuIndex = ok(firstGpu) ? firstGpu : null;
      const downloadBytes = ok(raw.plan?.budget?.download_bytes)
        ? raw.plan.budget.download_bytes
        : ok(raw.summary?.downloadBytes)
          ? raw.summary.downloadBytes
          : null;
      const diskBytes = ok(raw.plan?.budget?.disk_needed_bytes)
        ? raw.plan.budget.disk_needed_bytes
        : ok(raw.summary?.diskBytes)
          ? raw.summary.diskBytes
          : null;
      const memoryBytes = ok(raw.plan?.budget?.ram_needed_bytes)
        ? raw.plan.budget.ram_needed_bytes
        : ok(raw.summary?.memoryBytes)
          ? raw.summary.memoryBytes
          : null;
      const hasBudget =
        downloadBytes !== null || diskBytes !== null || memoryBytes !== null;
      const gpuApps = Array.isArray(raw.gpuApps)
        ? raw.gpuApps.flatMap((entry): SetupUpgradeGpuApp[] => {
            if (!entry || typeof entry !== "object") return [];
            const { name, pids, bytes } = entry as {
              name?: unknown;
              pids?: unknown;
              bytes?: unknown;
            };
            if (typeof name !== "string" || !name.trim() || !ok(bytes))
              return [];
            const cleanPids = Array.isArray(pids)
              ? pids.filter(
                  (pid): pid is number =>
                    typeof pid === "number" &&
                    Number.isSafeInteger(pid) &&
                    pid >= 0,
                )
              : [];
            return [{ name: name.trim(), pids: cleanPids, bytes }];
          })
        : [];
      return {
        ...(modelName ? { modelName } : {}),
        selectedGpuIndex,
        estimate: {
          ...estimate(
            hasBudget
              ? {
                  downloadBytes,
                  diskBytes,
                  memoryBytes,
                  durationSeconds: null,
                  assumption:
                    "Resource plan supplied by localmodels; duration is unknown.",
                }
              : undefined,
          ),
          model,
        },
        reasons,
        ...(gpuApps.length ? { gpuApps } : {}),
      };
    };
    const upgrade = parseUpgrade(value.stack.upgrade);
    const libraryModel = plan ? planLibraryModel(plan) : undefined;
    const memory = value.stack.memory ? counts(value.stack.memory) : undefined;
    // Single source of truth: local-daemon owns AI Runtime discovery, version
    // checks and authentication status; localmodels owns hardware and local
    // model eligibility.
    const reportedRuntimes = buildReportedRuntimes(daemonObservations);
    const recommendation: SetupChoice =
      state === "ready" && value.stack.available
        ? "local-models"
        : daemonObservations
          ? recommendRuntimeFromDaemon(daemonObservations, "claude")
          : "claude";
    const rawReasons = value.stack.reasons.map(sanitizeReason);
    const onlyPlanUnavailable =
      rawReasons.length > 0 &&
      rawReasons.every((reason) => reason.code === "plan-unavailable");
    const hasLibraryDocument =
      payload.library?.schema === "localmodels.library-status/v1";
    const unsupportedGpuVendor =
      state === "unavailable" &&
      onlyPlanUnavailable &&
      !hasSupportedGpuHardware(value.facts)
        ? (unsupportedGpuVendorFromLibrary(payload.library) ??
          (hasLibraryDocument
            ? undefined
            : unsupportedGpuVendorFromFacts(value.facts)))
        : undefined;
    const reasons = unsupportedGpuVendor
      ? rawReasons.map((reason) =>
          reason.code === "plan-unavailable"
            ? {
                code: "gpu-unsupported",
                message: reason.message,
                gpuVendor: unsupportedGpuVendor,
              }
            : reason,
        )
      : rawReasons;
    return {
      hardware: {
        platform: value.facts.platform,
        arch: value.facts.arch,
        totalMemoryBytes: value.facts.ram.total_bytes,
        diskFreeBytes: value.facts.disk.free_bytes,
        gpus: value.facts.gpus.map((g) => ({
          index: g.index,
          name: g.name,
          totalMemoryBytes: g.total_bytes,
          freeMemoryBytes: g.free_bytes,
          busy:
            value.facts.services?.compute_processes?.some(
              (process) => process.gpu_uuid === g.uuid,
            ) ?? false,
        })),
      },
      choices: [...setupChoices],
      localModels: {
        eligible: state === "ready" && value.stack.available,
        state,
        ...(typeof value.stack.hardwareCapable === "boolean" ||
        value.stack.hardwareCapable === null
          ? { hardwareCapable: value.stack.hardwareCapable }
          : {}),
        ...(memory ? { memory } : {}),
        reasons,
        ...(capacity ? { basis: "capacity" as const } : {}),
        selectedGpuIndex: plan?.llm.placement.gpus[0]?.index ?? null,
        estimate: {
          ...estimate(
            plan
              ? {
                  downloadBytes: plan.budget.download_bytes,
                  diskBytes: plan.budget.disk_needed_bytes,
                  memoryBytes: plan.budget.ram_needed_bytes,
                  durationSeconds: null,
                  assumption:
                    "Resource plan supplied by localmodels; duration is unknown.",
                }
              : undefined,
          ),
          model: plan?.llm.model.id ?? "",
        },
        ...(libraryModel ? { libraryModel } : {}),
        ...(upgrade ? { upgrade } : {}),
        ...(choices.models.length ? { models: choices.models } : {}),
        ...(choices.totalMemoryBytes !== undefined
          ? { totalMemoryBytes: choices.totalMemoryBytes }
          : {}),
        ...(choices.availableMemoryBytes !== undefined
          ? { availableMemoryBytes: choices.availableMemoryBytes }
          : {}),
      },
      runtimes: reportedRuntimes,
      recommendation,
    };
  } catch (error) {
    options.signal?.throwIfAborted();
    if (windowsPrivateRefusal(error)) throw error;
    throw Object.assign(
      new Error(
        failure
          ? `The localmodels setup check failed: ${failure}`
          : "The localmodels setup report is unavailable. Check the verified tool installation and retry.",
      ),
      { code: "LOCALMODELS_SETUP_UNAVAILABLE" },
    );
  }
}
