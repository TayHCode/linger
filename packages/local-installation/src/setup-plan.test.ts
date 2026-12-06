import path from "node:path";
import { expect, it, vi } from "vitest";
import { inspectSetup, type SetupOptions } from "./setup-plan.js";
import { WINDOWS_PRIVATE_PATH_UNSAFE } from "./windows-private.js";

const noDaemon = async () => null;
const inspectWithoutDaemon = (options: SetupOptions) =>
  inspectSetup({ probeRuntimes: noDaemon, ...options });

const upstream = (available = true) => ({
  schema: "localmodels.setup-report/v1",
  facts: {
    platform: "linux",
    arch: "unusual",
    ram: { total_bytes: 7 },
    disk: { free_bytes: 9 },
    gpus: [{ index: 4, name: "upstream GPU", total_bytes: 6, free_bytes: 5 }],
  },
  stack: {
    available,
    reasons: available
      ? []
      : [{ code: "upstream_policy", message: "Upstream rejected this host" }],
    plan: available
      ? {
          llm: {
            model: { id: "upstream-model" },
            placement: { gpus: [{ index: 4 }] },
          },
          budget: {
            download_bytes: 11,
            disk_needed_bytes: 13,
            ram_needed_bytes: 17,
          },
        }
      : null,
  },
});
const runner = (value: object = upstream()) =>
  vi.fn<
    (
      executable: string,
      args: string[],
    ) => Promise<{ code: number; stdout: string; stderr: string }>
  >(async () => ({
    code: 0,
    stdout: JSON.stringify({
      schema: "linger.localmodels-setup-inspect/v1",
      ok: true,
      forks: 1,
      report: value,
    }),
    stderr: "",
  }));
it("degrades local models when an older daemon rejects setup-inspect", async () => {
  const runDaemon = vi.fn(async () => ({
    code: 2,
    stdout: 'Unsupported localmodels subcommand "setup-inspect".\n',
    stderr: "",
  }));
  const report = await inspectSetup({
    runDaemon,
    probeRuntimes: async () => [
      {
        type: "claude",
        status: "ready",
        installed: true,
        authenticated: true,
      },
    ],
  });
  expect(report.localModels).toMatchObject({
    eligible: false,
    state: "unavailable",
  });
  expect(report.recommendation).toBe("claude");
  expect(runDaemon).toHaveBeenCalled();
});

it("degrades local models when the Computer daemon is not installed yet", async () => {
  const report = await inspectSetup({
    env: { PATH: "" },
    daemonExecutable: "/no/such/linger-computer-daemon",
    probeRuntimes: async () => [
      {
        type: "claude",
        status: "ready",
        installed: true,
        authenticated: true,
      },
    ],
  });
  expect(report.localModels).toMatchObject({
    eligible: false,
    state: "unavailable",
  });
  expect(report.recommendation).toBe("claude");
  expect(
    report.runtimes.find((runtime) => runtime.choice === "claude"),
  ).toMatchObject({ installed: true, status: "ready" });
});

it("delegates hardware evaluation to localmodels without --root or --no-harness", async () => {
  const runDaemon = runner();
  const home = path.resolve("/owned");
  const report = await inspectWithoutDaemon({
    home,
    runDaemon,
  });
  expect(runDaemon).toHaveBeenCalledWith(
    "linger-computer-daemon",
    expect.arrayContaining([
      "localmodels",
      "setup-inspect",
      "--json",
      "--base-dir",
      path.join(home, "runtime", "localmodels", "models"),
    ]),
    expect.objectContaining({ timeoutMs: 120000 }),
  );
  expect(report.hardware.totalMemoryBytes).toBe(7);
  expect(report.localModels).toMatchObject({
    eligible: true,
    state: "ready",
    selectedGpuIndex: 4,
    estimate: {
      model: "upstream-model",
      downloadBytes: 11,
      diskBytes: 13,
      memoryBytes: 17,
      durationSeconds: null,
    },
  });
  expect(report.localModels).not.toHaveProperty("minimum");
  expect(report.runtimes[2]).toMatchObject({
    choice: "pi",
    installed: false,
    auth: "unauthenticated",
    status: "not_installed",
    estimate: {
      downloadBytes: null,
      diskBytes: null,
      memoryBytes: null,
      durationSeconds: null,
    },
  });
  expect(report.recommendation).toBe("local-models");
});
it("preserves upstream rejection and defaults recommendation to claude without daemon observations", async () => {
  const runDaemon = runner(upstream(false));
  const report = await inspectWithoutDaemon({ runDaemon });
  expect(report.localModels.state).toBe("unavailable");
  expect(report.localModels.reasons).toEqual([
    { code: "upstream_policy", message: "Upstream rejected this host" },
  ]);
  expect(report.recommendation).toBe("claude");
  expect(report.localModels.estimate.downloadBytes).toBeNull();
});
it("recommends the next daemon runtime while the local plan waits for free memory (tool without stack.state)", async () => {
  const freeMemory = () => {
    const value = upstream();
    return {
      ...value,
      stack: {
        ...value.stack,
        basis: "capacity",
        reasons: [
          {
            code: "free-memory-required",
            message: "Close other programs before installing.",
          },
        ],
      },
    };
  };
  const piReady = vi.fn(async () => [
    {
      type: "codex" as const,
      status: "not_installed" as const,
      installed: false,
      authenticated: false,
    },
    {
      type: "claude" as const,
      status: "not_installed" as const,
      installed: false,
      authenticated: false,
    },
    {
      type: "pi" as const,
      status: "ready" as const,
      installed: true,
      authenticated: true,
    },
  ]);
  const report = await inspectSetup({
    runDaemon: runner(freeMemory()),
    probeRuntimes: piReady,
  });
  expect(report.localModels).toMatchObject({
    eligible: false,
    state: "blocked-now",
    basis: "capacity",
    reasons: [
      {
        code: "free-memory-required",
        message: "Close other programs before installing.",
      },
    ],
    estimate: { model: "upstream-model" },
  });
  expect(report.localModels).not.toHaveProperty("memory");
  expect(report.recommendation).toBe("pi");
  const bare = await inspectWithoutDaemon({
    runDaemon: runner(freeMemory()),
  });
  expect(bare.recommendation).toBe("claude");
  // The reason code alone holds the plan too.
  const { basis: _, ...stack } = freeMemory().stack;
  const coded = await inspectSetup({
    runDaemon: runner({ ...freeMemory(), stack }),
    probeRuntimes: piReady,
  });
  expect(coded.localModels).toMatchObject({
    state: "blocked-now",
    basis: "capacity",
  });
  expect(coded.recommendation).toBe("pi");
  const ready = await inspectWithoutDaemon({ runDaemon: runner() });
  expect(ready.localModels).not.toHaveProperty("basis");
});
it("reads the tool's blocked-now state and memory counts", async () => {
  const value = upstream();
  const blocked = {
    ...value,
    stack: {
      ...value.stack,
      available: false,
      state: "blocked-now",
      hardwareCapable: true,
      basis: "capacity",
      reasons: [
        {
          code: "free-memory-required",
          message: "Close other programs before installing.",
        },
      ],
      memory: {
        ramAvailableBytes: 2899102924,
        ramRequiredBytes: 13689304433,
        vramFreeBytes: 3,
        vramRequiredBytes: 8,
      },
    },
  };
  const report = await inspectWithoutDaemon({ runDaemon: runner(blocked) });
  expect(report.localModels).toMatchObject({
    eligible: false,
    state: "blocked-now",
    hardwareCapable: true,
    basis: "capacity",
    memory: {
      ramAvailableBytes: 2899102924,
      ramRequiredBytes: 13689304433,
      vramFreeBytes: 3,
      vramRequiredBytes: 8,
    },
    estimate: { model: "upstream-model" },
  });
  expect(report.recommendation).toBe("claude");
  // The tool's state wins over the older marks; null fields stay out.
  const ready = await inspectWithoutDaemon({
    runDaemon: runner({
      ...value,
      stack: {
        ...value.stack,
        state: "ready",
        hardwareCapable: true,
        basis: null,
        memory: null,
      },
    }),
  });
  expect(ready.localModels).toMatchObject({
    eligible: true,
    state: "ready",
    hardwareCapable: true,
  });
  expect(ready.localModels).not.toHaveProperty("basis");
  expect(ready.localModels).not.toHaveProperty("memory");
  const small = await inspectWithoutDaemon({
    runDaemon: runner({
      ...upstream(false),
      stack: {
        ...upstream(false).stack,
        state: "unavailable",
        hardwareCapable: false,
      },
    }),
  });
  expect(small.localModels).toMatchObject({
    eligible: false,
    state: "unavailable",
    hardwareCapable: false,
  });
});
it("passes on the memory counts each reason carries", async () => {
  const value = upstream();
  const report = await inspectWithoutDaemon({
    runDaemon: runner({
      ...value,
      stack: {
        ...value.stack,
        available: false,
        state: "blocked-now",
        basis: "capacity",
        reasons: [
          {
            code: "gpu-memory-required",
            message: "Other programs are using GPU 1's memory.",
            gpuIndex: 1,
            freeBytes: 3,
            requiredBytes: 8,
          },
          {
            code: "free-memory-required",
            message: "Other programs are using memory they need.",
            freeBytes: 5,
            requiredBytes: 13,
          },
          // A count outside the contract is left out, not shown.
          { code: "free-memory-required", message: "", freeBytes: -1 },
        ],
      },
      recommendation: "codex",
    }),
  });
  expect(report.localModels.reasons).toEqual([
    {
      code: "gpu-memory-required",
      message: "Other programs are using GPU 1's memory.",
      gpuIndex: 1,
      freeBytes: 3,
      requiredBytes: 8,
    },
    {
      code: "free-memory-required",
      message: "Other programs are using memory they need.",
      freeBytes: 5,
      requiredBytes: 13,
    },
    { code: "free-memory-required", message: "" },
  ]);
});
it("passes on validated CUDA driver versions and drops malformed values", async () => {
  const value = upstream(false);
  const report = await inspectWithoutDaemon({
    runDaemon: runner({
      ...value,
      stack: {
        ...value.stack,
        available: false,
        state: "blocked-now",
        hardwareCapable: true,
        reasons: [
          {
            code: "cuda-driver-update-required",
            message: "Driver supports CUDA 12.1; requires CUDA >= 12.4.",
            detectedCudaVersion: "12.1",
            requiredCudaVersion: "12.4",
            driverVersion: "535.98",
          },
          {
            code: "cuda-driver-version-unknown",
            message: "Could not detect driver CUDA version.",
            detectedCudaVersion: "CUDA 12.1",
            requiredCudaVersion: "12.4",
            driverVersion: "[N/A]",
          },
        ],
      },
      recommendation: "codex",
    }),
  });
  expect(report.localModels).toMatchObject({
    eligible: false,
    state: "blocked-now",
    hardwareCapable: true,
    reasons: [
      {
        code: "cuda-driver-update-required",
        message: "Driver supports CUDA 12.1; requires CUDA >= 12.4.",
        detectedCudaVersion: "12.1",
        requiredCudaVersion: "12.4",
        driverVersion: "535.98",
      },
      {
        code: "cuda-driver-version-unknown",
        message: "Could not detect driver CUDA version.",
        requiredCudaVersion: "12.4",
      },
    ],
  });
});
it("maps plan-unavailable to gpu-unsupported with vendor when library reports GPU_UNSUPPORTED", async () => {
  const value = upstream(false);
  const report = await inspectWithoutDaemon({
    runDaemon: vi.fn(async () => ({
      code: 0,
      stdout: JSON.stringify({
        schema: "linger.localmodels-setup-inspect/v1",
        ok: true,
        forks: 1,
        include_models: true,
        report: {
          ...value,
          facts: {
            ...value.facts,
            platform: "win32",
            arch: "x64",
            gpu_vendor_class: "amd",
            gpus: [],
          },
          stack: {
            available: false,
            state: "unavailable",
            hardwareCapable: false,
            reasons: [
              {
                code: "plan-unavailable",
                message: "no candidate fits this machine",
              },
            ],
            plan: null,
          },
        },
        library: {
          schema: "localmodels.library-status/v1",
          models: [
            {
              id: "qwen4:UD-IQ2_XS",
              name: "Qwen4",
              download_bytes: 12_000_000_000,
              fit: "none",
              availability: {
                downloadable: false,
                reason: { code: "GPU_UNSUPPORTED", gpu_vendor: "amd" },
              },
            },
          ],
        },
      }),
      stderr: "",
    })),
  });
  expect(report.localModels).toMatchObject({
    eligible: false,
    state: "unavailable",
    reasons: [
      {
        code: "gpu-unsupported",
        message: "no candidate fits this machine",
        gpuVendor: "amd",
      },
    ],
  });
});
it("falls back to facts.gpu_vendor_class when library status is absent, without masking memory or driver refusals", async () => {
  const value = upstream(false);
  const amdWithoutLibrary = await inspectWithoutDaemon({
    runDaemon: runner({
      ...value,
      facts: {
        ...value.facts,
        platform: "win32",
        arch: "x64",
        gpu_vendor_class: "intel",
        gpus: [],
      },
      stack: {
        available: false,
        state: "unavailable",
        reasons: [{ code: "plan-unavailable", message: "no plan" }],
        plan: null,
      },
    }),
  });
  expect(amdWithoutLibrary.localModels.reasons).toEqual([
    { code: "gpu-unsupported", message: "no plan", gpuVendor: "intel" },
  ]);

  const memoryInsufficientLibrary = await inspectWithoutDaemon({
    runDaemon: vi.fn(async () => ({
      code: 0,
      stdout: JSON.stringify({
        schema: "linger.localmodels-setup-inspect/v1",
        ok: true,
        forks: 1,
        include_models: true,
        report: {
          ...value,
          facts: {
            ...value.facts,
            platform: "win32",
            arch: "x64",
            gpu_vendor_class: "amd",
            gpus: [],
          },
          stack: {
            available: false,
            state: "unavailable",
            reasons: [{ code: "plan-unavailable", message: "not enough RAM" }],
            plan: null,
          },
        },
        library: {
          schema: "localmodels.library-status/v1",
          models: [
            {
              id: "qwen4:UD-IQ2_XS",
              name: "Qwen4",
              download_bytes: 12_000_000_000,
              fit: "none",
              availability: {
                downloadable: false,
                reason: { code: "MEMORY_INSUFFICIENT" },
              },
            },
          ],
        },
      }),
      stderr: "",
    })),
  });
  expect(memoryInsufficientLibrary.localModels.reasons).toEqual([
    { code: "plan-unavailable", message: "not enough RAM" },
  ]);

  const driverBlockedLibrary = await inspectWithoutDaemon({
    runDaemon: vi.fn(async () => ({
      code: 0,
      stdout: JSON.stringify({
        schema: "linger.localmodels-setup-inspect/v1",
        ok: true,
        forks: 1,
        include_models: true,
        report: {
          ...value,
          stack: {
            available: false,
            state: "unavailable",
            reasons: [{ code: "plan-unavailable", message: "driver old" }],
            plan: null,
          },
        },
        library: {
          schema: "localmodels.library-status/v1",
          models: [
            {
              id: "m1:Q4",
              name: "M1",
              download_bytes: 4_000_000_000,
              fit: "none",
              availability: {
                downloadable: false,
                reason: { code: "DRIVER_UPDATE_REQUIRED" },
              },
            },
            {
              id: "m2:Q4",
              name: "M2",
              download_bytes: 4_000_000_000,
              fit: "none",
              availability: {
                downloadable: false,
                reason: { code: "GPU_UNSUPPORTED", gpu_vendor: "amd" },
              },
            },
          ],
        },
      }),
      stderr: "",
    })),
  });
  expect(driverBlockedLibrary.localModels.reasons).toEqual([
    { code: "plan-unavailable", message: "driver old" },
  ]);

  const heldState = await inspectWithoutDaemon({
    runDaemon: runner({
      ...value,
      facts: {
        ...value.facts,
        platform: "win32",
        arch: "x64",
        gpu_vendor_class: "amd",
        gpus: [],
      },
      stack: {
        available: false,
        state: "blocked-now",
        reasons: [{ code: "plan-unavailable", message: "held" }],
        plan: null,
      },
    }),
  });
  expect(heldState.localModels.reasons).toEqual([
    { code: "plan-unavailable", message: "held" },
  ]);

  const directReason = await inspectWithoutDaemon({
    runDaemon: runner({
      ...value,
      stack: {
        available: false,
        state: "unavailable",
        reasons: [
          {
            code: "gpu-unsupported",
            message: "unsupported",
            gpuVendor: "none",
          },
          {
            code: "gpu-unsupported",
            message: "bad vendor",
            gpuVendor: "invalid-prose" as never,
          },
        ],
        plan: null,
      },
    }),
  });
  expect(directReason.localModels.reasons).toEqual([
    { code: "gpu-unsupported", message: "unsupported", gpuVendor: "none" },
    { code: "gpu-unsupported", message: "bad vendor" },
  ]);

  const mixedMemoryAndGpuLibrary = await inspectWithoutDaemon({
    runDaemon: vi.fn(async () => ({
      code: 0,
      stdout: JSON.stringify({
        schema: "linger.localmodels-setup-inspect/v1",
        ok: true,
        forks: 1,
        include_models: true,
        report: {
          ...value,
          facts: {
            ...value.facts,
            platform: "win32",
            arch: "x64",
            gpu_vendor_class: "amd",
            gpus: [],
          },
          stack: {
            available: false,
            state: "unavailable",
            reasons: [{ code: "plan-unavailable", message: "no plan" }],
            plan: null,
          },
        },
        library: {
          schema: "localmodels.library-status/v1",
          models: [
            {
              id: "m1:Q4",
              name: "M1",
              download_bytes: 4_000_000_000,
              fit: "none",
              availability: {
                downloadable: false,
                reason: { code: "MEMORY_INSUFFICIENT" },
              },
            },
            {
              id: "m2:Q4",
              name: "M2",
              download_bytes: 4_000_000_000,
              fit: "none",
              availability: {
                downloadable: false,
                reason: { code: "GPU_UNSUPPORTED", gpu_vendor: "amd" },
              },
            },
          ],
        },
      }),
      stderr: "",
    })),
  });
  expect(mixedMemoryAndGpuLibrary.localModels.reasons).toEqual([
    { code: "plan-unavailable", message: "no plan" },
  ]);

  const lowVramNvidiaAndAppleSilicon = await Promise.all(
    [
      {
        platform: "win32",
        arch: "x64",
        gpus: [
          {
            index: 0,
            name: "NVIDIA GeForce GTX 1650",
            total_bytes: 4_294_967_296,
            free_bytes: 3_221_225_472,
          },
        ],
      },
      { platform: "darwin", arch: "arm64", gpus: [] },
    ].map((hostFacts) =>
      inspectWithoutDaemon({
        runDaemon: vi.fn(async () => ({
          code: 0,
          stdout: JSON.stringify({
            schema: "linger.localmodels-setup-inspect/v1",
            ok: true,
            forks: 1,
            include_models: true,
            report: {
              ...value,
              facts: { ...value.facts, ...hostFacts },
              stack: {
                available: false,
                state: "unavailable",
                reasons: [{ code: "plan-unavailable", message: "too small" }],
                plan: null,
              },
            },
            library: {
              schema: "localmodels.library-status/v1",
              models: [
                {
                  id: "m1:Q4",
                  name: "M1",
                  download_bytes: 4_000_000_000,
                  fit: "none",
                  availability: {
                    downloadable: false,
                    reason: { code: "GPU_UNSUPPORTED", gpu_vendor: "none" },
                  },
                },
              ],
            },
          }),
          stderr: "",
        })),
      }),
    ),
  );
  for (const item of lowVramNvidiaAndAppleSilicon) {
    expect(item.localModels.reasons).toEqual([
      { code: "plan-unavailable", message: "too small" },
    ]);
  }

  const mixedStackReasons = await inspectWithoutDaemon({
    runDaemon: runner({
      ...value,
      facts: {
        ...value.facts,
        platform: "win32",
        arch: "x64",
        gpu_vendor_class: "amd",
        gpus: [],
      },
      stack: {
        available: false,
        state: "unavailable",
        reasons: [
          {
            code: "gpu-memory-required",
            message: "GPU memory low",
            gpuIndex: 0,
            freeBytes: 1_000,
            requiredBytes: 2_000,
          },
          { code: "plan-unavailable", message: "no plan" },
        ],
        plan: null,
      },
    }),
  });
  expect(mixedStackReasons.localModels.reasons).toEqual([
    {
      code: "gpu-memory-required",
      message: "GPU memory low",
      gpuIndex: 0,
      freeBytes: 1_000,
      requiredBytes: 2_000,
    },
    { code: "plan-unavailable", message: "no plan" },
  ]);
});
it("ignores PLATFORM_UNSUPPORTED rows when classifying GPU_UNSUPPORTED without remapping platform-only catalogs", async () => {
  const value = upstream(false);
  const runLibrary = (models: unknown[]) =>
    inspectWithoutDaemon({
      runDaemon: vi.fn(async () => ({
        code: 0,
        stdout: JSON.stringify({
          schema: "linger.localmodels-setup-inspect/v1",
          ok: true,
          forks: 1,
          include_models: true,
          report: {
            ...value,
            facts: {
              ...value.facts,
              platform: "win32",
              arch: "x64",
              gpu_vendor_class: "amd",
              gpus: [],
            },
            stack: {
              available: false,
              state: "unavailable",
              reasons: [{ code: "plan-unavailable", message: "no plan" }],
              plan: null,
            },
          },
          library: {
            schema: "localmodels.library-status/v1",
            models,
          },
        }),
        stderr: "",
      })),
    });

  const mixedPlatformAndGpu = await runLibrary([
    {
      id: "mlx-only:Q4",
      name: "MLX Only",
      download_bytes: 4_000_000_000,
      fit: "none",
      availability: {
        downloadable: false,
        reason: { code: "PLATFORM_UNSUPPORTED" },
      },
    },
    {
      id: "qwen4:UD-IQ2_XS",
      name: "Qwen4",
      download_bytes: 12_000_000_000,
      fit: "none",
      availability: {
        downloadable: false,
        reason: { code: "GPU_UNSUPPORTED", gpu_vendor: "amd" },
      },
    },
  ]);
  expect(mixedPlatformAndGpu.localModels.reasons).toEqual([
    { code: "gpu-unsupported", message: "no plan", gpuVendor: "amd" },
  ]);

  const onlyPlatformUnsupported = await runLibrary([
    {
      id: "mlx-only:Q4",
      name: "MLX Only",
      download_bytes: 4_000_000_000,
      fit: "none",
      availability: {
        downloadable: false,
        reason: { code: "PLATFORM_UNSUPPORTED" },
      },
    },
  ]);
  expect(onlyPlatformUnsupported.localModels.reasons).toEqual([
    { code: "plan-unavailable", message: "no plan" },
  ]);
});
it("prefers a specific GPU vendor when an earlier GPU_UNSUPPORTED row omits gpu_vendor", async () => {
  const value = upstream(false);
  const report = await inspectWithoutDaemon({
    runDaemon: vi.fn(async () => ({
      code: 0,
      stdout: JSON.stringify({
        schema: "linger.localmodels-setup-inspect/v1",
        ok: true,
        forks: 1,
        include_models: true,
        report: {
          ...value,
          facts: {
            ...value.facts,
            platform: "win32",
            arch: "x64",
            gpu_vendor_class: "amd",
            gpus: [],
          },
          stack: {
            available: false,
            state: "unavailable",
            reasons: [{ code: "plan-unavailable", message: "no plan" }],
            plan: null,
          },
        },
        library: {
          schema: "localmodels.library-status/v1",
          models: [
            {
              id: "m1:Q4",
              name: "M1",
              download_bytes: 4_000_000_000,
              fit: "none",
              availability: {
                downloadable: false,
                reason: { code: "GPU_UNSUPPORTED" },
              },
            },
            {
              id: "m2:Q4",
              name: "M2",
              download_bytes: 4_000_000_000,
              fit: "none",
              availability: {
                downloadable: false,
                reason: { code: "GPU_UNSUPPORTED", gpu_vendor: "amd" },
              },
            },
          ],
        },
      }),
      stderr: "",
    })),
  });
  expect(report.localModels.reasons).toEqual([
    { code: "gpu-unsupported", message: "no plan", gpuVendor: "amd" },
  ]);
});
it("fails explicitly and redacts tool output when upstream is unavailable or malformed", async () => {
  for (const response of [
    { code: 1, stdout: "private token", stderr: "secret" },
    { code: 0, stdout: "{}", stderr: "" },
  ]) {
    await expect(
      inspectWithoutDaemon({ runDaemon: vi.fn(async () => response) }),
    ).rejects.toMatchObject({ code: "LOCALMODELS_SETUP_UNAVAILABLE" });
  }
});
it("names the upstream cause and logs its redacted output when the check fails", async () => {
  const onEvent = vi.fn();
  await expect(
    inspectWithoutDaemon({
      onEvent,
      runDaemon: vi.fn(async () => ({
        code: 1,
        stdout: JSON.stringify({
          schema: "linger.localmodels-setup-inspect/v1",
          ok: false,
          error: {
            code: "LOCALMODELS_SETUP_UNAVAILABLE",
            message: "Unsupported or changed Codex provider configuration",
          },
        }),
        stderr: "",
      })),
    }),
  ).rejects.toMatchObject({
    code: "LOCALMODELS_SETUP_UNAVAILABLE",
    message: expect.stringContaining(
      "Unsupported or changed Codex provider configuration",
    ),
  });
  const messages = onEvent.mock.calls.map(([event]) => event.message);
  // The cause leads, ahead of the long output the desktop may cut off.
  expect(messages[0]).toMatch(
    /^localmodels setup inspect failed: .*Unsupported or changed Codex provider configuration$/,
  );
  expect(messages.join("\n")).toContain(
    "Unsupported or changed Codex provider configuration",
  );
});
it("honors cancellation before invoking upstream", async () => {
  const runDaemon = runner();
  await expect(
    inspectWithoutDaemon({ signal: AbortSignal.abort(), runDaemon }),
  ).rejects.toThrow();
  expect(runDaemon).not.toHaveBeenCalled();
});

it("inspects with GPU sharing unless sharing was explicitly declined", async () => {
  const runDaemon = vi.fn<
    (
      executable: string,
      args: string[],
    ) => Promise<{ code: number; stdout: string; stderr: string }>
  >(async () => ({
    code: 0,
    stdout: JSON.stringify({
      schema: "linger.localmodels-setup-inspect/v1",
      ok: true,
      report: upstream(),
    }),
    stderr: "",
  }));
  // Each check also reads the picker's list (library status, stack
  // hardware); only the setup inspect calls are compared here.
  const inspects = () =>
    runDaemon.mock.calls
      .map((call) => call[1])
      .filter((args) => args[1] === "setup-inspect");
  await inspectWithoutDaemon({ runDaemon, shareGpu: false });
  expect(inspects()[0]).toContain("--no-share-gpu");
  await inspectWithoutDaemon({ runDaemon, shareGpu: true });
  expect(inspects()[1]).not.toContain("--no-share-gpu");
  await inspectWithoutDaemon({ runDaemon });
  expect(inspects()[2]).not.toContain("--no-share-gpu");
});

it("checks the installation target while keeping tool state in the existing home", async () => {
  const home = path.resolve("cached-home");
  const targetHome = path.resolve("candidate");
  const runDaemon = runner();
  await inspectWithoutDaemon({ home, targetHome, runDaemon });
  expect(runDaemon).toHaveBeenCalledWith(
    "linger-computer-daemon",
    expect.arrayContaining([
      "--base-dir",
      path.join(targetHome, "runtime", "localmodels", "models"),
      "--state-dir",
      path.join(home, "runtime", "localmodels", "state"),
    ]),
    expect.anything(),
  );
  expect(runDaemon.mock.calls[0]?.[1]).not.toContain("--root");
  expect(runDaemon.mock.calls[0]?.[1]).not.toContain("--no-harness");
});

it("preserves WINDOWS_PRIVATE_PATH_UNSAFE refusals instead of wrapping them as LOCALMODELS_SETUP_UNAVAILABLE", async () => {
  const refusalError = Object.assign(
    new Error(
      "Windows private path validation failed: C:\\Shared\\Linger is inside a folder other accounts on this computer can rename or replace. Use a current-user owned local directory without links or shared access.",
    ),
    {
      code: WINDOWS_PRIVATE_PATH_UNSAFE,
      reason: "UNSAFE_PARENT_ACCESS",
      path: "C:\\Shared\\Linger",
    },
  );
  await expect(
    inspectWithoutDaemon({
      runDaemon: vi.fn(async () => {
        throw refusalError;
      }),
    }),
  ).rejects.toBe(refusalError);
});

it("preserves upstream stack.upgrade guidance when freeing memory unlocks a stronger model", async () => {
  const base = upstream();
  const report = await inspectWithoutDaemon({
    runDaemon: runner({
      ...base,
      facts: {
        ...base.facts,
        platform: "darwin",
        arch: "arm64",
        ram: { total_bytes: 24 * 1024 ** 3 },
        gpus: [],
      },
      stack: {
        ...base.stack,
        available: true,
        state: "ready",
        hardwareCapable: true,
        plan: {
          llm: {
            model: { id: "spark-x2.6-4b-q4km" },
            placement: { gpus: [] },
          },
          budget: {
            download_bytes: 2_800_000_000,
            disk_needed_bytes: 3_100_000_000,
            ram_needed_bytes: 5_000_000_000,
          },
        },
        upgrade: {
          plan: {
            llm: {
              model: { id: "inkling-2-mini-iq3xxs" },
              placement: { gpus: [] },
            },
            budget: {
              download_bytes: 11_800_000_000,
              disk_needed_bytes: 12_500_000_000,
              ram_needed_bytes: 14_900_000_000,
            },
          },
          summary: {
            llm: "inkling-2-mini-iq3xxs",
            llmName: "Inkling 2 Mini (IQ3_XXS)",
            downloadBytes: 11_800_000_000,
            diskBytes: 12_500_000_000,
            memoryBytes: 14_900_000_000,
          },
          reasons: [
            {
              code: "free-memory-required",
              message:
                "Close other apps to free RAM for Inkling 2 Mini (IQ3_XXS).",
              freeBytes: 12_000_000_000,
              requiredBytes: 14_900_000_000,
            },
            {
              code: "gpu-memory-required",
              message: "Invalid count should be stripped.",
              gpuIndex: 0,
              freeBytes: -5,
              requiredBytes: 10,
            },
          ],
          gpuApps: [
            { name: "chrome.exe", pids: [101, -1, 202], bytes: 1_500_000_000 },
            { name: "", pids: [303], bytes: 100 },
            { name: "bad.exe", pids: [404], bytes: -1 },
          ],
        },
      },
    }),
  });
  expect(report.localModels.estimate.model).toBe("spark-x2.6-4b-q4km");
  expect(report.localModels.upgrade).toEqual({
    modelName: "Inkling 2 Mini (IQ3_XXS)",
    selectedGpuIndex: null,
    estimate: {
      model: "inkling-2-mini-iq3xxs",
      downloadBytes: 11_800_000_000,
      diskBytes: 12_500_000_000,
      memoryBytes: 14_900_000_000,
      durationSeconds: null,
      assumption: "Resource plan supplied by localmodels; duration is unknown.",
    },
    reasons: [
      {
        code: "free-memory-required",
        message: "Close other apps to free RAM for Inkling 2 Mini (IQ3_XXS).",
        freeBytes: 12_000_000_000,
        requiredBytes: 14_900_000_000,
      },
      {
        code: "gpu-memory-required",
        message: "Invalid count should be stripped.",
        gpuIndex: 0,
        requiredBytes: 10,
      },
    ],
    gpuApps: [{ name: "chrome.exe", pids: [101, 202], bytes: 1_500_000_000 }],
  });
});

it("drops malformed or incomplete stack.upgrade hints without failing inspection", async () => {
  const base = upstream();
  for (const badUpgrade of [
    null,
    {},
    { summary: { llm: "inkling-2-mini-iq3xxs" }, reasons: [] },
    {
      summary: { llm: "" },
      reasons: [{ code: "free-memory-required", message: "Close apps." }],
    },
  ]) {
    const report = await inspectWithoutDaemon({
      runDaemon: runner({
        ...base,
        stack: {
          ...base.stack,
          upgrade: badUpgrade,
        },
      }),
    });
    expect(report.localModels).not.toHaveProperty("upgrade");
  }
});

it("uses local-daemon as single source of truth even when localmodels omits harness runtime data", async () => {
  const base = upstream(false);
  const runDaemon = runner({
    schema: base.schema,
    facts: base.facts,
    stack: base.stack,
  });
  const probeRuntimes = vi.fn(async () => [
    {
      type: "codex" as const,
      status: "authentication_required" as const,
      installed: true,
      authenticated: false,
      version: "codex-cli 0.171.0",
      requiredVersion: "0.166.0",
      executable: "/Applications/Codex.app/Contents/Resources/codex",
    },
    {
      type: "claude" as const,
      status: "ready" as const,
      installed: true,
      authenticated: true,
      version: "2.1.310 (Claude Code)",
      requiredVersion: "2.1.282",
      executable: "/Users/me/.local/bin/claude",
    },
    {
      type: "pi" as const,
      status: "not_installed" as const,
      installed: false,
      authenticated: false,
      requiredVersion: "1.2.0",
    },
  ]);

  const report = await inspectSetup({ runDaemon, probeRuntimes });
  expect(report.recommendation).toBe("claude");
  expect(report.runtimes.find((r) => r.choice === "claude")).toMatchObject({
    installed: true,
    auth: "authenticated",
    status: "ready",
    version: "2.1.310 (Claude Code)",
    requiredVersion: "2.1.282",
  });
  expect(report.runtimes.find((r) => r.choice === "codex")).toMatchObject({
    installed: true,
    auth: "unauthenticated",
    status: "authentication_required",
  });
});

it("prefers daemon-verified CC Switch Codex as ready and surfaces incompatible local Claude", async () => {
  const base = upstream(false);
  const runDaemon = runner({
    ...base,
    harness: {
      schema: "localmodels.harness-status/v1",
      runtimes: [
        { runtime: "codex", installed: true, authenticated: false },
        { runtime: "claude", installed: true, authenticated: true },
        { runtime: "pi", installed: false, authenticated: false },
      ],
    },
    recommendation: "claude",
  });
  const probeRuntimes = vi.fn(async () => [
    {
      type: "codex" as const,
      status: "ready" as const,
      installed: true,
      authenticated: true,
      version: "codex-cli 0.171.0",
      requiredVersion: "0.166.0",
      executable: "/opt/homebrew/bin/codex",
    },
    {
      type: "claude" as const,
      status: "incompatible" as const,
      installed: true,
      authenticated: false,
      version: "2.1.100 (Claude Code)",
      requiredVersion: "2.1.282",
      executable: "/usr/local/bin/claude",
    },
    {
      type: "pi" as const,
      status: "not_installed" as const,
      installed: false,
      authenticated: false,
      requiredVersion: "1.2.0",
    },
  ]);

  const report = await inspectSetup({ runDaemon, probeRuntimes });
  expect(report.recommendation).toBe("codex");
  expect(report.runtimes.find((r) => r.choice === "codex")).toMatchObject({
    installed: true,
    auth: "authenticated",
    status: "ready",
  });
  expect(report.runtimes.find((r) => r.choice === "claude")).toMatchObject({
    installed: true,
    auth: "unauthenticated",
    status: "incompatible",
    version: "2.1.100 (Claude Code)",
    requiredVersion: "2.1.282",
  });
});

it("keeps local-models as the recommendation when local models are ready even with ready daemon runtimes", async () => {
  const runDaemon = runner(upstream(true));
  const probeRuntimes = vi.fn(async () => [
    {
      type: "claude" as const,
      status: "ready" as const,
      installed: true,
      authenticated: true,
      version: "2.1.310 (Claude Code)",
      requiredVersion: "2.1.282",
      executable: "/Users/me/.local/bin/claude",
    },
    {
      type: "codex" as const,
      status: "ready" as const,
      installed: true,
      authenticated: true,
      version: "codex-cli 0.171.0",
      requiredVersion: "0.166.0",
      executable: "/opt/homebrew/bin/codex",
    },
    {
      type: "pi" as const,
      status: "not_installed" as const,
      installed: false,
      authenticated: false,
      requiredVersion: "1.2.0",
    },
  ]);

  const report = await inspectSetup({ runDaemon, probeRuntimes });
  expect(report.localModels).toMatchObject({ eligible: true, state: "ready" });
  expect(report.recommendation).toBe("local-models");
});

it("keeps bundled Pi excluded from both localmodels and daemon setup inspection", async () => {
  const base = upstream(false);
  const runDaemon = runner({
    ...base,
    harness: {
      schema: "localmodels.harness-status/v1",
      runtimes: ["codex", "claude", "pi"].map((runtime) => ({
        runtime,
        installed: false,
        authenticated: false,
      })),
    },
    recommendation: "codex",
  });
  const probeRuntimes = vi.fn<NonNullable<SetupOptions["probeRuntimes"]>>(
    async () => [
      {
        type: "codex" as const,
        status: "not_installed" as const,
        installed: false,
        authenticated: false,
        requiredVersion: "0.166.0",
      },
      {
        type: "claude" as const,
        status: "not_installed" as const,
        installed: false,
        authenticated: false,
        requiredVersion: "2.1.282",
      },
      {
        type: "pi" as const,
        status: "not_installed" as const,
        installed: false,
        authenticated: false,
        requiredVersion: "1.2.0",
      },
    ],
  );

  const daemonBacked = await inspectSetup({ runDaemon, probeRuntimes });
  expect(runDaemon).toHaveBeenCalledWith(
    expect.any(String),
    expect.arrayContaining(["localmodels", "setup-inspect", "--json"]),
    expect.any(Object),
  );
  expect(probeRuntimes).toHaveBeenCalledTimes(1);
  expect(probeRuntimes.mock.calls[0]?.[0]?.includeBundled).not.toBe(true);
  expect(daemonBacked.recommendation).not.toBe("pi");
  expect(daemonBacked.recommendation).toBe("claude");
});
