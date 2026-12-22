# Sources

Where each part of the driver comes from. Addresses refer to the macOS 26.7.3 (25G342) kexts; for 26.7.4 (25G429) and 26.7.5 (25G450)
the driver translates them per version with the `kRceVersions` table (verified against the 26.7.4 KDK; 26.7.5 shares the same kernel
and AMD kext UUIDs). Before writing, each code patch checks that the original bytes match and, if they do not, touches nothing. One
exception: the HWLibs device table entry is written after checking only that the kext is there. Since 0.1.1 none of this runs unless
the kernel and the five AMD kexts match a supported version.

## Source types

| Type | What it is |
|---|---|
| **Apple (static)** | Local analysis of the macOS 26.7.3 and 26.7.4 binaries (KDKs) and UUID comparison with 26.7.5: `AMDRadeonX6000Framebuffer`, `AMDRadeonX5000`, `AMDRadeonX5000HWServices` (HWLibs), `IOAcceleratorFamily2`, `IOPCIFamily` and the kernel. No Apple binary is published. |
| **Linux** | `amdgpu` driver of Linux kernel 6.12: hardware data only (registers, ids, sizes, IP versions). No code was copied. |
| **Mesa** | Hardware data from `src/amd` (e.g. RB+ support on Renoir). No code was copied. |
| **linux-firmware** | AMD firmware for Renoir, commit `8ac1360f` (2026-12-18), unmodified. |
| **Measured** | Measurement on the test machine booting with this driver (boot log, IORegistry properties, `system_profiler`). |
| **Empirical** | It was tested on the hardware that without this patch boot fails or hangs; what it changes is known, but the exact mechanism is not proven. |

## Inventory

| Part (function in `driver/RenoirEnable.cpp`) | What it does | Source |
|---|---|---|
| `patchPersonalities`, `RCE_APU` | Adds Apple's personalities with `IOPCIMatch` `0x16361002` | Apple (`Info.plist`), Linux (Renoir id), measured |
| Version check at boot (`kRceVersions`, `x5`) | Turns the driver off unless the kernel and the five AMD kexts match 26.7.3 (25G342), 26.7.4 (25G429) or 26.7.5 (25G450); translates X5000 addresses for 26.7.4/26.7.5 | Apple (KDKs 26.7.3/26.7.4, UUIDs), xnu source (`kernel_uuid_string`), measured |
| GPU name and gate key (`driver/props.inc`: `model`, `ATY,FamilyName`, `ATY,DeviceName`, `RenoirEnableListo`) | Shows "AMD Radeon Graphics" and publishes the key that opens the AMD drivers only after the check passes | Apple (which properties the drivers read); the text comes from the processor's own name string |
| Kext addresses in the system collection | To locate each patch in memory | Apple (`LC_FILESET_ENTRY` of `SystemKernelExtensions.kc`) |
| HWLibs device table (type 3) | Makes HWLibs handle `0x1636` | Apple (HWLibs table), measured |
| `patchAsicInfoRenoir` (`revNo` 0, `emuRevNo` `0x91`) | Family and revision for the display | Linux (`RENOIR_A0` in `dal_asic_id.h`) |
| `rceReadAtomBios`, `analyzeVbiosImage`, `publishVbiosProperty` | Reads and publishes the VBIOS (ROM header, `PCIR`, master table) | Apple, Linux (`atomfirmware.h`), measured |
| `patchAtomDataTable`, `patchFramebufferReadAtomBios` | ATOM tables that an APU lacks | Apple, Linux, measured |
| `rcePopulateMemoryConfig` | DDR4 memory type and 128-bit width | Linux (channels × 64 rule), measured (SMBIOS and VBIOS of the machine) |
| `patchSmuUnsupported`, `patchPspVersion`, `patchPspSwInit`, `patchGcVersion`, `patchGetIpFw` | SMU 12, PSP 12.0.1 and GC 9.3.0 in HWLibs | Apple, Linux (Renoir IP versions), measured |
| `patchPspNpFwLoad`, `patchPspNpFwLoadAll` + `renoir_fw.inc` | Loads the Renoir firmware through PSP instead of the Vega one | Apple, Linux (GC 9.3.0 firmware list), linux-firmware; **empirical** (HWLibs ids measured by size) |
| `patchAcceleratorEngines`, `patchStartOneSdma`, `patchNoUvdCap`, `patchMmQueuesSkip`, `patchSdmaFamily`, `patchMecProbe` | Engines that Renoir has (1 SDMA, VCN instead of UVD/VCE) | Apple, Linux, measured |
| `patchVramFix`, `patchEndVmptTrap`, `patchMapProcFix` | GPU page tables over the memory carved out of RAM | Apple, Linux, measured |
| `patchDcAsicCaps` | Display capabilities for the Renoir family | Apple; **empirical** (one bit) |
| `patchPowerPlayPowerUp`, `patchFramebufferPowerUpGuard` | Avoids the power initialization of a discrete GPU | Apple, measured; **empirical** |
| `patchNoSdmaPageQueue` | No SDMA page queue | Apple, Linux; **empirical** |
| `patchNoGfxOff` | Disables GFXOFF | Apple, Linux; **empirical** |
| `patchSdmaResetFix` | SDMA reset without the Vega10 SMU messages | Apple, Linux (`renoir_ppt.c`); **empirical** (meaning of the message ids) |
| `patchAccelStartSurvive`, `patchNoHangLog` | Defenses in the failure path | Apple; **empirical** |
| `patchGlBudget` | VRAM budget and RB+ for OpenGL | Apple, Mesa; **empirical** |
| `patchGlProbe` | Adjustments to the OpenGL memory mapping | Apple; **empirical** |
| `patchIhHooks`, `patchIrqHooks`, `patchTsHooks` | Interrupt ring (reads the pointer through MMIO) and counters | Apple, Linux (`vega10_ih.c`); **empirical** |
| `patchDispFix`, `patchNotifyCounter`, `patchTxnHook` | Display frame pacing | Apple, measured; **empirical** |
| `patchCtxRepair`, `patchGcInvWait`, `patchVmpPoll` | GPU TLB invalidation and context recovery | Apple, Linux (`gmc_v9_0`), measured |
| Diagnostic probes (`-rce…`) | Off by default; they only read and log | Apple |
| `herramientas/comprobar-simbolos.py` | At build time, checks that the kext only imports symbols that exist in the 25G342 kernel | Apple (KDK) |

## Validation

On the test machine (Renoir `1002:1636`, HDMI 1920×1080 at 75 Hz, macOS 26.7.3 25G342, 26.7.4 25G429 and 26.7.5 25G450), booting with this driver:

- 2-minute Metal stress test (compute, 1.6 GiB of VRAM, drawing at 1920×1080): 0 errors, 0 differing data, 0 GPU resets.
- OpenGL 4.1; 4K video; accelerated WebGL and WebGPU.
- GPU submission latency: median of about 64 µs, also after sleep.
- Shutdowns and restarts without errors.

Included test tools: `herramientas/estres.m` + `estres.sh`, `latbench.m`, `frametest.m`, `gltest2.c`.
