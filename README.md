# RenoirEnable

Leer en español: [README.es.md](README.es.md)

Experimental driver for the **AMD Renoir** integrated GPU (`1002:1636`, found in Ryzen 4000-series APUs with Radeon Vega graphics)
on **macOS 26.7.3 (build 25G342), 26.7.4 (build 25G429) and 26.7.5 (build 25G450)**, for machines running OpenCore.

> **Experimental beta.** It works on one specific machine and is published so that others with Renoir can test it. Read "Limits" before using it.

## What it does

macOS has no support for Renoir. RenoirEnable is a kext that, at boot, makes the AMD drivers that already ship with macOS
(`AMDRadeonX6000Framebuffer`, `AMDRadeonX5000`, `AMDRadeonX5000HWServices`) accept the Renoir and work with it:

- it adds the matching personalities for id `0x1636`;
- it loads the AMD firmware for Renoir (the same one as Linux, unmodified);
- it fixes in memory, at load time, the places in those drivers that assume a discrete GPU (VBIOS, memory, power, engines, interrupts).

It does not modify any system file: all changes are made in memory and are lost on shutdown.

## What works (measured on the test machine)

| | Status |
|---|---|
| Metal acceleration | Yes. 2-minute stress test: 0 errors, 0 wrong data, 0 GPU resets |
| OpenGL | Yes, 4.1 |
| Video | Smooth 4K playback |
| Browser | WebGL and WebGPU with hardware acceleration |
| Display | HDMI 1920×1080 at 75 Hz, **10 bits per color** (HDMI deep color, measured in the hardware registers) |
| Sleep | Yes, returns with acceleration |
| Shutdown and restart | Yes |

## Limits

- **macOS 26.7.3 (25G342), 26.7.4 (25G429) and 26.7.5 (25G450) only.** The patches use exact addresses in the drivers of those versions. 26.7.4 and 26.7.5 share the same kernel and AMD driver UUIDs; 26.7.4 and 26.7.5 were tested on real hardware, and 26.7.3 with the 0.1.1 driver (its row is kept in 0.1.3). Since 0.1.1 the kext checks the kernel at boot and, on any other version, turns itself off: macOS should then start without graphics acceleration. **0.1.0 has no such check.**
- **Tested on one machine only** (Renoir `1002:1636`) and with **one** HDMI display. Other Renoir, Lucienne or Cezanne parts are untested and the kext does not load on them.
- The system log shows many `AMD ERROR! Failed to allocate size:…` messages. They are harmless: the stress test triggers them and nothing fails.
- On shutdown a "shutdown stall" report may appear (slow shutdown of some apps). It is not a driver fault.
- System Information shows the HDMI connection as DisplayPort. Cosmetic. (0.1.0 also showed the GPU as "AMD Radeon Navi10"; since 0.1.1 it is "AMD Radeon Graphics".)
- Some patches are **empirical**: it is known what they change and that boot fails without them, but it is not fully understood why (see `SOURCES.md`).

## Requirements

- A machine with AMD Renoir `1002:1636` booting with **OpenCore**.
- macOS 26.7.3 (25G342), 26.7.4 (25G429) or 26.7.5 (25G450).
- Tested with SIP partially disabled in OpenCore (`csr-active-config` = `03 0A 00 00`); whether this is required has not been tested.
- **Do not use WhateverGreen** (or any other kext that patches the AMD graphics drivers) together with RenoirEnable. The test machine does not load it; the combination has not been tested and may conflict.
- RenoirEnable does not depend on Lilu.

## Installation

1. Download `RenoirEnable-<version>.zip` from [Releases](../../releases).
2. Copy `RenoirEnable.kext` to `EFI/OC/Kexts/` and add it in `config.plist` → `Kernel` → `Add` (like any OpenCore kext).
3. Reboot.

**Test on a USB drive first**, never directly on the internal disk, and keep a copy of your EFI.

To disable it without removing it: boot-arg `-rceNoLive` (the kext loads but does nothing).

## Building from source

You need Xcode (clang), [MacKernelSDK](https://github.com/acidanthera/MacKernelSDK) in `herramientas/MacKernelSDK` and the firmware from
[linux-firmware](https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git):

```bash
git clone https://github.com/acidanthera/MacKernelSDK herramientas/MacKernelSDK
git clone --depth 1 --filter=blob:none --sparse https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git
(cd linux-firmware && git sparse-checkout set --no-cone '/amdgpu/renoir_*' '/LICENSES/LICENSE.amdgpu' '/WHENCE')
FW_DIR=$PWD/linux-firmware/amdgpu driver/compilar.sh
```

The script generates two files that are not in the repository: the firmware (`renoir_fw.inc`, from linux-firmware) and Apple's
personalities (`personas.inc`, from the kexts of your own macOS). The result is left in `driver/salida/RenoirEnable.kext`.

## How it was made

The whole driver comes from:

- **hardware data from public sources**: the Linux `amdgpu` driver and Mesa (registers, sizes, firmware), used only as data, without copying code;
- **static analysis of Apple's binaries** (the macOS AMD drivers and the kernel) to learn what they expect and where to fix them;
- **probes and measurements** on the machine itself, booting with this driver;
- **physical tests** done by the author on real hardware.

Every piece of data has its source recorded in `SOURCES.md`.

## License

- Code in this repository: **BSD-3-Clause** (`LICENSE`).
- AMD firmware included in the compiled kext: AMD license (`LICENSE.amdgpu`), redistributable in binary form.
- See `THIRD_PARTY.md`.

## Disclaimer

Experimental software that touches the kernel. Use it at your own risk. It is not affiliated with or endorsed by AMD or Apple.
