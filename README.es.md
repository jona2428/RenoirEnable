# RenoirEnable

Read in English: [README.md](README.md)

Driver experimental para la gráfica integrada **AMD Renoir** (`1002:1636`, la de los APU Ryzen serie 4000 con gráficos Radeon Vega)
en **macOS 26.7.3 (build 25G342), 26.7.4 (build 25G429) y 26.7.5 (build 25G450)**, para equipos con OpenCore.

> **Beta experimental.** Funciona en un equipo concreto y se publica para que otros con Renoir lo prueben. Lee «Límites» antes de usarlo.

## Qué hace

macOS no trae soporte para Renoir. RenoirEnable es un kext que, al arrancar, hace que los drivers de AMD que ya vienen con macOS
(`AMDRadeonX6000Framebuffer`, `AMDRadeonX5000`, `AMDRadeonX5000HWServices`) acepten la Renoir y funcionen con ella:

- añade las personalidades de emparejamiento con el id `0x1636`;
- carga el firmware de AMD para Renoir (el mismo de Linux, sin cambios);
- corrige en memoria, al cargar, los puntos de esos drivers que asumen una gráfica dedicada (VBIOS, memoria, energía, motores, interrupciones).

No modifica ningún archivo del sistema: todos los cambios se hacen en memoria y se pierden al apagar.

## Qué funciona (medido en el equipo de prueba)

| | Estado |
|---|---|
| Aceleración Metal | Sí. Test de estrés de 2 minutos: 0 errores, 0 datos incorrectos, 0 reinicios de GPU |
| OpenGL | Sí, 4.1 |
| Vídeo | Reproducción 4K fluida |
| Navegador | WebGL y WebGPU con aceleración por hardware |
| Pantalla | HDMI 1920×1080 a 75 Hz, **10 bits por color** (deep color de HDMI, medido en los registros del hardware) |
| Reposo | Sí, vuelve con aceleración |
| Apagar y reiniciar | Sí |

## Límites

- **Sólo macOS 26.7.3 (25G342), 26.7.4 (25G429) y 26.7.5 (25G450).** Los parches usan direcciones exactas de los drivers de esas versiones. La 26.7.4 y la 26.7.5 comparten los mismos UUID de kernel y de drivers de AMD; la 26.7.4 y la 26.7.5 se probaron en hardware real, y la 26.7.3 con el driver 0.1.1 (su fila se conserva en la 0.1.3). Desde la 0.1.1 el kext comprueba el kernel al arrancar y, en cualquier otra versión, se apaga solo: macOS debería arrancar entonces sin aceleración gráfica. **La 0.1.0 no tiene esta comprobación.**
- **Sólo probado en un equipo** (Renoir `1002:1636`) y con **una** pantalla HDMI. Otras Renoir, Lucienne o Cezanne no están probadas y el kext no se carga en ellas.
- En el registro del sistema aparecen muchos `AMD ERROR! Failed to allocate size:…`. Son inofensivos: el test de estrés los provoca y no falla nada.
- Al apagar puede aparecer un informe «shutdown stall» (apagado lento de algunas apps). No es un fallo del driver.
- Información del sistema muestra la conexión HDMI como DisplayPort. Es cosmético. (La 0.1.0 también mostraba la gráfica como «AMD Radeon Navi10»; desde la 0.1.1 es «AMD Radeon Graphics».)
- Algunos parches son **empíricos**: se sabe qué cambian y que sin ellos el arranque falla, pero no se entiende del todo por qué (ver `SOURCES.md`).

## Requisitos

- Equipo con AMD Renoir `1002:1636` arrancando con **OpenCore**.
- macOS 26.7.3 (25G342), 26.7.4 (25G429) o 26.7.5 (25G450).
- Probado con SIP parcialmente desactivado en OpenCore (`csr-active-config` = `03 0A 00 00`); no se ha comprobado si es imprescindible.
- **No uses WhateverGreen** (ni otro kext que parchee los drivers gráficos de AMD) junto con RenoirEnable. El equipo de prueba no lo carga; la combinación no está probada y puede dar conflictos.
- RenoirEnable no depende de Lilu.

## Instalación

1. Baja `RenoirEnable-<versión>.zip` de [Releases](../../releases).
2. Copia `RenoirEnable.kext` a `EFI/OC/Kexts/` y añádelo en `config.plist` → `Kernel` → `Add` (como cualquier kext de OpenCore).
3. Reinicia.

**Prueba primero en un USB**, nunca directamente en el disco interno, y guarda una copia de tu EFI.

Para desactivarlo sin quitarlo: boot-arg `-rceNoLive` (el kext carga pero no hace nada).

## Compilar desde el código

Hace falta Xcode (clang), [MacKernelSDK](https://github.com/acidanthera/MacKernelSDK) en `herramientas/MacKernelSDK` y el firmware de
[linux-firmware](https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git):

```bash
git clone https://github.com/acidanthera/MacKernelSDK herramientas/MacKernelSDK
git clone --depth 1 --filter=blob:none --sparse https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git
(cd linux-firmware && git sparse-checkout set --no-cone '/amdgpu/renoir_*' '/LICENSES/LICENSE.amdgpu' '/WHENCE')
FW_DIR=$PWD/linux-firmware/amdgpu driver/compilar.sh
```

El script genera dos archivos que no van en el repositorio: el firmware (`renoir_fw.inc`, desde linux-firmware) y las personalidades
de Apple (`personas.inc`, desde los kexts de tu propio macOS). El resultado queda en `driver/salida/RenoirEnable.kext`.

## Cómo se hizo

Todo el driver sale de:

- **datos del hardware de fuentes públicas**: el driver `amdgpu` de Linux y Mesa (registros, tamaños, firmware), sólo como dato, sin copiar código;
- **análisis estático de los binarios de Apple** (los drivers de AMD de macOS y el kernel) para saber qué esperan y dónde corregirlos;
- **sondas y mediciones** en el propio equipo arrancando con este driver;
- **pruebas físicas** hechas por el autor en el hardware real.

Cada dato tiene su fuente anotada en `SOURCES.md`.

## Licencia

- Código de este repositorio: **BSD-3-Clause** (`LICENSE`).
- Firmware de AMD incluido en el kext compilado: licencia de AMD (`LICENSE.amdgpu`), redistribuible en forma binaria.
- Ver `THIRD_PARTY.md`.

## Aviso

Software experimental que toca el kernel. Úsalo bajo tu responsabilidad. No está afiliado ni respaldado por AMD ni por Apple.
