#!/bin/zsh
# Compila RenoirEnable.kext con clang y MacKernelSDK. No instala nada.
set -e
cd "${0:a:h}"
if [[ ! -f personas.inc ]]; then
  python3 -I ../herramientas/gen-personas.py > personas.inc.tmp && mv personas.inc.tmp personas.inc
fi
if [[ ! -f renoir_fw.inc ]]; then
  FW=${FW_DIR:-../fuentes-publicas/linux-firmware/amdgpu}
  if [[ ! -f $FW/renoir_me.bin ]]; then
    print -u2 "Falta linux-firmware (no se encuentra $FW/renoir_me.bin). Bájalo con:"
    print -u2 "  git clone --depth 1 --filter=blob:none --sparse https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git && cd linux-firmware && git sparse-checkout set --no-cone '/amdgpu/renoir_*' '/LICENSES/LICENSE.amdgpu' '/WHENCE'"
    print -u2 "y luego pasa la carpeta amdgpu con FW_DIR=... driver/compilar.sh"
    exit 1
  fi
  python3 -I ../herramientas/gen-fw.py "$FW" renoir_fw.inc
fi
SDK=../herramientas/MacKernelSDK; OUT=salida; K=$OUT/RenoirEnable.kext
rm -rf $OUT; mkdir -p $K/Contents/MacOS
COMUN=(-target x86_64-apple-macos11.0 -mkernel -nostdinc -isystem $SDK/Headers -DKERNEL -DKERNEL_PRIVATE -DDRIVER_PRIVATE -DAPPLE -DNeXT -O2 -fno-common -ftrivial-auto-var-init=zero -fvisibility=hidden -Wall)
clang++ $COMUN -std=c++20 -fapple-kext -fno-rtti -fno-exceptions -I. -c RenoirEnable.cpp -o $OUT/RenoirEnable.o
clang $COMUN -c KModInfo.c -o $OUT/KModInfo.o
clang++ -target x86_64-apple-macos11.0 -nostdlib -Xlinker -kext -Xlinker -export_dynamic $OUT/RenoirEnable.o $OUT/KModInfo.o -L$SDK/Library/x86_64 -lkmod -o $K/Contents/MacOS/RenoirEnable
cp Info.plist $K/Contents/
plutil -lint $K/Contents/Info.plist
shasum -a 256 $K/Contents/MacOS/RenoirEnable
if [[ -f ../apple/kernel-kdk-26.7.3 && -f ../apple/IOPCIFamily ]]; then
  python3 -I ../herramientas/comprobar-simbolos.py $K/Contents/MacOS/RenoirEnable Info.plist
else
  print -u2 "aviso: comprobación de símbolos omitida (falta apple/kernel-kdk-26.7.3 o apple/IOPCIFamily: KDK de 25G342 e IOPCIFamily)"
  exit 0
fi
