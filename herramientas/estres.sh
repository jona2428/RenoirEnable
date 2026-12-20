#!/bin/zsh
# estres.sh — compila y corre estres.m (ficha 0055) y cuenta, antes y despues, los
# "Failed to allocate" del .stream.log en vivo y los .gpuRestart de DiagnosticReports.
# Uso: estres.sh [directorio_de_salida] [--vram-mib N] [--render-s S] [--compute-iters K]
# Si el primer argumento no empieza por "--" se toma como directorio de salida (por defecto $TMPDIR).
# No usa log, ioreg ni nvram.
set -u
AQUI="${0:A:h}"
SALIDA="${TMPDIR:-/tmp}"
if [[ $# -gt 0 && "$1" != --* ]]; then SALIDA="$1"; shift; fi
mkdir -p "$SALIDA" || exit 2
BIN="$SALIDA/estres"

clang -fobjc-arc -framework Metal -framework Foundation -O2 "$AQUI/estres.m" -o "$BIN" || { echo "no compila"; exit 2; }

L=$(ls -t ~/renoirlab-bootlogs/live-*.stream.log 2>/dev/null | head -1)
cuenta_fa() { [[ -n "$L" ]] && grep -a -c 'Failed to allocate' "$L" || echo 0; }
cuenta_gr() { ls /Library/Logs/DiagnosticReports 2>/dev/null | grep -c gpuRestart; }

echo "stream.log: ${L:-(no hay)}"
FA0=$(cuenta_fa); GR0=$(cuenta_gr)
echo "antes:   Failed to allocate=$FA0  gpuRestart=$GR0"

"$BIN" "$@"
RC=$?

FA1=$(cuenta_fa); GR1=$(cuenta_gr)
echo "despues: Failed to allocate=$FA1  gpuRestart=$GR1"
echo "diferencia: Failed to allocate=+$((FA1 - FA0))  gpuRestart=+$((GR1 - GR0))"
exit $RC
