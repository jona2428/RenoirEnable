#!/usr/bin/env python3
"""Comprueba que un kext sólo importe símbolos que existen en el kernel de la misma
compilación o en los kexts no-KPI que declara en OSBundleLibraries (ficha 0054).
Uso: python3 -I comprobar-simbolos.py [--kernel <ruta>] <binario-kext> <Info.plist>"""
import os, plistlib, subprocess, sys

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KERNEL = os.path.join(RAIZ, "apple", "kernel-kdk-26.7.3")
KEXTS = {"com.apple.iokit.IOPCIFamily": os.path.join(RAIZ, "apple", "IOPCIFamily")}

def nm(args):
    r = subprocess.run(["nm"] + args, capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit("nm falló: " + r.stderr.strip())
    return {l.split()[-1] for l in r.stdout.splitlines() if l.strip()}

def main():
    a = sys.argv[1:]
    kernel = KERNEL
    if a[:1] == ["--kernel"] and len(a) >= 2:
        kernel, a = a[1], a[2:]
    if len(a) != 2:
        sys.exit(__doc__)
    binario, plist = a
    with open(plist, "rb") as f:
        libs = plistlib.load(f).get("OSBundleLibraries", {})
    permitidos = nm(["-gU", "-arch", "x86_64", kernel])
    for lib in libs:
        if lib.startswith("com.apple.kpi."):
            continue
        if lib not in KEXTS:
            print("Biblioteca no-KPI desconocida en OSBundleLibraries: " + lib)
            sys.exit(1)
        permitidos |= nm(["-gU", "-arch", "x86_64", KEXTS[lib]])
    imp = nm(["-u", "-arch", "x86_64", binario])
    malos = sorted(imp - permitidos)
    if malos:
        print("Símbolos importados que no existen en el kernel ni en las bibliotecas declaradas:")
        for s in malos:
            print("  " + s)
        sys.exit(1)
    print("símbolos OK (%d importados)" % len(imp))

main()
