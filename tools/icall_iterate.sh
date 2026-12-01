#!/usr/bin/env bash
# One round of the indirect-call feedback loop on Linux:
#   run the dashboard for N seconds -> merge icall_targets.dump into
#   icall_seeds.json -> re-disassemble -> regenerate C -> rebuild.
#
# Unresolved targets that the seeds tool drops as "inside an existing function"
# are force-seeded when the instruction before them ends control flow (ret,
# jmp, int3, or a call to HalReturnToFirmware): the detector ran the previous
# function on past its end, and the target really is a separate function.
#
#   tools/icall_iterate.sh [seconds]        (needs ../xboxrecomp and ../.venv)
set -euo pipefail
cd "$(dirname "$0")/.."
D=$PWD
T=$D/../xboxrecomp
PY=$D/../.venv/bin/python
SECS=${1:-20}

ulimit -s unlimited
rm -f icall_targets.dump icall_sites.dump
timeout "$SECS" bin/Release/xboxdash > run_iter.log 2>&1 || true
grep 'icall-feedback' run_iter.log

cd "$T"
"$PY" -m tools.recomp.icall_feedback merge "$D/icall_targets.dump" >/dev/null
"$PY" -m tools.recomp.icall_feedback seeds --out "$D/build/new_seeds.json" \
    --xbe "$D/game/xboxdash.xbe" > "$D/build/seeds.log" 2>&1
grep -E 'kept|dropped' "$D/build/seeds.log" || true

"$PY" -I - "$D/game/xboxdash.xbe" "$D/icall_targets.dump" \
    "$D/build/new_seeds.json" "$D/icall_seeds.json" <<'EOF'
import json, struct, sys, capstone
xbe, dump, new_p, seeds_p = sys.argv[1:]
d = open(xbe, 'rb').read()
base, = struct.unpack_from('<I', d, 0x104)
ns, sh = struct.unpack_from('<II', d, 0x11c)
secs = []
for i in range(ns):
    o = sh - base + i * 56
    _, va, vs, raw, rs = struct.unpack_from('<IIIII', d, o)
    secs.append((va, vs, raw, rs))
def read(va, n):
    for sva, vs, raw, rs in secs:
        if sva <= va < sva + rs:
            o = raw + va - sva
            return d[o:o + n]
    return b''
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
def ends_flow_before(va):
    # Decode forward from a little earlier; find the instruction ending at va.
    for back in range(1, 16):
        for ins in md.disasm(read(va - back, back), va - back):
            if ins.address + ins.size == va:
                m = ins.mnemonic
                if m in ('ret', 'retf', 'jmp', 'int3') or (m == 'call' and '0x12008' in ins.op_str):
                    return m
            # padding before an MSVC function start
        if read(va - 1, 1) in (b'\xcc', b'\x90') and back == 1:
            return 'pad'
    return None
by = {int(e['start'], 16): e for e in json.load(open(seeds_p))}
before = len(by)
for e in json.load(open(new_p)):
    by.setdefault(int(e['start'], 16), e)
for line in open(dump):
    if line.startswith('#'):
        continue
    va, flags = line.split()
    va = int(va, 16)
    if va in by or not (int(flags) & 2):
        continue
    why = ends_flow_before(va)
    if why:
        by[va] = {"start": f"0x{va:08X}", "flags": 2, "seen": "unresolved",
                  "source": f"icall-feedback, forced: follows {why}"}
        print(f"  forced seed 0x{va:08X} (follows {why})")
    else:
        print(f"  NOT seeded 0x{va:08X}: previous instruction does not end flow")
json.dump([by[k] for k in sorted(by)], open(seeds_p, 'w'), indent=1)
print(f"  seeds {before} -> {len(by)}")
EOF

"$PY" -m tools.disasm "$D/game/xboxdash.xbe" --extra-sections XIPS,DOLBY --force \
    --seed-functions "$D/icall_seeds.json" > "$D/build/disasm.log" 2>&1
"$PY" -m tools.func_id "$D/game/xboxdash.xbe" > /dev/null 2>&1
"$PY" -m tools.abi_analysis "$D/game/xboxdash.xbe" > /dev/null 2>&1
rm -f "$D"/src/recomp/gen/*.c
"$PY" -m tools.recomp "$D/game/xboxdash.xbe" --all --split 250 \
    --gen-dir "$D/src/recomp/gen" --trace-functions "$D/trace_funcs.json" \
    --exclude-manual "$D/src/recomp/recomp_manual.c" > "$D/build/recomp.log" 2>&1
cd "$D"
cmake --build build -j8 2>&1 | grep -E ' error|Error ' || echo "  build ok"
