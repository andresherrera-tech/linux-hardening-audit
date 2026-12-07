#!/usr/bin/env bash
# Smoke test del proyecto. No requiere root y no cambia nada.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

fail=0
say() { printf '%s\n' "$*"; }

say "== archivos =="
for f in README.md lab/README.md \
         docs/evidence.md docs/hardening-checklist.md docs/tradeoffs.md \
         docs/samples/antes.txt docs/samples/despues.txt docs/samples/explain.txt \
         docs/samples/inventario-antes.txt docs/samples/inventario-despues.txt \
         lab/setup-lab.sh lab/hardening-lab.sh lab/teardown-lab.sh lab/inventory.sh; do
  if [[ -f "$f" ]]; then
    say "OK   $f"
  else
    say "FAIL falta $f"; fail=1
  fi
done

say "== sintaxis =="
for f in audit.sh hardening.sh lab/setup-lab.sh lab/hardening-lab.sh \
         lab/teardown-lab.sh lab/inventory.sh; do
  if bash -n "$f"; then
    say "OK   bash -n $f"
  else
    say "FAIL bash -n $f"; fail=1
  fi
done

say "== shellcheck =="
if command -v shellcheck >/dev/null 2>&1; then
  if shellcheck -S warning audit.sh hardening.sh lab/*.sh; then
    say "OK   shellcheck"
  else
    say "FAIL shellcheck"; fail=1
  fi
else
  say "SKIP shellcheck no instalado"
fi

say "== auditoria =="
out=$(bash audit.sh 2>/dev/null)
n=$(grep -cE '^(SYS|ACC|NET|FS|KRN|LOG)-[0-9]+' <<<"$out")
if [[ "$n" -eq 38 ]]; then
  say "OK   38 controles"
else
  say "FAIL se esperaban 38 controles, hay $n"; fail=1
fi
if grep -q '^Resumen: 38 controles' <<<"$out"; then
  say "OK   linea de resumen"
else
  say "FAIL linea de resumen"; fail=1
fi

say "== explain =="
out_x=$(bash audit.sh --explain 2>/dev/null)
n_x=$(grep -c 'Riesgo:' <<<"$out_x" || true)
if [[ "${n_x:-0}" -eq 38 ]]; then
  say "OK   38 explicaciones de riesgo"
else
  say "FAIL se esperaban 38 explicaciones, hay ${n_x:-0}"; fail=1
fi

say "== muestras =="
v=$(awk -F'"' '/^VERSION=/{print $2}' audit.sh)
for s in antes despues; do
  if head -1 "docs/samples/$s.txt" | grep -q "audit.sh $v "; then
    say "OK   docs/samples/$s.txt es de audit.sh $v"
  else
    say "FAIL docs/samples/$s.txt no es de audit.sh $v"; fail=1
  fi
done
n_e=$(grep -c 'Riesgo:' docs/samples/explain.txt || true)
if [[ "${n_e:-0}" -eq 38 ]]; then
  say "OK   explain.txt trae 38 explicaciones"
else
  say "FAIL explain.txt trae ${n_e:-0} explicaciones, se esperaban 38"; fail=1
fi

say "== hardening dry-run =="
plan=$(bash hardening.sh 2>&1)
if grep -q 'modo: dryrun' <<<"$plan"; then
  say "OK   el modo por defecto es dryrun"
else
  say "FAIL el modo por defecto no es dryrun"; fail=1
fi
if grep -q 'backup en' <<<"$plan"; then
  say "FAIL el dry-run creo un backup"; fail=1
else
  say "OK   el dry-run no creo backups"
fi

if [[ "$fail" -eq 0 ]]; then
  say "Resultado: OK"
else
  say "Resultado: FALLO"
fi
exit "$fail"
