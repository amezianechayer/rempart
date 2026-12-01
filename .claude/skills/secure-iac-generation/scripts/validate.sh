#!/usr/bin/env bash
# Chaîne de validation IaC de référence Rempart (ADR 0014 D6, ADR 0015 E5).
# Usage : validate.sh [--module] <dossier_iac> <dossier_sortie>
# Le script ne lance aucun outil lui-même : il appelle `rempart check --json`,
# qui passe la garde statique puis lance chaque outil dans l'isolation de
# l'ADR 0015 ; outil absent ou en échec : finding critique.
# Produit : <sortie>/report.json, findings.json, fingerprint.txt, score.txt.
# Code retour : 0 si aucun finding bloquant, 1 sinon, 2 en cas d'erreur
# d'usage ou de rempart introuvable (REMPART_BIN, sinon rempart du PATH).
# La normalisation de sorties brutes existantes : normalize_findings.py.
set -euo pipefail

MODULE=()
if [ "${1:-}" = "--module" ]; then
  MODULE=(--module)
  shift
fi
if [ "$#" -ne 2 ]; then
  echo "usage : validate.sh [--module] <dossier_iac> <dossier_sortie>" >&2
  exit 2
fi
IAC="$1"
OUT="$2"
REMPART="${REMPART_BIN:-rempart}"
if ! command -v "$REMPART" >/dev/null 2>&1; then
  echo "validate.sh : rempart introuvable (REMPART_BIN)" >&2
  exit 2
fi
mkdir -p "$OUT"

set +e
"$REMPART" check --json "${MODULE[@]}" "$IAC" > "$OUT/report.json"
rc=$?
set -e
if [ "$rc" -gt 1 ]; then
  exit 2
fi

python3 -I - "$OUT" << 'PY'
import json, pathlib, sys
out = pathlib.Path(sys.argv[1])
r = json.loads((out / "report.json").read_text(encoding="utf-8"))
(out / "findings.json").write_text(json.dumps(r["findings"], ensure_ascii=False, indent=2), encoding="utf-8")
(out / "fingerprint.txt").write_text(r["fingerprint"] + "\n", encoding="utf-8")
(out / "score.txt").write_text(str(r["score"]) + "\n", encoding="utf-8")
print(f"findings={len(r['findings']) + r['omitted']} score={r['score']} ok={r['ok']}")
PY
exit "$rc"
