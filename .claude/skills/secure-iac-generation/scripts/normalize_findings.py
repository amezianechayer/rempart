#!/usr/bin/env python3
"""Normalise les sorties brutes des outils de validation IaC au format Rempart.

Usage : normalize_findings.py <dossier_sorties_brutes>
Fichiers lus s'ils existent (liste fermée) : tofu-validate.json, tflint.json,
checkov.json, trivy.json, rempart.json (findings produits par Rempart : garde
statique, fmt, échecs d'outil). Un autre fichier JSON du dossier est une erreur.
Écrit sur stdout : {"findings": [...], "omitted": N, "fingerprint": "...",
"score": N, "ok": bool}.

Parité exacte avec internal/validate.Normalize (ADR 0014 D6, ADR 0015 E5),
prouvée par TestNormalizeParityWithScript :
- sortie vide, illisible, de forme inattendue : TOOL_OUTPUT_INVALID critique ;
- table de sévérités fermée par outil, valeur inconnue : critique ;
- champs texte : C0, DEL, C1 et contrôles bidirectionnels en \\uXXXX, espaces
  ASCII retirés aux bords, 500 runes au plus ;
- ordre, score et empreinte (netstrings) de internal/loops/domain ;
- 100 findings au plus, compteur d'omis.
Lancé par python3 -I ; aucune dépendance hors bibliothèque standard.
"""
import hashlib
import json
import re
import sys
from pathlib import Path

SOURCES = {
    "tofu-validate.json": "tofu",
    "tflint.json": "tflint",
    "checkov.json": "checkov",
    "trivy.json": "trivy",
    "rempart.json": "rempart",
}
WEIGHT = {"critical": 100, "high": 20, "medium": 5, "low": 1, "info": 0}
TFLINT_SEVERITY = {"error": "high", "warning": "medium", "notice": "low"}
UPPER_SEVERITY = {"LOW": "low", "MEDIUM": "medium", "HIGH": "high", "CRITICAL": "critical"}
REMPART_FIELDS = ("code", "source", "severity", "resource", "file", "line", "message")
MAX_FINDINGS = 100
MAX_RUNES = 500
MAX_LINE = 10_000_000
INT64 = (-(2**63), 2**63 - 1)
MAX_JSON_DEPTH = 64       # bornes communes avec le Go (obligation (iv))
MAX_JSON_NUMBER_LEN = 100
NUMBER_BYTES = frozenset(b"-+.eE0123456789")
SURROGATES = re.compile("[\ud800-\udfff]")


class Shape(Exception):
    """Sortie de forme inattendue."""


def _no_constant(name):
    raise Shape(name)


def within_bounds(raw: bytes) -> bool:
    """Profondeur et longueur des nombres hors des chaînes, comme le Go."""
    depth = run = 0
    in_string = escape = False
    for c in raw:
        if in_string:
            if escape:
                escape = False
            elif c == 0x5C:
                escape = True
            elif c == 0x22:
                in_string = False
            continue
        if c in NUMBER_BYTES:
            run += 1
            if run > MAX_JSON_NUMBER_LEN:
                return False
            continue
        run = 0
        if c == 0x22:
            in_string = True
        elif c in (0x5B, 0x7B):
            depth += 1
            if depth > MAX_JSON_DEPTH:
                return False
        elif c in (0x5D, 0x7D):
            depth -= 1
    return True


def decode_one(raw: bytes):
    """Une seule valeur JSON, dans les bornes, suivie d'espaces JSON seulement, comme le Go."""
    if not within_bounds(raw):
        raise Shape("bounds")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise Shape("utf-8") from e
    try:
        return json.loads(text, parse_constant=_no_constant)
    except (json.JSONDecodeError, RecursionError, ValueError) as e:
        raise Shape("json") from e


def escaped(c: str) -> bool:
    o = ord(c)
    return (o < 0x20 or o == 0x7F or 0x80 <= o <= 0x9F or o in (0x061C, 0x200E, 0x200F)
            or 0x202A <= o <= 0x202E or 0x2066 <= o <= 0x2069)


def untrusted(s: str) -> str:
    s = SURROGATES.sub("�", s)
    out = "".join(f"\\u{ord(c):04x}" if escaped(c) else c for c in s)
    return out.strip(" ")[:MAX_RUNES]


def finding(code, source, severity, resource, file, line, message):
    return {"code": untrusted(code), "source": untrusted(source), "severity": severity,
            "resource": untrusted(resource), "file": untrusted(file), "line": line,
            "message": untrusted(message)}


def obj(v, lenient=False):
    if isinstance(v, dict):
        return v
    if v is None and lenient:
        return {}
    raise Shape("object")


def arr(v):
    if isinstance(v, list):
        return v
    if v is None:
        return []
    raise Shape("array")


def objects(v):
    out = []
    for e in arr(v):
        out.append(obj(e))
    return out


def sub(o, key):
    v = o.get(key)
    return v if isinstance(v, dict) else {}


def text(o, key):
    v = o.get(key)
    return v if isinstance(v, str) else ""


def int_of(v):
    if isinstance(v, bool) or not isinstance(v, int) or not INT64[0] <= v <= INT64[1]:
        return -1
    return v


def line_of(v):
    if isinstance(v, bool) or not isinstance(v, int) or v < 0 or v > MAX_LINE:
        return 0
    return v


def parse_tofu(v):
    top = obj(v)
    diags = objects(top.get("diagnostics"))
    valid = top.get("valid")
    has_error = any(text(d, "severity") != "warning" for d in diags)
    if not isinstance(valid, bool) or valid == has_error:
        raise Shape("tofu")  # obligation (ix)
    out = []
    for d in diags:
        if text(d, "severity") == "warning":
            continue
        rng = sub(d, "range")
        out.append(finding("TOFU_VALIDATE", "tofu", "critical", "", text(rng, "filename"),
                           line_of(sub(rng, "start").get("line")), text(d, "summary") + ": " + text(d, "detail")))
    return out


def parse_tflint(v):
    top = obj(v)
    issues = objects(top.get("issues"))
    errors = objects(top.get("errors"))
    out = []
    for i in issues:
        rule, rng = sub(i, "rule"), sub(i, "range")
        sev = TFLINT_SEVERITY.get(text(rule, "severity"), "critical")
        out.append(finding(text(rule, "name") or "TFLINT", "tflint", sev, "", text(rng, "filename"),
                           line_of(sub(rng, "start").get("line")), text(i, "message")))
    for e in errors:
        out.append(finding("TFLINT_ERROR", "tflint", "high", "", "", 0, text(e, "message")))
    return out


def parse_checkov(v):
    if isinstance(v, dict):
        reports = [v]
    elif isinstance(v, list):
        reports = objects(v)
    else:
        raise Shape("checkov")
    if not reports:
        raise Shape("checkov")
    out = []
    for r in reports:
        results = obj(r.get("results"), lenient=True)
        summary = r.get("summary")
        if (not isinstance(summary, dict) or int_of(summary.get("parsing_errors")) != 0
                or int_of(summary.get("resource_count")) <= 0 or arr(results.get("parsing_errors"))):
            raise Shape("checkov")  # obligation (ip)
        for c in objects(results.get("failed_checks")):
            sev = "medium"  # Checkov sans clé de plateforme ne donne aucune sévérité
            if c.get("severity") is not None:
                sev = UPPER_SEVERITY.get(text(c, "severity"), "critical")
            rng = c.get("file_line_range")
            line = line_of(rng[0]) if isinstance(rng, list) and rng else 0
            out.append(finding(text(c, "check_id") or "CHECKOV", "checkov", sev, text(c, "resource"),
                               text(c, "file_path"), line, text(c, "check_name")))
    return out


def parse_trivy(v):
    top = obj(v)
    results = objects(top.get("Results"))
    if not any(text(res, "Type") == "terraform"
               and int_of(sub(res, "MisconfSummary").get("Successes")) + int_of(sub(res, "MisconfSummary").get("Failures")) > 0
               for res in results):
        raise Shape("trivy")  # obligation (ip)
    out = []
    for res in results:
        for m in objects(res.get("Misconfigurations")):
            if text(m, "Status") == "PASS":
                continue
            cause = sub(m, "CauseMetadata")
            out.append(finding(text(m, "AVDID") or text(m, "ID") or "TRIVY", "trivy",
                               UPPER_SEVERITY.get(text(m, "Severity"), "critical"), text(cause, "Resource"),
                               text(res, "Target"), line_of(cause.get("StartLine")),
                               text(m, "Title") + ": " + text(m, "Message")))
    return out


def parse_rempart(v):
    if not isinstance(v, list):
        raise Shape("rempart")
    out = []
    for e in v:
        if not isinstance(e, dict) or set(e) != set(REMPART_FIELDS):
            raise Shape("rempart")
        for k in REMPART_FIELDS:
            if k != "line" and not isinstance(e[k], str):
                raise Shape("rempart")
        line = e["line"]
        if isinstance(line, bool) or not isinstance(line, int) or not INT64[0] <= line <= INT64[1]:
            raise Shape("rempart")
        if line < 0 or line > MAX_LINE:
            line = 0
        sev = e["severity"] if e["severity"] in WEIGHT else "critical"
        out.append(finding(e["code"], e["source"], sev, e["resource"], e["file"], line, e["message"]))
    return out


PARSERS = {"tofu": parse_tofu, "tflint": parse_tflint, "checkov": parse_checkov,
           "trivy": parse_trivy, "rempart": parse_rempart}


def utf8_key(s: str):
    return s.encode("utf-8")


def sort_key(x):
    return (-WEIGHT[x["severity"]], utf8_key(x["severity"]), utf8_key(x["file"]), x["line"],
            utf8_key(x["code"]), utf8_key(x["resource"]), utf8_key(x["source"]), utf8_key(x["message"]))


def netstring(s: str) -> bytes:
    b = s.encode("utf-8")
    return str(len(b)).encode() + b":" + b + b","


def fingerprint(findings) -> str:
    couples = sorted({(x["code"], x["resource"]) for x in findings if WEIGHT[x["severity"]] >= WEIGHT["medium"]},
                     key=lambda c: (utf8_key(c[0]), utf8_key(c[1])))
    return hashlib.sha256(b"".join(netstring(c) + netstring(r) for c, r in couples)).hexdigest()


def normalize(raw_dir: Path) -> dict:
    findings = []
    for path in sorted(raw_dir.iterdir(), key=lambda p: p.name.encode("utf-8")):
        if not path.name.endswith(".json"):
            continue
        source = SOURCES.get(path.name)
        if source is None:
            raise SystemExit(f"normalize_findings.py: sortie brute inconnue {path.name!r}")
        try:
            findings += PARSERS[source](decode_one(path.read_bytes()))
        except Shape:
            findings.append(finding("TOOL_OUTPUT_INVALID", source, "critical", "", "", 0, "unreadable output of " + source))
    ordered = sorted(findings, key=sort_key)
    top = ordered[:MAX_FINDINGS]
    return {"findings": top, "omitted": len(ordered) - len(top), "fingerprint": fingerprint(findings),
            "score": sum(WEIGHT[x["severity"]] for x in findings),
            "ok": not any(WEIGHT[x["severity"]] >= WEIGHT["medium"] for x in findings)}


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    print(json.dumps(normalize(Path(sys.argv[1])), ensure_ascii=False, indent=2))
