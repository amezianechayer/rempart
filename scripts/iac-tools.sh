#!/usr/bin/env bash
# Chaîne d'outils IaC de Rempart (ADR 0014 D15, menaces T6, T143, T156 et T158).
# Usage : bash scripts/iac-tools.sh install|verify|mirror|env|pypi-check|lock-checkov <version>
#   install      : outils, rulesets tflint, providers et roues de Checkov du verrou, téléchargés et
#                  vérifiés dans le cache (roues sous wheels/<fichier>, ADR 0016 D1)
#   mirror       : providers seulement (miroir fichier d'OpenTofu)
#   verify       : revérifie chaque binaire, archive de provider et roue du cache contre le verrou
#                  (SHA-256 et h1), et refuse toute entrée du miroir que le verrou ne nomme pas
#   env          : affiche la variable REMPART_IAC_CACHE à exporter
#   pypi-check   : relit chaque roue du verrou contre l'API JSON de PyPI (somme, URL, date, non
#                  retirée) : étape humaine H-tools-lock, sur le poste de l'humain (ADR 0016 D9)
#   lock-checkov : résout Checkov <version> pour chaque mineure par pip download (roues seulement,
#                  aucune construction de source), date limite de 14 jours, et écrit la section
#                  checkov du verrou sur la sortie standard ; exige pip 26 ou plus (--uploaded-prior-to)
# Le verrou est relu sous sa grammaire fermée (celle de validate.LoadToolchain) avant toute
# écriture : aucun de ses champs ne peut mener une écriture hors du cache.
# Cache : REMPART_IAC_CACHE, sinon ~/.cache/rempart/iac-tools ; jamais dans le dépôt.
# Plateforme : linux_amd64 seulement. Codes : 0 succès, 1 vérification échouée, 2 usage, verrou ou plateforme.
set -euo pipefail
umask 077

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
lock="$here/iac-tools.lock.json"
cmd="${1:-}"
arg="${2:-}"
case "$cmd" in
	install | verify | mirror | env | pypi-check) [ $# -eq 1 ] || cmd=usage ;;
	lock-checkov) [ $# -eq 2 ] || cmd=usage ;;
	*) cmd=usage ;;
esac
if [ "$cmd" = usage ]; then
	echo "usage : bash scripts/iac-tools.sh install|verify|mirror|env|pypi-check|lock-checkov <version>" >&2
	exit 2
fi
if [ "$(uname -s)" != Linux ] || [ "$(uname -m)" != x86_64 ]; then
	echo "iac-tools : plateforme non prise en charge (linux_amd64 seulement) ; aucune action." >&2
	exit 2
fi
cache="${REMPART_IAC_CACHE:-$HOME/.cache/rempart/iac-tools}"
case "$cache" in
	/*) ;;
	*)
		echo "iac-tools : REMPART_IAC_CACHE doit être un chemin absolu ; aucune action." >&2
		exit 2
		;;
esac
# Comparaison sur les chemins résolus : ni lien symbolique ni « .. » ne placent le cache dans le dépôt.
repo="$(realpath -e -- "$here/..")"
cache_real="$(realpath -m -- "$cache")"
case "$cache_real/" in
	"$repo"/*)
		echo "iac-tools : le cache ne peut pas être dans le dépôt ; aucune action." >&2
		exit 2
		;;
esac
if [ "$cmd" = env ]; then
	printf 'export REMPART_IAC_CACHE=%q\n' "$cache"
	exit 0
fi
mkdir -p -- "$cache_real"

exec python3 -I - "$cmd" "$lock" "$cache_real" "$arg" <<'PY'
import base64, datetime, hashlib, json, os, posixpath, re, subprocess, sys, tarfile, tempfile, urllib.parse, zipfile

cmd, lock_path, cache, arg = sys.argv[1:5]
HOSTS = {"github.com", "releases.hashicorp.com", "files.pythonhosted.org"}
MAX_ARCHIVE = 512 << 20  # octets ; la plus grosse archive du verrou fait 176 Mo

def fail(msg, code=1):
    print("iac-tools : " + msg, file=sys.stderr)
    sys.exit(code)

# Grammaire fermée du verrou, la même que validate.parseLock (Go) et
# l'archtest TestIaCToolsLockPinned : vérifiée avant toute écriture (T158).
SEMVER = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
SHA256 = re.compile(r"[0-9a-f]{64}")
NAME = re.compile(r"[a-z][a-z0-9-]{0,62}")
PLUGIN = re.compile(r"github\.com/terraform-linters/tflint-ruleset-[a-z0-9]+")
SOURCE = re.compile(r"registry\.opentofu\.org/hashicorp/([a-z0-9-]+)")
H1 = re.compile(r"h1:[A-Za-z0-9+/]{43}=")
FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
REPOS = {
    "tofu": "opentofu/opentofu",
    "tflint": "terraform-linters/tflint",
    "tflint-ruleset-aws": "terraform-linters/tflint-ruleset-aws",
    "tflint-ruleset-azurerm": "terraform-linters/tflint-ruleset-azurerm",
    "trivy": "aquasecurity/trivy",
    "z3": "Z3Prover/z3",
}
Z3_MEMBER = re.compile(r"z3-([0-9]+\.[0-9]+\.[0-9]+)-x64-glibc-2\.[0-9]{2}/bin/z3")
LOCK_KEYS = {"checkov", "date", "hosts", "lock_version", "min_age_days", "platform", "providers", "tools"}
CHECKOV_KEYS = {"exception", "minors", "published", "resolved", "version", "wheels"}
WHEEL_KEYS = {"file", "minors", "name", "published", "sha256", "url", "version"}
MINORS = ["3.11", "3.12"]
PEP503 = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")
PYVER = re.compile(r"[0-9]+(\.[0-9]+)*((a|b|rc)[0-9]+)?(\.post[0-9]+)?")
WHEEL_URL = re.compile(r"https://files\.pythonhosted\.org/packages/[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{60}/([^/]+)")
MANYLINUX = re.compile(r"manylinux_2_([0-9]{1,3})_x86_64")
CPTAG = re.compile(r"cp3([0-9]{1,2})")
DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
MAX_GLIBC = 28
TOOL_KEYS = {"archive", "binary", "binary_sha256", "kind", "member", "name", "published", "sha256", "signature", "tag", "url", "version"}
PROVIDER_KEYS = {"h1", "published", "sha256", "signature", "source", "url", "version"}

SIG_KEYS = {"checked", "identity", "issuer", "key", "kind", "note"}
UNSIGNED_TOOLS = {"z3"}

def signature_ok(sig, name):
    # Same grammar as signatureOK in internal/validate (obligation (jv)).
    if not isinstance(sig, dict) or set(sig) != SIG_KEYS or not all(isinstance(v, str) for v in sig.values()):
        return False
    kind, key, ident, issuer = sig["kind"], sig["key"], sig["identity"], sig["issuer"]
    if kind == "gpg":
        return key != "" and ident == "" and issuer == ""
    if kind == "cosign-keyless":
        return key == "" and ident != "" and issuer == "https://token.actions.githubusercontent.com"
    if kind == "none":
        return name in UNSIGNED_TOOLS and key == "" and ident == "" and issuer == "" and "MIT" in sig["note"]
    return False

def refuse(what):
    fail("verrou refusé (%s) ; aucune action." % what, 2)

def full(rx, v):
    return isinstance(v, str) and rx.fullmatch(v) is not None

def no_duplicates(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        refuse("clé répétée")
    return dict(pairs)

def url_ok(raw, hosts):
    if not isinstance(raw, str):
        return False
    u = urllib.parse.urlsplit(raw)
    return (u.scheme == "https" and u.netloc in hosts and u.username is None and not u.query
            and not u.fragment and full(FILE, posixpath.basename(u.path)))

def check_lock(lock):
    if not isinstance(lock, dict) or set(lock) != LOCK_KEYS:
        refuse("clés")
    if type(lock["lock_version"]) is not int or lock["lock_version"] != 3 or lock["platform"] != "linux_amd64":
        refuse("version ou plateforme")
    hosts = lock["hosts"]
    if not isinstance(hosts, list) or not all(isinstance(h, str) and h in HOSTS for h in hosts):
        refuse("hôtes")
    hosts = set(hosts)
    if not isinstance(lock["tools"], list) or not isinstance(lock["providers"], list):
        refuse("listes")
    seen = set()
    for t in lock["tools"]:
        if not isinstance(t, dict):
            refuse("outil")
        plugin = t.get("kind") == "tflint-plugin"
        if set(t) != (TOOL_KEYS | {"plugin_source"} if plugin else TOOL_KEYS):
            refuse("clés d'un outil")
        name, version = t["name"], t["version"]
        if not full(NAME, name) or name in seen or name not in REPOS:
            refuse("nom d'outil")
        seen.add(name)
        if t["kind"] not in ("tool", "tflint-plugin"):
            refuse("type d'outil")
        if plugin and (not full(PLUGIN, t["plugin_source"]) or not t["plugin_source"].endswith("/" + name)):
            refuse("plugin_source")
        if not full(SEMVER, version):
            refuse("version d'outil")
        tag = ("z3-" if name == "z3" else "v") + version
        if t["tag"] != tag:
            refuse("étiquette d'outil")
        if name == "z3":
            m = Z3_MEMBER.fullmatch(t["member"]) if isinstance(t["member"], str) else None
            if m is None or m.group(1) != version or t["binary"] != "z3":
                refuse("membre d'outil")
        elif t["member"] != t["binary"]:
            refuse("membre d'outil")
        prefix = "https://github.com/%s/releases/download/%s/" % (REPOS[name], tag)
        if not url_ok(t["url"], hosts) or not t["url"].startswith(prefix) or not full(FILE, t["url"][len(prefix):]):
            refuse("URL d'outil")
        if not full(SHA256, t["sha256"]) or not full(SHA256, t["binary_sha256"]):
            refuse("somme d'outil")
        if t["archive"] not in ("zip", "tar.gz") or not full(NAME, t["binary"]):
            refuse("archive ou binaire d'outil")
        if not signature_ok(t["signature"], name):
            refuse("signature d'outil")
    seen = set()
    for p in lock["providers"]:
        if not isinstance(p, dict) or set(p) != PROVIDER_KEYS:
            refuse("clés d'un provider")
        m = SOURCE.fullmatch(p["source"]) if isinstance(p["source"], str) else None
        if m is None or p["source"] in seen:
            refuse("source de provider")
        seen.add(p["source"])
        if not full(SEMVER, p["version"]) or not full(SHA256, p["sha256"]) or not full(H1, p["h1"]):
            refuse("version ou somme de provider")
        want = "https://releases.hashicorp.com/terraform-provider-%s/%s/%s" % (m.group(1), p["version"], provider_zip(p))
        if p["url"] != want or not url_ok(p["url"], hosts):
            refuse("URL de provider")
        if not isinstance(p["signature"], dict):
            refuse("signature de provider")
    check_checkov(lock["checkov"], hosts, lock["date"], lock["min_age_days"])

def day(v):
    if not isinstance(v, str) or not full(DATE, v):
        refuse("date")
    try:
        return datetime.date.fromisoformat(v)
    except ValueError:
        refuse("date")

def minor_of(m):
    return int(m[2:]) if isinstance(m, str) and re.fullmatch(r"3\.(0|[1-9][0-9]?)", m) else -1

def platform_ok(tags):
    for t in tags.split("."):
        if t in ("manylinux1_x86_64", "manylinux2010_x86_64", "manylinux2014_x86_64"):
            continue
        m = MANYLINUX.fullmatch(t)
        if m is None or int(m.group(1)) > MAX_GLIBC:
            return False
    return True

def tags_serve(py, abi, plat, minors):
    if abi == "none":
        return py in ("py3", "py2.py3") and plat == "any"
    m = CPTAG.fullmatch(py)
    if m is None or plat == "any" or not platform_ok(plat):
        return False
    n = int(m.group(1))
    if abi == "abi3":
        return all(minor_of(x) >= n for x in minors)
    return abi == py and len(minors) == 1 and minor_of(minors[0]) == n

def sorted_subset(xs, of):
    return (isinstance(xs, list) and xs and all(isinstance(x, str) and x in of for x in xs)
            and xs == sorted(set(xs)))

# Section checkov (ADR 0016 D2), la même grammaire que validate.checkCheckov.
def check_checkov(c, hosts, date, min_age):
    if not isinstance(c, dict) or set(c) != CHECKOV_KEYS:
        refuse("clés de checkov")
    if "files.pythonhosted.org" not in hosts:
        refuse("hôte de checkov")
    if type(min_age) is not int:
        refuse("âge minimal")
    resolved = day(c["resolved"])
    if resolved > day(date):
        refuse("date de résolution de checkov")
    exception = c["exception"]
    if not isinstance(exception, str) or (exception and len(exception) < 20):
        refuse("exception de checkov")
    if not isinstance(c["version"], str) or not full(PYVER, c["version"]) or not sorted_subset(c["minors"], MINORS):
        refuse("version ou mineures de checkov")
    wheels = c["wheels"]
    if not isinstance(wheels, list) or not 0 < len(wheels) <= 200:
        refuse("nombre de roues")
    latest = resolved - datetime.timedelta(days=min_age)
    per_minor, files, seen = {}, set(), False
    for w in wheels:
        if not isinstance(w, dict) or set(w) != WHEEL_KEYS:
            refuse("clés d'une roue")
        name, version, f = w["name"], w["version"], w["file"]
        if not isinstance(name, str) or not full(PEP503, name) or not isinstance(version, str) or not full(PYVER, version):
            refuse("nom ou version de roue")
        if not isinstance(f, str) or not f.endswith(".whl") or f in files or not full(FILE, f):
            refuse("fichier de roue")
        parts = f[:-4].split("-")
        if len(parts) != 5 or parts[0] != name.replace("-", "_") or parts[1] != version:
            refuse("fichier de roue")
        m = WHEEL_URL.fullmatch(w["url"]) if isinstance(w["url"], str) else None
        if m is None or m.group(1) != f:
            refuse("URL de roue")
        if not isinstance(w["sha256"], str) or not full(SHA256, w["sha256"]):
            refuse("somme de roue")
        if not exception and day(w["published"]) > latest:
            refuse("roue publiée depuis moins de %d jours" % min_age)
        day(w["published"])
        if not sorted_subset(w["minors"], c["minors"]) or not tags_serve(parts[2], parts[3], parts[4], w["minors"]):
            refuse("étiquettes de roue")
        files.add(f)
        for x in w["minors"]:
            if name in per_minor.setdefault(x, set()):
                refuse("roue répétée pour une mineure")
            per_minor[x].add(name)
        if name == "checkov":
            if version != c["version"] or w["published"] != c["published"] or w["minors"] != c["minors"]:
                refuse("roue de checkov")
            seen = True
    if not seen:
        refuse("roue de checkov absente")
    if any(per_minor.get(x) != per_minor.get(c["minors"][0]) for x in c["minors"]):
        refuse("distributions différentes selon la mineure")

def provider_zip(p):
    return "terraform-provider-%s_%s_linux_amd64.zip" % (p["source"].rsplit("/", 1)[1], p["version"])

try:
    with open(lock_path, encoding="utf-8") as f:
        lock = json.load(f, object_pairs_hook=no_duplicates)
except (OSError, ValueError):
    refuse("lecture")
check_lock(lock)

# Le cache appartient à l'utilisateur et n'est inscriptible que par lui.
os.makedirs(cache, mode=0o700, exist_ok=True)
st = os.stat(cache)
if st.st_uid != os.geteuid() or st.st_mode & 0o022:
    fail("le cache appartient à un autre compte ou est inscriptible par d'autres ; aucune action.", 2)

def inside(path):
    """Refuses a path whose directory, resolved, is not inside the cache."""
    d = os.path.realpath(os.path.dirname(path))
    if not (d + os.sep).startswith(cache + os.sep):
        fail("chemin hors du cache : refus", 2)

def mkdirs(d):
    # The directories of d under the cache, component by component, never
    # through a link (obligation (ho)); refused out of the cache.
    rel = os.path.relpath(d, cache)
    if rel == os.curdir:
        return
    if rel.startswith(os.pardir) or os.path.isabs(rel):
        fail("chemin hors du cache : refus", 2)
    fd = os.open(cache, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in rel.split(os.sep):
            try:
                os.mkdir(part, 0o700, dir_fd=fd)
            except FileExistsError:
                pass
            try:
                nfd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except OSError:
                fail("lien ou entrée inattendue dans le cache : refus", 2)
            os.close(fd)
            fd = nfd
    finally:
        os.close(fd)

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def hash1_zip(path):
    """dirhash Hash1 of the members of the zip: the h1 hash OpenTofu checks."""
    with zipfile.ZipFile(path) as z:
        names = [i.filename for i in z.infolist()]
        if len(names) != len(set(names)) or any("\n" in n for n in names):
            return None
        summary = hashlib.sha256()
        for n in sorted(names):
            h = hashlib.sha256()
            with z.open(n) as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            summary.update(("%s  %s\n" % (h.hexdigest(), n)).encode())
    return "h1:" + base64.b64encode(summary.digest()).decode()

def regular(path):
    return os.path.isfile(path) and not os.path.islink(path)

def scratch():
    """A new file, created exclusively, in cache/tmp (never in the mirror)."""
    d = os.path.join(cache, "tmp")
    inside(os.path.join(d, "x"))
    mkdirs(d)
    return tempfile.mkstemp(dir=d)

def put(dest, write, mode):
    """Writes dest through a scratch file renamed over it: no link followed."""
    inside(dest)
    mkdirs(os.path.dirname(dest))
    inside(dest)
    fd, tmp = scratch()
    try:
        with os.fdopen(fd, "wb") as f:
            write(f)
            os.fchmod(f.fileno(), mode)
        os.replace(tmp, dest)
    finally:
        if os.path.lexists(tmp):
            os.unlink(tmp)

def download(url, want):
    """The archive of url in dl/<sha256>/, downloaded once, checked by its hash."""
    dest = os.path.join(cache, "dl", want, posixpath.basename(urllib.parse.urlsplit(url).path))
    if regular(dest) and sha256(dest) == want:
        return dest
    inside(dest)
    mkdirs(os.path.dirname(dest))
    fd, tmp = scratch()
    os.close(fd)
    try:
        r = subprocess.run(["curl", "-q", "--proto", "=https", "--proto-redir", "=https", "--tlsv1.2", "-fsSL",
                            "--max-time", "900", "--max-filesize", str(MAX_ARCHIVE), "-o", tmp, url])
        if r.returncode != 0:
            fail("téléchargement échoué pour " + posixpath.basename(url))
        if sha256(tmp) != want:
            fail("somme fausse pour " + posixpath.basename(url) + " : refus")
        os.replace(tmp, dest)
    finally:
        if os.path.lexists(tmp):
            os.unlink(tmp)
    return dest

def extract(archive, kind, member):
    """The bytes of the exact member of the archive: nothing else is extracted."""
    if kind == "zip":
        with zipfile.ZipFile(archive) as z:
            return z.read(member)
    with tarfile.open(archive, "r:gz") as t:
        info = t.getmember(member)
        if not info.isfile():
            fail("membre " + member + " non régulier : refus")
        return t.extractfile(info).read()

def tool_path(t):
    if t["kind"] == "tflint-plugin":
        return os.path.join(cache, "tflint-plugins", *t["plugin_source"].split("/"), t["version"], t["binary"])
    return os.path.join(cache, "tools", t["name"], t["version"], t["binary"])

def provider_rel(p):
    return p["source"] + "/" + provider_zip(p)

def provider_path(p):
    return os.path.join(cache, "mirror", *provider_rel(p).split("/"))

def install_tool(t):
    dest = tool_path(t)
    if regular(dest) and sha256(dest) == t["binary_sha256"]:
        return
    data = extract(download(t["url"], t["sha256"]), t["archive"], t["member"])
    if hashlib.sha256(data).hexdigest() != t["binary_sha256"]:
        fail("somme fausse pour le binaire " + t["name"] + " : refus")
    put(dest, lambda f: f.write(data), 0o500)
    print("iac-tools : %s %s installé" % (t["name"], t["version"]))

def install_provider(p):
    dest = provider_path(p)
    if regular(dest) and sha256(dest) == p["sha256"]:
        return
    src = download(p["url"], p["sha256"])
    def copy(f):
        h = hashlib.sha256()
        with open(src, "rb") as i:
            for chunk in iter(lambda: i.read(1 << 20), b""):
                h.update(chunk)
                f.write(chunk)
        if h.hexdigest() != p["sha256"]:
            fail("somme fausse pour " + p["source"] + " : refus")
    put(dest, copy, 0o400)
    print("iac-tools : provider %s %s dans le miroir" % (p["source"], p["version"]))

def wheel_path(w):
    return os.path.join(cache, "wheels", w["file"])

def install_wheel(w):
    dest = wheel_path(w)
    if regular(dest) and sha256(dest) == w["sha256"]:
        return False
    src = download(w["url"], w["sha256"])
    def copy(f):
        h = hashlib.sha256()
        with open(src, "rb") as i:
            for chunk in iter(lambda: i.read(1 << 20), b""):
                h.update(chunk)
                f.write(chunk)
        if h.hexdigest() != w["sha256"]:
            fail("somme fausse pour " + w["file"] + " : refus")
    put(dest, copy, 0o400)
    return True

def fetch_json(url):
    """A JSON document of pypi.org, fetched by curl, bounded."""
    fd, tmp = scratch()
    os.close(fd)
    try:
        r = subprocess.run(["curl", "-q", "--proto", "=https", "--proto-redir", "=https", "--tlsv1.2", "-fsSL",
                            "--max-time", "120", "--max-filesize", str(64 << 20), "-o", tmp, url])
        if r.returncode != 0:
            return None
        with open(tmp, encoding="utf-8") as f:
            return json.load(f)
    finally:
        if os.path.lexists(tmp):
            os.unlink(tmp)

def pypi_file(name, version, file):
    """The entry of file in the release name==version of PyPI, None when absent."""
    doc = fetch_json("https://pypi.org/pypi/%s/%s/json" % (name, version))
    if not isinstance(doc, dict) or not isinstance(doc.get("urls"), list):
        return None
    for u in doc["urls"]:
        if isinstance(u, dict) and u.get("filename") == file:
            return u
    return None

def pypi_check():
    bad = 0
    for w in lock["checkov"]["wheels"]:
        u = pypi_file(w["name"], w["version"], w["file"])
        if u is None:
            why = "absente de PyPI"
        elif (u.get("digests") or {}).get("sha256") != w["sha256"]:
            why = "somme différente de PyPI"
        elif u.get("url") != w["url"]:
            why = "URL différente de PyPI"
        elif str(u.get("upload_time_iso_8601") or u.get("upload_time") or "")[:10] != w["published"]:
            why = "date différente de PyPI"
        elif u.get("yanked") is not False:
            why = "retirée (yanked) sur PyPI"
        else:
            continue
        print("iac-tools : roue %s : %s" % (w["file"], why), file=sys.stderr)
        bad += 1
    if bad:
        fail("%d roue(s) en écart avec PyPI" % bad)
    print("iac-tools : %d roues conformes à PyPI (Checkov %s)" % (len(lock["checkov"]["wheels"]), lock["checkov"]["version"]))

PLATFORMS = ["manylinux_2_%d_x86_64" % n for n in range(MAX_GLIBC, 4, -1)] + [
    "manylinux2014_x86_64", "manylinux2010_x86_64", "manylinux1_x86_64"]

def lock_checkov(version):
    if not full(PYVER, version):
        fail("version de Checkov invalide", 2)
    # pip isolated (review of M3-T03c): no configuration file, no PIP_*
    # variable, no current directory on sys.path.
    env = {k: v for k, v in os.environ.items() if not k.startswith("PIP_") and not k.startswith("PYTHON")}
    pip = [sys.executable, "-I", "-m", "pip", "--isolated"]
    r = subprocess.run(pip + ["--version"], capture_output=True, text=True, env=env, cwd="/")
    m = re.match(r"pip ([0-9]+)\.", r.stdout or "")
    if r.returncode != 0 or m is None or int(m.group(1)) < 26:
        fail("pip 26 ou plus requis (option --uploaded-prior-to) : lancer le script depuis un venv qui l'a", 2)
    resolved = datetime.date.today()
    min_age = lock["min_age_days"]
    cutoff = resolved - datetime.timedelta(days=min_age)
    files = {}
    for minor in MINORS:
        d = tempfile.mkdtemp(dir=os.path.join(cache, "tmp") if os.path.isdir(os.path.join(cache, "tmp")) else None)
        cmdline = pip + ["download", "--disable-pip-version-check", "--no-cache-dir",
                   "--only-binary=:all:", "--dest", d, "--python-version", minor, "--implementation", "cp",
                   "--abi", "cp3" + minor[2:], "--abi", "abi3", "--abi", "none",
                   "--uploaded-prior-to", cutoff.isoformat() + "T00:00:00Z"]
        for plat in PLATFORMS + ["any"]:
            cmdline += ["--platform", plat]
        if subprocess.run(cmdline + ["checkov==" + version], stdout=subprocess.DEVNULL, env=env, cwd="/").returncode != 0:
            fail("résolution de checkov %s pour %s échouée" % (version, minor))
        for f in sorted(os.listdir(d)):
            path = os.path.join(d, f)
            if not f.endswith(".whl") or not regular(path):
                fail("fichier inattendu dans la résolution : %r" % f)
            files.setdefault(f, {"sha256": sha256(path), "minors": []})
            if files[f]["sha256"] != sha256(path):
                fail("deux contenus pour " + f)
            files[f]["minors"].append(minor)
            os.unlink(path)
        os.rmdir(d)
    wheels = []
    for f, info in files.items():
        parts = f[:-4].split("-")
        if len(parts) != 5:
            fail("nom de roue inattendu : " + f)
        name = re.sub(r"[-_.]+", "-", parts[0]).lower()
        u = pypi_file(name, parts[1], f)
        if u is None or (u.get("digests") or {}).get("sha256") != info["sha256"] or u.get("yanked") is not False:
            fail("roue %s absente de PyPI, retirée ou de somme différente" % f)
        wheels.append({"name": name, "version": parts[1], "minors": sorted(info["minors"]), "file": f,
                       "url": u.get("url"), "sha256": info["sha256"],
                       "published": str(u.get("upload_time_iso_8601") or u.get("upload_time"))[:10]})
    wheels.sort(key=lambda w: (w["name"], w["minors"], w["file"]))
    ck = [w for w in wheels if w["name"] == "checkov"]
    if len(ck) != 1:
        fail("roue de checkov absente de la résolution")
    section = {"version": version, "published": ck[0]["published"], "resolved": resolved.isoformat(),
               "minors": MINORS, "exception": "", "wheels": wheels}
    check_checkov(section, set(lock["hosts"]) | {"files.pythonhosted.org"}, resolved.isoformat(), min_age)
    json.dump(section, sys.stdout, indent=2, ensure_ascii=False)
    print()

def mirror_extras():
    """Entries of the mirror the lock does not name (T156): OpenTofu would read them."""
    root = os.path.join(cache, "mirror")
    files = {provider_rel(p) for p in lock["providers"]}
    dirs = {posixpath.dirname(f) for f in files}
    for f in list(dirs):
        while f:
            dirs.add(f)
            f = posixpath.dirname(f)
    extras = []
    def walk(d, rel):
        for e in os.scandir(d):
            r = rel + e.name
            if e.is_dir(follow_symlinks=False) and r in dirs:
                walk(e.path, r + "/")
            elif not (e.is_file(follow_symlinks=False) and r in files):
                extras.append(r)
    if os.path.isdir(root) and not os.path.islink(root):
        walk(root, "")
    elif os.path.lexists(root):
        extras.append("mirror")
    return extras

if cmd == "pypi-check":
    pypi_check()
if cmd == "lock-checkov":
    lock_checkov(arg)
if cmd == "install":
    for t in lock["tools"]:
        install_tool(t)
    n = sum(install_wheel(w) for w in lock["checkov"]["wheels"])
    if n:
        print("iac-tools : %d roue(s) de Checkov %s installée(s)" % (n, lock["checkov"]["version"]))
if cmd in ("install", "mirror"):
    for p in lock["providers"]:
        install_provider(p)
if cmd == "verify":
    bad = 0
    for t in lock["tools"]:
        path = tool_path(t)
        if not regular(path) or sha256(path) != t["binary_sha256"]:
            print("iac-tools : %s %s absent ou modifié" % (t["name"], t["version"]), file=sys.stderr)
            bad += 1
    for p in lock["providers"]:
        path = provider_path(p)
        if not regular(path) or sha256(path) != p["sha256"] or hash1_zip(path) != p["h1"]:
            print("iac-tools : provider %s %s absent ou modifié" % (p["source"], p["version"]), file=sys.stderr)
            bad += 1
    for w in lock["checkov"]["wheels"]:
        path = wheel_path(w)
        if not regular(path) or sha256(path) != w["sha256"]:
            print("iac-tools : roue %s absente ou modifiée" % w["file"], file=sys.stderr)
            bad += 1
    for e in mirror_extras():
        print("iac-tools : entrée du miroir que le verrou ne nomme pas : %r (supprimer le cache et relancer)" % e, file=sys.stderr)
        bad += 1
    if bad:
        fail("%d artefact(s) en échec ; lancer make -f Makefile iac-tools" % bad)
    print("iac-tools : %d outils, %d providers et %d roues conformes au verrou" % (len(lock["tools"]), len(lock["providers"]), len(lock["checkov"]["wheels"])))
PY
