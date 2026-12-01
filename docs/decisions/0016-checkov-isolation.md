# 0016. Checkov dans l'isolation des outils : roues épinglées décompressées par Rempart, interpréteur du système copié

- Statut : **accepté** par l'humain le 2026-12-01 (« Accepter tout » : questions 1 à 6 avec la recommandation). Rédigé le 2026-12-01 par `architect` pour solder l'obligation (hs) de `docs/STATUS.md`. Amende ADR 0014 D15 (section Checkov) et ADR 0015 D5 (arbre fermé) et D13 bis. Aucun code de M3-T03c avant l'acceptation.
- Date : 2026-12-01
- Jalon : M3, tâche M3-T03c (Checkov, (hs), `TestChainOnFixtures`), avec les obligations voisines (ip) et (ir).
- Sources : `internal/validate/toolchain.go` (`parseLock`, `copyChecked`, `ownedPrivate`, `LoadToolchain`), `internal/validate/toolexec/helper.go` (`sealedCopy`, `mountTool`), `scripts/iac-tools.sh`, `scripts/iac-tools.lock.json`, `internal/archtest/iactools_test.go` ; ADR 0014 (D6, D15), ADR 0015 (D5, D11, D12, D13 bis, amendement 1) ; `docs/02-THREAT-MODEL.md` (T143, T157, T161, T173).

## Contexte

### Le blocage (hs)
D15 prévoyait un venv installé par `pip --require-hashes`, haché au démarrage, lancé par `python3 -I`. Depuis (hi), `sealedCopy` exige un binaire régulier ouvert par `O_NOFOLLOW`, en lecture seule, appartenant à l'uid effectif, dans un répertoire que nul autre n'écrit. Le `python3` d'un venv est un lien, et l'interpréteur du système appartient à root : les deux sont refusés.

### Mesures de la session (2026-12-01, noyau 6.18, uid 0)
- Checkov 3.4.14 en venv : 297 Mio, 96 distributions, dont 17 roues natives (15 en `cp311`, deux en `cp310-abi3` : wcwidth, rustworkx).
- Dates de Checkov : 3.4.0 le 2026-10-28, 3.4.5 le 2026-11-12, 3.4.8 et 3.4.10 le 2026-11-24, 3.4.12 le 2026-11-30, 3.4.14 le 2026-12-01. La version mesurée ne satisfait donc pas la règle des 14 jours.
- Interpréteurs : `/usr/bin/python3.11` dans la session (root, 0755, lié à libc, libm, libz et libexpat de `/lib`) ; Python 3.12 sur Ubuntu 24.04 (poste WSL2 et CI).
- **Prototype réussi** : `priv/checkov/bin/python3` (copie de l'interpréteur, 0500, hachée à la copie), `priv/checkov/pyvenv.cfg` (`home = /usr/bin`, `include-system-site-packages = false`), `priv/checkov/lib/python3.11/site-packages` (copie du venv en 0,3 s). Puis `toolexec.Run` avec `Tool.Path` = la copie, `ReadOnly` = `priv`, arguments `-I -m checkov.main -d . -o json --quiet --skip-download --framework terraform`. Sous isolation complète (espaces de noms, arbre fermé, Landlock ABI 7, seccomp de l'amendement 1, aucun réseau) : 2,5 s, code 1, `failed_checks` en JSON, aucune erreur, **aucun montage ajouté**.

### Contraintes
Règle de version de D15 ; verrou en grammaire fermée lu par trois lecteurs (Go, script, archtest) et relu par l'humain (H-tools-lock) ; cache hors dépôt, refusé s'il appartient à un autre compte ou est inscriptible par d'autres ; (ip) un scanner qui n'a rien analysé ne sort pas vert ; (ir) verrou embarqué et ensemble fermé d'outils, checkov compris.

## Options

| | (a) venv installé par pip, copié | (b) roues épinglées, décompressées en Go | (c) arbre extrait épinglé par une empreinte d'arbre | (d) zipapp (pex, shiv) |
|---|---|---|---|---|
| Principe | `pip install --require-hashes` dans le cache ; `LoadToolchain` copie l'arbre tel quel | roues au cache, SHA-256 de chacune au verrou ; `LoadToolchain` vérifie et décompresse chaque roue dans la copie privée, fichier par fichier contre son `RECORD` | (b) une fois, par le script ; le verrou porte un dirhash de l'arbre, revérifié à chaque copie | un seul fichier épinglé |
| Lien verrou vers octets exécutés | à l'installation seulement ; ensuite, même uid (résidu de T157) | **refait à chaque chargement**, comme pour les providers (`h1:`) | refait à chaque chargement | refait, mais les extensions natives sont extraites à l'exécution dans un répertoire inscriptible |
| Valeurs épinglées vérifiables par l'humain hors de la session | sommes des roues | **sommes des roues, comparables à l'API JSON de PyPI** | dirhash calculé par Rempart, invérifiable hors de Rempart | somme d'un artefact construit par l'agent |
| `pip` dans la base de confiance | oui, à l'installation, hors isolation | **non** | non au chargement | non au chargement |
| Coût | le plus faible | extracteur Go d'environ 300 lignes, décompression de 297 Mio par chargement (à mesurer) | (b) plus un format d'empreinte | outil de construction en plus |

(d) est écartée : l'extraction à l'exécution rouvre une écriture. (c) est plus rapide au chargement que (b), mais elle épingle une valeur que seul Rempart sait recalculer, ce qui vide la relecture humaine. (a) laisse l'arbre lié au verrou par une seule installation. **Recommandation : (b)**, avec (c) en repli si la mesure de la tâche 0 dépasse la borne de D9.

## Décision (proposée)

### D1. Option (b) : roues au verrou, décompressées par Rempart à chaque chargement
- Aucun `pip`, aucun venv, aucun `scripts/checkov-requirements.lock` : le verrou unique porte les roues.
- Cache : `wheels/<fichier>.whl`. Les fichiers du cache que le verrou ne nomme pas sont ignorés : rien ne lit ce répertoire en entier, contrairement au miroir d'OpenTofu (T156).

### D2. Grammaire du verrou (`lock_version` 2)
- `hosts` gagne `files.pythonhosted.org`, dans les trois lecteurs.
- Section nouvelle `checkov`, obligatoire (ir) : `version`, `published`, `resolved` (date de résolution), `minors` (liste fermée, sous-ensemble non vide de `["3.11", "3.12"]`), `exception` (vide, ou justification de 20 caractères au moins pour un correctif de sécurité), `wheels`.
- Chaque roue : `name` (PEP 503), `version`, `minors` (versions qu'elle sert), `file`, `url`, `sha256`, `published`.
- Règles :
  - `url` = `https://files.pythonhosted.org/packages/<2 hex>/<2 hex>/<60 hex>/<file>` ;
  - `file` = `{nom}-{version}-{py}-{abi}-{plateforme}.whl`, sans étiquette de build, nom et version égaux à ceux de l'entrée ;
  - étiquettes compatibles avec chaque mineure servie : `py3-none-any` (ou `py2.py3-none-any`) ; `cp3N-abi3` avec N au plus la mineure ; `cp3M-cp3M` pour la seule mineure M. Plateforme `any` ou `manylinux` x86_64, glibc au plus celle de l'hôte le plus ancien couvert (mesurée à la tâche 0) ; `musllinux` refusé ;
  - pour chaque mineure : une roue et une seule par distribution, même ensemble de distributions pour toutes les mineures, `checkov` présent à `checkov.version` ;
  - `published` de chaque roue au plus `resolved` moins `min_age_days`, sauf `exception` ; `resolved` au plus `date` ; 200 roues au plus.

### D3. Interpréteur : Python du système, non épinglé, copié et haché au chargement
- **Recherche** : pour chaque mineure de `minors`, dans l'ordre, `/usr/bin/python3.<m>`. Le répertoire est une variable non exportée, remplacée dans les tests du paquet seulement. Aucune variable d'environnement ne le change (T162). Aucune mineure présente : chargement refusé, comme un outil absent.
- **Contrôles**, sur le fichier ouvert par `O_NOFOLLOW` : fichier régulier ; propriétaire root ou uid effectif ; ni groupe ni autres en écriture ; ni setuid ni setgid. Mêmes contrôles de propriétaire et de mode pour `/`, `/usr`, `/usr/bin` et `/usr/lib/python3.<m>`. Ce prédicat admet root pour la seule source de l'interpréteur ; le cache garde `ownedPrivate`.
- **Copie** : `priv/checkov/bin/python3`, 0500, hachée pendant la copie. Cette somme devient `Tool.SHA256` ; `sealedCopy` la revérifie à chaque `Run`. Le rapport porte la mineure et la somme (dossier de preuves, avec (ir)).
- **Pas de somme de l'interpréteur au verrou** : la bibliothèque standard et libc viennent de `/usr` et de `/lib`, montés pour tout outil (D5 de l'ADR 0015) et non épinglés. Épingler le seul binaire donnerait une assurance fausse et casserait à chaque mise à jour de sécurité de la distribution. L'interpréteur rejoint la base de l'hôte, comme libc (T181).
- **Mineure** : prise du nom du fichier. Un écart réel (nom 3.11, interpréteur 3.12) ne trouve pas `lib/python3.11/site-packages`, et Checkov échoue fermé (`TOOL_FAILED`).
- `priv/checkov/pyvenv.cfg`, 0400, contenu fixe : `home = /usr/bin`, `include-system-site-packages = false`, `version = 3.<m>`.

### D4. Deux mineures, deux jeux de roues natives
3.11 (session de l'agent) et 3.12 (poste, CI). Les roues pures et `abi3` sont partagées. Le verrou porte donc environ 96 + 15 roues. Une mineure de plus est un changement de verrou, relu.

### D5. Extraction d'une roue
1. Copie de la roue du cache dans la copie privée par `copyChecked` (fichier régulier, somme du verrou) ; le zip n'est lu que depuis cette copie, puis elle est supprimée.
2. Membres : noms UTF-8 relatifs, sans segment vide, `.` ou `..`, sans `\` ni NUL, uniques ; types fichier ou répertoire seulement (tout lien ou fichier spécial refusé, attributs externes lus).
3. Un seul `<nom>-<version>.dist-info`, égal à l'entrée du verrou ; `WHEEL` présent, `Wheel-Version: 1.x`.
4. `<nom>-<version>.data/purelib/` et `platlib/` vont à la racine de `site-packages` ; tout autre schéma (`scripts`, `headers`, `data`) fait refuser la roue.
5. Refusés : `*.pyc`, tout `__pycache__/`, tout `.pth`, `sitecustomize.py` et `usercustomize.py` à la racine, `RECORD.jws`, `RECORD.p7s`.
6. `RECORD` : chaque membre (hors `RECORD`) y figure avec `sha256=` et sa taille, vérifiés pendant l'écriture ; chaque ligne nomme un membre. Tout autre algorithme est refusé.
7. Écriture par `os.Root` sur `site-packages`, `O_EXCL` : deux roues qui livrent le même chemin sont refusées.
8. Bornes, constantes Go : 128 Mio par fichier, 512 Mio et 50 000 fichiers au total, rapport de compression de 100 au plus par membre ; tailles d'en-tête jamais crues (lecture bornée).
9. Puis fichiers en 0400 (`.so` compris : `mmap` en exécution exige la lecture et un montage sans `noexec`, ce qu'est l'entrée `ReadOnly`), répertoires en 0500.

Toute erreur rend `ErrToolchain` avec une raison fixe ; aucune sortie partielle n'est gardée.

### D6. Lancement
- `Tool{Name: "checkov", Version: checkov.version, Path: <copie de l'interpréteur>}`, `ReadOnly` = la copie privée.
- Arguments, littéral constant de la chaîne : `-I -B -m checkov.main -d . -o json --quiet --framework terraform --skip-download --download-external-modules false`. Aucun `--config-file`, `--external-checks-dir`, `--bc-api-key`, `--soft-fail`.
- `-I` (environnement et site utilisateur ignorés, répertoire courant hors de `sys.path`) ; `-B` : aucun `__pycache__` écrit. Le `sitecustomize` de Debian, lien vers `/etc/python3.<m>/`, est absent de l'`/etc` synthétique.
- Environnement : celui de `toolexec` (liste blanche de D6 de l'ADR 0014), donc ni `BC_API_KEY`, ni `PRISMA_*`, ni `CKV_*`. La tâche 0 relit `--help` de la version verrouillée et consigne toute autre option qui touche au réseau ou au téléchargement. L'espace réseau vide reste la barrière.

### D7. Codes de sortie
| Code | Sens | Traitement |
|---|---|---|
| 0 | aucun échec | JSON exigé : objet unique, `summary.failed` nul ; sinon `TOOL_OUTPUT_INVALID` |
| 1 | échecs trouvés | JSON exigé, `summary.failed` positif ; sinon `TOOL_OUTPUT_INVALID` |
| autre, signal, délai | échec de l'outil | `TOOL_FAILED`, critique |

Dans les deux premiers cas, (ip) s'applique : `parsing_errors` nul et vide ; `resource_count` positif quand la racine déclare des ressources.

### D8. Arbre fermé : D5 de l'ADR 0015 inchangé
L'interpréteur est l'outil (copié dans son tmpfs par `mountTool`) ; `pyvenv.cfg` et `site-packages` sont dans la copie privée, déjà en `ReadOnly` ; la bibliothèque standard est sous `/usr`. Aucune entrée n'est ajoutée : le prototype l'a mesuré. (hs) se solde sans amender la liste.

### D9. Script, résolution et étape humaine
- `iac-tools.sh install` télécharge chaque roue par la fonction `download` existante (hôte de la liste, somme du verrou), comme les autres outils. **Aucun `pip` à l'installation**, ce qui remplace le `pip download --require-hashes` envisagé : l'URL et la somme sont déjà au verrou.
- `iac-tools.sh lock-checkov <version>` produit la section `checkov`, dans la session de l'agent comme pour les autres outils : `pip download --only-binary=:all: --dest <vide>` par mineure (aucune construction de source, donc aucun code exécuté), avec une date limite de résolution (option de pip ou de uv choisie à la tâche 1 et consignée). Puis, pour chaque fichier, somme et date d'envoi lues dans l'API JSON de PyPI, et refus si une distribution échoue à la règle des 14 jours.
- `iac-tools.sh pypi-check` relit chaque roue du verrou contre l'API JSON de PyPI (somme, date, `yanked` faux), par un canal indépendant de la session.
- **H-tools-lock étendue** : l'humain lance `pypi-check` sur son poste, relit la liste des distributions et la version de Checkov, et confirme l'`exception` s'il y en a une.
- **Borne de chargement** : extraction des roues d'une mineure en moins de 5 s dans la session (mesure de la tâche 0). Au-delà : amendement vers (c).

## Interfaces Go
```go
package validate

type lockWheel struct {
	Name, Version, File, URL, SHA256, Published string
	Minors                                      []string // "3.11", "3.12"
}
type lockCheckov struct {
	Version, Published, Resolved, Exception string
	Minors                                  []string
	Wheels                                  []lockWheel
}
// lockFile gains Checkov lockCheckov `json:"checkov"`; LockVersion is 2.

var pythonBin = "/usr/bin" // replaced in the package tests only
// systemPython checks pythonBin/python3.<minor> (D3) and copies it to dst, 0500; it returns the SHA-256 of the copy.
func systemPython(minor, dst string) (string, error)
// installWheel extracts the checked private copy of a wheel into site (D5).
func installWheel(wheel string, w lockWheel, site *os.Root, b *budget) error
```

## Conséquences
- Positives : (hs) soldée sans relâcher (hi) ni ajouter de montage ; chaque octet de `site-packages` est lié au verrou à chaque chargement ; aucun `pip` dans le chemin d'exécution ; sommes relisibles par l'humain contre PyPI.
- Négatives : extracteur propre à relire (T180) ; 297 Mio décompressés par processus dans `TMPDIR` ; deux jeux de roues ; démarrage de Checkov sans bytecode, plus lent que le prototype (à mesurer) ; l'interpréteur et la bibliothèque standard restent ceux de l'hôte (T181).
- Difficile à changer : `lock_version` 2 et sa section `checkov` ; les mineures couvertes.

## Menaces
- **T143** : 96 distributions PyPI. Sommes au verrou, 14 jours pour toutes, hôte unique, contrôle indépendant par l'humain, exécution isolée sans réseau.
- **T157** : le résidu de (a) disparaît ; reste celui de l'ADR 0015 (risque 7) : un processus du même uid hors isolation peut modifier la copie privée entre chargement et exécution.
- **T161** : aucune entrée ajoutée à D5 ; seccomp de l'amendement 1 éprouvé par Checkov (multiprocessing compris).
- **T173** : D7 et (ip).
- **T180 (nouvelle, provisoire)** : extracteur de roues détourné (chemin sortant, lien, écrasement entre roues, `.pth` ou `sitecustomize` exécutés à chaque démarrage, bombe de décompression, membre hors `RECORD`). Cat. T, E, D. Atténuations : D5. Vérification : `TestCheckovWheelRefused`.
- **T181 (nouvelle, provisoire)** : interpréteur ou bibliothèque standard de l'hôte non épinglés (paquet de distribution compromis, binaire inscriptible par un autre compte). Cat. T, E. Atténuations : D3 (propriétaire, modes, copie hachée), même base de confiance que libc. Vérification : `TestCheckovInterpreterRefused`.

## Vérifications (M3-T03c, dans la session sauf mention)
1. `go test ./internal/validate/ -run 'Test(CheckovLockGrammar|CheckovWheelRefused|CheckovWheelInstalled|CheckovInterpreterRefused|CheckovExitCodes)$' -v 2>&1 | grep -Ec -- '^--- PASS: Test(CheckovLockGrammar|CheckovWheelRefused|CheckovWheelInstalled|CheckovInterpreterRefused|CheckovExitCodes) '` : `5`.
2. `go test ./internal/validate/ -run '^TestCheckovWheelRefused$' -v 2>&1 | grep -Ec -- '^    --- PASS: TestCheckovWheelRefused/(modified|not_in_record|record_hash|missing_member|symlink|absolute|dotdot|backslash|duplicate|collision|data_scripts|data_headers|data_data|pyc|pth|sitecustomize|too_large|ratio|dist_info_name|wheel_version) '` : `20`.
3. `go test ./internal/validate/ -run '^TestCheckovInterpreterRefused$' -v 2>&1 | grep -Ec -- '^    --- PASS: TestCheckovInterpreterRefused/(writable_by_others|writable_by_group|other_owner|link|setuid|dir_writable|stdlib_writable|minor_absent) '` : `8`.
4. `go test ./internal/archtest/ -run '^TestIaCToolsLockPinned$' -v 2>&1 | grep -c '^--- PASS: TestIaCToolsLockPinned '` : `1` (section `checkov` dans les trois lecteurs).
5. `jq -e '.checkov.version as $v | .lock_version == 2 and .checkov.minors == ["3.11","3.12"] and ([.checkov.wheels[] | select(.name == "checkov" and .version == $v and .minors == ["3.11","3.12"])] | length) == 1' scripts/iac-tools.lock.json` : `true`.
6. `jq -e '.checkov as $c | ($c.resolved | strptime("%Y-%m-%d") | mktime) as $r | $c.exception != "" or all($c.wheels[]; (.published | strptime("%Y-%m-%d") | mktime) <= $r - 14*86400)' scripts/iac-tools.lock.json` : `true`.
7. `test -e scripts/checkov-requirements.lock; echo rc=$?` : `rc=1`.
8. Avec les outils : `bash scripts/iac-tools.sh install && bash scripts/iac-tools.sh verify; echo rc=$?` : `rc=0`.
9. `REMPART_REQUIRE_SANDBOX=1 go test -tags=integration ./internal/validate/... -run 'Test(ChainOnFixtures|CheckovSysPathClosed|CheckovInstallMatchesPip)$' -v 2>&1 | grep -Ec -- '^--- PASS: Test(ChainOnFixtures|CheckovSysPathClosed|CheckovInstallMatchesPip) '` : `3`, et la même commande terminée par `grep -Ec -- '^[[:space:]]*--- SKIP'` : `0`.
   - `TestChainOnFixtures` : Checkov réel sur une racine qui échoue (code 1, findings normalisés) et une racine propre (code 0, `resource_count` positif) ;
   - `TestCheckovSysPathClosed` : sous isolation, `sys.path` vaut exactement `/usr/lib/python3<m>.zip`, `/usr/lib/python3.<m>`, `/usr/lib/python3.<m>/lib-dynload` et le `site-packages` privé ; `sys.flags.isolated` et `sys.flags.dont_write_bytecode` valent 1 ; aucun `__pycache__` dans la copie privée après une exécution ;
   - `TestCheckovInstallMatchesPip` : l'arbre extrait est celui que `pip install --no-deps --no-compile` produit des mêmes roues, hors `INSTALLER`, `REQUESTED`, `direct_url.json` et `bin/`.
10. `make -f Makefile verify-quick; echo rc=$?` : `rc=0`, sans outil IaC.
11. Poste de l'humain (Python 3.12) : `REMPART_REQUIRE_SANDBOX=1 go test -tags=integration ./internal/validate/... -run '^TestChainOnFixtures$' -v 2>&1 | grep -c '^--- PASS: TestChainOnFixtures '` : `1`.

## Tâches ordonnées (chacune un cycle tests puis impl)
0. **Mesure** (hors dépôt, hors phase) : version de Checkov selon la règle (3.4.5 au vu des dates relevées, sauf 3.4.6 ou 3.4.7 publiée avant le 2026-11-17) ; absence de schéma `.data` autre que purelib et platlib, de `.pth` et de `.pyc` dans les roues ; glibc minimale ; durée d'extraction en Go ; durée de Checkov avec `-B` sur le prototype ; options réseau de `--help`. Résultats consignés dans cet ADR.
1. **Grammaire** : `lockCheckov`, `lock_version` 2, trois lecteurs ; `TestCheckovLockGrammar`, `TestIaCToolsLockPinned` étendu.
2. **Interpréteur** : `systemPython`, `pyvenv.cfg` ; `TestCheckovInterpreterRefused`.
3. **Extracteur** : `installWheel`, bornes ; `TestCheckovWheelInstalled`, `TestCheckovWheelRefused` (roues synthétiques construites par le test).
4. **Codes de sortie et normalisation** : D7 avec (ip) ; `TestCheckovExitCodes`.
5. **Script et verrou** : `install`, `lock-checkov`, `pypi-check` ; verrou généré ; vérifications 5 à 8.
6. **Chaîne** : étage `checkov` câblé ; `TestCheckovSysPathClosed`, `TestCheckovInstallMatchesPip`, `TestChainOnFixtures` ; vérification 9.
7. **Documents et revue** : ADR 0014 D15 et ADR 0015 D5 et D13 bis amendés, T180 et T181 proposées, `docs/SETUP.md` (`pypi-check`) ; revue `security-reviewer`, PASS exigé.

## Amendements (appliqués à l'acceptation)
- **ADR 0014, D15, « Checkov »**, remplacé par : « roues épinglées au verrou (section `checkov`, ADR 0016), décompressées et vérifiées par `LoadToolchain` dans la copie privée à chaque chargement ; interpréteur du système copié et haché ; lancé par `python3 -I -B -m checkov.main` avec `--skip-download` dans l'isolation complète ». Le fichier `scripts/checkov-requirements.lock` disparaît.
- **ADR 0015, D5** : liste inchangée ; ajout « Checkov : interpréteur en entrée d'outil, `site-packages` dans la copie privée, bibliothèque standard sous `/usr` (ADR 0016 D8) ». **D13 bis, (hs)** : « soldée par l'ADR 0016, sans entrée nouvelle ».

## Résultats de la tâche 0 (mesurés le 2026-12-01, dans la session)
- **Version** : Checkov **3.4.5** (publiée le 2026-11-12). 3.4.6 (2026-11-19) et 3.4.7 (2026-11-23) ont moins de 14 jours au 2026-12-01.
- **Résolution** : pip 26.3 offre `--uploaded-prior-to` ; résolution par `pip download --only-binary=:all: --uploaded-prior-to 2026-11-17T00:00:00Z --python-version 3.<m> --implementation cp` et la liste des plateformes `manylinux` x86_64 et `any`, sans aucune construction de source. 96 roues par mineure (54 Mio), 16 roues natives propres à chaque mineure, soit 112 roues en tout.
- **Nom de fichier** : l'étiquette de plateforme est souvent un ensemble pointé (`manylinux2014_x86_64.manylinux_2_17_x86_64`) ; la grammaire de D2 l'admet, chaque élément étant une plateforme de la liste.
- **glibc** : la roue la plus exigeante demande `manylinux_2_28` (pycares) ; un hôte couvert a glibc 2.28 au moins (session et Ubuntu 24.04 : 2.39).
- **Contenu des roues** : aucun lien, aucun `.pyc`, aucun `__pycache__`, aucun `.pth`, aucun `sitecustomize`, aucun doublon ; `RECORD` en `sha256` seulement ; 18 353 fichiers, 320 Mio décompressés en tout, 24 Mio au plus par fichier, rapport de compression de 23,9 au plus.
- **Écart à D5, étape 4** : quatre roues portent un schéma `.data` autre que purelib et platlib : `scripts` (scripts de console de `checkov`, `bc_python_hcl2`, `jmespath`) et `data` (documentation de `networkx` sous `share/doc`). Rien n'en sert au lancement par `-m checkov.main`. Ces membres sont **vérifiés contre `RECORD` puis jamais extraits**, au lieu de faire refuser la roue ; `headers` et tout autre schéma restent refusés. `TestCheckovWheelRefused/data_scripts` et `data_data` deviennent donc des cas admis sans extraction (`TestCheckovWheelInstalled`), `data_headers` reste un refus.
- **Durées** : extraction de 9169 fichiers (191 Mio) d'une mineure en 0,9 s (Python ; borne de 5 s respectée) ; Checkov 3.4.5 avec `-I -B` sous isolation complète, Landlock ABI 7 et filtre seccomp : 3,8 à 4,2 s par racine, code 1 avec ses findings, aucun `__pycache__` écrit. `-B` est retenu sans amendement.
- **Options réseau** (`--help` de 3.4.5) : `--bc-api-key`, `--prisma-api-url`, `--repo-id`, `--skip-results-upload`, `--use-enforcement-rules`, `--external-checks-git`, `--external-modules-download-path` ; aucune n'est passée, et `--download-external-modules false` est ajouté (D6). L'espace réseau vide reste la barrière.

## Écarts de mise en œuvre (M3-T03c, 2026-12-01)
- **Interface** : `pythonRoot = "/"` (racine de l'arbre lu) au lieu de `pythonBin = "/usr/bin"`, D3 contrôlant aussi `/usr/lib/python3.<m>` ; même règle : remplacée dans les tests du paquet seulement.
- **D7** : la cohérence entre code de sortie et sortie est portée par la chaîne (`rootRun.checkov`), comme pour `tofu validate` ; le décodeur et sa parité Python sont inchangés.
- **Vérification 9** : `TestCheckovInstallMatchesPip` exclut aussi `RECORD` (réécrit par pip) et `share/` (schéma `data`, jamais extrait selon l'écart de la tâche 0).
- **D3, rapport** : la mineure n'est pas encore portée par le rapport ; obligation (jb) de `docs/STATUS.md`.
- **Revue de M3-T03c** (PASS, 2026-12-01) : D5 étape 5 étendue à tout module de démarrage à la racine (`sitecustomize` ou `usercustomize` en paquet ou en module d'extension) ; D5 étape 8 : décompression par Rempart (Store et Deflate seuls) avec rapport jugé sur les octets compressés réellement lus, sur le membre entier (une fenêtre de Deflate dépasse brièvement 100 sur les roues réelles), budget imputé à tout membre ; destination d'un membre `purelib` ou `platlib` jamais dans un `.dist-info` ou un `.data` ; D3 : `/usr/lib` et `lib-dynload` contrôlés ; D6 : Checkov lit `.checkov.yaml` dans `-d`, le répertoire courant et `HOME` (T183), atténué par l'arbre fermé et un `HOME` vide ; D7 : `summary.failed` présent et égal au nombre d'échecs ; D9 : `pip` lancé par `-I -m pip --isolated`, sans variable `PIP_*` ni `PYTHON*`, depuis `/`.

## Questions à l'humain
1. Option (b), roues décompressées par Rempart à chaque chargement, plutôt que (a) venv installé par pip ? Recommandation : **oui**.
2. Interpréteur du système non épinglé, accepté s'il appartient à root ou à l'uid effectif et n'est inscriptible ni par le groupe ni par les autres, copié et haché au chargement (T181) ? Recommandation : **oui**.
3. Deux mineures, 3.11 et 3.12, et donc deux jeux de roues natives ? Recommandation : **oui**.
4. Règle des 14 jours appliquée à chacune des 96 distributions, date de résolution consignée ; Checkov 3.4.5 si la tâche 0 le confirme ? Recommandation : **oui**.
5. Verrou généré dans la session de l'agent, puis `pypi-check` lancé par toi sur ton poste dans H-tools-lock ? Recommandation : **oui**.
6. `-B` sans bytecode ; si la tâche 0 montre un démarrage trop lent, amendement séparé (cache de bytecode compilé au chargement) plutôt qu'un `__pycache__` dans les roues ? Recommandation : **oui**.
