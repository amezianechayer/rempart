# M3-T03a `validate-chain` : garde statique, normalisation, chaîne, `rempart check`

Plan court (mode allégé), rédigé par l'agent le 2026-12-01. Fiche source : `docs/plans/M3-overview.md`, M3-T03 ; décisions : ADR 0014 (D6, D7, D15, D20), ADR 0015 et son amendement 1.

## Découpage de M3-T03 (garde de taille de la fiche, appliquée d'emblée)

| Partie | Contenu | Critères de la fiche |
|---|---|---|
| T03a | `internal/validate/domain`, garde statique (`Static`), normalisation (`Normalize`), chaîne (`Run`), `rempart check`, parité avec le script du skill, obligations de la chaîne | 1 (7 des 11 tests), 2 (parité), 3, 4, 6, 7 |
| T03c | Checkov : verrou `--require-hashes`, venv, montage dans l'isolation (amendement de D5, obligation (hs)), `TestChainOnFixtures` avec la chaîne complète | 2 (`TestChainOnFixtures`) |
| T03b | `internal/plan`, `IaCInput`, `opa.NewIaC()`, pack `policies/iac` (10 contrôles, (hp)) | 1 (4 tests), 5, 6 |

Tant que T03c n'est pas faite, l'étage `checkov` rend `TOOL_MISSING` (critique) : la chaîne échoue fermé, comme le veut D6.

## Décisions de T03a

1. **Domaine** (`internal/validate/domain`) : `Stage`, `StageStatus`, `StageResult{Stage, Status, Tool, Version, Root}`, `Report{Findings, Omitted, Fingerprint, Score, OK, Stages, BundleSHA256, Excepted}`, en JSON (`ok`, `findings`, `stages`, `stage`, `status`).
2. **Garde statique** `Static(fsys fs.FS, m Mode) []Finding`, D7, toutes les violations rendues, tous critiques, source `rempart` :
   - bundle : manifeste `rempart-bundle.json` à la racine (`schema_version` `1`, `files` : chemin vers SHA-256) ; tout fichier hors manifeste est refusé (`STATIC_FILE`), un fichier de `modules/` dont la somme diffère donne `MODULE_TAMPERED` ; racines `infra/` et `cluster/` ;
   - module : `*.tf` à la racine, `tests/*.tftest.hcl`, `examples/basic/*.tf` ;
   - fichiers en liste fermée ; liens, non UTF-8, au-delà de 1 Mio : refusés ;
   - annotations de scanner (`checkov:skip`, `bridgecrew:skip`, `trivy:ignore`, `tflint-ignore`, `tfsec:ignore`, `#nosec`) cherchées dans **tout le texte** de chaque fichier HCL, sans tenir compte de la casse : plus strict que D7 (commentaires seuls), car Checkov lit ses annotations sur les lignes brutes, chaînes comprises ; fichiers de configuration de scanner : `FORBIDDEN_EXCEPTION` ;
   - blocs, attributs de provider, sources de données, fonctions en listes fermées (littéraux Go), analyse par `hclsyntax` ;
   - codes : `FORBIDDEN_EXCEPTION`, `STATIC_FILE`, `STATIC_PARSE`, `STATIC_BLOCK`, `STATIC_ATTRIBUTE`, `STATIC_DATA_SOURCE`, `STATIC_RESOURCE`, `STATIC_FUNCTION`, `STATIC_MODULE_SOURCE`, `MODULE_TAMPERED`.
3. **Normalisation** `Normalize(raw map[string][]byte) (Report, error)`, pure :
   - clés en liste fermée : `tofu-validate.json`, `tflint.json`, `checkov.json`, `trivy.json`, `rempart.json` (findings produits par Rempart : garde, `fmt`, échecs d'outil) ; une autre clé est une erreur ;
   - table de sévérités fermée par outil ; valeur inconnue : critique ; sortie vide, illisible ou de forme inattendue : `TOOL_OUTPUT_INVALID` critique ;
   - champs texte échappés (C0, DEL, C1, bidirectionnels, en `\uXXXX`, ce qui désarme les séquences ANSI), espaces ASCII retirés aux bords, 500 runes au plus ; ligne entière entre 0 et 10 000 000, sinon 0 ;
   - ordre, score et empreinte de `loopsdomain` ; 100 findings au plus, compteur d'omis ;
   - parité exacte avec `normalize_findings.py` (aligné, **modification de skill signalée**).
4. **Chaîne** `Run(ctx, tc, bundle, ports, opts)` : étages de D6, arrêt au premier étage bloquant, `toolexec.Run` seul exécutant, verrou des providers rendu par `ProviderLockFile` (obligation (hm)), `TOOL_ISOLATION_UNAVAILABLE` quand la sonde refuse, ports `plan`, `policy`, `equivalence`, `cost` absents en T03a : `not_evaluated`.
5. **Commande** `rempart check [--module] [--static] [--json] <dossier>`, codes 0, 1, 2 ; `main` commence par `toolexec.MaybeHelper()`.
6. **Règle `hcl-confined`** : `hcl/v2` et `go-cty` importés par `internal/validate` et `internal/iacgen` seulement (D20).

## Tests (cycle 1 : garde et normalisation)

`TestStaticGateForbiddenAnnotations`, `TestStaticGateRefusesCodeExecution`, `TestStaticGateModuleSources`, `TestNormalizeFailsClosed`, règle `hcl-confined` dans `TestDefaultRules`. Cycle 2 : `TestChainShortCircuit`, `TestChainUntrustedMessage`, `TestCheckCommand` et les obligations de la chaîne. Cycle 3 : `TestNormalizeParityWithScript`, scripts du skill.
