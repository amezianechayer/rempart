# PROGRESS : historique des modifications et résultats des tests

> Une entrée par session ou par tâche, la plus récente en haut. Résultats réels seulement : commande, code de retour, durée. Le journal détaillé (preuves, décisions, obligations) reste `docs/STATUS.md`, qui fait foi.

## 2026-12-02 : M3P P2 étape 0 et obligation (jv), passage de relais (Claude Code)

- **Livré** : `smt.Obligation` scellé, seule entrée du port solveur (jr) ; deux formes du délai documentées (jx) ; tests de `obligation.smt2` (jt) ; grammaire de signature dans `scripts/iac-tools.sh` (jv).
- **Tests** :

  | Commande | Résultat |
  |---|---|
  | `make -f Makefile verify-quick` | rc=0 |
  | `REMPART_REQUIRE_SANDBOX=1 go test ./internal/verify/...` | ok |
  | `REMPART_REQUIRE_SANDBOX=1 go test -tags=integration ./internal/verify/adapters/z3/ -run TestZ3Real` | ok |
  | `go test ./internal/archtest/ -run TestIaCTools` | ok |
  | `bash scripts/iac-tools.sh verify` | rc=0 |
- **Suite** : plan de P2a à écrire (voir `HANDOFF.md`, point 3).

## 2026-12-02 : M3P P1 close, étapes 2 à 4, revue et acceptation (Claude Code)

- **Livré** : `internal/verify/smt` (script déterministe, lecture stricte) ; adaptateur `internal/verify/adapters/z3` ; tests du vrai Z3 ; règles `trust-core-no-llm`, `verify-no-cloud`, `verify-adapters`.
- **Revue de sécurité** : PASS (2 moyens, 6 bas, datés (jr) à (jy) dans `docs/STATUS.md`). **Acceptation** : PASS.
- **Tests** :

  | Commande | Résultat |
  |---|---|
  | `make -f Makefile verify-quick` | rc=0 |
  | `REMPART_REQUIRE_SANDBOX=1 go test ./internal/verify/adapters/z3/` (faux outil) | 6 PASS |
  | `REMPART_REQUIRE_SANDBOX=1 go test -tags=integration ./internal/verify/adapters/z3/ -run '^TestZ3Real'` | 5 PASS |
  | archtest `Test(TrustCoreNoLLM\|VerifyNoCloud\|VerifyAdapters\|ExecConfined\|ToolexecHelperFirst)` | 5 PASS |
  | `go list -deps ./internal/verify/...` vers llm, AWS, Azure | 0 |
  | `make -f Makefile verify` | rc=2, seule la régression design connue avant P1 (H3-design bis) |

## 2026-12-02 : M3P P1 étape 1, verrou version 3 et Z3 5.4.1 (Claude Code)

- **ADR 0017 accepté** (toutes recommandations, P5b ajoutée).
- **Z3 5.4.1** :
  - asset `z3-5.4.1-x64-glibc-2.39.zip` ;
  - aucune signature publiée ;
  - dépendances : libc et libstdc++ seulement ;
  - licence MIT.
- **Tests** :

  | Commande | Résultat |
  |---|---|
  | `make -f Makefile verify-quick` | rc=0 |
  | `bash scripts/iac-tools.sh install` puis `verify` | rc=0 (6 outils, 3 providers, 112 roues) |
  | Intégration `internal/validate` et `cmd/rempart` | `ok` |

## 2026-12-02 : correctif du constat haut de la revue de (jd), (jf) et (jj) (Claude Code)

- **Correctif** :
  - forme imposée au bloc `launch_template` des groupes de nœuds EKS (garde statique) ;
  - héritage du chiffrement seulement si `id` et `version` égalent ceux du modèle du plan ;
  - volume racine chiffré exigé ;
  - modèle sans interface lu public.
- **Tests** :

  | Commande | Résultat |
  |---|---|
  | `make -f Makefile verify-quick` | rc=0 |
  | `REMPART_REQUIRE_SANDBOX=1 go test -tags=integration ./internal/validate/ ./cmd/rempart/` | `ok` (167 s et 9 s) |
  | `make -f Makefile opa-test` | PASS 222/222 |
  | `go test ./internal/policy/... ./internal/validate/` | `ok` |

- **Seconde passe de revue de sécurité : PASS**. Un moyen (jp) et trois bas sont consignés, dont deux corrigés au passage (commentaires, réserves du modèle de menace).

## 2026-12-02 : M3P P0 `pci-intake` (Claude Code)

- **Commits** :
  - `387fcc8` : `MASTER_PROMPT_v3.md` ; correctif de revue parqué ;
  - `b89d12c` : audit, recherche, roadmap v3, proposition 0015 ;
  - `5e3c25a` : baseline d'intégration ;
  - `5f2d22e` : ADR 0017 proposé ;
  - puis les fichiers de reprise (`AGENTS.md`, `HANDOFF.md`, `ROADMAP.md`, `PROGRESS.md`).
- **Code** : aucun fichier de code modifié (exigence de P0).
- **Tests et vérifications** :

  | Commande | Résultat |
  |---|---|
  | `make -f Makefile verify-quick` | rc=0, 40 s |
  | `make -f Makefile verify` | rc=2, 110 s : seule la régression de la suite d'evals `design` échoue (`avg_iterations` 1,9444 contre 1,9474 ; baseline de 18 cas pour une suite de 19). Étape humaine H3-design bis |
  | `go tool govulncheck ./...` | « No vulnerabilities found. », 5 s |
  | `go test -count=1 -tags=integration` (hors archtest) | rc=1, 201 s : 46 paquets `ok` ; 3 en échec (`cmd/rempart-worker`, `internal/loops/codec`, `internal/loops/demo`), Temporal injoignable sur 127.0.0.1:7233 (pas de Docker) |
  | `make -f Makefile opa-test` (dans `verify-quick`) | PASS 222/222 |

## 2026-12-02 : obligations (jd), (jf), (jj) (Claude Code)

- **Commit** : `89d7cd9`. Attributs configurés (`plan.Resource.Configured`) ; faits des modèles de lancement EC2, des groupes de nœuds EKS et des pools AKS ; provider helm 3.x.
- **Tests** : `verify-quick` vert ; intégration `internal/validate` et `cmd/rempart` verte ; `opa-test` 222/222.
- **Revue de sécurité : BLOCK.** Un constat haut est ouvert, correctif parqué dans `docs/plans/wip/`. Voir `HANDOFF.md`.

## 2026-12-02 : M3-T03 clos (Claude Code)

- **Commits** : `29cdd63`, `e0270ea`, `bb04f09` (trois passes de correctifs de revue), `45540ec` (arbres `good` et `bad`, niveau d'isolation au rapport, proposition 0012), `692cb09` (clôture).
- **Tests** : critères 1 à 7 de la fiche M3-T03 rendent 11, 2, `true`, `true`, rc=0 avec 11 contrôles, l'adaptateur OPA seul, rc=0. Vérification 12 de l'ADR 0015 : `true`.
- Revue de sécurité PASS à la quatrième passe ; acceptation PASS au second passage.

## Avant le 2026-12-02

Voir `docs/STATUS.md`, sections « Jalons acceptés », « Fait (avec preuves) » et « Journal », pour M0, M1, M2 et M3-T01 à T03.
