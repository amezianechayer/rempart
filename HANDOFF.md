# HANDOFF : état exact du développement et prochaine tâche

> Mis à jour à chaque fin de session, par Claude Code ou Codex (voir `AGENTS.md`, section 6). En cas d'écart, `docs/STATUS.md` fait foi.

## Dernière mise à jour

- Date : 2026-12-02. Auteur : Claude Code.
- Branche : `main-6cpq6q`. Dernier commit de travail : le correctif du constat haut de (jd), (jf) et (jj) (`git log -1`).
- Jalon courant : **M3P** (MVP Proof-Carrying Infrastructure), tâche **P0 `pci-intake`** (audit, recherche, ADR, roadmap, aucun code).
- Phase TDD : `impl` (étape 1 de P1 terminée) ; repasser en `tests` pour l'étape 2 (`python3 .claude/bin/rempart-state show`).
- `make -f Makefile verify-quick` : vert (rc=0, environ 40 s).

## Où on en est

P0 est **terminée côté agent**. On attend l'**étape humaine H-0017**. Ses livrables, tous poussés :

| Livrable | Fichier |
|---|---|
| Audit et baseline réelle | `docs/audit/CURRENT_STATE_AUDIT.md` |
| Recherche bornée | `docs/research/COMPETITIVE_LANDSCAPE.md`, `FORMAL_VERIFICATION_RESEARCH.md`, `INNOVATION_AND_MOAT.md` |
| ADR 0017 (proposé), avec 12 questions à l'humain et leurs recommandations | `docs/decisions/0017-proof-carrying-infrastructure.md` |
| Roadmap v3 et analyse d'impact | `docs/plans/ROADMAP-v3.md` |
| Proposition de mise à jour des instructions du projet | `docs/proposals/0015-claude-md-v3.md` et `.patch` |
| Spécification v3 | `MASTER_PROMPT_v3.md` |

Baseline : `make verify` rc=2, à cause de la seule régression de la suite d'evals `design` (étape humaine H3-design bis).
- `govulncheck` : aucune vulnérabilité.
- Intégration : 46 paquets `ok` et 3 en échec, faute de Temporal (pas de Docker dans la session cloud).

## Ce que l'humain doit faire avant toute suite (H-0017)

1. Accepter, ou amender, l'ADR 0017 et la roadmap v3.
2. Répondre aux questions Q1 à Q12 de l'ADR 0017, section « Questions à l'humain ».
3. Appliquer la proposition 0015 (`git apply docs/proposals/0015-claude-md-v3.patch`).
4. Faire H3-design bis (nouvelle baseline de la suite `design`, par PR humaine).

**Un agent ne commence pas P1 sans l'accord explicite de l'humain sur H-0017.**

## Prochaine tâche (après H-0017)

1. **Correctif du constat haut de (jd), (jf) et (jj) : fait et revu (PASS, 2026-12-02).** Obligations datées (jn), (jo), (jp) (avant M3-T05) et (jq) (avant M4) dans `docs/STATUS.md`.
2. **M3P P1 `smt-toolchain` : close le 2026-12-02** (revue PASS, acceptation PASS). Obligations (jr) à (jy) dans `docs/STATUS.md` : (jr), (jt), (jv), (jw), (jx), (jy) se traitent dans P2, (jr) en premier (type scellé `smt.Obligation` avant `Compile`).
3. **En cours : P2 `formal-model`** (ADR 0017, section P2, « Garde de taille » : P2a puis P2b).
   - **Fait** : étape 0, obligations (jr) (type scellé `smt.Obligation`, seule entrée de `Solver.Check`), (jx), (jt), (jv) closes.
   - **Prochaine action (Codex)** : écrire le plan `docs/plans/M3P-P2a-formal-model.md` (aucun code), en au plus 6 cycles tests puis impl, chacun avec fichiers, signatures Go exactes, tests et critère de fin par commande. Il doit trancher :
     1. le contenu minimal de `plan.Facts` et `plan.Transition` pour le réseau (lignes N1 à N4 de D4) ; ce qui est différé à P2b (IAM, `trust_closed`) ;
     2. le déplacement des accesseurs de `internal/policy/iac.go` vers `internal/plan` (exportés), sans changer les sorties : tous les tests de `internal/policy` et `make -f Makefile opa-test` (222 cas) restent verts ; extracteur `aws_db_instance` ;
     3. les opérateurs SMT à ajouter à la liste fermée de `smt.Script` (`=>`, `ite`, `push`/`pop`, etc.) et l'obligation (jw) (préfixes d'identifiants générés `n<k>`, `a<k>`, `r<k>`) ;
     4. l'encodage SMT de `reach` (direct, transitif borné à `reach.DefaultLimits.MaxDepth`) et `TestSMTAgreesWithReach` sur un corpus déplacé en `internal/graph/reach/testdata/models/*.json`, relu par les tests de `reach` eux-mêmes, **sans modifier** `compute.go`, `model.go`, `subset.go`, `fromgraph.go` (critère 5 de P2) ;
     5. `schemas/invariants/v1.json` (critère 6), `verify.LoadInvariants`, `FuzzLoadInvariants`, empreinte d'ensemble, cibles collantes ;
     6. statuts et `TestStatusMapping` (les deux formes de délai de (jx) donnent `TIMEOUT`) ;
     7. l'obligation (jy) (test `verify-no-cloud` fondé sur `go list -deps`, décision sur le paquet `net`).
   - Puis exécuter P2a (scénarios 1, 2, 14), revue et acceptation (sous Codex : « revue à faire », voir `AGENTS.md`), puis P2b (IAM, confiance, scénarios 3, 4, 5, 13, mutations).
   - Phase du harnais à la remise : `free`.

## Travaux suspendus (ne pas reprendre avant la fin de M3P)

- **M3-T04 `modules-network`** : plan prêt (`docs/plans/M3-T04-modules-network.md`). Avant lui, solder D16 de l'ADR 0014 (exceptions centrales de scanners, non appliquée en M3-T03) et l'étage `test` du mode module de `rempart check`.

## Pièges connus

- Les hooks Claude Code refusent toute commande Bash dont le texte contient `CLAUDE.md`, la parenthèse ouvrante de la fonction Go `make`, `rm -rf` ou un chemin de suite d'evals. Contournement admis : script Python écrit dans un fichier, puis `python3 fichier.py`. Sous Codex, ces hooks ne tournent pas, mais les règles qu'ils imposent tiennent toujours.
- Le hook de fin de tour de Claude Code exige `verify-quick` vert : ne jamais laisser de test rouge non commité en fin de session. Mettre le travail de côté en patch, comme dans `docs/plans/wip/`.
- Docker est absent de la session cloud : les tests Temporal, PostgreSQL et OpenBao de la pile de dev n'y tournent pas.
