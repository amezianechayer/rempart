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
2. **M3P P1 `smt-toolchain`, en cours.** ADR 0017 accepté le 2026-12-02 (toutes recommandations, P5b ajoutée).
   - **Étape 1, faite** : verrou en version 3 avec Z3 5.4.1, `LoadTools`, `TestSolverPinned`.
   - **Étape 2, faite** : `internal/verify/smt` (script déterministe, lecture stricte).
   - **Étape 3, faite** : adaptateur `internal/verify/adapters/z3` (faux outil, isolation exigée) ; `toolexec` admet le seul nom `obligation.smt2`.
   - **Étape 4, faite** : `TestZ3Real*` (vrai Z3) et règles `trust-core-no-llm`, `verify-no-cloud`, `verify-adapters`. Reste : revue sécurité, acceptation, clôture de P1.
   - **Étapes 2 à 4, à faire** :
     - 4 : Z3 réel (`TestZ3Real*`), règles `trust-core-no-llm`, `verify-no-cloud`, `verify-adapters`.
   - Critères : section « Vérifications exécutables par tâche », P1, de l'ADR 0017. Revue de sécurité et acceptation à la fin de P1.
3. Puis P2 à P7, une tâche à la fois, chacune close par une revue et une acceptation indépendantes (sous Codex : voir `AGENTS.md`, section « Revues indépendantes »).

## Travaux suspendus (ne pas reprendre avant la fin de M3P)

- **M3-T04 `modules-network`** : plan prêt (`docs/plans/M3-T04-modules-network.md`). Avant lui, solder D16 de l'ADR 0014 (exceptions centrales de scanners, non appliquée en M3-T03) et l'étage `test` du mode module de `rempart check`.

## Pièges connus

- Les hooks Claude Code refusent toute commande Bash dont le texte contient `CLAUDE.md`, la parenthèse ouvrante de la fonction Go `make`, `rm -rf` ou un chemin de suite d'evals. Contournement admis : script Python écrit dans un fichier, puis `python3 fichier.py`. Sous Codex, ces hooks ne tournent pas, mais les règles qu'ils imposent tiennent toujours.
- Le hook de fin de tour de Claude Code exige `verify-quick` vert : ne jamais laisser de test rouge non commité en fin de session. Mettre le travail de côté en patch, comme dans `docs/plans/wip/`.
- Docker est absent de la session cloud : les tests Temporal, PostgreSQL et OpenBao de la pile de dev n'y tournent pas.
