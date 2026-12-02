# Roadmap v3 (M3P P0, phases D et E)

- Date : 2026-12-02. Statut : **proposée**, à accepter par l'humain avec l'ADR 0017 (étape H-0017).
- Sources : `MASTER_PROMPT_v3.md` (section 10), `docs/audit/CURRENT_STATE_AUDIT.md`, `docs/research/*.md`, ADR 0017 (proposé).

## 1. Analyse de la roadmap d'origine

- M0 à M9 restent valables : la v3 n'en retire aucun livrable. Elle ajoute une couche de vérification (Trust Core) qui tire en avance une version minimale de livrables prévus en M4 (`evidence`, `runner`, `apply`).
- Le risque principal de la v3 est de **dupliquer** l'existant. Les pièges repérés par l'audit :
  - une seconde IR ;
  - une seconde définition de l'exposition ;
  - un second format de preuve ;
  - un second décodeur de plan.
  
  La roadmap les interdit explicitement.
- Le retard réel de M3 tient à la profondeur des revues de sécurité (quatre passes pour M3-T03b). Il faut prévoir le même coût pour chaque tâche du Trust Core.

## 2. Analyse d'impact (phase D)

| Catégorie | Éléments |
|---|---|
| **Inchangé** | Harnais ; L1, L2 et leurs evals ; moteur OPA et packs ; chiffrement Temporal ; LLM et rédaction ; `toolexec` et isolation (sauf l'ajout d'un outil) |
| **Réutilisé tel quel** | `internal/plan` (décodeur strict), `internal/graph/reach` (référence de l'exposition), `internal/validate/toolexec`, `internal/secrets/envelope`, `internal/tenancy` (contexte tenant), schéma de preuve du skill `compliance-evidence` |
| **Étendu** | `internal/plan` (transition avant et après, état antérieur) ; extraction de faits typés (plus riche, partagée avec `IaCInput`, ADR 0017) ; verrou d'outils (Z3, `lock_version` 3, amendements des ADR 0014 et 0015) ; `internal/secrets` (signature) ; `internal/tenancy` (principal et rôle minimaux) ; `cmd/rempart` (`verify`, `proof`, `authorization`) ; `docs/02-THREAT-MODEL.md` (menaces T196 et suivantes) |
| **Créé** | `internal/verify` (seul paquet nouveau) ; contenu de `internal/evidence`, `internal/apply`, `internal/runner` ; `cmd/rempart-runner` et `cmd/rempart-mcp` (sortis de l'état d'ébauche) ; `schemas/invariants/v1.json`, `schemas/evidence/rpa/v1.json` ; `evals/verify/` ; `make pci-demo` ; documents `docs/security/`, `docs/architecture/` (au fil du code) et `docs/demo/END_TO_END_DEMO.md` |
| **Refactorisé** | Aucun livrable accepté n'est refactorisé en M3P. L'heuristique `internet` d'`IaCInput` reste un contrôle de motif ; la définition de l'exposition qui fait foi est celle de `reach` (ADR 0017) |
| **Différé** | M3-T04 à T09 (après M3P) ; dettes de M3-T03 (D16, étage `test` du mode module) et constat haut parqué, à solder avant la reprise de M3-T04 ; second solveur ; langage d'invariants ; état observé (M5) ; assurance continue (M6) |
| **Migrations** | Aucune donnée persistée n'existe : pas de migration de données. Le verrou d'outils passe en `lock_version` 3 (Z3) : migration décrite dans l'ADR 0017, la version 2 est refusée après bascule, comme lors du passage de 1 à 2 |

## 3. Matrice de la roadmap

| Étape initiale | Objectif initial | État réel | Nouvel objectif | Composants conservés | Modifications nécessaires | Tests de validation |
|---|---|---|---|---|---|---|
| M0 | Fondations, harnais, evals | Accepté | Inchangé | Tout | Aucune | Scénario MVP 15 (`verify-quick`, suites d'evals sans régression) |
| M1 | L1 intention | Accepté | Inchangé | Tout | Aucune | Scénario 15 |
| M2 | L2 conception sécurisée, STRIDE, OPA | Accepté (baseline `design` à refaire) | Inchangé ; `reach` devient la référence de l'exposition du Trust Core | Tout | Aucune ; H3-design bis (humain) | Scénario 15 ; `TestSMTAgreesWithReach` (P2) |
| M3 T01 à T03 | Toolchain, isolation, chaîne `validate`, pack `iac` | Terminés (dettes : D16, étage `test`, constat haut parqué) | Réutilisés par la vérification | `plan`, `IaCInput`, `toolexec`, `validate` | Z3 dans le verrou ; extraction partagée enrichie | Tests P1 et P2 |
| **M3P** (nouveau) | Aucun | Absent | MVP PCI vertical, AWS, hors ligne : P0 à P7 | Voir section 2 | Voir ADR 0017 | Scénarios MVP 1 à 15 automatisés, `make pci-demo` reproductible, revues PASS par tâche |
| M3 T04 à T09 | Modules, iacgen, équivalence, L3 | À faire (T04 suspendu, plan prêt) | Inchangé, plus : T07 réutilise les faits et l'exposition de `internal/verify` ; L3 soumet son plan final à la vérification | Fiches de `M3-overview.md` | Solder d'abord D16, l'étage `test` et le constat parqué | Critères de `prompts/M3.md` ; contre-exemple renvoyé au proposeur de L3 (T08) |
| M4 | Plan, preuves, runner, apply, rollback | À faire | RPA au cœur du dossier de preuves ; exécution réelle en sandbox liée à une autorisation ; vérification post-déploiement ; scénario F | Livrables de `prompts/M4.md` | Amendement de `prompts/M4.md` (section 4) | Critères M4 ; scénarios A à G réels sur accord humain ; aucun changement couvert exécuté sans autorisation valide en mode `enforce` |
| M5 | Inventaire, graphe réel, chemins d'attaque | À faire | État observé dans les instantanés ; IAM formel étendu ; comparaison avec les outils AWS ; sous-ensemble Azure | `prompts/M5.md` | Amendement | Corpus IAM : 100 % des cas pris en charge conformes, divergences documentées |
| M6 | Remédiation, dérive, FinOps | À faire | Assurance continue : invalidation, revérification incrémentale, `REMEDIATION` | `prompts/M6.md` | Amendement | Délai d'invalidation mesuré et consigné sur le labo |
| M7 | Souverains, conformité | À faire | Invariants liés aux contrôles ; attestations dans les rapports ; sous-ensembles Scaleway et OVHcloud | `prompts/M7.md` | Amendement | Chaque contrôle couvert cite son attestation |
| M8 | Produit | À faire | Écrans E12 à E15, MCP complet sans application ni approbation, break-glass | `prompts/M8.md`, `docs/04-INTERFACE.md` | Amendements | Critère UX 7 (trois états distincts, aucun break-glass affiché vérifié) |
| M9 | GCP, AI-SPM | À faire | Sous-ensemble formel GCP ; gouvernance des identités non humaines | `prompts/M9.md` | Amendement | Critères M9 |
| Après M9 | Aucun | Aucun | Datacenters, certificats indépendants, second solveur, jumeau numérique, benchmarks à grande échelle | | Un ADR par sujet | |

## 4. Ordre d'exécution proposé

1. **H-0017** (humain) :
   - accepter ou amender l'ADR 0017 et cette roadmap ;
   - appliquer la proposition 0015 (`CLAUDE.md`) ;
   - répondre aux questions de l'ADR.
2. **M3P**, P1 à P7, une tâche à la fois. Chacune se clôt par `security-reviewer` PASS et `acceptance-verifier` PASS, puis attend l'humain. Le constat haut parqué (`docs/plans/wip/`) est soldé **avant P2**, qui remanie `internal/policy/iac.go` (ADR 0017, Q8).
3. **Dettes avant M3-T04** :
   - D16 (exceptions centrales) ;
   - l'étage `test` du mode module.
4. **M3-T04 à T09** (plan de T04 prêt), puis M4 amendé.
5. **Étapes humaines indépendantes** : H3-design bis ; H-CI-2 et H-CI-3 (propositions 0011, 0012 et 0014) ; tags `m2-done` et `m3-start`.

## 5. Amendements proposés des prompts de jalon et de `docs/`

Ils ne sont pas appliqués avant H-0017. Une fois la roadmap acceptée, ils le seront par une tâche documentaire relue par l'humain.

| Fichier | Amendement |
|---|---|
| `prompts/M3.md` | Note d'insertion de M3P avant T04 ; T07 réutilise `internal/verify` ; T08 renvoie le contre-exemple au proposeur |
| `prompts/M4.md` à `prompts/M9.md` | Ajouts v3 de la section 10 de `MASTER_PROMPT_v3.md`, jalon par jalon, critères ajoutés compris |
| `docs/plans/M3-overview.md` | Ligne de dépendance : M3-T04 après M3P et après les dettes de la section 4 |
| `docs/00-VISION.md` | Catégorie, positionnement, axe A8, principes 6 (modes) et 10 (no valid proof) |
| `docs/01-LOOPS.md` | L4 (vérification formelle), L5 (revérification par le runner, `PARTIALLY_APPLIED`), L8 (invalidation des preuves), L11 (fiche à créer dans `docs/loops/L11.md` avant son implémentation) |
| `docs/04-INTERFACE.md` | Principe 8 (trois états), écrans E12 à E15, ajouts à E2, E4, E5 et E11, rôle Agent, commandes CLI et outils MCP v3 |
| `docs/02-THREAT-MODEL.md` | Menaces v3 numérotées à partir de T196 (T193 à T195 sont réservées au constat parqué), par l'ADR 0017 |

## 6. Risques de la roadmap

- **Coût des revues sur le Trust Core** : chaque tâche touche la cryptographie, l'autorisation ou la vérification formelle, donc revue obligatoire. Prévoir plusieurs passes par tâche, comme en M3-T03b.
- **Docker absent de la session cloud** : les tests PostgreSQL, Temporal et OpenBao ne tournent pas ici. Les tâches qui en dépendent (P4 si PostgreSQL est retenu) exigent une session avec Docker, ou le poste de l'humain.
- **Version de Z3 à confirmer** (les sources se contredisent) avant P1.
- **Écart possible entre le modèle SMT (routes et passerelle Internet) et `reach` (sans routes)** : la concordance ne porte que sur le sous-ensemble commun ; l'ADR 0017 tranche.
