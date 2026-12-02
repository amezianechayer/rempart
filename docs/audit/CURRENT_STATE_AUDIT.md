# Audit de l'état actuel (M3P P0, phase A)

- Date : 2026-12-02. Tête auditée : `387fcc8` sur `main-6cpq6q`. C'est `44c3b71` plus `MASTER_PROMPT_v3.md` et un correctif de revue mis de côté. Aucun fichier de code n'a été modifié depuis `44c3b71`.
- Méthode : lecture de l'arborescence, de `go list` (taille du code et des tests par paquet), des documents, ADR et propositions, de l'historique Git (355 commits, du 2026-09-23 à ce jour) et des tags (`m0-done`, `m1-start`, `m1-done`, `m2-start`). Les commandes de vérification ont été réellement exécutées.
- Aucun secret n'a été rencontré ni affiché.
- **Aucun `rempart-pci.bundle`, `rempart-pci.patch` ni `prompts/M3P.md`** dans le dépôt ou l'environnement (recherche sur `/` jusqu'à la profondeur 4) : la tâche P0 part de `44c3b71`.

## 1. Baseline réelle

| Commande | Résultat | Durée | Remarque |
|---|---|---|---|
| `make -f Makefile verify-quick` | rc=0 | 40 s (cache Go chaud) | Construction, lint, tests unitaires, `opa test` (PASS 222/222), archtest, `workflowcheck` |
| `make -f Makefile verify` | **rc=2** | 110 s | `verify-quick` vert, puis échec à l'étape des evals. Suite `design` : régression `avg_iterations` (baseline 1,9444 sur 18 cas, actuel 1,9474 sur 19 cas). C'est l'étape humaine **H3-design bis**, connue depuis le 2026-11-25. Suites `intent` (31 cas, 93 exécutions) et `demo` sans régression. Les étapes `dev`, intégration et `govulncheck` ne sont pas atteintes |
| `go tool govulncheck ./...` (lancé à part) | « No vulnerabilities found. » | 5 s | |
| Intégration (`go test -tags=integration`, hors archtest, lancée à part) | voir la section 1.1 | | Docker est absent de la session cloud, donc pas de pile de dev |

### 1.1 Intégration

Exécution du 2026-12-02 : `go test -count=1 -tags=integration $(go list ./... | grep -v '/internal/archtest$')`, rc=1 en 201 s.

- **46 paquets `ok`**, dont `internal/validate` (178 s, outils IaC réels sous isolation), `internal/validate/toolexec`, `cmd/rempart` et `internal/secrets/adapters/openbao`.
- **3 paquets en échec, tous pour la même cause** : Temporal de `make dev` injoignable sur 127.0.0.1:7233 (connexion refusée). Ce sont `cmd/rempart-worker`, `internal/loops/codec` et `internal/loops/demo`. Docker est absent de la session, ce n'est pas une régression du code.

## 2. Matrice des fonctionnalités

Statuts possibles :
- implémentée et testée (**IT**) ;
- implémentée, peu testée (**IP**) ;
- partielle (**P**) ;
- prototype ou ébauche (**E**) ;
- documentée mais absente (**DA**) ;
- absente (**A**) ;
- à étendre (**X**) ;
- à refactoriser (**R**).

| Fonctionnalité | Statut | Fichiers | Tests | Problèmes | Action recommandée |
|---|---|---|---|---|---|
| Harnais (hooks, phases TDD, subagents, commandes) | IT | `.claude/` (protégé), `internal/archtest` | 108 fonctions de test archtest | Propositions 0011 à 0014 (CI, garde IaC, isolation) en attente de l'humain | Appliquer 0011, 0012 et 0014 (H-CI-*), puis 0013 |
| CLI `rempart` (`intent`, `design`, `check`) | IT | `cmd/rempart` (664 lignes) | 8 fonctions, unitaires et intégration | `check --module` jamais complet (étage `test` absent, voir `docs/plans/M3-T04-modules-network.md`) | Étendre en M3P (`verify`, `proof`, `authorization`), puis en M3-T04 |
| Worker Temporal, chiffrement des payloads (ADR 0001, 0009) | IT | `cmd/rempart-worker`, `internal/loops/codec` | 28 et 7 fonctions | Exige la pile de dev | Conserver |
| L1 Intention (ADR 0006) | IT | `internal/intent`, `internal/loops/l1` | 22, 5 et 14 fonctions ; evals `intent` (31 cas) | | Conserver |
| L2 Conception (ADR 0010 à 0012), STRIDE | IT | `internal/design/*`, `internal/threat`, `internal/loops/l2` | Evals `design` (19 cas) | Baseline d'evals à refaire (H3-design bis) | Humain : refaire la baseline |
| Graphe et schéma versionné (`content_sha256`) | IT | `internal/graph`, `schemas/graph` | | Schéma de **conception**, pas d'état observé | Étendre (provenance, statut à cinq valeurs) en M3P et M5 |
| Atteignabilité `reach` (ADR 0010) | IT | `internal/graph/reach` (746 lignes) | 6 fonctions, dont un oracle | Ne modélise ni routes ni passerelle Internet ; consomme `FactsGraph`, pas un plan | Base de la concordance SMT (`TestSMTAgreesWithReach`) : adaptateur plan vers `reach.Model` |
| Moteur OPA embarqué, packs `design` et `iac` (ADR 0011, 0014 D9) | IT | `internal/policy/adapters/opa`, `policies/` | 222 tests Rego, rejeu et recalcul des cas | Le fait `internet` d'`IaCInput` est une heuristique (seuil d'adresses par groupe), seconde définition de l'exposition à côté de `reach` | Garder comme contrôle de motif ; l'exposition SMT concorde avec `reach` |
| Décodeur de plan (`internal/plan`) | IT | `decode.go`, `references.go` | 3 fonctions (dont un plan réel `aws-probe.json`) | Pas de transition avant et après explicite ; `prior_state` non lu | Étendre (transition, état antérieur) en P2 |
| `IaCInput` (faits typés sans texte libre) | IT | `internal/policy/iac.go`, `internet.go` | 12 fonctions | Faits réduits (IAM en deux booléens) ; pas d'extracteur `aws_db_instance` ; constat **haut ouvert** sur l'héritage du chiffrement des groupes de nœuds (`docs/plans/wip/`) | Couche d'extraction partagée plus riche pour `internal/verify` (ADR 0017) ; solder le constat avant M3-T05 |
| Toolchain IaC verrouillée, exécution confinée (ADR 0014, 0015, 0016) | IT | `internal/validate/toolexec`, `toolchain.go`, `scripts/iac-tools.*` | 29 fonctions (`toolexec`) et intégration | Ensemble d'outils fermé (pas de solveur) | Étendre avec Z3 (P1) |
| Chaîne `validate` (garde statique, scanners, plan hors ligne, pack `iac`) | IT | `internal/validate` (3 406 lignes) | 37 fonctions | **D16 (exceptions centrales) non appliquée**, pourtant due en M3-T03 ; étage `test` du mode module absent | Solder avant la reprise de M3-T04 |
| Modules OpenTofu internes | A | `modules/` vide | | M3-T04 et M3-T05 suspendus | Reprise après M3P |
| `iacgen`, équivalence graphe/plan, L3 | A | `internal/iacgen` (doc seul) | | M3-T06 à T09 | Reprise après M3P ; T07 réutilise `internal/verify` |
| Secrets, OpenBao Transit en enveloppe | IT | `internal/secrets/*` | 13 et 14 fonctions ; adaptateur OpenBao (intégration) | Pas de signature (Transit `sign` non utilisé) | Étendre pour la signature RPA (ADR 0017) |
| Tenancy | P | `internal/tenancy` (159 lignes) | 14 fonctions | Contexte tenant seulement : ni principal, ni rôle, ni RBAC | Étendre au minimum en P4 (principal, rôle, refus agent) |
| Persistance PostgreSQL sous RLS (ADR 0003) | DA | `docker-compose.yml` seulement | | Aucun code Go d'accès aux données | Premier adaptateur : autorisations (P4 ou M4, question de l'ADR 0017) |
| LLM (fournisseurs, rédaction, schémas, quarantaine) | IT | `internal/llm/*` | Plus de 150 fonctions | | Conserver ; aucun usage par le Trust Core |
| Evals (exécuteur, baselines, suites `demo`, `intent`, `design`) | IT | `cmd/rempart-evals`, `internal/evals`, `evals/` | 29 et 23 fonctions | Baseline `design` périmée | Ajouter `evals/verify/` en M3P |
| Dossiers de preuves, journal chaîné | DA | `internal/evidence` (doc seul) ; schéma de référence dans le skill `compliance-evidence` | | | RPA minimal en P3, puis M4 |
| Autorisation, application, retour arrière | DA | `internal/apply` (doc seul) | | | Minimal en P4, complet en M4 |
| Runner (exécuteur de confiance) | E | `cmd/rempart-runner` (ébauche, code 2), `internal/runner` (doc seul) | | | P5 (exécuteur factice), M4 (sandbox) |
| Serveur MCP | E | `cmd/rempart-mcp` (ébauche, code 2) | | | P7 (minimal) |
| API `rempartd` | E | `cmd/rempartd` (ébauche, code 2) | | | M4 (interne), M8 |
| Inventaire, chemins d'attaque, dérive, remédiation, FinOps, conformité | DA | Paquets vides (`doc.go`) | | | M5 à M7 |
| Interface web | A | `web/` vide | | | M8 |
| Vérification formelle (SMT, invariants, attestation) | A | | | | M3P |
| CI | P | `.github/workflows/verify.yml` | `TestCI*` (archtest) | Ni outils IaC ni isolation en CI (propositions 0012 et 0014 non appliquées) : les tests d'intégration IaC y échouent fermé | Humain : H-CI-2, H-CI-3 |

## 3. Constats transverses

1. **Deux définitions de l'exposition réseau** (`reach` sur le graphe ; fait `internet` d'`IaCInput` sur le plan). Le prompt v3 exige une seule définition par propriété. L'ADR 0017 doit trancher la concordance et le statut de l'heuristique.
2. **Dettes de M3-T03 hors fiche** : D16 non appliquée, étage `test` du mode module absent. Elles ne bloquent pas M3P (qui ne touche pas aux modules), mais bloquent M3-T04.
3. **Un constat haut de revue est ouvert** (héritage de chiffrement des groupes de nœuds). Il n'affecte aucun module livré (aucun module n'existe). À solder avant M3-T05.
4. **Pas de persistance réelle.** Toute exigence « atomique sous RLS » de M3P sera le premier adaptateur PostgreSQL du dépôt. Docker est indisponible dans la session cloud actuelle, donc pas de pile de dev.
5. **`cgo` interdit, `os/exec` confiné à `toolexec`** : Z3 ne peut entrer que par le verrou d'outils et `toolexec`, ce qui est cohérent avec le prompt v3.
6. **Nommage** : `internal/design/verify` (vérificateur de L2) existe. `internal/verify` serait un autre paquet, question tranchée par l'ADR 0017.
7. **Tags humains** : `m2-done` et `m3-start` ne sont pas posés (STATUS les demande).
