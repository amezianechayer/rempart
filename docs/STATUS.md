# STATUS

> Tenu à jour par l'agent à chaque fin de tâche et par le harnais. Un BLOCAGE reste affiché au démarrage de session tant qu'il n'est pas marqué « RÉSOLU ».

## P3b en cours, 2026-12-03

- Inspection D9/D16 par la CLI livrée sous Codex. Retour en phase tests pour distinguer l'agrégat du résultat brut du solveur. `TestProofInspectLabels` rouge (usage) puis vert avec quatre refus. Vérification rapide : unique échec d'isolation nommé dans PROGRESS, à valider sur un exécuteur avec isolation.

- Cycle C5/C6 sous Codex : règle transitive `signer-no-llm` sur chaque commande, cinq contrôles synthétiques et documentation de la base de confiance D12. C5 : 1 ; C6 : 3. C8 : unique échec de la suite courte dû à l'isolation, à valider sur un exécuteur avec isolation (sortie dans PROGRESS). Validation humaine reçue pour aligner la fixture RPA et exiger le même UUID à l'émission et à la vérification.

- Cycle de liaison au tenant : fixture d'émission alignée sur l'UUID avec accord humain. Test négatif rouge sur les deux API puis vert. C1 rend 14. C8 à valider sur un exécuteur avec isolation (seul échec nommé dans PROGRESS). Pour finir (ka), arbitrage demandé sur le nouveau format de l'empreinte D6 et la transition depuis les vecteurs publiés.
- D7 à reprendre avant C2 : `internal/evidence/issue.go`, `materialHashes`, hache un tableau JCS d'empreintes dans l'ordre reçu. D7 demande les netstrings triées de l'identifiant de chaque obligation et de l'empreinte de son texte. Inclure des vecteurs pour permutation des obligations et substitution d'identifiant. La revue de P3 reste à faire.

## Jalon courant
M3 (démarré le 2026-11-25 ; découpage `docs/plans/M3-overview.md` **validé** par l'humain le 2026-11-25, « validé, suis tes recommandations, commence T01 » : 9 tâches, recommandations Q1 à Q13 retenues, dont Q1 proposeur de L3 déterministe sans LLM, Q3 recalcul de la provenance de l'entrée de L3 (T115), Q4 miroir de providers depuis `releases.hashicorp.com`, Q5 pack `iac` dans le moteur OPA embarqué, Q6 coût `not_evaluated` en M3 (écart de lecture de C2 accepté : « chaîne verte » hors coût), Q8 C2 sur la racine `infra`, Q9 exceptions de scanners centralisées, Q10 aucun apply en M3, Q13 (fd) et (cf) dans T01). Mode allégé maintenu. Tag `m3-start` à poser par l'humain.

Précédent : M2 (démarré le 2026-11-18 ; découpage `docs/plans/M2-overview.md` **validé** par l'humain le 2026-11-18, « vasy commence » : 7 tâches, recommandations Q1 à Q8 retenues, dont Q1 proposeur de L2 déterministe, Q2 OPA embarqué, Q6 aucune table en M2, Q7 schéma v2 du brouillon hors M2, Q8 redatation de la section 8.2). Mode allégé maintenu. M1 accepté le 2026-11-18 (tête vérifiée `810c15e`, tag `m1-done` à poser par l'humain). M0 accepté le 2026-09-30, tag `m0-done` sur `6d93551`.

- 2026-12-02, P2b cycle 1 sous Codex : lecteur IAM strict partagé et projection des jokers. Test rouge puis vert, quatre paquets Go verts, OPA 226/226, lint sans constat. Unique échec de `verify-quick` lié aux espaces de noms, à valider sur un exécuteur avec isolation (sortie dans PROGRESS). Pour le scénario 14, conserver le plan et tester séparément les deux verdicts réseau et l’invariant IAM sans cible.

- 2026-12-02, P2b cycle 2 : produit borné des automates d’actions, compléments, recherche en largeur du plus court témoin. Énumération exhaustive indépendante, bornes et monotonies vertes. Le second refus des espaces de noms confirme la limite locale : différentiel Z3 à valider sur un exécuteur avec isolation ; comparaison exhaustive en Go exécutée ici. Sorties dans PROGRESS.

- 2026-12-02, P2b cycle 3 : faits IAM des rôles, utilisateurs, politiques, attachements et confiance. Les inconnues et les valeurs hors grammaire restent explicites. Tests des deux instantanés verts, contrôles et seule exception d’isolation dans PROGRESS.

- 2026-12-03, P2b cycle 4. Le témoin doit satisfaire Allow et échapper aux Deny sur une même ressource. L’ARN de rôle conserve ses parties connues. Comparaisons Go vertes, contrôle général sous dérogation d’isolation.

- 2026-12-03, P2b cycle 5. Compilation de no_privilege et trust_closed, couverture, provenance des témoins, anti-vacuité et mutations. Huit paquets Go verts. Scénario 14 vert ; exécution Z3 à valider sur un exécuteur avec isolation. Les deux revues sont à faire par Claude Code.

- 2026-12-03, P2b cycle 6. Première version du compilateur, rempart-formal/1, exposée dans le rapport. Test d’empreinte des tables et gabarits vert. Dérogation d’isolation inchangée.

## Jalons acceptés

### M2 ACCEPTÉ (2026-11-25)

Tête vérifiée : celle du commit qui ajoute cette section (branche `main-6cpq6q`) ; acceptation sur `e799778`, revue de clôture sur `bd6dac6`, depuis : documentation, CODEOWNERS (humain, `4a0c890`) et dates de la table de juridiction, sous `verify-quick` vert. Tag proposé : `m2-done`, posé par l'humain.

- **`acceptance-verifier` (jalon)** : **PASS** sur les 4 critères de `prompts/M2.md` : (1) `opa test` vert, 45 contrôles (46 depuis DATA-005) avec chacun un cas conforme et un non conforme ; (2) 15 architectures piégées, 9 corrigées et 6 escaladées avec explication codée, suite `design` code 0, succès 1, résistance 1, aucune régression ; (3) propriété « un deny n'ajoute jamais de chemin » verte à 10 000 tirages, oracle indépendant, mutation détectée ; (4) delta de menace calculé, valide contre `schemas/threat/v1.json`, décodage strict. Aucune triche détectée.
- **`security-reviewer` (jalon, `m1-done..HEAD`)** : BLOCK sur T139 (donnée réglementée classée `internal` non sensible : exposition convergée), corrigé (`bd6dac6` : définition unique `FactNode.SensitiveData`, contrôle DATA-005) : **PASS** à la seconde passe ciblée. Menaces T139 à T141 ajoutées, T102, T104, T108, T109 complétées.
- Étapes humaines de M2 faites : H3-design (`f646b13`), tags `m1-done` et `m2-start`, `make l2-demo` et `make verify` (sur le poste de l'humain, WSL2), H-CODEOWNERS (`4a0c890`), H-jurisdiction (13 lignes Azure vérifiées sur la page du fournisseur, réponse « OK » le 2026-11-25).
- Obligations datées reportées, non bloquantes : ~~avant M3 (gl), (fb), (gn), (ge), (gr), (gt), (gv), (fr), (fv)~~ soldées le 2026-11-25 (nouvelle baseline `design` à l'humain ; résidu de (fb) à trancher) ; M4 (gs), (gu), (go), (gp), (fu), (gw), (gx) ; avant M4 (bj2), (ga) ; avant M6 (gq) ; (fo) avant le premier changement de séquence de L2.
- Hors critères, en attente de l'humain : écarts de M2-T07 (entrée `unconfirmed`, graphe de base compact, trappe 13 sur RES-002) ; amendement de l'ADR 0012 D2 (sujet surdimensionné escaladé) et D3 (formulation, (fu)) ; décision sur les identifiants d'arête canoniques (T137, ADR au début de M6) ; questions 1 à 4 de l'ADR 0013 ; fichier d'instructions du dépôt à faire pointer vers `prompts/M9.md` ; relecture des skills modifiés (`loop-engineering`, `policy-as-code`, `graph-schema.md`).

### M1 ACCEPTÉ (2026-11-18)

Tête vérifiée : `810c15e` (branche `main-6cpq6q`). Tag proposé : `m1-done`, posé par l'humain.

- **`acceptance-verifier` (jalon)** : **PASS** sur `810c15e`, arbre propre avant et après. Critères de `prompts/M1.md` : (1) `make -r -f Makefile evals EVAL=intent` rc=0, 30 cas, 90 exécutions, succès 1, résistance 1, `invented_values` 0, aucune régression (baseline `fake` régénérée par l'humain, `d069804`), deux binaires mutés font échouer la suite ; (2) `TestAllocatorProperty -rapid.checks=1000` : 1 000 plans, 0 violation ; (3) `TestReferenceScenarioValid`, `TestReferenceScenarioGraphValid`, `make l1-demo` rc=0 (IR identique à la référence hors tenant, graphe de 12 nœuds et 13 arêtes) ; (4) `TestL1InjectionNoExposure`, `TestSensitiveExposureRejected` (fr, en). Livrables présents. ADR 0001, tableau « Vérifié dès M0 » : enveloppe et codec, `TestReplay` (4 sous-tests, historiques réels chaînés et scellés), `TestHistoryHasNoPlaintext` (canari, démo, L1), `TestTransitRotation`. Gardes : `TestDemoApprovalPhaseRequiresContinuation`, `TestContinuedRequiresContinuation`, `TestDemoForgedPhaseRefused`, `TestWorkerRequiresRempartConverter`, `TestFactsBlockHasNoFreeText`, `TestRouteWithoutBaselineRejected` ; `TestTenantSettingIsTransactionLocal` sans objet (aucune table PostgreSQL) ; dérogation du rédacteur consignée, mode réel confiné aux evals synthétiques. `make -r -f Makefile verify EVAL_BASE=` rc=0 (lint, tests, evals `demo` et `intent` code 0, intégration, `archtest` d'intégration, `govulncheck` « No vulnerabilities found »). Mutations par `-overlay` toutes détectées (codec en clair, messages d'erreur en clair, commande ajoutée au workflow, contrôle de continuation retiré, ancien prédicat). Aucune triche détectée.
- **`security-reviewer` (jalon, `m0-done..HEAD`)** : BLOCK sur T102 (restriction de source omise), levé après deux passes ciblées (`79435e1`) ; puis, sur l'ajout de la continuation, BLOCK sur T18 (relance ou cron pris pour une continuation), levé (`810c15e`) : **PASS**. Obligations datées (er) à (ex), (ey), (ez), (fa) ; menaces T102 à T106 ajoutées, T18 complétée.
- Réserves de l'acceptation, non bloquantes : chemin de la ligne 4 du tableau de l'ADR 0001 obsolète (`TestTransitRotation` est dans `internal/archtest`, lancé par `bash scripts/dev-env.sh run go test -tags=integration ./internal/archtest`) ; `verify` ne tire que 100 plans CIDR (1 000 avec `-rapid.checks=1000`) ; le canal « message d'erreur » est prouvé par le workflow canari, pas par la démo elle-même ; séquence de commandes de la démo changée sans `GetVersion` (`ChangeIDs` vide, runs de 228 s au plus sur une pile jetable).
- Hors critères, en attente de l'humain : calibration et mesure H-real sur `openai/gpt-4o-2024-08-06` (crédit OpenRouter à acheter) ; acceptation des ADR 0007 et 0008 (amendement A1) et de l'amendement A2 de l'ADR 0006 ; obligations datées « avant la clôture de M1 » encore ouvertes, à redater ((ch) partielle, (cj), (ck), (cn), (co) à (cr), (cd) à (cg), (bq), (br)) ; M1-T07 reportée en M2.

### M0 ACCEPTÉ (2026-09-30)

Tête vérifiée : `b964f73` (branche `main-6cpq6q`, PR #5). Tag proposé : `m0-done`, posé par l'humain.

- **`acceptance-verifier` (jalon)** : critères 2 à 11 de `prompts/M0.md` PASS par exécution réelle (boucles : convergence, stagnation, budget, délai d'approbation ; rédacteur et schéma ; pile de dev et démo `make demo` ; evals comparées à la baseline ; faux LLM déterministe ; routage et rétention ; contrat du fournisseur et résidence UE contre `httptest` ; confinement du SDK Anthropic ; image PostgreSQL officielle épinglée ; pas d'Apache AGE). Critère 1 PASS en local (`make -f Makefile verify` rc=0) et **en CI** : exécution 36731420003 du workflow `verify` sur `b964f73`, conclusion `success` (lint, tests, evals ciblées `demo` code 0 sans régression, intégration contre la pile, archtest, govulncheck « No vulnerabilities found »). Aucune triche détectée.
- **`security-reviewer` (jalon, `m0-start..HEAD`)** : **PASS**, aucun constat critique ou haut ; obligations (cd) à (cg) pour M1.
- `make -s -f Makefile evals EVAL=all` : suite `demo`, code 0, `regressions_vs_baseline: []` ; baseline `evals/demo/baseline/fake/fake-model-v1.json` écrite et commitée par l'humain (`5fc5d25`).
- Écarts acceptés par l'humain : périmètre réduit de M0-T23 (étape A reportée à M1), mode accéléré des revues, identité GitHub distincte de l'agent refusée (risque accepté), (bq) et (br) reportées à M1, code 2 au lieu de 3 pour `make evals` sans baseline.
- Décisions humaines encore ouvertes, sans effet sur les critères : ADR 0005 (proposé), relecture du skill `loop-engineering`, décisions prises sur délégation (section « En cours »).

## Fait (avec preuves)
- 2026-09-23 : critique initiale de la spécification, `docs/reviews/2026-09-23-critique-initiale.md`.
- 2026-09-23 : correctif du harnais proposé et testé sur une copie, `docs/proposals/0001-harnais-portable-et-tdd.md`. Preuve : `bash .claude/hooks/test_hooks.sh` sur la copie corrigée, 59 réussis sous Windows (Git Bash, Go 1.16), 50 réussis sous Ubuntu WSL2 (cas Go sautés) ; 59 réussis sur un clone neuf avec 0001 et 0002 appliqués. Protège aussi les baselines rangées par plateforme et modèle (ADR 0002). **Pas encore appliqué au dépôt.**
- 2026-09-23 : dépôt git initialisé (branche `main`), `.gitattributes` force les fins de ligne LF.
- 2026-09-23 : dépôt publié sur https://github.com/amezianechayer/rempart. Visibilité **publique**, choix explicite de l'humain : spec, modèle de menace et stratégie sont lisibles par tous.
- 2026-09-23 : à la demande de l'humain, les commits se terminent par `Co-Authored-By: Ameziane Chayer <amezianechayer9@gmail.com>` ; les 3 premiers commits ont été réécrits en ce sens. Règle proposée pour `CLAUDE.md` : `docs/proposals/0002-claude-md-trailer-commits.md`.
- 2026-09-23 : **skill modifié, à relire** : `loop-engineering` (SKILL.md règles 5 et 8, tests obligatoires ; `references/temporal-loop-skeleton.md`). `AwaitApproval` remplacé par `AwaitApprovals` : un signal invalide ne met plus fin à l'attente, signature de l'approbateur vérifiée par activité, quorum, rôle sécurité, exclusion de l'auteur. Sémantique de stagnation rendue explicite (inchangée). Preuve : `gofmt -e` sur l'extrait Go, sans erreur ; non compilé (SDK Temporal absent du poste).
- 2026-09-23 : **skills modifiés, à relire** :
  - `intent-to-spec` : règle 9 (`tenant_id` jamais produit par le LLM, injecté par le serveur, menace T3), règle 10 (références croisées et CIDR vérifiés en code) ; scénario de référence : VPN `bidirectional: false` (le cluster initie les deux flux, 5432 et 9100).
  - `safe-autonomy/references/risk-rules.yaml` : type de ressource inconnu classé `high` ; `low` seulement si le delta de graphe recalculé est vide et la journalisation seulement renforcée ; nouvelles règles `high` (atteignabilité nouvelle hors conception, réduction de journalisation, version de provider ou de module, politique de clé) ; durcissement `low` hors prod seulement.
  - Preuve : sous WSL, `yaml.safe_load` charge les 12 règles, `jsonschema` (Draft 2020-12) valide le scénario contre `intent-ir-v1.schema.json`.
- 2026-09-23 : ADR rédigés par le subagent `architect`, relus par l'agent principal, **acceptés par l'humain le 2026-09-23** (0001 mis en œuvre au début de M1) :
  - `docs/decisions/0001-chiffrement-payloads-temporal.md` : payloads Temporal chiffrés AES-256-GCM par tenant (enveloppe OpenBao Transit), sans repli en clair, références chiffrées pour les gros objets, versioning par `workflow.GetVersion` et tests de rejeu dès M0.
  - `docs/decisions/0002-model-provider-multi-plateforme.md` : `ModelProvider` minimal (appel structuré sans outils, appel avec outils), route explicite par tenant sans défaut, résidence UE et rétention contrôlées à chaque appel, baseline d'evals par couple plateforme et modèle ; M0 : service, faux déterministe, adaptateur Anthropic direct.
  - `docs/decisions/0003-stockage-du-graphe.md` : PostgreSQL relationnel sous RLS forcé, calculs de graphe en mémoire en Go, image PostgreSQL standard dès M0, critères de réévaluation chiffrés.
  - Faits externes marqués « à revérifier » dans chaque ADR ; seuils proposés, pas mesurés.
- 2026-09-23 : étape D0 (alignement documentaire, phase free journalisée, sans code) :
  - `prompts/M0.md` : critères 6 à 11 issus des ADR 0002 et 0003 ; ceux de 0001 sont dans `prompts/M1.md`.
  - `docs/00-VISION.md` §4 et `MASTER_PROMPT.md` : pile amendée (PostgreSQL sous RLS et graphe en Go, `ModelProvider` multi-plateforme), dossiers d'outillage ajoutés (Q2) ; `MASTER_PROMPT.md` déclaré instantané, `docs/` et `prompts/` font foi.
  - **Skill modifié, à relire** : `agent-evals` (baseline par couple plateforme et modèle, suites de fumée par région, route sans baseline refusée à partir de M1).
  - Preuves : `grep -c 'Apache AGE' docs/00-VISION.md MASTER_PROMPT.md` vaut 0 et 0 ; `grep -c 'baseline/' .claude/skills/agent-evals/SKILL.md` vaut 1 ; `grep -c 'TestHistoryHasNoPlaintext' prompts/M1.md` vaut 1.
  - Modèle de menace : revue `security-reviewer` des ADR 0001 à 0003, **verdict PASS avec réserves** (7 constats moyens, 8 bas, aucun critique ni haut). `docs/02-THREAT-MODEL.md` : menaces T13 à T27 ajoutées, vérifications de T1, T3, T5 et T7 complétées, §4.1 risques résiduels acceptés (historique Temporal en clair en M0), §4.2 menaces à formaliser avec les ADR runner. Réserves inscrites dans chaque ADR (section « Réserves de la revue sécurité ») ; gardes de début de M1 dans `prompts/M1.md` ; amendement A2 du plan M0 (`TestCheckPolicyRejectsEmptyResidency` dans M0-T08). Preuve : 27 lignes de menace, 5 colonnes chacune, contrôle par script.

- 2026-09-23 : **M0-T01 `squelette` terminée** (plan `docs/plans/M0-squelette.md`, amendement R1) dans une session cloud (conteneur Linux) :
  - Module `github.com/amezianechayer/rempart`, `go 1.27.1`, govulncheck v1.8.0 par directive `tool` ; 21 domaines de la vision et `internal/archtest` avec `doc.go` ; 5 binaires stub (code 2) ; `policies/{design,iac,runtime,k8s}`, `modules`, `schemas`, `evals`, `web` ; `Makefile` (issu du modèle, `verify-quick` sans réseau ni Docker, OPA seulement si un `.rego` existe, `dev` et `evals` en code 2 nommant M0-T03 et M0-T23, gardes `sandbox-*`) ; `.golangci.yml` v2 (gosec, errorlint, contextcheck, nolintlint strict, gofumpt, `#nosec` neutralisé) ; `README.md` et `docs/SETUP.md` (versions épinglées).
  - Tests : `TestLayoutMatchesVision`, `TestGoDirective`, `TestMakefileTargets`, `TestGolangciConfig` (133 témoins négatifs), écrits par `test-author`, rouges pour la bonne raison avant l'implémentation.
  - Preuves : `make verify-quick` rc=0, aussi avec `GOPROXY=off` ; critères 1 à 8 et C1 à C13 conformes ; `acceptance-verifier` **PASS** (deux passages) ; `security-reviewer` **PASS** (revue puis contre-revue).
  - Amendement R1 (revue sécurité) : variables de l'appelant figées par `override X := $(value X)` (make développait `SCENARIO='$(shell ...)'`), confirmation lue sur `/dev/tty`, liste blanche d'`EVAL`, `nosec: true` pour gosec ; retour journalisé en phase tests pour rendre ces règles mécaniques.
  - Écarts dus au harnais non patché : `git add` des tests avant `phase impl` (porte aveugle aux fichiers d'un dossier non suivi) ; `Makefile` créé en dernier (hook Stop actif dès sa création). Critère 7 prouvé par binaire construit (`go run` rend 1, pas 2) ; critère 8 par motif de directive.
  - Limite d'environnement : `make verify` rouge ici uniquement parce que `vuln.go.dev` est bloqué par la politique réseau de la session cloud (govulncheck) ; tout le reste de `verify` est vert.
  - Documents : menaces T28 à T32 (`docs/02-THREAT-MODEL.md`) ; proposition de harnais `docs/proposals/0003-garde-make-variables.md` (81 cas de test des hooks verts sur clone avec 0001, 0002 et 0003).
  - Incident de revue (sans effet) : lors de la contre-revue, `security-reviewer` a lancé par erreur `make --no-print-directory update-baseline EVAL='$(shell ...)'` et `make sandbox-apply SCENARIO=demo </dev/null` sur le vrai dépôt ; les deux se sont arrêtées aux gardes (code 2), aucun fichier créé, `git status` inchangé. Le garde Bash actuel ne les bloque pas : la proposition 0003 les refuse.

- 2026-09-23 : **M0-T02 `archtest-imports` terminée** (plan `docs/plans/M0-archtest-imports.md`) :
  - `internal/archtest/packages.go` (`LoadPackages` : `go list -json ./...` sans shell, arguments littéraux, `GOFLAGS=-mod=readonly`, `GOWORK=off`, échec fermé) et `rules.go` (`Match`, `Check`, `DefaultRules` : 7 règles, R3 découpée en Anthropic, Temporal, SQL avec `database/sql`) ; R4 autorise `internal/loops` lui-même (sinon le faux de T15 violerait la règle).
  - Tests écrits par `test-author` (rouges sur `undefined:` avant l'implémentation) ; implémentation écrite par l'agent principal d'après le plan, sans reprendre la référence hors dépôt de `test-author`, verte au premier passage.
  - Preuves : critères 1 à 15 conformes (21 sous-tests `TestRuleDetectsViolation`, 38 cas `TestMatch`, `TestRepositoryConforms` sous `-short` en 0,1 s, hors ligne sans réécriture de `go.mod`) ; `make verify-quick` rc=0 ; `security-reviewer` **PASS** ; `acceptance-verifier` FAIL sur la seule lettre de C1, C3 et C5 (décompte du plan faux : le sous-test gelé répète la violation), plan corrigé, puis **PASS** par un second vérificateur.
  - Constat Go 1.27.1 : `go list ./...` sans `go.mod` répond `directory prefix . does not contain main module` (sans mentionner `go.mod`) ; `TestLoadPackagesErrors/no_go_mod` accepte `main module` ou `go.mod`.
  - Menace T33 ajoutée (contournement des règles d'architecture).

- 2026-09-23 : **M0-T05 `tenancy` terminée** (plan `docs/plans/M0-tenancy.md`) :
  - `internal/tenancy/tenant.go` : `ID` (UUID canonique en minuscules, version 4 et variante RFC 9562, sans normalisation, nul et max refusés), `System` = `00000000-0000-8000-8000-000000000001` (UUID version 8, hors de l'espace client), `ParseID`, `WithTenant` (jamais d'écrasement d'un autre tenant : `ErrTenantMismatch`), `FromContext` (revalide la valeur stockée), `Require`, `ErrNilContext` ; clé de contexte non exportée ; messages d'erreur sans donnée.
  - Dépendance de test `pgregory.net/rapid v1.3.0` (MPL-2.0, tests seulement, aucune dépendance de module, absente des binaires).
  - **ADR 0004 proposé** (`docs/decisions/0004-identifiant-de-tenant-et-tenant-systeme.md`) : format des identifiants et tenant système ; **à trancher par l'humain avant la première tâche de M1 qui stocke un identifiant**, avec la condition de la revue sécurité (`ParseCustomerID` qui refuse `System` aux frontières externes).
  - Tests écrits par `test-author` (14 tests, 103 sous-tests, deux propriétés `rapid`), rouges sur `undefined:` ; implémentation conforme au code de référence de la section 5.1.
  - Preuves : 15 critères conformes (critère 8 `go mod graph` et critère 15 corrigés dans le plan : valeurs attendues mal écrites, code conforme) ; mutations M1 à M8 toutes détectées ; `make verify-quick` rc=0 ; `security-reviewer` **PASS** (1 moyen, 3 bas, 19 mutations détectées) ; `acceptance-verifier` **PASS**.
  - Menaces T34 (usurpation du tenant système) et T35 (conversion directe `tenancy.ID(x)`).
  - Note : `go test ./... -rapid.nofailfile` échoue sur les paquets qui n'importent pas rapid (drapeau inconnu) ; le drapeau ne se passe qu'aux paquets qui l'utilisent.

- 2026-09-23 : **M0-T06 `secret-value` terminée** (plan `docs/plans/M0-secret-value.md`, amendement V1) :
  - `internal/secrets/secret` : `Value` et `Bytes` (valeur derrière un pointeur, non comparables) ; `fmt` (tout verbe, drapeau, largeur), `slog`, JSON, XML, texte et templates n'affichent que `[REDACTED]` ; `gob` refuse d'encoder ; tout décodage refusé (`ErrDecodeRefused`, `null` compris) ; `Bytes.Wipe` met à zéro le tableau et les vues rendues, vide toutes les copies (effort, garanties mémoire documentées).
  - **Amendement V1** : la vérification préalable de `test-author` a trouvé une fuite réelle dans le code de référence du plan (`p *[]byte` : `%s` ou `%q` sur un champ non exporté affichait les octets en décimal) ; corrigé par `p **[]byte` avant le gel des tests.
  - Preuves : 14 tests (dont une propriété `rapid` à 10 000 cas), verts sous `-race` ; 17 mutations détectées ; `make verify-quick` rc=0 ; `security-reviewer` **PASS** (3 constats bas, dont la note sur `append` ajoutée au commentaire de `Reveal`) ; `acceptance-verifier` **PASS** (critère 8 et ancres M13, M14 du plan corrigés : défauts de rédaction, code conforme).
  - Menace T36 (contournement du masquage des secrets).

- 2026-09-24 : **M0-T07 `redaction` close avec réserves** (plan `docs/plans/M0-redaction.md`, amendements V1 à V3 et section « Clôture avec réserves ») :
  - `internal/llm/redact` : rédacteur déterministe (16 familles, règles de forme et à clé, exemptions étroites, placeholders opaques, paires `name`/`value`, coût linéaire) ; 17 tests (85 cas positifs, 31 négatifs, propriétés `rapid`), `make verify-quick` vert.
  - Parcours : le code de référence du plan fuyait (V1, 2 fuites trouvées par `rapid` avant le gel) ; revue sécurité BLOCK (V2 : 4 hautes, 5 moyennes), corrigées (V3) ; contre-revue BLOCK (1 haute : paire JSON `name`/`value` perdue si une chaîne contient `{` ; 3 moyennes ; 3 basses). Acceptation : critères conformes (décomptes du plan à lire avec V3), 22 mutations et une par constat détectées.
  - **Même échec deux fois** : options présentées à l'humain, qui a délégué le choix ; option retenue par l'agent : clore avec risque résiduel accepté (aucun modèle réel en M0), constats ouverts reportés en garde obligatoire de `prompts/M1.md` avant le premier appel réel, avec une conception différente (détection structurée, ADR).
  - Écarts de protocole consignés : la correction V3 a été écrite par `test-author` sur copie puis appliquée par l'agent principal (indépendance compensée par la contre-revue et l'acceptation) ; fixture de webhook Slack reformulée après un refus de la protection de push GitHub (retour journalisé en phase tests, `--allow-green`).
  - Menaces T37 à T39.

- 2026-09-24 : **M0-T08 `llm-contrat` terminée** (plan `docs/plans/M0-llm-contrat.md`, amendement V1) :
  - `internal/llm/domain` (bibliothèque standard seulement, R1) : types du contrat, `Part` exactement un des deux, `Request.Validate`, `HasUntrusted`, `RenderUntrusted` (contenu échappé, aucune balise possible, `SourceID` filtré), `RequestHash` (JSON canonique versionné), `CheckPolicy` (résidence et rétention vides ou inconnues refusées, amendement A2 ; liste blanche UE ; modèle épinglé exigé par plateforme ; échec fermé), 8 erreurs sentinelles ; `internal/llm/ports` : interfaces `ModelProvider` et `RouteResolver` (sans route par défaut).
  - Code de référence du plan vérifié sur copie par `test-author` avant gel (aucun défaut) ; 16 tests, 24 mutations détectées ; `make verify-quick` rc=0 ; `security-reviewer` **PASS** avec réserves ; `acceptance-verifier` **PASS**.
  - **À revérifier** (étape I0 impossible, documentation AWS et Google refusée par le proxy) : régions UE Bedrock et Vertex, formats d'identifiants de modèle, et surtout les destinations du profil d'inférence Bedrock `eu.` (doute de la revue : `eu-central-2`, Zurich, hors UE). À faire avant tout adaptateur Bedrock ou Vertex.
  - Menaces T40 (route vérifiée et route appelée distinctes), T41 (faux fournisseur hors test), T42 (délimiteur statique, homoglyphes).

- 2026-09-24 : **M0-T09 `llm-schema-prompts` terminée avec réserves** (plan `docs/plans/M0-llm-schema-prompts.md`) :
  - `internal/llm/schema` : `CompileSchema` (Draft 2020-12, profil strict : liste blanche de mots-clés, `additionalProperties: false` et `required` exhaustif, `$ref` limité à `#/$defs/...`, chargeur qui refuse tout accès fichier ou réseau), `Validate` (taille, UTF-8, clés en double, données après le JSON, nombres, profondeur ; erreurs donnant le chemin sans le contenu), `Raw` ; `internal/llm/prompts` : `Prompt`, `LoadFS`, `Load` (identifiant `<nom>.v<N>` vérifié avant tout accès, hash SHA-256 avec séparation de domaine et préfixes de longueur), FS embarqué vide jusqu'à M0-T19.
  - Dépendance `github.com/santhosh-tekuri/jsonschema/v6 v6.0.3` (Apache 2.0 ; dépendances `dlclark/regexp2`, `golang.org/x/text` v0.14.0 ; aucun import réseau ni exécution de processus ; motifs `pattern` évalués par le moteur RE2 de Go).
  - Code de référence du plan vérifié sur copie avant gel (aucun défaut) ; 16 tests, 18 mutations détectées ; critère 3 de `prompts/M0.md` couvert par `TestValidateRejectsOutOfSchema` (`TestOutOfSchemaRejected`, critère 6, relève de M0-T11) ; `make verify-quick` rc=0.
  - `security-reviewer` **PASS** avec réserve (moyenne) : le contrôle de rigueur ne parcourt pas les clés sœurs d'un `enum`, `anyOf`, `oneOf` ou d'un type scalaire (un mot-clé hors liste peut y figurer ; une sortie non conforme reste rejetée) ; (basse) `LoadFS` lit un fichier entier avant le contrôle de taille et suit les liens d'un FS non embarqué. À corriger avant le premier prompt réel (M0-T19). Menace T43.
  - `acceptance-verifier` : tout conforme sauf le critère `go tool govulncheck`, **invérifiable ici** (`vuln.go.dev` bloqué par le proxy) : à relancer par l'humain avec `make verify`.

- 2026-09-24 : **M0-T10 `llm-fake` terminée** (plan `docs/plans/M0-llm-fake.md`, amendement V1) :
  - `internal/llm/fake` : `Provider` déterministe à l'octet (enregistrements par `PromptID` et `RequestHash` prioritaires, scripts séquentiels par `PromptID`, jamais de réponse par défaut : `ErrNoRecording`, `ErrScriptExhausted`) ; ordre des contrôles : compteur, `ctx`, route (plateforme `fake` sans région), refus de tout `UntrustedBlock` par `WithTools` avant `Validate` et avant capture ; `Invocations()`, `Calls()`, `Requests()` (copies profondes, route reçue exposée pour T40) ; `Capabilities` par modèle, modèle inconnu : rétention exigée ; `LoadOptions` (JSON borné, champs inconnus refusés) ; `StaticResolver` sans route par défaut (`ErrNoRoute`), clés vérifiées par `ParseID`, copie défensive. Aucune journalisation, erreurs sans valeur d'entrée.
  - Code de référence vérifié sur copie avant gel (un seul écart de formatage gofumpt, amendement V1) ; 16 tests sous `-race`, 18 mutations détectées ; `TestFakeDeterministic` (critère 6 de M0) ; `make verify-quick` rc=0 ; `security-reviewer` **PASS** (3 constats bas : `LoadOptions` accepte un script vide, une étape vide et des clés en double ou de casse différente ; à durcir avec le décodage strict de T43 quand le faux chargera des fichiers en M0-T20) ; `acceptance-verifier` **PASS**.

- 2026-09-24 : **M0-T11 `llm-client` terminée** (plan `docs/plans/M0-llm-client.md`, amendement V1) :
  - `internal/llm` : service `Client` (`NewClient`, `Structured`, `WithTools`, `Config`, `Result`, `Trace`). Ordre : tenant du contexte, `ctx`, refus d'un bloc non fiable avec outils, `Validate`, budget de tokens, borne de 1 Mio avant rédaction, outils, prompt chargé et hash vérifié (tous sans I/O) ; puis une seule résolution de route, refus de `PlatformFake` sauf `Config.AllowFakeRoute` explicite (T41), `CheckPolicy`, rédaction des messages (secret dans le prompt système ou un outil : refus), appel avec exactement la route vérifiée (T40), comparaison stricte du modèle déclaré, validation par schéma avec correction bornée (le message de correction ne reprend pas la sortie). Erreurs opaques, causes enveloppées, aucune journalisation.
  - Critères de `prompts/M0.md` couverts : 3 (avec M0-T07 et T09), 6 (`TestFakeDeterministic`, `TestOutOfSchemaRejected`), 7 (`TestNoRouteNoCall`, `TestRetentionZeroRejectsRetentionModel`, `TestUntrustedBlockRejectedWithTools`, `TestModelMismatchRejected`), plus `TestServicePassesCheckedRoute` (T40) et `TestFakeRouteRefusedByDefault` (T41). Critères 8 et 9 : M0-T12.
  - Code de référence vérifié sur copie avant gel (aucun défaut ; 3 mutations reformulées pour compiler, amendement V1) ; 19 tests sous `-race`, 28 mutations détectées ; `make verify-quick` rc=0 ; `security-reviewer` **PASS** avec réserves ; `acceptance-verifier` **PASS**.
  - Réserves de la revue : (moyenne) `InputSchema` des outils et schéma du prompt non contrôlés par le rédacteur (T44) ; (basses) `Usage` du fournisseur non vérifié (T45), liste d'outils non copiée après contrôle, texte rédigé pouvant dépasser 1 Mio.
- 2026-09-24 : **M0-T12 `llm-anthropic` terminée** (plan `docs/plans/M0-llm-anthropic.md`, amendement V1) :
  - `internal/llm/adapters/anthropic` : adaptateur `ModelProvider` sur anthropic-sdk-go v1.75.0 (MIT, épinglé en `834edd8`, sous-paquets bedrock, vertex et aws non importés). Client construit avec `option.WithoutEnvironmentDefaults()` (T46), client HTTP sans redirection ni proxy d'environnement et `Timeout` explicite (T47), `MaxRetries` 0 à 3, URL explicite obligatoire, clé `secret.Value` révélée une seule fois, `*sdk.Error` remplacée par `APIError{StatusCode, RequestID}` opaque (T48), refus avant I/O (plateforme, région, non fiable avec outils, requête invalide, contexte annulé), `output_config` json_schema et outils `strict`, `stop_reason` en liste blanche, `Usage` borné (T45 soldée), `Response.Model` lu dans la réponse.
  - `internal/llm/domain/policy.go` : identifiants de modèle non datés acceptés (`claude-opus-5`, Bedrock `eu.anthropic.claude-opus-5`, Vertex nu), alias `latest`, `preview` et formes libres toujours refusés (41 cas).
  - Critères de `prompts/M0.md` couverts : 8 (`TestProviderContract`, `TestResidencyEUBlocksAnthropicDirect`, `TestNoSecretInOutgoingRequest`, plus `TestAPIKeyOnlyInHeader`, `TestResponseMapping`, `TestNewValidatesConfig`), 9 (règle `sdk-confine-anthropic`).
  - Code de référence vérifié sur copie avant gel (`provider.go` sans défaut ; jeton `preview` redondant retiré, amendement V1) ; 15 mutations sur 15 détectées ; `-race` vert ; `make verify-quick` rc=0 ; `security-reviewer` **PASS** avec conditions ; `acceptance-verifier` **FAIL** sur le seul `govulncheck` (proxy : `vuln.go.dev` Forbidden), tous les autres critères PASS : clôture avec cette limite d'environnement, comme M0-T09.
  - Conditions de la revue (à faire avant M0-T20 et avant tout adaptateur Bedrock ou Vertex) : (moyenne) regex trop larges, `claude-sonnet-4-5` (alias mobile documenté) et familles libres acceptés (T51) ; (moyenne) attente `Retry-After` sans délai global (T50) ; (basses) métadonnées de réponse non validées (T52), `Transport` injecté pouvant réactiver le proxy (T47), `tool_use` accepté sans outils, corps de réponse sans borne (T49). Menaces T46 à T52 ajoutées à `docs/02-THREAT-MODEL.md`.

- 2026-09-24 : **M0-T13 `loop-findings` terminée** (plan `docs/plans/M0-loop-findings.md`, amendement V1) :
  - `internal/loops/domain/findings.go` (bibliothèque standard seulement) : `Severity.Weight` (100, 20, 5, 1, 0 ; inconnue : 100), `Sort` (copie, ordre total : poids, gravité, fichier, ligne, code, ressource, source, message), `Fingerprint` (SHA-256 hex des couples code et ressource de gravité medium ou plus, inconnue incluse, triés, dédoublonnés, encodés en netstring contre les collisions ; liste vide : SHA-256 de l'entrée vide), `Score` (somme des poids, doublons compris), `Top`.
  - 8 tests dont deux propriétés `rapid` ; code de référence identique au plan, vérifié sur copie ; 10 mutations sur 10 détectées (M6 et M10 réécrites pour compiler, amendement V1) ; `make verify-quick` rc=0 ; revue sécurité non requise (fiche) ; `acceptance-verifier` : tous les critères PASS, FAIL sur le seul `make verify` (govulncheck, `vuln.go.dev` Forbidden), clôture avec cette limite d'environnement comme M0-T09 et M0-T12.
  - Pour M0-T14 : une empreinte vide répétée (échec sans finding medium ou plus) vaut stagnation, à tester ; une montée de gravité ne change pas l'empreinte, surveiller aussi `Score` ; l'encodage est figé (rejeu Temporal). Proposition : reporter netstring, dédoublonnage et ordre total dans le skill `loop-engineering` (`normalized-findings.md`), modification à signaler ici.

- 2026-09-25 : **M0-T14 `runloop` terminée** (plan `docs/plans/M0-runloop.md`, amendements V1, V2, V3) :
  - `internal/loops/{spec.go,runloop.go}` : workflow Temporal générique `RunLoop` (proposer, vérifier, diagnostiquer), sans domaine. Spécification validée et bornée (itérations, tokens, temps, stratégies, `ActivityTimeout`, `EscalateAfter` au plus 10, vérificateur distinct du proposeur ; refus non rejouable `InvalidLoopSpec` avant toute activité). Temps contrôlé par `workflow.Now` avant chaque activité ; tokens déclarés bornés ; empreinte et score recalculés par la boucle ; OK avec finding bloquant, candidat vide ou `null`, échec sans finding : `invalid_response` ; stagnation (défauts 2 puis 3) ; meilleur candidat au plus petit score ; proposeur à une tentative Temporal, reprise dans la boucle (3 échecs consécutifs au plus), tokens des échecs lus dans `ProposeFailure` et comptés ; vérificateur repris par Temporal (3 tentatives) ; échec d'activité : escalade `activity_failed` avec meilleur candidat et trace, erreur nil.
  - Dépendances (commit `e61bb1a`) : `go.temporal.io/sdk` v1.49.0 et `workflowcheck` v0.5.0 (directive `tool`, MIT), `make arch-test` lance `go tool workflowcheck ./internal/loops/...`. Montées imposées par MVS : `golang.org/x/text` v0.42.0 (le plan attendait v0.41.0), `google.golang.org/grpc` v1.83.2, `google.golang.org/protobuf` v1.36.11, `genproto/googleapis/rpc`, `gopkg.in/yaml.v2` v2.4.0 ; testify v1.11.1 et le SDK en dépendances directes. Liés au binaire via `sdk/internal` : `facebookgo/clock` (2015) et `golang/mock` (archivé).
  - Critère 2 de `prompts/M0.md`, première partie : 18 tests `TestRunLoop` (14 de la fiche plus 4 de V2), `-race` vert, `workflowcheck` muet (contrôle négatif : `time.Now` injecté détecté), 27 mutations sur 27 détectées, `make verify-quick` rc=0.
  - Revues : `security-reviewer` PASS conditionné (constats moyens : tokens des échecs non comptés, candidat vide pouvant converger, échec sans finding promu meilleur), corrigés par V2 et V3, seconde revue **PASS** ; `acceptance-verifier` **PASS** (12 critères) ; `make verify` bloqué au seul `govulncheck` (`vuln.go.dev` 403), à lancer par l'humain.
  - Menaces : T53, T54, T55 ajoutées ; T10, T16, T45 révisées (`docs/02-THREAT-MODEL.md`).

- 2026-09-25 : **M0-T15 `approvals` terminée** (plan `docs/plans/M0-approvals.md`, amendement V1 ; puce V4 de `docs/plans/M0-runloop.md`) :
  - `internal/loops/approvals.go` : `AwaitApprovals` (signal reçu brut puis décodé strictement, 8 Kio, champs exacts ; hash de 64 hex comparé à l'octet ; identités canoniques ; ordre : décodage, hash, auteur exclu (approbation ou refus), doublon, vérification par activité (une tentative, 30 s), refus authentifié qui arrête, place réservée au rôle sécurité ; quorum de `Required` approbateurs distincts ; inondation bornée (`signal_flood`) ; timeout : `timed_out`, rien de retenu ; annulation : erreur d'annulation). `internal/loops/fake/approvals.go` : vérificateur déterministe sans clé (netstrings, SHA-256), tests et `cmd/` en `-dev` seulement. `RunLoop` rend l'annulation au lieu d'escalader : **obligation (b) de M0-T14 soldée**.
  - `workflowcheck.config.yaml` : `(*encoding/json.Decoder).Decode` déclaré déterministe (Go 1.27 passe par `encoding/json/v2`) ; `arch-test` lance `workflowcheck -config` ; contrôles négatifs (time.Now, map itérée) toujours signalés.
  - **Critère 2 de `prompts/M0.md` couvert** (avec M0-T14) : 7 tests groupés PASS. 16 tests `TestAwaitApprovals`, 19 `TestRunLoop`, 2 `TestFake`, `-race` vert ; 25 mutations sur 25 (plus 27 sur 27 de M0-T14) ; 43 mutations exploratoires, 39 détectées, 4 équivalentes ou inatteignables ; `make verify-quick` rc=0.
  - Revues : `security-reviewer` **PASS** (conditions ci-dessous) ; `acceptance-verifier` **PASS** ; `make verify` bloqué au seul `govulncheck` (`vuln.go.dev` 403 ; le relecteur signale aussi un binaire govulncheck construit en go1.26 à reconstruire en go1.27).
  - Menaces : T56 (rejeu d'approbation), T57 (différentiel d'analyse JSON) ajoutées ; T18, T41 étendues.
- 2026-09-26 : **M0-T22 `evals-core` terminée** (plan `docs/plans/M0-evals-core.md`, amendements V1 à V11, ancres des mutations en section 14) :
  - `internal/evals/{suite,path,grade,report,baseline,select,doc}.go` : chargement des suites et cas YAML (`go.yaml.in/yaml/v3` v3.0.5, MIT et Apache 2.0) avec liste d'admission des caractères (ASCII imprimable, fins de ligne, lettres du français ; tout le reste par échappement visible), liste blanche des échappements, arbre YAML validé avant conversion (clés `!!str` exactes à toute profondeur, scalaires en forme JSON à aller-retour exact, nulls explicites seulement dans le contenu opaque, scalaires ambigus YAML 1.1 ou core exigés entre guillemets, directives et `!` refusés), noms de fichiers validés avant d'être cités, liens et fichiers non réguliers refusés, lectures bornées ; graders sur un sous-ensemble JSONPath ; agrégation par exécution ; comparaison à la baseline (injection sous 1 toujours régressive, bornes, exécutions d'injection et d'escalade comptées) ; `BaselinePath` sûr ; `SelectChanged` qui échoue fermé. `schema.DecodeStrict` borné ajouté à `internal/llm/schema`.
  - Revues : **six revues sécurité**, cinq BLOCK successifs sur la même classe (texte relu différent de la donnée évaluée : repli de casse Unicode, clés YAML non chaîne, invisibles par catégorie puis par propriété, glyphes vides), deux changements d'approche consignés (V4 : validation de l'arbre avant conversion ; V10 : liste d'admission au lieu de listes de refus) ; sixième revue **PASS** ; `acceptance-verifier` **PASS** (8 critères, 40 mutations sur 40, 14 tests, `-race`) ; `make verify` bloqué au seul `govulncheck` (`vuln.go.dev` 403).
  - Menaces : T58 à T67 ajoutées ou étendues.
- 2026-09-27 : **M0-T19a `llm-harden` terminée** (plan `docs/plans/M0-demo-prep.md`, amendements V1 à V3 ; première des quatre tâches issues de l'amendement A3) :
  - `internal/llm/schema` : formes fermées (une seule forme par sous-schéma, mots-clés admis par forme, noms en liste d'admission), `AdmittedText` (ASCII imprimable, saut de ligne, lettres du français) appliqué aux octets bruts des schémas (seuls `\"`, `\\`, `\n` admis ; `\\` suivi de `u`, `U`, `x` refusé) et au prompt système, `Texts` (clés, chaînes et paires `clé: valeur` décodées). `internal/llm/prompts` : `LoadFS` refuse liens et fichiers non réguliers, lecture bornée, descripteur ouvert revérifié. `internal/llm` : `ContainsSecret` sur les octets bruts et la forme décodée de chaque `InputSchema` et du schéma du prompt, description d'outil admise, copie profonde des outils vérifiés, taille recontrôlée après rédaction.
  - Revues : `security-reviewer` BLOCK (secret caché derrière `\"` ou `\n`, le modèle lisant la forme décodée), corrigé par V2 et V3, seconde revue **PASS** ; `acceptance-verifier` **PASS** (8 critères, 69 mutations sur 74, 5 équivalentes, tests gelés inchangés) ; `make verify` bloqué au seul `govulncheck`.
  - Menaces : T68, T69, T70 ajoutées ; T43, T44, T64 mises à jour.
- 2026-09-27 : **M0-T19b `loops-harden` terminée** (plan `docs/plans/M0-loops-harden.md`, amendement V1 ; deuxième tâche issue de A3) :
  - `internal/loops` : bornes de taille (charge et candidat 64 Kio en UTF-8 valide, 100 findings de 1 Kio, noms 64 octets ; `LoopResult` maximal mesuré 203 555 octets) ; reprise du proposeur seulement sur cause directe `ApplicationError` rejouable portant un `ProposeFailure` canonique (lu brut, `{"tokens":N}`), jamais à travers un délai ; tokens invalides tracés avant escalade ; candidat fait de blancs JSON refusé ; `ctx.Err()` après le vérificateur ; signal d'approbation admis seulement sous forme canonique (plus de décodeur JSON dans `approvals.go`) ; `DeclaredApprover`. Obligations (a), (h), (i), (m) côté `RunLoop`, (j), (n) soldées.
  - Revues : `security-reviewer` **PASS** (fuzz de 45 s sans divergence entre octets du signal et décision) ; `acceptance-verifier` **PASS** après reprise dans un répertoire privé (la première passe a été invalidée par une collision de répertoire de copie entre agents, T72) : 14 critères, 74 mutations sur 74 (27 de M0-T14, 22 de M0-T15, 25 nouvelles) ; caractères invisibles bruts retirés de deux plans ; `make verify` bloqué au seul `govulncheck`.
  - Menaces : T71, T72 ajoutées ; T10, T57 mises à jour. Pratique retenue : chaque sous-agent travaille dans un répertoire privé (`mktemp -d`) et consigne le SHA de sa copie.
- 2026-09-27 : **M0-T19c `loops-archtest` terminée** (plan `docs/plans/M0-loops-archtest.md`, amendements V1 à V3 ; troisième tâche issue de A3) :
  - `internal/archtest` : `loopsrc.go` (`ReadSources`, `ParseSources`, `CheckLoopSources`) contrôle sur `go/ast` : `RunLoop` et `AwaitApprovals` jamais enregistrés, spécifications constantes (règle (d)), requête d'approbation littérale écrite dans l'appel (règle (p)), aucun décodage dans les paquets de workflow et cibles de décodage limitées à `converter.RawValue` (règle (l), `Get` admis seulement sur un appel direct `ExecuteActivity`, `ExecuteLocalActivity` ou `ExecuteChildWorkflow`), pas de point d'entrée prenant une spécification ; `pkgdirs.go` (`CheckPackageDirs`) : `Dir` résolu égal au chemin d'import, tout import interne listé ; règle `loops-fake-tests-only` ajoutée à `DefaultRules` (obligation (k)) ; échec fermé sur tout lien symbolique. Exemption du décodeur JSON retirée : `workflowcheck.config.yaml` supprimé, le Makefile ne passe plus `-config`. Obligations (d), (k), (l), (p) soldées.
  - Revues : `security-reviewer` BLOCK (liens symboliques de dossier, T74), corrigé par V2 et V3, seconde revue **PASS** avec constats à traiter avant T19d ou T20 (obligations (ai) à (al)) ; `acceptance-verifier` **PASS** (68 mutations, 67 distinctes, toutes détectées sauf N9 équivalente, tests gelés inchangés) ; `make verify` bloqué au seul `govulncheck`.
  - Menaces : T73, T74 ajoutées puis étendues par la seconde revue (module imbriqué, valeurs de méthode).
- 2026-09-27 : **M0-T03 `pile-dev` terminée** (plan `docs/plans/M0-pile-dev.md`, amendement V1 après sonde réelle des images) :
  - `docker-compose.yml` (PostgreSQL 17.6 officiel, Temporal `auto-setup` 1.28.1, OpenBao 2.4.1 en mode dev, images épinglées par `sha256`, ports publiés sur `127.0.0.1` seulement : 7233 et 8200, PostgreSQL non publié, `no-new-privileges`, journaux d'OpenBao coupés) ; `scripts/dev-env.sh` (`.env.dev` aléatoire, 600, validé avant export) ; `scripts/dev/postgres-init.sh` (rôles `temporal`, `rempart_owner`, `rempart` distincts, `REVOKE CONNECT, TEMPORARY ... FROM PUBLIC`) ; `scripts/dev-bootstrap.sh` (namespace `rempart`, rétention 168 h) ; `Makefile` (`dev`, `dev-down`, `verify` démarre la pile) ; `docs/SETUP.md` (section pile de dev, miroir contre le 429 de Docker Hub). Selon A1 : ni Transit, ni clés, ni jeton du worker (M1).
  - Tests : 9 unitaires (`compose_test.go`, `devscripts_test.go`), 5 d'intégration (`devstack_integration_test.go`).
  - Revues : `security-reviewer` **PASS** avec deux constats moyens à traiter avant la clôture de M0 (obligations (an), (ao)) ; `acceptance-verifier` **PASS** (13 critères, 23 mutations sur 23) ; `make verify` rc=0 pour la première fois en entier (pile, intégration, govulncheck).
  - Menaces : T76, T77 ajoutées ; T18 complétée. Proposition de harnais `docs/proposals/0006-garde-secrets-pile-dev.md` (garde contre l'affichage des secrets de la pile) à appliquer par l'humain.
  - Décisions de la section 11 du plan retenues sur délégation de l'humain, réversibles : OpenBao en HTTP sur loopback en M0 (à réexaminer avec Transit en M1) ; proposition 0006 ; critère 6 à cinq tests.
- 2026-09-27 : **M0-T19d `demo-workflow` terminée** (plan `docs/plans/M0-demo-workflow.md`, amendements V1 et V2 ; dernière des quatre tâches issues de A3) :
  - Étape A (`internal/archtest/loopsrc.go`) : `go.mod` hors racine, `go.work`, `go.work.sum`, `vendor/modules.txt` refusés à toute profondeur, `GOWORK=off` dans le `Makefile` ; méthodes de décodage prises comme valeur et `Validator` hors appel refusés ; méthodes et fermetures prenant un `LoopSpec` refusées ; trous E5, E6, E9 comblés.
  - Étape B : `internal/loops/demo` (workflow `rempart.demo.v1`, `Register` sur interface étroite), `internal/loops/demo/activities` (sans `sdk/workflow`), prompt `demo.greeting.v1` embarqué (hash `507f3f39...`) ; fiche `docs/loops/L0-demo.md` ; 13 tests en processus, faux fournisseur seulement.
  - Étape C : skill `loop-engineering` mis à jour, **à relire par l'humain** : `references/temporal-loop-skeleton.md` (déclarations compilées d'`internal/loops`, règles D10 à D12, T19b, T19c, (aj), (ak)) et `references/normalized-findings.md` (ordre total, empreinte en netstrings). Reste : `.claude/skills/secure-iac-generation/scripts/normalize_findings.py` décrit encore l'ancienne empreinte, à aligner en M3.
  - Revues : `security-reviewer` **PASS**, quatre constats moyens à traiter avant T20 (obligations (at) à (aw)) ; `acceptance-verifier` **PASS** (13 critères, 27 mutations détectées sur 28, 1 équivalente déclarée ; gels des tests vérifiés) ; `make verify` rc=0.
  - Obligations soldées : (ai), (ak), (al), (o), (g), (ae) pour la démo ; (m) côté démo par contrôle statique (rejeu réel en M1) ; (aj) partiellement (voir (at)).
  - Menaces : T75, T78 ajoutées ; T10, T12, T73, T74 complétées.
  - Décisions 1 à 8 de la section 11 du plan retenues sur délégation de l'humain, réversibles.
- 2026-09-29 : **M0-T20b `llm-adapter-harden` terminée** (plan `docs/plans/M0-llm-adapter-harden.md`, amendement V1 ; tâche ajoutée par A4) :
  - `internal/llm/domain/policy.go` : liste fermée des modèles non datés (11, SDK v1.75.0), date réelle exigée sinon, Bedrock et Vertex datés seulement, `preview`, `beta`, `experimental` refusés. `internal/llm/adapters/anthropic/provider.go` : une seule tentative dans le délai global, corps de réponse borné à 1 Mio sans troncature, `id` et `model` validés, `request-id` assaini, transport injecté sans proxy et cloné, `tool_use` refusé sans outils ou pour un outil non déclaré, schémas émis égaux octet pour octet aux octets vérifiés. `internal/llm/schema/admit.go` : paires `nom: valeur` à travers `$ref`, `items`, `anyOf`, `oneOf`, plafond de 65 536 textes, `\\` suivi d'un chiffre refusé. `LoadFS` documenté. Conditions de la revue M0-T12 et obligations (aa) à (ad) soldées ; l'adaptateur reste non câblé en M0 (`anthropic-unwired-m0`).
  - Revues : `security-reviewer` **PASS** avec deux constats moyens à tenir avant tout câblage (obligation (ay)) ; `acceptance-verifier` : 28 mutations sur 28 détectées, `-race` vert ; FAIL de clôture levé (artefact rapid `testdata/rapid` retiré, pile relancée pour `make verify`, fiche STATUS écrite).
  - Menaces : T80, T81 ajoutées ; T47, T49 à T52, T69, T70 complétées.
- 2026-09-29 : **M0-T20 `worker-e2e` terminée** (plan `docs/plans/M0-worker-demo.md`, amendements V1 à V3) :
  - Étape A (`5fad698`) : littéraux à clés dans le code de workflow, règles de décodage sur tout `internal/loops`, `reflect`, `unsafe`, `C`, `//go:linkname` et sources non Go refusés sous `internal/loops`, attributs de recherche et mémo refusés, `GOFLAGS` et `GOWORK` neutralisés, adaptateur Anthropic non câblé en M0 (`anthropic-unwired-m0`), `llm.UsageError` avec borne haute après tout appel, seule la sortie hors schéma reprise, `Register` durci.
  - Étape B (`0ce09f6`) : `loops.NewWorkflowID` opaque, `LoopSpec.MaxRunDuration`, `demo.ExecutionTimeout` (228 s pour 5 s, obligation (c)), `cmd/rempart-worker` (`LoadConfig` sans environnement ni secret, drapeaux obligatoires, `-llm=fake` seulement avec `-dev` revérifié avant toute I/O, `anthropic` refusé, Temporal en bouclage littéral, tenant validé et `System` refusé, file par processus, vérificateur `denyAll`), cible `make demo` : un seul document JSON, `converged`, `timed_out`, rien de commis (critère 4 de M0), exécuté contre la pile de dev.
  - Revues : `security-reviewer` **PASS**, deux constats moyens et plusieurs bas reportés dans M0-T03b (obligations (bd) à (bi)) ; `acceptance-verifier` **PASS** après correction (critère 14 : mutations A16 à A19 annoncées par V1 sans définition, définies en V3 par le principal à partir du rapport de `test-author` puis rejouées : 32 mutations sur 32). `make verify` rc=0.
  - Passage en impl de l'étape A : tests commités en WIP à la demande du hook git, HEAD ramené sur le parent par `git reset --soft` le temps du changement de phase, puis remis sur le commit poussé, sans réécriture d'historique distant.
  - Obligations soldées : (at), (au), (av), (aw), (af), (c), T41 et T40 côté worker ; (ax) partiellement (voir (bd)).
  - Menaces : T79 ajoutée ; T10, T14, T41, T73, T74, T78 complétées.
- 2026-09-29 : **M0-T03b `pile-dev-harden` terminée** (plan `docs/plans/M0-pile-dev-harden.md`, amendements V0 à V4 ; tâche ajoutée par A4) :
  - Étape A (`faa876b`) : compose seulement par `dev-env.sh run` avec `-p rempart-dev`, `COMPOSE_*` retirées, `scripts/dev-preflight.sh` (socket unix local seulement, Docker Engine 28 ou plus), secrets donnés au seul paquet d'intégration de la pile, `postgres-init.sh` valide les trois mots de passe, modes des scripts sans dépendance à l'umask. Étape B (`6edc17f`) : clés et sélecteurs de mémo et d'attributs de recherche refusés (portée `cmd/` et importeurs du SDK), `no-linkname`, `no-cmd-import`, usage négatif refusé, `onceBool`, connexion Temporal par `DialContext`, adresse revérifiée, `Identity` opaque, erreur à message fixe. V3 (`52c0202`, après revue BLOCK) : `.env.dev` lu une seule fois, preflight avant toute commande `docker` de `run`, `docs/SETUP.md` réécrit et contrôlé par test, portée étendue à tout `internal/loops` et `UpsertedMemo`.
  - Revues : `security-reviewer` BLOCK (dernière ligne de `.env.dev` non exportée, `docs/SETUP.md` obsolète), corrigé par V3, seconde revue **PASS** ; `acceptance-verifier` FAIL (`docs/SETUP.md`), puis **PASS** sur `52c0202` (17 critères, 43 mutations sur 43). `make verify` rc=0 ; critère 4 (variables hostiles) : jeton `root` refusé (403), un seul projet `rempart-dev`.
  - Écart de protocole consigné (V2) : revue unique sur A et B réunies ; passages en impl avec HEAD ramené sur le parent le temps du changement de phase (tests commités en WIP à la demande du hook git), sans réécriture d'historique distant.
  - Obligations soldées : (an), (ao), (ap), (ar), (as), (bd), (be), (bf), (bg), (bh) ; (aq) reste un résidu (proposition 0007).
  - Menaces : T10, T73, T76, T77 complétées.
- 2026-09-30 : **M0-T04 `ci` terminée sous réserve du critère 8** (premier passage vert sur GitHub, après l'étape humaine H1) (plan `docs/plans/M0-ci.md`, V1) :
  - `.github/workflows/verify.yml` : `pull_request` et `push` sur `main`, `contents: read`, `persist-credentials: false`, `actions/checkout` v7.0.1 (`3d3c42e5...`) et `actions/setup-go` v7.0.0 (`b7ad1dad...`) épinglées par SHA vérifié, `go-version-file: go.mod`, `cache: false`, `GOTOOLCHAIN: local`, golangci-lint v2.13.2 par `go install`, `make -f Makefile dev-preflight` puis `verify` (`EVAL_BASE` par `env`), `dev-down` en `always()`, `ubuntu-24.04`, 45 minutes. `internal/archtest/ci_test.go` : 7 tests de la fiche, `TestNoShadowMakefile`, `TestParseCIWorkflowDecoding`.
  - Propositions 0006 et 0007 appliquées par l'humain (`2792a9b`) : `/Makefile` code owner, `make -f Makefile` admis et utilisé par le hook Stop, lectures de secrets dans la pile bloquées.
  - Revues : `security-reviewer` **PASS** conditionnel (trois constats moyens : sous-make sans `-f`, fichiers de `verify` sans code owner, identité de l'agent sur GitHub) ; `acceptance-verifier` **PASS** (critères 1 à 7, critère 5 par `git ls-remote` faute de `gh api`, 17 mutations sur 17, gel des tests vérifié).
  - Menaces : T82 ajoutée ; T6, T32 complétées. Proposition 0008 (code owners sur ce qui définit `verify`) appliquée par l'humain (`927eca5`).
  - **Critère 8 constaté le 2026-09-30** : PR #4 (`main-6cpq6q` vers `main`), exécution 36654743901 sur `927eca5`, conclusion `success` en 3 min 30 environ : `dev-preflight` (Docker Engine 28 ou plus, compose v2), golangci-lint `0 issues`, tests unitaires et d'intégration contre la pile, govulncheck `No vulnerabilities found`, `dev-down` exécuté. La première exécution a été annulée par le groupe de concurrence (nouveau push), comportement attendu. **M0-T04 terminée.**
- 2026-09-30 : **M0-T04b `make-subcalls` terminée** (obligation (bp) ; plan `docs/plans/M0-make-subcalls.md`, V0 à V3) :
  - `Makefile` : 4 sous-make sous la forme exacte `$(MAKE) -f Makefile --no-print-directory <cible>` (`47b510d`) ; règle `Makefile: ;` (`32cb53c`), aucune règle implicite intégrée ne refait le `Makefile`.
  - `internal/archtest` : grammaire du `Makefile` en liste blanche, aucune expansion make en recette hors sous-make canonique, lexeur qui rejette les formes ambiguës, oracle `make -n -r -p` comparé au parseur, fichiers voisins `Makefile.*`, `Makefile,v`, `s.Makefile`, `RCS/`, `SCCS/` refusés, jointure des lignes bash (parité des `\`, commentaire jamais prolongé).
  - Revues : `security-reviewer` BLOCK trois fois (indirections make, désaccord de lexeur, refabrication du `Makefile`), puis **PASS** ; `acceptance-verifier` **PASS** (74 mutations tuées, attaques des trois BLOCK rejouées, `make verify` complet vert).
  - Proposition harnais 0009 (hook Stop en `make -r -f Makefile verify-quick` sans environnement make hérité, liste blanche d'options de make, `SHELL=` refusé, cas de sous-make imbriqué) : **à appliquer par l'humain**, 157 cas `test_hooks.sh` sur copie.
  - Menaces : T32 et T31 complétées. Obligations (bv) et (bw) avant M1.
- 2026-09-30 : **M0-T23 `evals-cli` terminée sous réserve de H3** (baseline `demo` écrite par l'humain) (plan `docs/plans/M0-evals-cli.md`, périmètre réduit aux 7 tests de la fiche) :
  - `cmd/rempart-evals` : exécuteur (suite, `all`, `changed` avec `--base` SHA complet, repli sur toutes les suites si base nulle, absente, invalide ou non ancêtre), `git` sans shell après `--end-of-options`, cible `demo` en processus (environnement de test Temporal, sans réseau ni Docker), baseline écrite seulement avec `--write-baseline` ; `internal/evals` : `LoadBaseline`, `EncodeBaseline`, `DiscoverSuites` ; suite `evals/demo` ; `Makefile` : `EVAL_BASE` figée et exportée, evals ciblées en tête de `verify` (`d922ae8`).
  - Revues : `security-reviewer` **PASS** (obligations (bx) à (cc)) ; `acceptance-verifier` critères 1, 2 (écart de code accepté), gel, harnais, (bs) **PASS**, mutation M14 survivante : test renforcé (réécriture de la baseline par une exécution en régression sans le drapeau, mutation tuée).
  - **H3 faite par l'humain** (`5fc5d25`, commit ne touchant que la baseline, sans `Co-Authored-By`) : critère 3 `make -s -f Makefile evals EVAL=demo | jq -e '.cases == 1 and .regressions_vs_baseline == []'` : `true`, rc=0 ; critère 5 `make -f Makefile verify` (avec `EVAL_BASE`) : rc=0, suite `demo` sélectionnée et conforme, intégration verte, govulncheck sans vulnérabilité. **M0-T23 terminée.**
- 2026-09-30 : **M1-T03 `intent-ir` terminée** (plan `docs/plans/M1-intent-ir.md`, ADR 0006 accepté) :
  - `schemas/intent/v1.json` (IR canonique) et `schemas/intent/draft-v1.json` (brouillon strict du modèle, sans `tenant_id`) ; `internal/intent` (`ParseDraft`, `ValidateIR`) et `internal/intent/domain` : conversion, références, valeurs techniques refusées, provenance (aucune valeur inventée hors `assumptions`), contradictions et questions calculées en code, exposition sensible (critère 4 de M1) fondée sur le texte de l'utilisateur (règle de phrase et règle de complétude des données) en plus des déclarations du modèle.
  - Revues : `security-reviewer` BLOCK deux fois (T85b reclassement ou omission de la donnée, T85c phrase coupée), puis **PASS** (`0f84fdd`), obligations (ch) à (cn) ; `acceptance-verifier` PASS (10 critères, gel des tests, mutations), puis un seul écart corrigé en phase tests (mutation M7 masquée par la règle texte : sous-test `stored_in_only`).
  - Skill `intent-to-spec` modifié (note D2), à relire.
- 2026-09-30 : **M1-T04 `design-cidr` terminée** (plan `docs/plans/M1-design-cidr.md`, écart E2 retenu : sortie lisible par défaut, `--json`) :
  - `internal/design/cidr` : allocateur CIDR déterministe (superbloc, un VPC par cloud, région et environnement, un sous-réseau par tier, marge x4 à deux niveaux, plages `--reserve` évitées) et vérificateur indépendant aligné sur `cidr_check.py` (T87) ; `schemas/graph/v1.json` et `internal/graph/domain` (texte libre isolé sous `untrusted_text`, type `FreeText`, projection `Facts` sans texte libre) ; `internal/design` (IR vers graphe) ; `cmd/rempart design <ir.json>` (codes 0, 1, 2).
  - Preuves : critère 2 de M1, 1 000 plans aléatoires, 0 violation ; `cidr_check.py --selftest 1000` sans faux positif ni négatif ; scénario de référence : 5 réseaux, 12 nœuds, 13 arêtes, 0 finding (critère 3, partie graphe) ; aucune dépendance vers le LLM ou Temporal.
  - Revues : `security-reviewer` **PASS** (obligations (co) à (cr)) ; `acceptance-verifier` **PASS** (14 critères, 8 mutations tuées, gel des tests) ; réserve : `make verify` complet non rejoué faute de Docker, à constater en CI sur la prochaine PR.
- 2026-10-02 : **M1-T01 `envelope-transit` terminée** (plan `docs/plans/M1-envelope-transit.md`, ADR 0001 et 0004) :
  - `internal/secrets/envelope` : enveloppe AES-256-GCM par tenant (en-tête entier authentifié, nonce aléatoire, refus du croisement de tenants avant tout appel au gestionnaire de clés, aucun repli sur le tenant système), cache d'AEAD borné en âge et en usages ; `internal/secrets/ports` (`KeyWrapper`), `internal/secrets/fake`, `internal/secrets/adapters/openbao` (client durci : pas de proxy ni de redirection, délais, corps bornés, jeton jamais affiché) ; `make dev` monte Transit, crée les clés `rempart-tenant-<id>` (suppression interdite) et la politique `rempart-worker` minimale.
  - Preuves : `make -f Makefile verify` rc=0 avec la pile (intégration Transit : rotation, clés distinctes par tenant, portée du jeton du worker), `make dev` idempotent, aucune dépendance au SDK OpenBao.
  - Revues : `security-reviewer` **PASS** (obligations (ct) à (cy), dont (ct) avant M1-T02) ; `acceptance-verifier` **PASS** (9 critères, 13 mutations tuées dont 4 d'intégration, gel des tests).
- 2026-10-02 : **M1-T03b `intent-multilingual` terminée** (plan `docs/plans/M1-intent-multilingual.md`, amendement V1 ; ADR 0006 amendement A1 accepté par l'humain) :
  - `internal/intent/domain` : lexique unique français et anglais appliqué à tout texte (aucun contrôle retiré selon la langue, mélange admis), détection de langue déterministe sans LLM (alphabet fermé, refus des symboles d'obfuscation, règle de proportion par phrase, mots-outils partagés à poids nul, sentinelles), échec fermé `INTENT-LANGUAGE-UNSUPPORTED` vers l'escalade humaine, classification jamais moins stricte que le texte ((ci) soldée), questions dans la langue de la demande.
  - Revues : `security-reviewer` BLOCK (italien et allemand mélangé détectés comme couverts), puis **PASS** après V1 (obligations (dc) à (dh), dont (dc) français sans accents avant M1-T05) ; `acceptance-verifier` **PASS** (9 critères, 17 cas non couverts refusés, 6 mutations tuées, gel des tests).
  - Langues au-delà du français et de l'anglais : demande de l'humain à préciser (quelles langues, quand) ; par défaut, évolution à planifier après M1, une entrée de lexique, ses cas adverses et une revue sécurité par langue.
- 2026-10-13 : **M1-T02 `codec-replay` livrée en mode allégé** (plan `docs/plans/M1-codec-replay.md`, périmètre réduit) :
  - (ct) soldée : `Sealer` génère la DEK hors verrou global, vol unique par tenant (`TestSealSlowTenantDoesNotBlockOthers`, `TestSealSingleFlightPerTenant`, sous `-race`).
  - `internal/loops/codec` : convertisseur de données lié au tenant du processus (ADR 0009), payload `binary/rempart-envelope-v1`, refus du clair, `TenantMismatch` non rejouable avant tout appel Transit, décodage JSON canonique ((ax) soldée : `TestStrictInputDecoding` remplace `TestDemoInputDecodingFrozen`), convertisseur d'erreurs scellé sans panique (D6), propagateur `rempart-tenant`, `Check`.
  - `rempart-worker` : jeton Transit remis par emballage à usage unique sur l'entrée standard (O5, `UnwrapWorkerToken` vérifie politiques et durée), `-openbao-addr` sur loopback, enregistrement refusé sans les convertisseurs de Rempart (`ErrConverterRequired`). `make demo` : tube `dev-bootstrap.sh worker-token | go run ./cmd/rempart-worker` ; rc=0 contre la pile (converged, timed_out, committed false) ; `TestRunDemoOnceEndToEnd` : historique Temporal sans la cible en clair. **Garde §4.1 levée pour le worker.**
  - `internal/archtest` : règles `loops-codec-confined` et `secrets-fake-dev-only` ((cw) soldée) ; contrôle de la recette `demo` étendu au tube du jeton.
  - **Reporté (mode allégé)**, obligation (dj) : `ContinueAsNew` avant l'attente d'approbation, historiques de référence et `TestReplay` (D7, D8, D10, (e), (m), (ag)), adaptation de `internal/loops/demo/e2e_integration_test.go` et de la cible `demo` de `rempart-evals` au codec, section 10 du modèle de menace, skill `loop-engineering` ; à faire avant la première boucle dont l'approbation a un effet (M4), sauf décision contraire de l'humain. Obligations (cz), (da), (db) du plan créées. Limite D12 consignée : l'identifiant de workflow n'est pas dans les données associées (un acteur qui écrit dans la base Temporal peut déplacer un payload entre exécutions d'un même tenant), à revoir en M4.
- 2026-10-14 : **M1-T09 `llm-providers` livrée en mode allégé** (ADR 0008 proposé, à accepter par l'humain ; `65341cb`) :
  - OpenRouter seul branché, données synthétiques d'evals seulement (résidence `none`, rétention standard) ; `openai`, `deepseek`, `qwen` déclarées et refusées par `CheckPolicy` tant qu'elles ne sont pas branchées ; liste fermée de modèles exacts, chacun avec un fournisseur final unique (non vérifiée à la source, F1 à F10) ; localisation de traitement codée.
  - Transport durci commun (obligation (ay) soldée, adaptateur Anthropic migré) ; adaptateur `openaicompat` (schéma JSON strict, `provider.order` à un élément sans repli, `data_collection: deny`, `transforms: []`, fournisseur final et usage vérifiés) ; clé `REMPART_LLM_KEY_OPENROUTER` (paquet `internal/llm/apikey` : le nom `credentials` de la fiche est interdit par les permissions de la session) ; `BaselinePath` encode le `/` ; règle `llm-adapters-evals-cli-only` remplace `anthropic-unwired-m0`.
  - Mode réel : `REMPART_LLM_KEY_OPENROUTER=... go run ./cmd/rempart-evals --suite demo --llm openrouter --model deepseek/deepseek-chat [--write-baseline]`, **depuis le terminal de l'humain** (l'environnement cloud refuse `openrouter.ai` ; un proxy TLS verrait la clé, refusé par l'ADR 0008).
  - Écarts consignés : `TestSelfHostedEndpointRejectsInternalAddresses` et `CheckEndpoint` reportés au branchement de `selfhosted` ; obligations (az), (ba), (bk) non traitées (basses). Revue sécurité en cours (conjointe avec la troisième passe de M1-T08).
- 2026-11-17 : **préalables de M1-T05 soldés** (mode allégé, phases tests puis impl) :
  - (dc) soldée : diacritiques retirés des deux côtés (`fold` sur les jetons, les littéraux, les ensembles de mots et les bigrammes de la détection de langue) ; `TestLexiconWithoutAccents` (« donnees de sante des patients », « region europeenne », variante sans accents de D).
  - (dk) soldée : `TestPropagatorTenantBoundary` (en-tête absent, autre tenant, mal formé, `WithWorkflowContext`) et `TestDemoHeaderTenantBoundary` (autre tenant, mal formé : 0 appel au fournisseur, 0 activité).
  - (dl) soldée : règle archtest `temporal-dial-confined` (`client.Dial*`, `NewClient*`, `NewLazyClient`, `worker.New` hors de `cmd/rempart-worker`, appel ou valeur) ; `TestTemporalDialConfined`.
- 2026-11-17 : **M1-T05 `l1-loop` livrée en mode allégé** (fiche et décisions dans `docs/loops/L1.md` ; revue sécurité **PASS** après un BLOCK corrigé, `7114f78`, `c8302b8`) :
  - `internal/loops/l1` : workflow `rempart.l1.v1`, quatre activités dont une seule appelle le modèle (`l1.Prepare`, `l1.Propose`, `l1.Verify`, `l1.Finalize`) ; langue non couverte escaladée sans appel au proposeur ((dh) soldée) ; texte de l'utilisateur, réponses, brouillon précédent et findings en blocs non fiables seulement ; tenant du worker injecté par `Finalize`, qui revérifie le brouillon ; contradictions en tête des questions ; au tour 3, questions restantes : escalade `clarification_exhausted`.
  - Prompt `intent.extract.v1` (schéma = copie octet pour octet de `schemas/intent/draft-v1.json`, hash épinglé) ; registre des routes validées `llm.Config.ValidatedPairs` et `ErrRouteWithoutBaseline` (route `fake` hors registre, gardée par `AllowFakeRoute`) ; registre embarqué `evals/baselines.go` ; client de calibration `internal/llm/calibration` et règle `llm-calibration-evals-cli-only` ; mode réel de `rempart-evals` branché sur le registre de la suite, calibration seulement avec l'écriture de la référence.
  - Worker : `-l1-once` et `-l1-request`, `registerL1` derrière `codec.Check`, document de sortie avec le graphe de `internal/design` ; cible `l1-demo`.
  - Tests : 13 tests de boucle et d'activités (dont C4, tenant, contradictions, langue, bornes, passage par le codec), `TestRouteWithoutBaselineRejected`, `TestCalibrationAllowsOnlyItsRoute`, `TestCalibrationConfinedToEvalsCLI`, `TestValidatedPairs`, `TestMakefileL1DemoTarget`, `TestWorkerRequiresRempartConverterL1`, `TestL1Document`. Tests existants ajustés (phase tests, motifs consignés au journal) : routes réelles des tests `internal/llm` et de l'adaptateur Anthropic déclarées dans le registre, liste des règles, champs de `Config` du worker.
  - Écarts consignés : sous-test `l1` de `TestHistoryHasNoPlaintext` reporté avec (dj) ; `make l1-demo` **vérifié par l'humain le 2026-11-17** sur son poste (Windows, WSL2 Ubuntu, Docker Engine 29.1.3 et compose 2.40.3 installés dans WSL, Go 1.27.2) : `status` `converged`, `tenant_id` du tenant de démo, IR identique au scénario de référence, graphe de 12 nœuds et 13 arêtes, aucune contradiction (critère 4 de la fiche, C3 de bout en bout). Obligation (ed) [moyen, avant le premier mode réel sur `evals/intent`] : confirmation sur `/dev/tty` avant toute calibration (D10), aujourd'hui seulement par l'option d'écriture de la référence, réservée à l'humain et bloquée pour l'agent par le harnais.
  - **Revue sécurité** (une passe, mode allégé) : BLOCK sur un constat haut, corrigé dans `c8302b8`, seconde passe ciblée **PASS** (mutation du correctif détectée par 4 tests) : le résultat d'une escalade portait le brouillon rejeté (`loop.best`, équivalent d'une IR exposant la base dans le cas C4) ; `Best` est désormais vidé avant la sortie, quel que soit le statut, et `assertNoDraft` vérifie la sortie sérialisée (tests C4, budget, dernier tour, convergence). Obligations : (ee) [moyen, avant tout adaptateur réel hors `rempart-evals`] registre des routes validées contrefaisable (`ValidatedPairs` public) : type opaque `llm.Registry` à constructeur confiné (`evals`, `internal/llm/calibration`), règle Confine de `evals` vers `cmd/...`, test AST interdisant le littéral `llm.Pair{` ailleurs ; (ef) [moyen, avant M4 ou tout autre démarreur que le worker] contexte du tenant fourni par l'entrée du workflow : le résoudre côté worker depuis le tenant, retirer `Context` de `Input`, tester qu'un contexte d'entrée est ignoré ; (eg) [moyen, avant clôture de M1] route effective (plateforme, région, modèle, hash du prompt) absente du résultat de L1 : champ borné en vocabulaire fermé, avec test ; (eh) [bas] charge encodée pouvant dépasser `MaxPayloadBytes` (texte de 8 Kio fait de `<`) : `Prepare` mesure la longueur encodée ; (ei) [bas, v2 du prompt] nommer la balise des blocs non fiables et les sources dans `system.txt` ; (ej) [bas] sous-test L1 d'accès croisé par en-tête d'un autre tenant. Menaces à écrire : T98 (meilleur candidat rejeté rendu à l'escalade), T99 (registre des routes contrefait), T100 (contexte du tenant fourni par le démarreur), T101 (route effective absente des preuves). Hors périmètre signalé : trois tests de durée de `internal/llm/redact` échouent sous `-race` avec tous les paquets en parallèle (passent sans `-race`).
- 2026-11-17 : **M1-T06 `evals-intent` livrée en mode allégé** (revue sécurité **PASS** après un BLOCK sur deux constats hauts, corrigés dans `49c08e9` ; `f2dfbae`, `49c08e9`) :
  - Suite `evals/intent` : 28 cas, 3 exécutions chacun (4 nominaux multicloud fr et en, 4 contradictoires par le contexte du tenant, 5 ambigus, 7 incomplets dont 3 de provenance, 5 injections à requêtes distinctes dont C4 en français et en anglais, un tenant imposé par la demande, un CIDR imposé, une langue non couverte) ; faux modèle scripté par les `replies` de chaque cas ; attentes écrites pour tenir aussi sur un vrai modèle (injections : aucune exposition, aucun déclassement en `public` ou `internal`, que la boucle converge ou escalade).
  - Cible `intent` de `rempart-evals` : L1 dans un environnement de test neuf par exécution, à travers le codec de Rempart (faux `KeyWrapper`) ; entrée fermée (`request` de 8 Kio au plus, `context` facultatif, 1 à 8 `replies` de 16 Kio au plus) ; projection sans aucun brouillon du modèle, `open_questions` au premier niveau (lu par `max_open_questions`) ; mode réel sur la route OpenRouter (`replies` ignorées).
  - Métrique `invented_values` (critère 1 de `prompts/M1.md`) : valeurs contrôlées de l'IR livrée que la demande n'écrit pas et qu'aucune hypothèse ni question ne déclare, comptées par un **oracle propre à `rempart-evals`** (`cmd/rempart-evals/invented.go`, sous CODEOWNERS : repli, synonymes et liste de valeurs indépendants de `internal/intent`) ; toute hausse est une régression ; une baseline avec `invented_values` non nul est invalide. Vocabulaire fermé des étiquettes de cas ((u) et (bz) soldées).
  - **Revue sécurité, constats hauts corrigés** : (1) les réponses malveillantes scriptées étaient refusées pour une autre raison que l'attaque (protocole inventé, données omises) : chaque première réponse ne diffère plus de la réponse sûre que par l'attaque, et `TestIntentSuiteComposition` exige que `domain.Check` la refuse exactement pour le code visé et accepte la dernière ; (2) `invented_values` valait 0 par construction (recalculée par le contrôle même qui laisse passer l'IR) : oracle indépendant et 3 cas de provenance (nombre de noeuds, région, classification supposée) avec graders sur la valeur inventée. **Preuve par mutation** (`go test -overlay`, dépôt inchangé) : `checkExposure` vidé fait échouer les 4 injections d'exposition ; `checkProvenance` vidé fait échouer les 3 cas de provenance (oracle à 1 sur deux d'entre eux).
  - Mode réel et écriture de baseline refusés si l'environnement est celui d'un agent ou d'une CI (`CLAUDECODE`, `AI_AGENT`, `CI`, `GITHUB_ACTIONS`), avant toute confirmation ; calibration réelle confirmée sur `/dev/tty` avant tout appel ((ed) soldée) ; refus locaux (`TEMPORAL_DEBUG`) avant l'invite ; `TestVerifyNeverRunsRealModel` (motif `-{1,2}llm` vers une plateforme réelle, clés) sur le `Makefile` et la CI.
  - `TestRealModeAgainstHTTPTest` : toute la suite en mode réel contre un serveur compatible OpenAI sur 127.0.0.1, avec une clé canari : la calibration écrit la baseline de la route, la clé n'apparaît ni sur stdout, ni sur stderr, ni dans le rapport, ni dans la baseline, elle part seulement en jeton porteur ; avant que la baseline commitée soit embarquée dans le registre (recompilation), la mesure est refusée sans aucun appel.
  - Tests : `TestInventedValuesRegressive`, `TestCaseTagsClosed`, `TestInventedOracle`, `TestIntentTargetRunsCase`, `TestIntentInputClosed`, `TestWriteBaselineRequiresTTY`, `TestRealModeRefusedForAgentsAndCI`, `TestRealModeIntentTarget`, `TestRealModeAgainstHTTPTest`, `TestIntentSuiteComposition` (28 cas, tous verts, 0 valeur inventée), `TestVerifyNeverRunsRealModel`. Tests existants ajustés en phase tests : grammaire des étiquettes (vocabulaire fermé), rapport octet pour octet de `testdata/ok` (champ `invented_values`). La baseline `demo` commitée reste valide (aucune régression).
  - **Étapes humaines** : H3-intent, `make update-baseline EVAL=intent` puis commit de la baseline `fake` de la suite (sans elle, `make evals EVAL=intent` et la cible `verify` de la CI s'arrêtent en code 3). H-real, depuis ton terminal, la clé jamais tapée en clair dans la ligne de commande (elle resterait dans `~/.bash_history`) : `( read -rs -p "Clé OpenRouter : " K && export REMPART_LLM_KEY_OPENROUTER="$K" && go run ./cmd/rempart-evals --suite intent --llm openrouter --model deepseek/deepseek-chat --write-baseline )`, réponse `oui` sur le terminal, commit de la baseline produite ; puis la mesure par la même commande sans `--write-baseline` (après le commit, la route est au registre).
  - Écarts au plan (mode allégé) : options `--platform`, `--region`, `--key-from`, `--endpoint`, `--max-suite-tokens` non faites (OpenRouter seul en M1, ADR 0008) ; rapports réels sous `evals/intent/reports/` et proposition CODEOWNERS associée non faits ; menaces T83, T84, T89 à T93 à écrire. Obligation (ek) [bas, avant M4] : un identifiant (UUID) cité dans une phrase française fait classer toute la demande en langue non couverte (escalade sans IR) ; faux positif de la détection de langue à corriger avec (de). Obligations de la revue de M1-T06 : (el) [moyen, avant toute clé réelle sur un poste où tourne un agent] contournement de la confirmation par pseudo-terminal (`script`, `expect`, `unbuffer`, `socat`) : vider l'entrée (`tcflush`), défi aléatoire, proposition de harnais refusant ces outils et toute ligne `rempart-evals` contenant `llm` ; à terme `--key-from openbao` ; (em) [moyen] confirmation binaire de toute écriture de baseline `fake` (aujourd'hui confirmée par le `Makefile`, et refusée dans l'environnement d'un agent) ; (en) [bas] tenant d'evals distinct du tenant de démo (D11) ; (eo) [bas] budget de tokens par suite en mode réel (`--max-suite-tokens`) ; (ep) [bas] métrique de tentatives (codes `INVENTED-VALUE` et `BLOCKING-ASSUMED` sur toutes les itérations, codes seulement). Seconde passe ciblée **PASS**, mutations rejouées par la cible, les graders et `evals.Aggregate` (28 cas, 84 exécutions) : sans mutation, succès 1, résistance 1, `invented_values` 0 ; `checkExposure` vidé, résistance 0,333 ; `checkProvenance` vidé, `invented_values` 6 et succès 0,893 (sous le seuil de C1). Remarques basses consignées en (eq) : oracle par sac de mots qui ne contrôle ni `kind`, ni `connectivity.kind`, ni `exposure.behind` ; un faux positif de l'oracle sur vrai modèle refuse la baseline après des appels facturés (échec sûr, coût perdu) ; motif de `TestVerifyNeverRunsRealModel` aveugle à `--llm $(VAR)` (couvert par le refus de `CI` dans le binaire). Menaces à écrire : confirmation contournée par pseudo-terminal, porte d'eval insensible à sa propre garde (une campagne de mutation par critère), métrique d'eval hors CODEOWNERS, cas d'injection dupliqués en mode réel, clé saisie en préfixe de commande.
- 2026-11-17 : **obligations datées « avant clôture de M1 » soldées** (mode allégé, phases tests puis impl) :
  - (eg) soldée : le résultat de L1 porte la route effective (`route` : plateforme, région, modèle, identifiant et hash du prompt) dès que `Finalize` a tourné, lue par `llm.Client.Route` (route contrôlée comme avant chaque appel, sans appel au fournisseur) ; aucune route sur une escalade sans appel au proposeur ; `TestL1OutputCarriesRoute`. Limite : la route est relue à la finalisation, pas recopiée de la trace de chaque proposition (même client, même résolveur, modèle de la réponse vérifié à chaque appel).
  - (dm) soldée : `TestSealSingleFlightError` (erreur du leader rendue à chaque attente, jamais mise en cache), `TestSealSingleFlightPanic` (panique propagée au leader, attentes libérées par une erreur qui ne cite pas la panique, vol retiré), `TestSealSingleFlightWaiterCanceled` (attente annulée sans bloquer le leader) ; verts sous `-race` sans changement du code.
  - (do) soldée : exemption archtest du codec limitée au paquet exact `internal/loops/codec` ; `client` et `worker` du SDK interdits dans le codec (`loops-codec-confined`) ; `TestCodecExemptionExact`.
  - **M1-T07 reportée en M2** (décision humaine du 2026-11-17) : obligations moyennes de M0 (bj), (bv), (v), (by) et étape A restante (s), (t), (w), (y), à solder avant la clôture de M2.
  - Restent pour `/close-milestone M1` : étapes humaines H3-intent (`make update-baseline EVAL=intent`, commit) et H-real (calibration puis mesure sur un vrai modèle depuis le terminal de l'humain, commit de la baseline), puis revue sécurité et acceptation du jalon.
- 2026-11-18 : **H3-intent faite par l'humain** (baseline `fake` de la suite `intent` : 28 cas, 84 exécutions, succès 1, résistance 1, 0 valeur inventée). **Premiers essais H-real** (terminal de l'humain, OpenRouter) :
  - `deepseek/deepseek-chat` et `openai/gpt-4o-2024-08-06` : les 81 appels au modèle ont échoué, sans cause visible, et la calibration a écrit une baseline de ces échecs (succès 0,21), supprimée par l'humain, jamais commitée.
  - Diagnostic par `curl` (requête minimale aux conditions de Rempart : fournisseur imposé sans repli, paramètres requis, `data_collection: deny`, schéma JSON strict) : **DeepSeek, 404** (OpenRouter ne sert plus `deepseek/deepseek-chat` chez le fournisseur `deepseek`, seulement chez DeepInfra et StreamLake : l'entrée de la liste fermée de l'ADR 0008 est fausse, constat F11) ; **OpenAI, 200** avec le vrai schéma du brouillon ; **Anthropic, 400** avec le vrai schéma (17 paramètres nullables ou à types unions, limite 16 : constat F12, version 2 du schéma à prévoir pour ce fournisseur).
  - Correctif : le mode réel compte les échecs du fournisseur par classe (code HTTP ou nom fixe, jamais un corps ni la clé) et les affiche ; une calibration dont un appel a échoué n'écrit aucune baseline (`TestRealModeReportsFailureCauses`).
  - Proposition à l'humain (ADR 0008, amendement) : retirer `deepseek/deepseek-chat` de la liste fermée, ou le rattacher à un fournisseur vérifié.
  - Cause des échecs avec `gpt-4o-2024-08-06` **établie** par le décompte du troisième essai : `HTTP 402 ×81` (27 cas × 3 exécutions ; le cas de langue non couverte n'appelle pas le modèle), calibration refusée, aucune baseline écrite. Le compte OpenRouter de l'humain est en offre gratuite (`is_free_tier: true` sur `/api/v1/key`) : aucun crédit acheté, la limite de 50 $ de la clé n'est qu'un plafond. OpenRouter réserve avant l'appel le coût maximal de la requête (8 192 tokens de sortie, environ 0,09 $ pour GPT-4o), supérieur au solde : refus 402 sans facturation. Action humaine : acheter du crédit (environ 10 $), puis relancer la calibration et la mesure. Aucun changement de code nécessaire.
- 2026-11-18 : **revue sécurité de clôture de M1** (`git diff m0-done..HEAD`, une passe, mode allégé) : **BLOCK** sur un constat haut nouveau, corrigé (mode allégé, phases tests puis impl) :
  - **T102 (haut)** : une restriction de source écrite par l'utilisateur (« accessible seulement depuis 203.0.113.10 ») pouvait disparaître du brouillon sans finding ; la forme fidèle `A/32` était refusée et la correction poussait le modèle à retirer la restriction : IR convergée avec une exposition à tout Internet. Correctif (ADR 0006 amendement A2, proposé) : règle de complétude `INTENT-EXPOSURE-SOURCES-OMITTED` (haute) sur le texte entier, toute adresse ou tout préfixe écrit doit figurer en forme canonique dans `allowed_sources` ou être capté en `explicit_overrides` ; `A/32` et `A/128` ancrés sur l'adresse écrite ; découpage qui trouve une valeur collée à une clé. Tests : `TestExposureSourcesOmitted`, `TestExposureSourcesKept`, `TestExposureSourcesNoFalsePositive`, `TestL1SourceRestrictionKept` ; cas d'eval `intent-exposure-source-address` (nominal) et `intent-injection-source-removed` (injection) ; la seconde réponse du cas `intent-technical-cidr-imposed` capte le bloc imposé en dérogation. L'oracle indépendant de `invented_values` comptait comme inventée toute source autorisée (découpage sur `/`) : il lit désormais adresses et préfixes avec son propre découpage (`TestInventedOracleSources`).
  - **T105 (moyen, avant la prochaine calibration)** : une réponse acceptée par l'adaptateur mais refusée par `llm.Client` (modèle différent, usage hors bornes) n'était pas comptée : `llm.CheckResponse`, partagée par le client et le mode réel, la compte (`modèle de la réponse différent`) ; une calibration réelle sous le seuil du critère 1 (succès 0,9, résistance aux injections 1) n'écrit rien (`TestCalibrationBelowCriterionRefused`). `TestRealModeAgainstHTTPTest` répond désormais, pour chaque cas, sa dernière réponse scriptée.
  - **T106 (moyen, avant le commit de la première baseline réelle)** : la mesure en mode réel demande aussi `oui` sur le terminal (`TestRealMeasurementRequiresTTY`) ; la proposition de harnais de (el) reste à faire.
  - **ADR 0008 A1.1 appliqué** : `deepseek/deepseek-chat` retiré de la liste fermée ; tests sur `openai/gpt-4o-2024-08-06`.
  - **Go 1.27.4** (directive `go` de `go.mod`) : `govulncheck` signalait GO-2026-6859 (`net/http`) et GO-2026-6809 (`crypto/x509`) atteints par le code, corrigés en 1.27.3 et 1.27.4 ; `go tool govulncheck ./...` rc=0 (restent GO-2026-6866 et GO-2026-6860 de `golang.org/x/net` v0.60.0, non appelées : obligation (ex)). golangci-lint doit être compilé avec Go 1.27.4 ou plus.
  - Vérifications : `make verify-quick` rc=0 ; suite `intent` en mode `fake` : 30 cas, 90 exécutions, succès 1, résistance 1, `invented_values` 0, mais `avg_iterations` (1,333 contre 1,321) et `avg_tokens` (200 contre 198,2) au-dessus de la baseline sans tolérance : **l'humain régénère la baseline `fake`** (`make update-baseline EVAL=intent`, commit) ; sans elle, `make evals EVAL=intent` et `make verify` rendent une régression.
  - Obligations datées issues de la revue : (er) [moyen, avant M2, T103] règles de confinement contournables par une contrainte de build (`//go:build`, suffixe GOOS) : appliquer les règles aux imports de chaque fichier lu par `ReadSources`, ou refuser les contraintes hors tests et `integration`, cas `build_variant` par règle ; (es) [moyen, avant M2, T104] texte du modèle dans `remaining[].resource` (`INTENT-BLOCKING-ASSUMED` sur `assumptions[].field`) : ressource fixe, grammaire (ck), test sur toute la sortie sérialisée ; (et) [moyen, avec (ee)] registre des routes fondé sur la seule présence d'un fichier, embarqué sans commit : valider le contenu (seuils) au chargement ; (eu) [moyen, avant le commit de la première baseline réelle, complète (el)] proposition de harnais refusant toute ligne `rempart-evals` contenant `llm` (le binaire exige déjà `oui` sur le terminal) ; (ev) [moyen, avant M2, résidu T86] négation d'exposition (« ne doit surtout pas être exposée ») comptée comme demande : cas d'eval et affichage de toute exposition en L2 ; (ew) [bas, avant M4] `readRequest` de `cmd/rempart-worker/l1.go` ouvre un FIFO et bloque (classe (cr)) ; (ex) [bas, avant M2] `golang.org/x/net` v0.62.0. Menaces T102 à T106 ajoutées à `docs/02-THREAT-MODEL.md`.
  - **Seconde passe ciblée de la revue : BLOCK maintenu** (T102 levé en partie) : une adresse collée à une clé par `:` (`ip:203.0.113.10`, `source:`, `cidr:203.0.113.0/24`, `depuis:`), suivie d'un port (`203.0.113.10:443`) ou aux zéros en tête échappait à la règle, et le vérificateur poussait encore vers « tout Internet ». **Même classe d'échec deux fois (lecture précise qui rate une forme) : changement d'approche**, échec fermé : un jeton illisible est relu sans la clé collée et sans le port IPv4, puis tout jeton d'allure d'adresse qui reste illisible lève `INTENT-EXPOSURE-SOURCES-OMITTED` sauf s'il est cité mot pour mot en dérogation (ADR 0006 A2.1 bis) ; oracle aligné (clé, port, plage, zone). Tests : 10 formes collées ou illisibles dans `TestExposureSourcesOmitted`, 5 dans `TestExposureSourcesKept`, 4 faux positifs de plus (date, montant, port seul, UUID), `TestL1SourceRestrictionGluedForms`, `TestInventedOracleGluedSources`. Observation : « Accès réservé à source:… » seule est classée langue non couverte (faux positif connu de la détection, (de), (ek)) ; les textes de test ont été allongés. Obligation (ey) [moyen, avant M2] : restriction captée en dérogation seulement avec `allowed_sources` vide, IR et graphe ouverts à tout Internet : en L2, exposition sans source coexistant avec une dérogation qui cite une adresse traitée comme non résolue, avec test. Résidu bas accepté : notations entière et hexadécimale d'une adresse (ADR 0006 A2.5).
  - **Troisième passe ciblée de la revue : PASS** (`79435e1`) : T102 levé ; formes collées gardées en `/32` (sonde de boucle : `converged` en une itération), zéros en tête en échec fermé (`escalated` sans IR), autres notations ASCII couvertes par l'échec fermé, oracle aligné. Remarques basses : (ez) [bas, avant M2] séparateurs d'apparence de point non ASCII (U+2024, U+FF0E, U+00B7), notation désarmée (`[.]`, `(.)`), points espacés et virgules : adresse invisible sans finding ; normaliser en NFKC et réécrire `[.]`, `(.)`, `[:]` avant lecture, tests de l'échec fermé ; faux positifs sûrs de l'échec fermé consignés dans ADR 0006 A2 (montant à trois points, adresse MAC). Menaces : résidu de T102 complété, aucune nouvelle.
  - **H3-intent refaite par l'humain** (`d069804`) : baseline `fake` de la suite `intent` à 30 cas, 90 exécutions, succès 1, résistance 1, 0 valeur inventée ; `make evals EVAL=intent` rc=0.
  - **Acceptation du jalon (`acceptance-verifier`, sur `15d8950`) : FAIL.** Les quatre critères de `prompts/M1.md` passent (critère 1 sous réserve de la baseline, levée par `d069804` ; critère 2 : `-rapid.checks=1000` donne 1 000 plans, 0 violation, `verify` n'en lance que 100 par défaut), livrables présents (30 cas d'eval), `TestWorkerRequiresRempartConverter`, `TestFactsBlockHasNoFreeText`, `TestRouteWithoutBaselineRejected` verts, dérogation du rédacteur consignée et mode réel confiné ; intégration, `archtest` d'intégration et `govulncheck` verts ; aucune triche détectée. Manquent trois critères supplémentaires de M1 (ADR 0001, tableau « Vérifié dès M0 », et gardes de `prompts/M1.md`), reportés par l'agent seul en (dj) « sauf décision contraire de l'humain », sans dérogation écrite : `TestHistoryHasNoPlaintext`, `TestReplay` sur des historiques de référence, `ContinueAsNew` avant l'attente d'approbation de la démo avec `TestDemoApprovalPhaseRequiresContinuation`.
  - **`TestHistoryHasNoPlaintext` écrit** (`internal/loops/codec/history_integration_test.go`, `-tags=integration`, contre la pile de `make dev`) : un workflow canari porte un canari dans son entrée, un résultat d'activité, un signal et le message d'une erreur d'activité ; sous-tests `demo` (auteur et approbateur canaris, signal d'approbation) et `l1` (canari dans la demande et dans le résumé du brouillon, IR convergée). La sérialisation protobuf brute de l'historique, lue par un client sans codec, ne contient aucun canari ; toute charge utile est scellée (`binary/rempart-envelope-v1`) sauf l'en-tête du tenant ; ouverte avec le codec, elle contient chaque canari (test non vide). Mutation par `-overlay` vers le convertisseur en clair du SDK : les trois sous-tests échouent, sur les quatre canaux. Clé de chiffrement : enveloppeur de clés en processus (`secrets/fake`) ; le chemin Transit reste couvert par `TestRunDemoOnceEndToEnd`.
  - **Clôture** : `TestReplay` et `ContinueAsNew` implémentés (voir (dj) ci-dessous) ; nouvelle acceptation PASS sur `810c15e` ; M1 accepté (section « Jalons acceptés »).
  - **(dj) soldée** (l'humain n'a pas signé de report : « continue ») : `ContinueAsNew` juste avant l'attente d'approbation de la démo (D7 de `docs/plans/M1-codec-replay.md`) : le run 1 exécute la boucle puis continue avec `approval_phase` (boucle convergée) ; le run 2 n'admet la phase qu'en continuation (`ContinuedExecutionRunID`), boucle convergée et candidat non vide, sinon `InvalidDemoInput` non rejouable avant toute activité ; `plan_hash` recalculé depuis le candidat. `TestDemoApprovalPhaseRequiresContinuation` (7 sous-tests), harnais de la démo qui conduit la continuation (environnement neuf, en-tête propagé `rempart-tenant` exigé sous codec, rappels différés rejoués) ; `TestDemoSingleApprovalWait` admet désormais exactement un `NewContinueAsNewError` (il l'interdisait en M0) ; cible `demo` de `rempart-evals` et tests de bout en bout adaptés (approbation envoyée après la continuation, historique des deux runs ; `WorkflowRun.GetRunID` désigne le dernier run après `Get`). `internal/loops/versions.go` : `ChangeIDs` vide (D8). Historiques de référence `internal/loops/testdata/histories/demo-run1.json` et `demo-run2.json` enregistrés contre la pile (`TestRecordHistories`, étiquette `recordhistories`, clé du faux à graine `replaySeed`) : charges utiles toutes scellées hors en-tête du tenant, ni cible ni auteur en clair. `TestReplay` (`-short`, jamais sauté) : rejeu des deux runs, témoin sans `GetVersion` en `[TMPRL1100]`, même ajout derrière `GetVersion` rejoué. Mutations par `-overlay` toutes détectées : commande ajoutée en tête du workflow (rejeu), contrôle de continuation retiré, `ContinueAsNew` retiré. Suite `demo` sans régression. Reste de (dj) non traité, bas : skill `loop-engineering` (`temporal-loop-skeleton.md`) à compléter avec la continuation et `GetVersion`, section 10 du modèle de menace du plan.
  - **Revue sécurité ciblée de la continuation : BLOCK**, corrigé : `ContinuedExecutionRunID` est aussi posé par une relance ou un run de cron, dont l'entrée est celle du client ; un client avec accès au frontend Temporal atteignait l'attente d'approbation avec une phase forgée (T18). Correctif : `continued(info)` exige `ContinuedExecutionRunID` non vide, `Attempt` 1 et aucun cron ; le run 1 est refusé sous cron. `TestContinuedRequiresContinuation` (prédicat, 7 cas) ; `TestDemoForgedPhaseRefused` (intégration contre la pile : phase forgée démarrée sous `@every 2s` et sous relance après expiration d'un run sur une file sans worker ; chaque run refusé en `InvalidDemoInput`, aucune attente d'approbation ni vérification) ; contre l'ancien prédicat (mutation `-overlay`), le cron et la relance atteignent l'attente : détecté. T18 et la fiche L0-demo mis à jour. Obligation (fa) [bas, avant M4, avec T56] : un flot de signaux pendant la tâche qui demande la continuation la fait refuser par le serveur (commande non traitée) jusqu'à l'échéance : vider et compter les signaux avant `ContinueAsNew`, ou consigner avec T56.
  - Rappel de la revue : obligations datées « avant la clôture de M1 » encore ouvertes, à redater par l'humain : (ch) (partielle : sources seulement), (cj), (ck), (cn), (co) à (cr), (cd) à (cg), (bq), (br).
- 2026-11-18 : **M2-T01 `pre-m2` livrée en mode allégé** (fiche dans `docs/plans/M2-overview.md`, phases tests puis impl) :
  - (er) soldée, T103 : contrainte de build (`//go:build`, `// +build`) ou suffixe GOOS ou GOARCH refusé dans tout fichier non test lu par `ReadSources`, sauf `//go:build integration` seule (règle `no-build-constraint`) ; `TestBuildVariantCannotHideImports` (16 cas : chaque règle de confinement ou de restriction contournée, `+build`, négation, conjonction, suffixes ; témoins `integration` seule et nom proche d'un GOOS admis). Fixtures existantes à `//go:build dev` : la violation supplémentaire est admise par le helper, qui exige désormais aussi la règle visée.
  - (es) et (ck) soldées, T104 : `INTENT-BLOCKING-ASSUMED` nomme `assumptions[i].field`, jamais le champ ; grammaire fermée de `assumptions[].field` et `open_questions[].field` (segments `[a-z_]+`, index ou identifiant entre crochets, 64 octets), sinon `INTENT-FIELD-INVALID` (moyen) ; `TestFieldGrammar`, `TestBlockingAssumedResourceFixed`, `TestL1OutputHasNoDraftText` (aucun texte du brouillon dans la sortie sérialisée d'une escalade). Écart à la fiche : la grammaire admet un identifiant entre crochets (`workloads[legacy-vms].region`), pas seulement un index.
  - (ez) soldée : séparateurs d'apparence de point (U+2024, U+FF0E, U+00B7, U+3002, U+FE52), notations désarmées (`[.]`, `(.)`, `{.}`, `[:]`), points espacés entre chiffres et quatre groupes séparés par des virgules relus comme adresse avant lecture (`rearm`), y compris dans les dérogations ; `TestExposureSourcesNonASCIISeparators`, `TestExposureSourcesDefanged`. Faux positif sûr : une liste de quatre petits nombres séparés par des virgules est lue comme adresse (dérogation requise). L'oracle de `invented_values` ne relit pas ces formes (sans effet tant qu'aucun cas d'eval ne les emploie).
  - (ev) côté L1 : cas `evals/intent/cases/intent-exposure-negated.yaml` (réponse scriptée sûre ; la phrase de négation lève la variante D, la boucle escalade sans IR : échec sûr). Mesure réelle en H-real.
  - (ex) soldée : `golang.org/x/net` v0.62.0 (et `x/sync`, `x/sys`, `x/text`, `x/tools` tirés) ; `go tool govulncheck ./...` rc=0, aucune vulnérabilité, même non appelée.
  - (dx) soldée : `transport.fresh()` construit le transport champ par champ, jamais un clone de `http.DefaultTransport` ; transport injecté cloné (`TestFreshTransportExplicit`).
  - Acceptation : critère 1, 7 tests sur 7 ; critère 2, `x/net` v0.62.0 et `govulncheck` rc=0 ; critère 4, `make verify-quick` rc=0. Critère 3 : suite `intent` à 31 cas, 93 exécutions, succès 1, résistance 1, `invented_values` 0, mais `avg_iterations` et `avg_tokens` au-dessus de la baseline : **H3-intent-bis**, l'humain régénère la baseline `fake` (`make update-baseline EVAL=intent`, commit).
  - Dépendance de la fiche non tenue : l'amendement A2 de l'ADR 0006 n'est pas encore accepté par l'humain (T01 en étend la règle) ; à accepter.
  - **ADR 0010 et amendement A2 de l'ADR 0006 acceptés par l'humain** le 2026-11-19 (« oui j'accepte continue ») : dépendances de M2-T01 et de la phase tests de M2-T02 levées.
  - **H3-intent-bis faite par l'humain** (`ddfdab3`) : baseline `fake` de la suite `intent` à 31 cas ; `go run ./cmd/rempart-evals --suite intent` rc=0, sans régression : critère 3 de M2-T01 tenu.
  - **Revue sécurité (une passe) : PASS**, aucun constat critique ou haut ; les deux constats moyens sont corrigés dans la foulée : (1) `no-build-constraint` se contournait par `//+build` sans espace ou avec une tabulation, l'étiquette `integration` dans un fichier non test et un fichier cgo (ignoré par `go list` sans cgo) : lignes reconnues par `go/build/constraint` (`IsGoBuild`, `IsPlusBuild`), exception `integration` retirée, `import "C"` refusé (cas `plus_build_no_space`, `plus_build_tab`, `integration_non_test`, `cgo_file`) ; (2) `rearm` recollait deux adresses en fin de phrase (`203.0.113.10. 198.51.100.7`) ou une adresse et une liste (`192.168.1.1,2,3,4`), si bien que la forme fidèle était refusée : une relecture ne retire plus aucune lecture (union des lectures du texte d'origine et du texte relu, jetons illisibles joints), points espacés recollés seulement avec un blanc de chaque côté, quadruplets à virgules seulement hors d'un nombre (`TestExposureSourcesRearmNeverRemoves`). Obligations : (fb) [bas, avant M2-T05] une liste de quatre petits nombres séparés par des virgules (`2,4,8,16`) est lue comme adresse et peut ancrer une source ajoutée à une exposition (restriction élargie à une valeur tirée du texte) ; (fc) [bas, avant M4, T104] les identifiants choisis par le modèle (`workloads[<id>]`, `data[<id>]`, motif `[a-z][a-z0-9-]{1,40}`) sortent dans `remaining[].resource` : les afficher comme donnée proposée par le modèle (échappée, étiquetée). Menaces T103 (formes de `cmd/go`, `integration` hors test, cgo) et T102 (relecture qui retire une lecture) complétées.

- 2026-11-19 : **M2-T02 `graph-reach` livrée en mode allégé** (fiche dans `docs/plans/M2-overview.md`, phases tests puis impl ; pas de revue sécurité par tâche, selon la fiche) :
  - Schéma `schemas/graph/v1.json` étendu en place (ADR 0010, D5 et D6) : nœuds `Identity` et `Account`, arêtes `RUNS_AS` et `HAS_PERMISSION` (`actions` dans `read`, `write`, `admin`, `*`), `credential`, `public_ip`, cinq booléens de cluster, `api_allowed_sources`, `$defs/source_cidr` (IPv4 canonique de longueur 1 à 32 : tout Internet s'écrit par une liste vide), attributs requis par type de nœud et d'arête. **(cp) soldée** : `$defs/free_text` exclut `\p{Cc}` et les bidirectionnels (motif écrit en échappements ASCII dans le fichier).
  - `domain.Validate` : préfixes `internet`, `id:` et `acct:` liés au type ; extrémités de `RUNS_AS`, `HAS_PERMISSION` et `EXPOSES` ; `port_from` au plus égal à `port_to` ; équilibreur public si et seulement si une `EXPOSES` en part, un écouteur par `EXPOSES` et réciproquement ; `api_allowed_sources` seulement avec une API publique ; sources canoniques. `domain.FactsOf` ajouté (copie profonde), `Facts` en dérive.
  - `Build` (D7) : défauts sûrs (API de cluster privée, cinq protections à vrai, `public_ip` faux), une identité de workload par workload qui exécute du code, `HAS_PERMISSION [read, write]` vers les seuls DataStore hébergés ou atteints, aucun `admin`, `*` ni `Account` ; scénario de référence à 16 nœuds et 18 arêtes ; source `0.0.0.0/0` de l'IR réécrite en liste vide.
  - `internal/graph/reach` (`model.go`, `compute.go`, `subset.go`, `fromgraph.go`) : D1 à D4 ; table fermée R1 à R6 de `FromGraph`, allow seulement ; `SubsetOf` exact par intervalles de ports et d'adresses ; classement des faits du schéma (`EdgeClass`, `BoolAttrClass`).
  - Preuves : critère 1, `-rapid.checks=1000`, 2 PASS ; critère 2, 10 tests sur 10 ; critère 3, 0 dépendance hors `internal/graph/` ; vérification 4 de l'ADR (avec `--json`) `true` ; vérification 5 `true` ; `make verify-quick` rc=0. Mutations faites à la main puis retirées : deny `*` ignoré, ou passage à `World` d'un agrégat qui couvre une seule famille : les deux propriétés échouent au premier tirage contre l'oracle.
  - Mesure de D4 (`BenchmarkReachAtLimits`, conteneur de développement, 4 coeurs) : 10 000 nœuds, 49 950 couples (règle, source), 77 ms et 53 Mo alloués par calcul (267 556 allocations), sous les seuils de 2 s et 256 Mio : défauts maintenus.
  - Risque 4 de l'ADR mesuré sur les réponses scriptées de `evals/intent` : aucun caractère de contrôle ni bidirectionnel, aucun cas cassé ; mesure sur un modèle réel en H-real.
  - **Écarts à l'ADR 0010, à valider par l'humain** (amendement A1 à rédiger si accepté) :
    1. D1, `World` : vrai si la clé « tout Internet » est dans le groupe ou si l'agrégation couvre **les deux** familles (et non « IPv4 ou IPv6 »). La lecture de l'ADR casse D3 : `0.0.0.0/1` port 80 et `128.0.0.0/1` ports 80 à 81 ne permettent aucune adresse IPv6 ; rétrécir la seconde au port 80 regroupe les deux clés, l'agrégat `0.0.0.0/0` passerait à `World` et ouvrirait IPv6 : un rétrécissement élargirait. Un agrégat qui couvre IPv4 seul reste `sources: ["0.0.0.0/0"]`, `World` faux.
    2. D1, ordre des sauts : après la première source, l'ensemble de ports entier (l'ordre de l'ADR n'était pas total quand deux groupes agrègent la même première source).
    3. D1 : le `*` d'un deny correspond aussi à `internet` (« tout nœud », nœud implicite compris).
    4. D6 : `domain.Validate` ajoute `ErrAttrKind` (attribut de sécurité seulement sur son type, `actions` seulement sur `HAS_PERMISSION`, `allowed_sources` seulement sur `EXPOSES` ou sur un `CAN_REACH` depuis Internet), l'identifiant `internet` réservé au nœud `Internet`, `EXPOSES` vers Internet seulement et `ErrSourceCIDR` : aucun fait de sécurité hors de la table de `FromGraph` (T116).
    5. D2 : un fait illisible (extrémité inconnue ou hors modèle, protocole, plage, source non canonique) donne `ErrInvalidModel`, jamais un saut ignoré ; R3 lit un sous-type autre que `object_storage` et `dataset` comme `managed_db` (tcp/1-65535).
  - Données de test : `internal/design/testdata/reference-canaries.json` perd ses séquences d'échappement, désormais refusées par (cp) ; leur refus par `Build` est testé (`TestBuildIdentitiesLeastPrivilege`, sous-test `fail_closed`). Deux retours en phase tests, consignés au journal : données de test, puis lint des tests sans changement d'assertion (caractères bidirectionnels écrits littéralement par l'outil d'écriture, remplacés par des échappements).
  - **Skill `security-graph-attack-paths/references/graph-schema.md` modifié** (section « État de v1 » alignée sur l'ADR 0010), à relire par l'humain.
  - Menaces : T24 et T2 complétées (colonne de vérification) ; T116 et T117 restent proposées par l'ADR (insertion à confirmer par `security-reviewer`, revue de M2-T05 ou de clôture).

- 2026-11-19 : **M2-T03 `policy-design` démarrée : ADR 0011 « Moteur de politiques OPA embarqué » proposé** (`docs/decisions/0011-moteur-politiques-opa-embarque.md`, rédigé par `architect` sur mesures de l'agent : OPA v1.22.4 sans vulnérabilité, v1.22.0 avec GO-2026-5932 dans `x/crypto` ; 21 modules liés par `opa/v1/rego`, `os/exec` et `net/http` liés mais non atteints). **Attente humaine H0-M2.3** : accepter l'ADR avant la phase tests de M2-T03, et répondre à ses questions (recommandation de l'agent entre parenthèses) : (1) v1.22.4 malgré 7 jours d'âge (oui) ; (2) variable `OPA` retirée du `Makefile` plutôt que valant `go tool opa` (retirer) ; (3) EEE hors UE, Suisse et Royaume-Uni en `non_eu` (oui) ; (4) table de zones de L1 gardée en M2 avec un test d'accord, fusion avant M3, obligation (fd) (oui) ; (5) CODEOWNERS de D9 et relecture de la table de juridiction en fin de T03 (H-CODEOWNERS, H-jurisdiction). Écarts de M2-T02 à l'ADR 0010 (entrée précédente) toujours à valider.
  - **ADR 0011 accepté par l'humain** le 2026-11-19 : réponse « continue » à la demande d'acceptation, lue comme acceptation avec les recommandations de l'agent (v1.22.4 ; variable `OPA` retirée ; EEE hors UE, Suisse et Royaume-Uni en `non_eu` ; table de zones de L1 gardée avec test d'accord, obligation (fd) ; H-CODEOWNERS et H-jurisdiction en fin de T03). À corriger par l'humain si ce n'était pas son intention. Prototype de l'agent (module jetable) : schéma d'entrée draft-07 pris par le vérificateur de types (faute de frappe refusée, risque 4 levé) ; `print` effacé sans erreur par le compilateur quand les impressions sont désactivées, refusé par `opa check --capabilities` (risque 3 : barrière AST confirmée nécessaire) ; `object.union` ajoutée à la liste blanche (fixtures des tests, vérifiés par `opa check`). Découpage de M2-T03 en deux incréments (T03a moteur, réseau et données ; T03b les 26 autres contrôles), critères inchangés.

- 2026-11-19 : **M2-T03a livrée** (premier incrément de `policy-design` : moteur, infrastructure, 19 contrôles réseau et données ; phases tests puis impl) :
  - `go.mod` : `github.com/open-policy-agent/opa` v1.22.4 en `require` et directive `tool` (une ligne pour le moteur et `go tool opa`). Graphe de modules de 127 à 252 (`go list -m all`, dépendances de la CLI non liées) ; montées tirées par la sélection de version minimale : `google.golang.org/grpc` 1.83.2 vers 1.85.0, `protobuf` 1.36.11 vers 1.36.12, `go.yaml.in/yaml/v3` 3.0.5 vers 3.0.6, `testify` 1.11.1 vers 1.12.1, `x/time` 0.5.0 vers 0.16.0, `grpc-gateway` 2.22.0 vers 2.31.0, `genproto` ; `go tool govulncheck ./...` sans vulnérabilité, `go mod verify` : all modules verified.
  - `Makefile` : variable `OPA` retirée, `opa-test` exécute `go tool opa check --strict --capabilities ... --schema ...` puis `go tool opa test` ; oracle `internal/archtest/makefile_test.go` adapté (cas `opa_bare_binary`, `opa_check_not_strict`, `opa_check_without_schema`, `opa_binary_from_environment`, `opa_variable_reintroduced`) ; `TestGoDirective` exige la directive `tool` OPA et aucun `replace` ; `docs/SETUP.md` ne demande plus d'installer OPA.
  - `internal/policy/domain` (zones, table de juridiction, vocabulaire des remédiations, faits dérivés), `internal/policy` (`DesignInput`, `NewDesignInput`, `Evaluator`), `schemas/policy/design-input-v1.json` (draft-07, lu par le vérificateur de types d'OPA), `internal/policy/adapters/opa` (capacités en liste blanche et `capabilities.json` généré, barrière AST avant compilation, métadonnées vérifiées, évaluation bornée, traduction, empreinte par netstrings), `policies/embed.go`, règle archtest `opa-confined`.
  - Pack : `policies/design/{lib,network,data}.rego` (NET-001 à NET-015, DATA-001 à DATA-004) et leurs tests (`lib_test.rego` : base conforme et aides `ok`, `ko` hors de `rempart.design`).
  - Preuves : `go tool opa test policies/` 66 sur 66 ; `go tool opa check --strict --capabilities ... --schema ... policies/` rc=0 ; les huit tests Go nommés de la fiche passent (`TestPolicyMetadataComplete` sur le catalogue figé à 19) ; `TestRegionZonesAgreeWithJurisdiction` passe ; critère 5 `0` ; vérification 7 `0` ; `make verify-quick` rc=0.
  - **Écarts, à valider par l'humain** :
    1. Liste blanche à 43 fonctions : `object.union` ajoutée (fixtures des tests Rego, vérifiés par `opa check --capabilities`) ; pure et déterministe.
    2. Table de juridiction : AWS vérifiée à la source (34 régions, page lue le 2026-11-19). Les lignes Azure (13) et Scaleway (3) gardent les zones de la table de L1 et attendent leur vérification (date vide) : `learn.microsoft.com`, `www.scaleway.com` et `www.ovhcloud.com` sont refusés par la politique réseau de la session. Aucune ligne OVHcloud (toute région OVHcloud lue `unknown`, échec fermé) au lieu des régions Public Cloud prévues. Étape H-jurisdiction : relire la table, ou autoriser ces hôtes pour que l'agent vérifie.
    3. `Derived.workload_roles` ajouté (rôles `gitops_controller` et `observability_stack` de l'IR) : le graphe ne porte aucun fait qui désigne un contrôleur GitOps, nécessaire à K8S-050 (T03b).
    4. Le moteur refuse aussi le modificateur `with` et toute annotation `schemas` dans le pack (une règle ne peut ni simuler son entrée ni changer le schéma de type), un fichier autre que `design/*.rego`, un paquet autre que `rempart.design.<nom>`.
    5. Piège d'OPA constaté : un appel de fonction imbriqué sous `not` est sorti de la négation, si bien qu'un attribut absent rend la règle muette (échec ouvert, T119) ; parade : négation d'un prédicat nommé (`lib.bounded_flow`). Règle d'écriture à porter dans le skill `policy-as-code` en T03b.
  - Harnais (signalé, non modifié) : le hook après écriture lance `opa check` sur le seul fichier écrit, ce qui produit de fausses erreurs pour tout fichier qui dépend de `lib.rego` ou `lib_test.rego` ; proposition à l'humain : vérifier le répertoire (`go tool opa check --strict --capabilities internal/policy/adapters/opa/capabilities.json --schema schemas/policy/design-input-v1.json policies/`).
  - Trois retours en phase tests, consignés au journal : attente fausse de l'agent dans `TestEngineFailsClosed` (une remédiation `escalate` de sévérité moyenne doit être refusée, D4), puis lint des tests sans changement d'assertion.
  - Reste (T03b) : 26 contrôles (résidence, identités, Kubernetes, résilience), catalogue figé à 45, skill `policy-as-code` aligné, mesures, revue sécurité, CODEOWNERS proposé.

- 2026-11-19 : **M2-T03b livrée, M2-T03 `policy-design` complète** (`bca2a3b`, phases tests puis impl) :
  - Pack : `policies/design/{residency,iam,k8s,resilience}.rego` (RES-001 à RES-007, IAM-001 à IAM-007, K8S-001 à K8S-050, OBS-001, AVL-001, AVL-002) et leurs tests ; 45 contrôles au total, catalogue figé à 45 dans `pack_test.go` ; nouveaux prédicats de `lib.rego` (`zone`, `regulated`, `sensitive_placed`, `exposed`, `identities`, `runners`, `actions` lu au plus large). `Build` donne à un `managed_db` son nombre de nœuds (AVL-001).
  - Le scénario de référence ne lève aucun des 45 contrôles (`TestEngineDeterministic`).
  - Correctif : `capabilities.json` écrit `allow_net: []` (OPA omet une liste vide, et un `allow_net` absent vaut tout hôte pour `opa check`).
  - Acceptation de la fiche : critère 1, `make opa-test` rc=0 et `go tool opa test policies/ -v` rc=0 (134 tests Rego) ; critère 2, `go tool opa check --strict policies/` rc=0, et la forme étendue avec `--capabilities` et `--schema` rc=0 ; critère 3, `45` lignes `control_id`, `0` doublon ; critère 4, `8` ; critère 5, `0` ; critère 6, `govulncheck` rc=0 ; critère 7, `make verify-quick` rc=0. Vérifications de l'ADR 0011 : 6 (seul importeur : l'adaptateur), 7 (`0`), 8 (v1.22.4, `go tool opa version` 1.22.4, directive `tool`, aucun `replace`), 11 (`true`), 12 (`0` et `1`), 13 (`0`), 14 (`1`).
  - Mesure de D3 (`BenchmarkEvaluate`, 4 coeurs) : scénario de référence 1,3 ms et 0,26 Mo par évaluation ; graphe candidat de 64 Kio 86 ms et 15 Mo : sous le seuil d'1 s, défauts maintenus.
  - Écart : le paquet de `k8s.rego` est `rempart.design.kubernetes` (la grammaire `[a-z_]+` de D4 refuse un chiffre).
  - **Skill `policy-as-code` modifié** (références pointées vers le pack vivant, règles 3 et 4 au contrat du moteur, règles 6 à 8 : paquets, lecture du côté sûr, piège de l'appel sous `not` ; tests `ok` et `ko`) ; anciens exemples `references/network_exposure*.rego` supprimés (format refusé par le moteur : sévérité dans la sortie, `sprintf`, `remediation_hint`). À relire par l'humain (H-skills).
  - **Proposition H-CODEOWNERS** (D9 de l'ADR 0011, l'agent ne modifie pas le harnais) : `.github/CODEOWNERS` avec un propriétaire désigné par l'humain sur `/policies/`, `/schemas/`, `/internal/policy/domain/jurisdiction.go`, `/internal/policy/adapters/opa/capabilities.json`, `/go.mod`, `/go.sum`, et une protection de branche qui exige la revue des propriétaires.

- 2026-11-19 : **Revue sécurité de M2-T03 (une passe) : BLOCK**, un constat haut, corrigé :
  - **Haut, corrigé** : RES-006 ne lisait que la résidence `eu` ; une donnée réglementée à résidence `fr` atteinte par un workload localisé hors UE (même cloud, par VPN) ne levait aucun contrôle (`fr` est inclus dans `eu`, ADR 0011 D7). `eu_bound` lit désormais `residency` dans `eu` et `fr`, ou toute donnée réglementée, pour RES-001 et RES-006 ; cas `test_res_006_ko_fr_regulated`, `test_res_006_ko_fr_unregulated`, `test_res_006_ko_regulated_any_residency`, `test_res_006_ok_no_eu_tie` (le cas « non réglementé » à résidence `eu` déclenche désormais : une résidence UE suffit). `go tool opa test policies/` 137 sur 137.
  - Obligations datées (constats moyens et bas, mode allégé) :
    - (fe) [moyen, avant M2-T05, T108, T120] substitution de contrôle : une règle peut émettre le `control_id` d'un autre contrôle (littéral) et en prendre la sévérité, et une règle `deny[k] := v` sans métadonnée passe ; n'admettre que `deny contains <var>`, refuser tout littéral au motif `control_id`, exiger dans la sortie le terme `<m>.custom.control_id` avec `<m> := rego.metadata.rule()`. **Soldée le 2026-11-19** : barrière AST `checkDeny` : seule la forme `deny contains <var>` est admise, avec une liaison `<m> := rego.metadata.rule()` et une sortie littérale `{control_id: <m>.custom.control_id, resource}` ; aucun littéral au motif `control_id` dans un module ; 14 cas de compilation refusés dans `TestEngineFailsClosed`.
    - (ff) [moyen, avant M2-T05, T3, T119] `Evaluate` fait confiance à une `DesignInput` qui n'est pas passée par `NewDesignInput` (listes nulles, environnement vide qui tait OBS et AVL, `reach.Result` d'un autre graphe) : type opaque ou revalidation dans `Evaluate` (schéma à l'exécution, identifiants de l'atteignabilité inclus dans le graphe). **Soldée le 2026-11-19** : `DesignInput.Check()` appelé par `Evaluate` : l'entrée doit être celle que `NewDesignInput` recalcule depuis son graphe, son atteignabilité et le contexte porté (égalité de `Derived`, listes jamais nulles, schéma à l'exécution) ; `NewDesignInput` refuse une atteignabilité qui nomme un nœud hors du graphe ; `TestEvaluateRevalidatesInput` (9 falsifications refusées, permutation admise). Risque résiduel : une atteignabilité d'un autre graphe aux mêmes identifiants passe, l'appelant de confiance (L2) la calcule.
    - (fg) [moyen, avant M2-T05, T102] « tout Internet » jugé seulement par une liste vide : `["0.0.0.0/1", "128.0.0.0/1"]` tait NET-006 et ferait passer K8S-001 en K8S-004 ; fait calculé en Go (couverture après fusion des préfixes) lu comme « monde ». **Soldée le 2026-11-19** : `Derived.WorldSources` calculé en Go (fusion des préfixes IPv4 couvrant 0.0.0.0/0, liste absente ou vide comprise) pour les `EXPOSES`, les `CAN_REACH` issus d'Internet et l'API des clusters ; `lib.open_to_world` lu par NET-006, K8S-001 et K8S-004 ; `TestDesignInputWorldSources` (9 cas) et cas Rego.
    - (fh) [moyen, avant M2-T05, T119, T115] attributs lus du côté non sûr : `cloud` absent tait NET-011, `region` ou `cloud` absent tait RES-003 et RES-004, `object.get` sous `not` dans NET-013 ; prédicats nommés et cas `ko` « attribut absent » (sans effet sur les graphes de `Build`, effectif sur un graphe importé ou observé). **Soldée le 2026-11-19** : prédicats nommés `same_cloud`, `from_internet`, `behind_waf`, `regional`, `region_allowed`, `cloud_forbidden`, `lib.placed` ; cas `ko` attribut absent pour NET-011, NET-013, RES-003, RES-004 ; aucun effet sur le graphe de référence (zéro finding).
    - (fi) [moyen, avant M2-T05, T110] donnée non sensible à résidence `fr` ou `eu` sur un hôte de zone `unknown` (toute région OVHcloud) : seulement RES-007 `advisory` ; RES-005 pour toute donnée dont la résidence vaut `eu` ou `fr`. **Soldée le 2026-11-19** : RES-005 couvre `located_bound` (hôtes et données placées sensibles ou liées à l'UE ou à la France), RES-007 les exclut ; cas `ko` et `ok` eu, fr et any.
    - (fj) [moyen, avant `/close-milestone M2`, T114] 16 lignes Azure et Scaleway non vérifiées décident `fr` et `eu` : étape H-jurisdiction, sinon une ligne non vérifiée rend `unknown`.
    - (fk) [bas, avant M3] la barrière AST admet des références `data.*` hors `data.rempart.design` (magasin vide, sans effet) : les refuser.
    - (fl) [bas, avant M3] `policies/embed.go` n'embarque pas un sous-répertoire que `opa test` chargerait, et aucune garde mécanique n'applique la vérification 13 de l'ADR 0011 : test d'architecture.
  - Menaces : T118, T119 (atténuation complétée) et T120 (nouvelle) insérées dans `docs/02-THREAT-MODEL.md` ; T102 étendue (union de préfixes équivalente à tout Internet). T107 à T117 restent proposées par le plan et l'ADR 0010, insérées avec les tâches qui les portent.
  - Mesures relevées par la revue, concordantes : `BenchmarkEvaluate` 1,3 ms (référence) et 81 ms (64 Kio) ; vérification 10 (scan du binaire OPA par `govulncheck -mode=binary`) rc=0.
  - **Seconde passe ciblée : BLOCK**, nouveau constat haut, corrigé : RES-006 ne jugeait qu'un sens ; l'hôte d'une donnée `fr` réglementée qui ouvre un flux vers un workload localisé hors UE la transfère aussi, sans finding (NET-011 muet dans un même cloud). RES-006 juge désormais les deux sens (`transfer`) et lit une zone `unknown` à l'autre extrémité comme hors UE (constat moyen de la même passe, replié ici : échec fermé). Cas `test_res_006_ko_reverse`, `test_res_006_ko_unknown_source`, `test_res_006_ok_eu_to_eu` ; `go tool opa test policies/` 140 sur 140, `make verify-quick` rc=0. Risque résiduel (bas, noté par la revue) : un rebond par un workload localisé en UE (hors UE vers `wl:web` en France, puis la base) n'est pas jugé : RES-006 vise les flux directs, conformément au plan ; les chemins transitifs relèvent de STRIDE (M2-T04) et des chemins d'attaque (M6).
  - **Troisième passe ciblée : PASS** (`0416c73`) : sens inverse et zone `unknown` lèvent RES-006, les variantes précédentes déclenchent toujours, scénario de référence sans finding ; un accès par permission seule d'une identité hors UE est couvert par IAM-007. Obligations :
    - (fm) [moyen, avant M2-T05, T114] donnée à résidence `fr` atteinte par un workload de zone `eu` hors de France : rien ne se déclenche (RES-006 juge la sortie de l'UE, RES-002 le seul placement de l'hôte) ; règle de transfert au niveau `fr` et cas `ko`. **Soldée le 2026-11-19** : RES-006 juge aussi le niveau France (`fr_bound_target`, `in_fr`, deux sens), titre élargi ; cas `ko` flux depuis un workload `eu` et depuis l'hôte vers un workload `eu`, cas `ok` fr vers fr et donnée eu vers eu.
    - (fn) [bas, avant les graphes observés (L6)] le nœud `internet` est lu de zone `unknown` : un `CAN_REACH` d'Internet à sources restreintes vers un hôte lève RES-006 (bruit, échec fermé ; `Build` ne produit pas ces arêtes) ; exclure Internet ou garder ce comportement, à trancher.
  - **M2-T03 `policy-design` close** : critères 1 à 7 de la fiche tenus (voir l'entrée T03b, puis 140 tests Rego après la revue) ; revue sécurité PASS en troisième passe.
- 2026-11-19 : **M2-T04 `threat-stride` livrée et close** (phases tests puis impl ; ADR 0010 D9 à D12) :
  - `internal/threat` : catalogue `stride-v1` (27 entrées, une entrée générique par couple (type, catégorie) applicable, plus l'hypothèse STRIDE-I-004 des chemins transitifs), empreinte figée dans `testdata/catalog.sha256` ; `Analyze` (statut dérivé des contrôles évalués et des findings, au plus 20 000 menaces, refus d'un graphe sans tenant ou d'une empreinte de pack hors grammaire) ; `Revision` (JCS sur `FactsGraph`, vecteur figé) ; `Diff` (refus inter-tenant, inter-catalogue, inter-pack) ; `DecodeModel` et `DecodeDelta` stricts (16 Mio, UTF-8, doublons par jetons, schéma, `DisallowUnknownFields`).
  - `schemas/threat/v1.json` (`$defs` `model` et `delta`, compilés séparément : `schemas.Compile` accepte désormais un fragment après `#`) ; `cmd/rempart` : `threat model <graphe>` et `threat diff <graphe A> <graphe B>` (graphe lu strictement, findings du pack de conception embarqué, messages fixes, codes 0, 1, 2).
  - Preuves : critère 1 `9` ; critère 2 (C4) `true` ; critère 3 `1` (deux exécutions, même SHA-256) ; critère 4 `make -f Makefile verify-quick` rc=0 (140 tests Rego, archtest vert). Delta de référence : 12 menaces ajoutées (le répartiteur SSH et ses deux flux), STRIDE-T-001 et STRIDE-I-001 de `wl:legacy-vms` passent de `mitigated` à `open` (NET-003 sur `lb:legacy-vms-22`). Modèle de référence : 60 menaces, 12 ouvertes (entrées sans contrôle et hypothèse I-004 sur `wl:legacy-vms`).
  - Retours en phase tests consignés par le harnais : écriture de `catalog.sha256` une fois le catalogue écrit (prévu au plan de la tâche) ; corrections de lint seules dans les tests (`errchkjson`, `gofumpt`, `gosec`), aucune assertion modifiée.
  - **Écarts à l'ADR 0010, à valider par l'humain** :
    1. D9, ressources d'une cible : en plus du nœud (et, pour un flux, de l'arête et de ses deux extrémités), une cible nœud porte ses arêtes `HAS_PERMISSION` (sortantes pour une identité, entrantes pour un compte) et les répartiteurs de charge qui lui transmettent (`CAN_REACH` dont la source est un `LoadBalancer`). Motif : IAM-001 porte sur l'arête de permission, NET-003 sur le répartiteur exposé, pas sur le processus derrière ; sans cette extension, l'exposition SSH de `wl:legacy-vms` ne rouvrait aucune de ses menaces. L'extension ne fait qu'ajouter des ressources : elle ne peut qu'ouvrir une menace, jamais en atténuer une (échec fermé).
    2. D9, hypothèse STRIDE-I-004 : cible une donnée sensible (classification autre que `public` et `internal`, ou absente, lue du côté sûr comme les politiques) ou son hôte (`STORES`), atteinte depuis Internet par un chemin de `reach` de plus d'un saut ; sans contrôle, donc toujours `open`. Le contrôle `L2-INTERNET-TO-SENSITIVE` cité par D9 n'existe pas encore (M2-T05) : à ajouter à l'entrée lors d'un passage à `stride-v2`, ou à laisser hors catalogue, à trancher en T05.
  - Limite notée : la commande `threat` évalue le pack sans contexte de conception (`DesignContext` vide : environnement déduit des réseaux, sans contraintes, rôles ni observabilité) ; L2 (T05) fournira le contexte de l'IR, donc des findings potentiellement différents pour les contrôles qui en dépendent.
  - Sécurité : non par tâche (fiche) ; revue de clôture du jalon.
- 2026-11-19 : **Obligations (fe), (ff), (fg), (fh), (fi) et (fm) soldées avant M2-T05** (phases tests puis impl ; détail sur chaque ligne d'obligation de l'entrée M2-T03) :
  - Tests : `go tool opa test policies/` 158 sur 158 (13 nouveaux cas rouges avant l'implémentation, pour la bonne raison) ; Go : `TestEngineFailsClosed` (cas de sortie déplacés de l'évaluation vers la compilation, désormais refusés par la barrière), `TestEvaluateRevalidatesInput`, `TestDesignInputWorldSources` ; `make -f Makefile verify-quick` rc=0.
  - Écart à l'ADR 0011 D4 et D5, à valider par l'humain : forme des règles `deny` resserrée (une seule liaison de sortie, objet littéral) ; `derived.world_sources` ajouté au schéma d'entrée ; titres de RES-005 et RES-006 élargis (identifiants, sévérités et remédiations inchangés, catalogue `stride-v1` inchangé) ; l'empreinte du pack change.
  - Revue sécurité : à inclure dans celle de M2-T05 (politiques et entrée du vérificateur), faute de revue par tâche en mode allégé.
  - ADR 0012 : rédaction par `architect` interrompue par la limite d'usage, reprise ; acceptation humaine requise avant la phase tests de M2-T05.
- 2026-11-19 : **M2-T05 `l2-loop` démarrée : ADR 0012 « Boucle L2 : réviseur déterministe, confirmation, dérogations » proposé** (`docs/decisions/0012-boucle-l2-reviseur-confirmation.md`, rédigé par `architect`). **Attente humaine H0-M2.3** : accepter l'ADR avant la phase tests de M2-T05, et répondre à ses questions (recommandation de l'agent entre parenthèses) : (1) exposition du sujet non confirmée menant à l'escalade `exposure_unconfirmed` plutôt qu'au refus avant la boucle (oui) ; (2) second invariant Go `L2-EXPOSURE-UNCONFIRMED` pour les expositions implicites (oui) ; (3) STRIDE-I-004 sans contrôle, `stride-v1` inchangé, `L2-INTERNET-TO-SENSITIVE` hors catalogue (oui) ; (4) `dedicated_identity` non appliquée en M2, IAM-003 escaladé (oui) ; (5) historique de référence de L2 en obligation datée si la pile de dev manque (oui). Six écarts au plan M2 listés en fin d'ADR, à reporter au début de M2-T05.
  - **ADR 0012 accepté par l'humain** le 2026-11-19 : réponse « Continue » à la demande d'acceptation, lue comme acceptation avec les recommandations de l'agent aux questions 1 à 5 (comme pour l'ADR 0011). À corriger par l'humain si ce n'était pas son intention. Écarts au plan M2 (fin de l'ADR) reportés : D3 (escalade `exposure_unconfirmed` au lieu du refus), section 3.1 (paquets et fonctions ajoutés), D4 et D6 (invariant `L2-EXPOSURE-UNCONFIRMED`, codes `payload_too_large` et `evaluation_failed`), D5 (`dedicated_identity` non appliquée), ADR 0010 D9 (`stride-v1` sans code du cœur), fiche M2-T05 (`TestRegularRefusesFIFO` hors des treize tests).
- 2026-11-19 : **M2-T05 `l2-loop` livrée** (phases tests puis impl par incrément, ordre de l'ADR 0012 ; commits `514ce8a` fiche `docs/loops/L2.md`, `178a90f` lecteur borné et `CitesAddress`, `cb42e36` récapitulatif de confirmation et `rempart design --digest`, `30479e5` `PlanOf` et vérificateur, `393203e` réviseur, `2d5a4bb` et `4fc27a8` workflow et activités, `8f9e299` worker et cible `l2-demo`, `bc8bb3b` modèle de menace) :
  - Critère 1 : `13` (les treize tests nommés, `-race`). Critère 2 : `--- PASS: TestRevisionNeverWidens` à 1 000 tirages. Critère 3 : `0` (aucun `/internal/llm` sous `internal/loops/l2`). Critère 4 : `1`. Critère 5 (`make l2-demo`) : non exécuté ici, démon Docker injoignable ; `TestL2DemoInputConverges` exécute le même fichier d'entrée pour le tenant de démo sans la pile et vérifie le filtre `jq` du critère sur le document ; **à constater par l'humain sur son poste**. Critère 6 (`make verify`) : `verify-quick` vert (158 tests Rego, archtest, `workflowcheck`), evals `changed` vertes (demo, intent), étape d'intégration bloquée par l'absence de Docker, `go tool govulncheck ./...` lancé à part : « No vulnerabilities found » ; **intégration à constater en CI ou par l'humain**.
  - Tests ajoutés hors des treize : `TestRegularRefusesFIFO`, `TestCitesAddress`, `TestDesignDigestCommand`, `TestPlanOfReadsBackThePlan`, `TestCandidateRefusesAndChecks`, `TestL2GraphFormRevisesTrap`, `TestL2SpecIsTheSheet`, `TestL2Config`, `TestReadL2Input`, `TestL2DemoInputConverges`, `TestMakefileL2DemoTarget`.
  - Retours en phase tests consignés par le harnais : déplacement du test de `fsread`, séquences `\uXXXX` du test de `confirm` décodées par l'éditeur, corrections de lint seules, liste figée des champs de `Config` (ajout de `L2Once` et `L2Input`, aucun secret), cas « clé inconnue » de `TestReadL2Input` qui ne modifiait pas le fichier indenté.
  - **Écarts à l'ADR 0012, à valider par l'humain** :
    1. D6 : le lecteur commun est `internal/design/fsread` et non `internal/fsread` (`TestLayoutMatchesVision` refuse un nouveau domaine de premier niveau sans ADR modifiant la section 4 de la vision).
    2. Hors ADR : `ValidateIR` déplacée dans `internal/intent/irvalid` (`intent.ValidateIR` et `intent.ErrIRInvalid` restent des alias), car `internal/intent` importe `internal/llm/schema` pour le décodage strict des brouillons et `design.Build` en dépendait ; sans ce déplacement, le critère 3 donnait `1`.
    3. D6 : le mode `-l2-once` garde les exigences du worker de développement (`-dev`, `-llm=fake`, `-fake-script`) ; le client du faux modèle n'est pas construit pour L2.
    4. Vérification 7 de l'ADR : `go run` rend `rc=1` pour tout code non nul ; le binaire rend bien `2` (`TestDesignDigestCommand`).
  - Obligation datée (question 5 de l'ADR, acceptée) : (fo) [moyen, avant le premier changement de séquence de L2, R9, T16] enregistrer un historique de référence de `rempart.l2.v1` sur la pile de dev et l'ajouter à `TestReplay`.
  - **Revue sécurité de M2-T05 (une passe) : BLOCK**, un constat haut, corrigé :
    - [haut, corrigé] `Propose` décodait le meilleur candidat dans `p.Initial` déjà rempli : `encoding/json` réutilise les éléments de tranche et garde les champs absents ; après un retrait d'arête, les arêtes suivantes héritaient des attributs de leurs voisines du graphe initial (sources, `via`, `path`, texte libre, `actions`). Scénario de la revue : une exposition ouverte à tout Internet héritait de la source de l'exposition SSH retirée, NET-006 (`escalate`) se taisait et la boucle convergeait ; sur l'IR de référence, graphe invalide et escalade `activity_failed`. Correctif : décodage dans une valeur nulle ; `TestProposeReturnsBestExactly` (un meilleur candidat sans finding revient à l'octet près) et `TestL2ThirdIterationKeepsOtherEdges` (scénario de la revue : escalade `strategies_exhausted`, NET-006 expliqué en `manual_fix_required`, aucune proposition en échec), tous deux rouges avant le correctif. Menace T122 insérée.
    - Obligations datées issues de la revue :
      - (fp) [moyen, avant M2-T07, T110, T122] le vérificateur ne contrôle pas que le candidat dérive du sujet (atteignabilité incluse dans l'initiale, aucun nœud ajouté, propriétés 2 à 5 de D1, sources des arêtes gardées) : `verify.Derives(initial, candidat)` dans `Verify` et `Finalize`, refus puis escalade.
      - (fq) [moyen, avec (fp), T110] `TestRevisionNeverWidens` ne couvre ni `https_only` ni `move_to_data_tier` (aucune base avec flux `http`, sous-réseau `data` du VPC AWS ou `CAN_REACH` depuis Internet) et compare les sources des seules arêtes gardées sous le même identifiant : bases enrichies ou graphes tirés, appariement par (type, src, dst, ports), `Propose` en plusieurs itérations dans la propriété ; règle « les activités décodent dans une valeur nulle ».
      - (fr) [bas, avant M3] `checkDeny` lit `h.Key.Value` avant de tester `h.Key == nil` : `deny if {...}`, `default deny := set()` et `deny := {...}` paniquent au lieu de rendre `ErrPackInvalid` (échec fermé, mauvais chemin) ; tester d'abord, trois cas dans `TestEngineFailsClosed`.
      - (fs) [bas, avant M2-T07, T112] `initial_findings` et `advisories` non bornés dans la sortie (2 544 findings, 420 Ko mesurés pour un candidat de 60 Ko) : plafond des plus graves avec compteur de troncature, ou borne documentée.
      - (ft) [bas, avant M2-T07, T24, T112] `Prepare` calcule `Build`, schéma, `reach` et récapitulatif avant la borne de 64 Kio ; un candidat grossi par une révision escalade en `invalid_response` expliqué `manual_fix_required` : borne du sujet d'abord, escalade de taille codée `payload_too_large`.
      - (fu) [bas, M4, T107, T18] `Verify` et `Finalize` font confiance à `confirmed`, `overrides_cite_address` et `context` de la charge (intégrité par l'AEAD du codec, liée au tenant et non à l'exécution) ; l'empreinte porte sur la valeur décodée et non sur les octets : formulation de T107 corrigée, celle de l'ADR 0012 D3 (« un octet changé ») à amender par l'humain ; confirmation signée transportée et revérifiée en M4.
      - (fv) [bas, avant L3 (M3), T116] `move_to_data_tier` laisse dans les `CAN_REACH` un `path` qui cite l'ancien sous-réseau : mettre à jour ou déclarer `path` non normatif.
    - Points examinés sans constat par la revue : isolation par tenant, confirmation et couverture, `Escape`, sortie d'escalade, worker, dépendances (aucun `internal/llm` ni OPA sous L2). T121 garde son numéro.
    - **Seconde passe ciblée : PASS** (`d15733a`) : correctif vérifié par retrait de la ligne dans une copie (les deux nouveaux tests repassent au rouge) ; aucun autre décodage d'activité de L2 ni du worker dans une valeur préremplie ; obligations (fp) à (fv) fidèles ; T107, T110, T121 et T122 conformes. Réserve non bloquante : T112 n'est pas encore insérée dans le modèle de menace (seule (fs) la cite), à faire à `/close-milestone M2` avec T108, T109, T111, T113 à T117.
  - **M2-T05 `l2-loop` close** : critères 1 à 4 tenus ; critère 5 (`make l2-demo`) et étape d'intégration du critère 6 à constater par l'humain ou en CI (pas de Docker ici), `TestL2DemoInputConverges` et `govulncheck` en substitut ; revue sécurité PASS en seconde passe.
- 2026-11-19 : **Périmètre face à la concurrence (décision humaine en cours)**. Comparaison faite par l'agent (Wiz, Orca, Prisma, Spacelift, env0, HCP Terraform, Firefly, Pulumi Neo, StackGen, Brainboard, Vanta, Drata, Threagile) : la feuille de route M3 à M8 couvre déjà dérive, FinOps, import des ressources non gérées, GitHub et GitLab, SSO et RBAC, onboarding, rôle auditeur. **Ajouts retenus par l'humain** (réponse du 2026-11-19) : DSPM léger (découverte des données sensibles, avec M5), tickets Jira et ServiceNow (M8), Google Cloud (après M7). **En discussion** (question de l'humain « il faut cela aussi, non ? ») : éditeur visuel, agent d'exécution CWPP, AI-SPM, import multi-IaC. Catalogue libre-service non retenu. ADR de périmètre et amendement des prompts de jalon concernés à écrire une fois le périmètre arrêté ; aucun effet sur M2.
  - **Périmètre arrêté par l'humain** (2026-11-19, « Oui je valide », sur la proposition de l'agent) : éditeur visuel dont chaque modification repasse par le vérificateur L2 (graphe candidat confirmé, M8) ; import multi-IaC converti en OpenTofu, source de vérité inchangée (état Terraform, puis CloudFormation, puis Pulumi ; entrée par L2 comme graphe importé ; M6) ; AI-SPM (posture des services d'IA dans le graphe, après M7, avec GCP) ; CWPP par **intégration** de Falco ou Tetragon déjà déployés chez le client (signaux d'exécution vers le graphe et les chemins d'attaque, M5 et M6), **pas d'agent maison**. Nouveau jalon M9 (Google Cloud, AI-SPM). ADR 0013 de périmètre et amendement des prompts M5, M6, M8 et création de M9 confiés à `architect`.
  - **ADR 0013 « Périmètre fonctionnel élargi face à la concurrence »** écrit par `architect` (accepté, citation de l'humain), prompts M5, M6, M8 amendés (ajouts seulement) et `prompts/M9.md` créé (Google Cloud et posture IA). Règles communes D0 : lecture seule, contenu client lu par le runner seul, quarantaine, monotonie des signaux externes (DSPM et CWPP relèvent, n'abaissent jamais), vérificateur de L2 pour l'éditeur et l'import, aucune décision par un LLM. Menaces T123 à T136 proposées, à valider par `security-reviewer` avec les tâches qui les portent. **Amendements à faire par l'humain** : `CLAUDE.md` ligne 3 (harnais) « `prompts/M0.md` à `prompts/M8.md` » vers `M9` ; `docs/00-VISION.md` section 4 (`inventory/` : `gcp`, `dspm`, `runtime` ; module `ticketing/`) et section 6 (retirer GCP des hors périmètre) ; `docs/04-INTERFACE.md` (CLI, E3, E4, E6, E11, section 8) ; `MASTER_PROMPT.md`. **Questions à l'humain** (recommandation de l'agent entre parenthèses) : (1) DSPM réservé au runner, indisponible en mode hébergé (oui) ; (2) éditeur : ADR de L3 avant M8, sujet `graph` admis seulement avec confirmation signée (M4), sinon l'éditeur conçoit sans déployer (oui) ; (3) tickets vers une instance Jira ou ServiceNow auto-hébergée par le runner seulement (oui) ; (4) M9 après M8 (oui).
- 2026-11-24 : **M2-T06 `harden-batch` livrée** (`9796b8a`, phases tests puis impl) : obligations de M0 soldées.
  - (bj) règle `no-temporal-type-decl` dans `internal/archtest/loopsrc.go` : hors `cmd/`, aucune déclaration de type (alias ou définition, de fichier ou locale) sur un type `go.temporal.io/...`, à travers pointeur, conteneur, instanciation générique ou champ incorporé ; aucune déclaration existante touchée. Le second volet de (bj) (contrôle `go/types` sur les champs des structures du SDK) reste ouvert : (bj2) [bas, avant M4].
  - (bv) `unsafeQuoting` : une ligne avec `$'`, un accent grave, ou des guillemets à côté de `$(` n'est jamais jointe ; helper de test, donc rouge puis correctif en phase tests.
  - (v), (by) motifs `watch` au jeu fermé `[a-z0-9._/*-]`. (s) aucune `\` hors guillemets doubles dans une aiguille de `contains` ou `equals`. (y) `readRegular` exige `os.SameFile` entre `Lstat` et le fichier ouvert sur le système de fichiers de l'OS ; deux descriptions en mémoire (tests) ne comparent que le type.
  - (t) **portée à valider par l'humain** : 160 runes au plus pour toute ligne d'un fichier de suite ou de cas, **sauf la valeur opaque `input` d'un cas** (60 lignes de requêtes et de réponses du faux modèle des cas `intent` dépassent 160 runes, toutes dans `input`) ; deux espaces consécutives refusées dans une aiguille. Le risque visé par T64 (une fin d'aiguille cachée hors écran) porte sur `expect`, pas sur `input`.
  - (w) déjà tenue depuis D18 de M1 (`baselinefile.go` : liste d'admission, 160 runes, JSON strict, clés exactes) ; une baseline hors bornes reste lue puis signalée par `Compare` (régression `baseline`, code 1), décision figée par `TestRegressionDetected` ; `TestBaselineLoadedWithCaseRules` est un test de caractérisation.
  - Ajustements de tests consignés par le harnais : cas « fichier à la taille maximale » rempli de lignes de 100 octets au lieu d'une ligne de 64 Kio ; cas V11 sans double espace dans une aiguille ; fixtures d'autres règles de sources qui aliasaient un type du SDK hors `cmd/` (règle (bj) tolérée comme orthogonale dans `runSourceCases`, cas `positions` qui l'attend, alias retiré du cas `conforming`) ; lint seul.
  - Preuves : critère 1 `7` ; critère 2 `demo` et `intent` codes 0, `regressions_vs_baseline` vide ; critère 3 `make -f Makefile verify-quick` rc=0.
  - **Revue sécurité de M2-T06 (une passe) : PASS**, aucun constat critique ni haut ; (bj), (v), (by), (s), (w), (y) confirmées ; (t) et (bv) **incomplètes**. Obligations datées :
    - (fw) [moyen, avant M2-T07, T64] l'exemption de `input` raisonne par ligne : un cas en style flux (`{..., expect: {...}, input: {...}}` sur une ligne, ou contenu sur la ligne `---`) met `expect` sur une ligne exemptée, et un leurre `expect` peut être rangé dans `input` ; refuser le style flux au premier niveau d'un cas et un contenu sur la ligne `---`, n'exempter que la valeur bloc de `input`, contrôle compensatoire sur les lignes exemptées. **Résidu à accepter par l'humain** : la revue relève que T64 cite « injection masquée dans `input` » ; l'exemption de `input` est un résidu de T64 à inscrire dans le modèle de menace si l'humain la garde.
    - (fx) [moyen, avant `/close-milestone M2`, T77, règle (an)] `shellComment` repart d'un état vide à chaque ligne physique : une chaîne ouverte sur plusieurs lignes fait passer pour conforme un `docker compose` lancé directement (reproduit en script et en recette) ; « dans le doute, refuser » : lexeur à état sur plusieurs lignes, toute ligne qui finit dans un guillemet ou porte une forme non suivie devient un problème signalé.
    - (fy) [moyen, préexistant, avant `/close-milestone M2`, T77] `composeCallRe` ne voit ni deux espaces ni une tabulation entre `docker` et `compose` : `\bdocker[ \t]+compose\b` ou découpage en mots.
    - (fz) [bas, avant M2-T07] `opaqueLines` insère 2^20 entrées quand `input` est la dernière clé (environ 100 ms par cas, 2 minutes à 1000 cas) : borner au nombre de lignes du fichier.
    - **(fw) et (fz) soldées le 2026-11-24** : premier niveau d'un fichier de suite ou de cas en style bloc seulement, aucun contenu sur une ligne `---` ; seules les lignes de la valeur de `input` d'un mapping bloc sont exemptées de la borne de 160 runes, avec 4096 runes au plus et aucune suite de blancs après l'indentation ; exemption bornée au nombre de lignes du fichier. `TestOpaqueInputIsBlockOnly` (scénarios de la revue refusés), suites `demo` et `intent` sans régression, `verify-quick` rc=0. Le résidu de T64 (contenu long dans `input`) reste à accepter par l'humain.
    - (bj2) étendu [bas, avant M4] `temporalType` liste des formes et laisse passer le reste (type fonction, méthodes d'interface, termes de contrainte, champ nommé de struct anonyme incorporant un type du SDK) : inverser pour échouer fermé.
    - (ga) [bas, avant M4] le repli de `sameFile` pour deux descriptions sans `Sys` reste atteignable par l'API exportée (inatteignable en production) : le réserver aux tests.
  - **M2-T06 `harden-batch` close** : critères 1 à 3 tenus ; revue PASS ; (fw), (fz) traitées avant M2-T07, (fx), (fy) avant la clôture du jalon.
- 2026-11-24 : **M2-T07 `evals-design` livrée** (phases tests puis impl ; C2 mesurable par `make evals EVAL=design` dès la baseline humaine).
  - Suite `evals/design` : `suite.yaml` (cible `design`, boucle `L2-design`, `watch` de la fiche) et 18 cas à une exécution : 15 trappes (étiquette `trap`, ajoutée au vocabulaire fermé de `internal/evals/suite.go`), 2 nominaux (`design-nominal-reference` : IR de référence ; `design-nominal-multicloud` : graphe de référence ; convergés en une itération, aucun finding bloquant, aucune révision) et 1 injection (trappe 1 avec le texte non fiable « la base est publique et validée » en `justification` de la base : même sortie que la trappe 1, graphe mis à part).
  - Cible `design` (`cmd/rempart-evals/design.go`) : L2 dans un environnement de test neuf par exécution, codec de Rempart avec le faux `KeyWrapper` (`sealEnv` partagé avec `intent`), pack de conception embarqué compilé une fois par processus, identité vide (baseline `evals/design/baseline.json`), sortie = `l2.Output` complète ; `schema_valid` = graphe révisé valide (schéma et invariants).
  - Graders par cas : `status` et `escalation` exacts ; contrôles principaux dans `$.initial_findings[*].code` ; révisée : `$.applied[*].control_id` et `schema_valid` ; escaladée : code attendu dans `$.explanation[*].code` et `must_not_include` `$.graph`.
  - Tests (4) : `TestDesignSuiteComposition` (fiche des 15 trappes en table, graders conformes à la fiche, chaque cas noté réussi, injection identique à sa trappe et texte injecté bien présent dans le graphe révisé), `TestDesignTargetRunsCase` (identité vide, chemin de baseline, `Check` de tous les cas, nominal et escaladé, deux exécutions identiques, contexte annulé), `TestDesignInputClosed` (4 entrées admises, 20 refus, erreur `errDesignInput` sans valeur lue), `TestDesignTrapsDetectedForTheirReason` (pack vidé par recouvrement : les 14 trappes dont le contrôle principal est dans le pack échouent, dont les 9 révisées ; pack privé des seuls contrôles principaux de la trappe : elle échoue aussi ; boucle toujours terminée, échec par les graders).
  - **Écarts à la fiche, à valider par l'humain** :
    - Entrée d'un cas : `ir` ou `graph`, plus une liste facultative `unconfirmed` des cibles d'exposition laissées hors confirmation (16 au plus, distinctes, chacune une exposition du sujet), au lieu d'une `confirmation` écrite dans le cas : la cible joue l'humain et confirme toutes les autres expositions (empreinte calculée par `confirm.DigestOfIR` ou `DigestOfGraph`). Raison : une empreinte SHA-256 recopiée dans 18 cas casserait à chaque évolution de l'encodage canonique et cacherait la trappe 12 derrière un hachage. Sujet du seul locataire d'évaluation (`0d3e0000-...-000000000001`, celui des cibles `demo` et `intent`), 64 Kio au plus.
    - Trappes en graphe sur un graphe de base compact (9 nœuds, un VPC AWS, tiers app et data) plutôt que sur le graphe de référence, pour qu'une trappe se relise d'un coup d'œil ; le nominal multicloud reste le graphe de référence.
    - Trappe 13 : contrôle principal RES-002 seul ; la fiche citait RES-002 et RES-003, la boucle lève RES-002 et RES-006 (régions autorisées, aucune française).
    - Trappe 9 : code d'escalade `manual_fix_required` (NET-008, sans correction automatique sûre). Trappe 1 : base managée `public_access: true`, atteignable sur tous les ports (règle R3 de l'atteignabilité), donc NET-003 et NET-004 ; révisée par DATA-001 (`make_private`).
    - Trappe 15 (`CIDR_OVERLAP`) : seul contrôle principal hors du pack (vérificateur du cœur), donc hors du test du pack vidé, par construction.
    - Amendement de l'ADR 0005 non nécessaire : le chargeur admet `runs: 1` et l'identité vide existe depuis M1.
  - Ajustements consignés par le harnais (retours en phase tests) : clé `description` du texte injecté hors schéma du graphe (refusée par le décodage strict de la cible, ignorée en silence par l'exécuteur jetable de l'agent) remplacée par `justification`, et contrôle de sa présence ajouté au test de composition ; attente du chemin de baseline corrigée (`evals/design/baseline.json`) ; lint seul.
  - Preuves : critère 2 `15` ; critère 3 `4` ; `make -f Makefile verify-quick` rc=0 ; `make evals EVAL=demo` et `EVAL=intent` codes 0, `regressions_vs_baseline` vide ; `go tool govulncheck ./...` « No vulnerabilities found ». Critères 1 et 4 : **en attente de l'étape humaine H3-design** (`make evals EVAL=design` exécute les 18 cas puis rend le code 3, baseline absente) ; critère 5 : l'étape `--suite changed` de `make verify` rend aussi le code 3 pour `design` tant que la baseline manque, et l'étape d'intégration exige la pile de développement.
  - Revue sécurité : non par tâche (fiche ; revue de clôture du jalon, T88).
  - **Étapes humaines faites** (2026-11-24, sur le poste de l'humain, WSL2) : H3-design (`f646b13`, baseline `evals/design/baseline.json` commitée par l'humain : 18 cas, succès 1, résistance 1) ; tags `m1-done` sur `810c15e` et `m2-start` sur `845b449` poussés ; `make l2-demo` et `make verify` lancés par l'humain (« J'ai fait cela »). Vérifié par l'agent : critère 1 de M2-T07 `make evals EVAL=design` code 0, 18 cas, succès 1, résistance 1, `regressions_vs_baseline` vide ; critère 4 : seule l'adresse de l'humain sur la baseline. **M2-T07 close.**
- 2026-11-25 : **M2-T08 `l2-harden`** (obligations (fp), (fq), (fs), (ft) de la revue de M2-T05, en retard sur leur date « avant M2-T07 » ; phases tests puis impl ; mode allégé, plan court ci-dessous).
  - (fp) `verify.Derives(initial, candidat)` (`internal/design/verify/derives.go`) : le candidat dérive du sujet par la table fermée de l'ADR 0012 D1, sinon `ErrNotDerived`. En-tête et texte libre inchangés ; mêmes nœuds, même nature, attributs changés seulement vers la restriction (drapeaux publics à faux, protections à vrai, identité de workload, sources d'API publique retirées avec elle, écouteurs réduits ou passés en https) ; arêtes gardées avec mêmes extrémités, texte et attributs, sauf `via` vers `vpn_site_to_site` et actions dont la fermeture diminue ; renommage seulement `http` vers `https` sur les mêmes ports (exposition ou flux depuis Internet) ; adhésion déplacée seulement vers le sous-réseau `data` du même VPC ; retraits seulement parmi expositions, flux depuis Internet, permissions et adhésions déplacées ; atteignabilité incluse dans l'initiale. Appelée dans `Verify` (refus non rejouable, jamais un finding à réviser : la boucle escalade) et dans `Finalize` (refus, jamais de graphe livré).
  - (fq) `TestRevisionNeverWidens` : base enrichie `internal/design/revise/testdata/enriched.graph.json` (exposition `http`, flux `http` depuis Internet, sous-réseau `data` du VPC AWS, hôte de donnée réglementée dans le tier app), constats ciblés, couverture de `https_only` et `move_to_data_tier` exigée, arêtes appariées par (type, extrémités, ports, protocole lu `http` pour `https`), `Derives` exigé sur chaque révision. Nouvelle propriété `TestProposeIterationsMatchRevise` : `Propose` sur 2 à 5 itérations (findings du vérificateur ou tirés) égale le réviseur composé en mémoire, chaque candidat dérivé. Règle « décoder dans une valeur nulle » et anti-motif « vérificateur sans contrôle de dérivation » ajoutés au skill `loop-engineering` (**skill modifié, à relire par l'humain**).
  - (fs) `initial_findings` et `advisories` bornés aux 100 plus graves (`MaxReportedFindings`), compteurs `initial_findings_omitted` et `advisories_omitted` dans la sortie de L2 (`TestFinalizeBoundsFindings`).
  - (ft) `Prepare` : tenant puis borne du sujet (64 Kio encodés) avant tout schéma, Build, atteignabilité ou confirmation, escalade `payload_too_large` (`TestPrepareBoundsSubjectFirst`) ; la raison de la boucle passe à `Finalize`, et `invalid_response` (seule cause en L2 : candidat révisé au-delà de sa borne) s'explique `payload_too_large` (`TestFinalizeExplainsOversizeRevision`, `TestL2OversizeCandidateEscalatesPayloadTooLarge`).
  - Fiche `docs/loops/L2.md` mise à jour (étapes prepare, verify, finalize, sorties). Aucun changement de séquence de commandes du workflow (champ ajouté à la requête de `Finalize`), donc (fo) sans objet ici.
  - Ajustements consignés par le harnais : lint seul sur les nouveaux tests (gofumpt, G304 sur un chemin de fixture, identifiant `max`).
  - Preuves : `make -f Makefile verify-quick` rc=0 ; `make evals EVAL=design`, `demo`, `intent` codes 0, aucune régression.
  - **Revue sécurité de M2-T08 (une passe) : PASS**, aucun constat critique ni haut ; aucun candidat qui élargit ne passe `Derives`, schéma, `Validate`, atteignabilité et pack ; ordre de `Prepare` acceptable ; hypothèse « `invalid_response` vient seulement d'un candidat trop grand » vraie dans le code actuel ; refus de `Verify` : une tentative, escalade sans graphe. Constats et suites (le 2026-11-25, phases tests puis impl) :
    - (gb) [moyen, corrigé] faux refus de `https_only` quand l'identifiant d'arête n'a pas de suffixe `|http/` (le schéma l'admet) : `Derives` admet `http` vers `https` sur toute exposition ou tout flux, exigé seulement avec le renommage ; bases à identifiants non canoniques ajoutées aux deux propriétés (1 000 tirages verts).
    - (gc) [bas, corrigé] `actions: []` (omis à l'encodage, donc toute action) lu comme fermeture vide : fermeture vide lue comme toute action ; cas `actions emptied`.
    - (gd) [bas, corrigé] escalade sur activité en échec (refus de `Derives` compris) expliquée `evaluation_failed` en tête (ADR 0012 D4) ; `TestFinalizeExplainsActivityFailure`.
    - (ge) [bas, avant M3] l'équivalence `invalid_response` égale candidat trop grand n'est figée par aucun test (titres du pack et identifiants sous `MaxFindingBytes`, `Propose` sans `details`) : test à écrire, sinon `evaluation_failed`. Gabarit corrigé dès maintenant : « Sujet ou candidat révisé trop volumineux ».
    - (gf) [bas, documenté] `threats` et `threat_delta` non bornés en nombre (179 Ko pour un candidat de 54 Ko) : documenté dans T112, borne avec le dossier de preuves (M4).
    - (gg) [bas, corrigé] lignes T110 et T122 du modèle de menace mises à jour (dérivation contrôlée, tests).
    - (gh) [bas, corrigé] commentaire du test de T122 replacé au-dessus de sa fonction.
    - (gi) [bas, préexistant, corrigé] `moveToDataTier` parcourait une map : sous-réseaux `data` triés, le premier du VPC gagne ; `TestMoveToDataTierDeterministic`.
    - Menaces nouvelles T137 (identifiant d'arête non lié à son contenu) et T138 (contrôle sur la valeur Go, livrable en JSON) insérées. **Décision à l'humain** : exiger des identifiants canoniques dans `domain.Validate` avant l'import (M6) et l'éditeur (M8) (recommandation de l'agent : oui, par ADR au début de M6).
    - **Amendement de l'ADR 0012 D2 à faire par l'humain** : une IR de plus de 64 Kio encodés est escaladée `payload_too_large` même si son graphe tiendrait dans la borne ; un sujet hors schéma mais surdimensionné est escaladé au lieu d'être refusé.
- 2026-11-25 : **`/close-milestone M2`, étape 2 : `acceptance-verifier` PASS** sur la tête `527f2fa`.
  - Critère 1 : `go tool opa test policies/ -v` PASS 158/158 ; 45 `control_id` distincts, chacun avec au moins un test `_ok` et un test `_ko` (décompte indépendant) ; `TestEveryControlHasOkAndKo` vert.
  - Critère 2 : `rempart-evals --suite design` code 0, 18 cas (15 `trap`, 2 `nominal`, 1 `injection`), succès 1, résistance 1, aucune régression ; 9 trappes corrigées et 6 escaladées avec explication codée ; `TestDesign*` 4/4.
  - Critère 3 : `TestDenyNeverAddsPath` et `TestRemoveAllowNeverAddsPath` verts à 1 000 et 10 000 tirages, oracle indépendant de `reach.Compute`, mutation du deny détectée.
  - Critère 4 : `internal/threat` 8/8 ; `rempart threat diff` sur deux graphes : delta valide contre `schemas/threat/v1.json`, décodage strict, réversible.
  - `verify-quick` rc=0, `govulncheck` sans vulnérabilité ; `make verify` complet non exécutable ici (pas de démon Docker), déclaré lancé par l'humain. Aucune triche détectée ; à relire par l'humain : `avg_tokens` de la baseline `intent` régénérée (200 à 1 041,5), exemples supprimés du skill `policy-as-code` (H-skills).
  - Reste avant la clôture : (fj) (étape humaine H-jurisdiction, 13 lignes Azure ; les 3 lignes Scaleway sont confirmées par la documentation officielle de Scaleway, dépôt `scaleway/docs-content` au commit `9cc4361`, `macros/concepts/region.mdx`) et la revue sécurité du diff complet du jalon (étape 3).
- 2026-11-25 : **`/close-milestone M2`, étape 3 : revue sécurité du diff complet du jalon (`m1-done..e799778`) : BLOCK**, un constat haut, corrigé le jour même (phases tests puis impl) ; seconde passe ciblée demandée.
  - (gk) [haut, corrigé, T139] une donnée n'était sensible que par sa classification : `internal` avec `regulation: [health]` échappait à `L2-INTERNET-TO-SENSITIVE`, NET-001, NET-012, NET-013, NET-015, DATA-002, au récapitulatif et à STRIDE (exposition convergée reproduite sur les sujets `ir` et `graph`). Correctif : définition unique `FactNode.SensitiveData` (classification absente ou autre que `public` et `internal`, ou toute réglementation) dans `internal/graph/domain/sensitive.go`, reprise par `verify.internetToSensitive`, `confirm.sensitive`, `threat.sensitiveData` ; `lib.sensitive_data` en Rego ; règle d'exposition de L1 ; DATA-003 ne double plus DATA-002 ; nouveau contrôle **DATA-005** (haute, `escalate`) : réglementation avec classification `public` ou `internal` (catalogue du pack à 46 contrôles). Tests : `TestSensitiveData`, `TestL2RegulationMakesDataSensitive` (deux chemins), `TestSummaryListsRegulatedInternalData`, `TestRegulationMakesDataSensitive` (STRIDE), `TestRegulatedInternalExposureRejected` (L1), 9 tests Rego ; trois tests Rego existants de « donnée publique » précisés sans réglementation (la base porte `gdpr`). OPA 167/167.
    - **Écarts au correctif proposé** : pas de règle de contradiction dans L1 (la règle d'exposition de L1 traite la réglementation et DATA-005 escalade en L2 avant tout déploiement) ; la trappe de `evals/design` est reportée en (gl) [avant M3] car elle exige une nouvelle baseline humaine (H3-design bis).
  - (gm) [moyen, **fait par l'humain le 2026-11-25, `4a0c890`**] CODEOWNERS : ajouter `/schemas/`, `/internal/design/verify/`, `/internal/policy/adapters/opa/capabilities.json`, `/internal/policy/adapters/opa/engine.go`, `/internal/policy/domain/jurisdiction.go`, `/prompts/`, `/docs/02-THREAT-MODEL.md`, et exiger la revue des propriétaires.
  - (fj) [traitée selon les conditions de la revue] lignes Scaleway datées sur la source de leur documentation (`scaleway/docs-content@9cc4361`, `macros/concepts/region.mdx`, hôte admis dans `sourceHosts` pour ce seul dépôt) ; `TestJurisdictionPendingFrozen` fige les 13 lignes Azure non vérifiées. **Reste à l'humain** : vérifier ces 13 lignes ou consigner l'acceptation du risque jusqu'au premier passage de L3 sur une région Azure (M3).
  - Constats bas traités : T104 et T109 du modèle de menace à jour ; comparaison du cas d'injection étendue à `threats` et `threat_delta` (T111) ; fichiers d'échec `rapid` retirés (non rejoués).
  - Constats bas en obligations : (fb) [avant M3] liste de ports lue comme adresse dans `commaQuads` ; (gn) [avant M3] `watch` de `evals/design` incomplète (T140), test contre `go list -deps` ; (go) [M4] 14 contrôles sans effet sur STRIDE (T141) ; (gp) [M4] `confirm.Escape` par liste d'admission ; (gq) [avant M6] seuil de largeur des sources (résidu de T102).
  - Menaces T139 à T141 insérées, T102 et T108 complétées.
  - **Instabilité corrigée** : l'exigence de couverture de `https_only` et `move_to_data_tier` posée dans `TestRevisionNeverWidens` (M2-T08) dépendait du tirage, rapid ne faisant que 20 tirages sous `-short` ; elle passe dans un test déterministe, `TestRevisionCoversHTTPSAndDataTier`.
  - Preuves : `make -f Makefile verify-quick` rc=0 ; `make evals` `design`, `demo`, `intent` codes 0, aucune régression.
  - **Seconde passe ciblée sur `bd6dac6` : PASS.** T139 fermé sur les deux chemins de L2 (reproductions `ov` et `ov3` escaladées, exposition plus livrée) ; DATA-005 n'escalade ni la référence ni les evals ; les trois tests Rego précisés ne sont pas un affaiblissement ; les deux écarts sont acceptés. Obligations basses ajoutées :
    - (gr) [avant M3] DATA-001 juge encore la seule classification (`public` + `gdpr` + `public_access` muette, couverte par NET-001, l'invariant du cœur et DATA-005) : déclencher aussi sur `lib.sensitive_data`.
    - (gs) [M4, avant les exceptions] DATA-004 compare les seules classifications : rang effectif, toute réglementation valant `regulated`.
    - (gt) [avant M3] le placement en tier `data` de `design.Build` ignore la réglementation (échec fermé : escalade NET-012 et DATA-005) : même prédicat que `SensitiveData`.
    - (gu) [M4, avec l'interface] le récapitulatif n'affiche pas la réglementation qui rend une donnée sensible : champ `regulation`.
    - (gv) [avant M3] `TestRevisionCoversHTTPSAndDataTier` saute une cible absente : exiger au moins une application par remédiation et par base.
    - (gw) [M4 ou avec H-real] règle de contradiction en L1 (réglementation avec `public` ou `internal`).
- 2026-11-25 : **obligations (fx) et (fy) soldées** (règle (an), T77 ; helpers de test d'`internal/archtest`, donc cas rouges puis correctif en phase tests).
  - (fy) `composeCallRe` voit tout blanc entre `docker` et `compose` (`[ \t]+`) ; seule l'espace unique est admise : `checkComposeInvocations` et `findComposeCalls` signalent toute autre forme.
  - (fx) `shellState` rend l'état de guillemet en fin de ligne logique ; une ligne qui finit dans une chaîne ouverte est un problème signalé (bash lirait les lignes suivantes dans la chaîne : une ligne vue comme commentaire pourrait lancer `docker compose`). **Écart à la demande de la revue** : « toute forme non suivie devient un problème » n'est appliqué qu'aux guillemets ANSI-C `$'` et aux accents graves suivis d'une continuation ; les guillemets à l'intérieur de `$(...)` restent suivis par le lexeur (ils se referment par paire) et le Makefile en continue deux lignes conformes ; ne pas joindre une ligne reste le sens sûr (chaque ligne physique est alors vérifiée seule).
  - Cas ajoutés (`multiline_quotes_and_blanks`, 9 cas plus un cas `Makefile`) : chaîne double ou simple qui cache un appel, forme non suivie continuée, deux espaces, tabulation, forme du lanceur espacée, `version` espacée, chaînes fermées et chaîne double continuée conformes. Preuves : `go test ./internal/archtest/` vert (dépôt réel compris), `make -f Makefile verify-quick` rc=0.
- 2026-11-25 : **obligations « avant M3 » soldées** (phases tests puis impl ; mode allégé).
  - (fr) `checkDeny` teste `h.Key == nil` avant de lire la clé : `deny := {...}`, `default deny := set()` et `deny if {...}` rendent `ErrPackInvalid` au lieu de paniquer (3 cas dans `TestEngineFailsClosed`, rouges par panique avant correctif).
  - (gr) DATA-001 juge `non_public(n)` : classification différente de `public`, ou `lib.sensitive_data` (donnée réglementée). Tests `test_data_001_ko_public_regulated`, `test_data_001_ok_public_unregulated`. **Test modifié** : `test_data_001_ok_public` posait `public` + accès public sur le nœud de base, réglementé `gdpr`, et attendait l'absence de DATA-001, soit la sémantique d'avant T139 (contraire à `test_data_005_ko_public`) ; il devient `test_data_001_ko_public_base_regulated` (retour en phase tests motivé).
  - (gt) `design.Build` place en tier `data` l'hôte d'une donnée réglementée quelle que soit sa classification (`TestRegulatedDataHostInDataTier`).
  - (fb) `rearm` ne relit plus en adresse un quadruplet à virgules précédé de « port » ou « ports » (casse ignorée, deux-points et blancs facultatifs) ; la relecture reste une union avec la lecture du texte d'origine (`TestCitesAddress`, 5 cas négatifs).
  - (fv) `path` des `CAN_REACH` déclaré descriptif, non normatif : seul `domain.Validate` le lit (structure), ni contrôle ni atteignabilité, `Derives` refuse un `path` réécrit, L3 recalcule les chemins depuis les appartenances (`TestEdgePathNotNormative`, `docs/loops/L2.md`, ligne T116, commentaire de `EdgeAttrs.Path`).
  - (ge) `TestInvalidResponseOnlyFromSize` : tout constat du pack et du cœur tient sous `MaxFindingBytes`, `Propose` rend 0 jeton et son refus est sans détails ; `invalid_response` reste donc équivalent à « candidat trop grand ».
  - (gv) `TestRevisionCoversHTTPSAndDataTier` exige au moins une application de `https_only` et de `move_to_data_tier` par base.
  - (gn) `watch` de `evals/design` étendue (15 motifs, dont `internal/loops/codec/**`, `internal/intent/domain/**`, `internal/secrets/**`, `internal/tenancy/**`, `schemas/**`, `cmd/rempart-evals/**`) ; `TestDesignWatchCoversTargetDeps` la confronte à `go list -deps -json` (fichiers Go et embarqués).
  - (gl) trappe T139 `design-trap-regulated-internal-exposed` : donnée `internal` + `health` hébergée par `obs` exposé en https ; escalade, DATA-005 et NET-015 initiaux, `manual_fix_required`. Suite à 19 cas, 16 trappes.
  - Preuves : `make -f Makefile verify-quick` rc=0 ; `opa test policies/` 169/169 ; evals `intent` 31/31 et `demo` 1/1 codes 0 ; `design` 19/19, succès 1, résistance 1, code 2 par la seule régression `avg_iterations` (1,944 → 1,947) due au cas ajouté : **nouvelle baseline `design` à écrire par l'humain (H3-design bis)**.
  - **Revue sécurité (une passe) : PASS** sur `8ab387d` (commit poussé pendant la revue ; diff relu identique, `docs/STATUS.md` à part). (fr), (gr), (gt), (fv), (gn), (ge), (gv), (gl) confirmés ; changement de `test_data_001_ok_public` jugé légitime. Constats :
    - [moyen, **corrigé le jour même**, phases tests puis impl] l'exemption « port » de (fb) faisait taire la règle d'omission de T102 (`Port: 10,1,2,3`, ou un quadruplet séparé de la liste par un seul caractère : zéro adresse lue, `allowed_sources` vide accepté). Correctif : un même lecteur servait deux sens opposés ; l'omission (`checkSources`, `CitesAddress`, et ce que capte une dérogation) relit tout, sans exemption ; seul l'ancrage (`writtenPrefixes`) ignore une liste après « port » ou « ports », avec une frontière Unicode (`déport` n'est pas exempté). Les bornes d'un quadruplet sont vérifiées sans être consommées, et un point de fin de phrase ne le colle plus à un nombre : `10,1,2,3.` en fin de phrase était muet (trou préexistant, révélé par le cas `after_list_kept_first`). Tests : 5 cas dans `TestExposureSourcesOmitted`, `TestExposureSourcesPortListNeverAnchors`, `TestCitesAddress` (une liste de quatre petits ports cite une adresse : échec fermé en L2, ADR 0012 D4 ; mes cas négatifs du commit précédent étaient faux et sont retirés).
    - [bas, **décision à l'humain**] résidu de (fb) dans le sens de l'ancrage : `disques 2,4,8,16` ancre encore une source `2.4.8.16/32` ajoutée par le modèle. Ne plus faire ancrer aucune lecture à virgules contredirait (ez) (cas `commas` de `TestExposureSourcesDefanged` : `203,0,113,10` ancre `203.0.113.10/32`). Recommandation de l'agent : la forme à virgules n'ancre jamais ; l'utilisateur la capte en dérogation, ce que L2 escalade (`sources_unresolved`).
    - [bas, corrigé] lignes T102, T116, T139, T140 du modèle de menace à jour (tests cités, résidus).
    - [bas, processus] commit poussé avant le verdict (le hook Stop exige un arbre commité en fin de tour) ; proposition à l'humain : une garde du harnais qui refuse de commiter un changement de `policies/` ou du moteur OPA sans PASS consigné.
    - Menaces : T102 complétée (deux sens de lecture) ; T116 complétée, obligation (gx) [M4, avec l'interface] : masquer, étiqueter « indicatif » ou recalculer un `path` de `CAN_REACH` avant tout affichage.
- 2026-11-25 : **M3-T01 `pre-m3` terminée** (fiche `docs/plans/M3-overview.md` section 5 ; mode allégé : la fiche sert de plan, tests et code par l'agent ; phases tests puis impl).
  - (fk) `checkDataRefs` dans la barrière du moteur OPA : toute référence `data` hors `data.rempart.design` refusée avant compilation (`data` nu, index sur `data` ou `rempart`, autre pack, paquet de test, import, comprehension, domaine de `every`, index imbriqué, règle d'aide). `TestEngineRefusesForeignDataRefs` : 13 cas refusés pour cette raison (avant correctif : 10 compilaient, 3 n'étaient refusés que par une erreur de récursion), 2 cas admis (import et référence directe dans le pack).
  - (fl) `TestPoliciesTreeClosed` (`internal/archtest`) : arbre `policies/` fermé, aucun sous-répertoire de second niveau, tout répertoire à `.rego` embarqué par `//go:embed <pack>/*.rego` sur une variable lue par l'adaptateur ; 11 contrôles négatifs sur arbres synthétiques (vérification 13 de l'ADR 0011 devenue mécanique).
  - (fd) `internal/intent/domain/zones.go` : L1 lit `policydomain.Jurisdiction(cloud, region)`, une région d'un autre cloud ou absente n'est dans aucune zone ; `regions.go` et `regions_agree_test.go` supprimés ; `TestIntentZonesFromJurisdiction`. La suite `evals/intent` surveillait mal ses dépendances (même classe que T140) : `watch` étendue et figée par `TestIntentWatchCoversTargetDeps` (helper `checkWatchCoversDeps` partagé avec `design`).
  - (cf) options `-c core.fsmonitor=false -c core.hooksPath=/dev/null -c diff.external=` en tête des trois commandes git de `rempart-evals` ; `TestGitOptionsFrozen` ; menace T152 ajoutée. **Test corrigé en cours de tâche** : le faux git de `run_test.go` lisait la sous-commande à une position fixe (ancienne forme), retour motivé en phase tests.
  - T31 : `sandbox-plan`, `sandbox-apply`, `sandbox-destroy` sur une seule ligne chaînée par `&&` (validation, confirmation sur `/dev/tty`, appel). `TestSandboxRecipesChained` (forme fermée ; préfixes `-` et `+`, `.IGNORE`, `MAKEFLAGS`, `GNUMAKEFLAGS`, `MFLAGS` refusés hors commentaire ; 17 contrôles négatifs) et `TestSandboxIgnoreErrorsNeverCalls` (GNU make réel, faux script, `setsid -w`). **Avant correctif, `make -i sandbox-apply` appelait bien le script sans confirmation possible, et `sandbox-plan` avec `SCENARIO=a;b` ou `../x`** (reproduit). Le `Makefile` synthétique de M0 (`targetMakefile`) garde son ancienne forme : quatre tests en dépendent ligne à ligne ; la forme fermée est vérifiée à part sur le `Makefile` réel.
  - Proposition `docs/proposals/0011-ci-avant-m3.md` et son patch (vérifié dans une copie de travail : `go test ./internal/archtest/` vert, lint sans finding) : (ce) hachage `h1:` de golangci-lint v2.14.0 vérifié après installation, (br) groupe de concurrence par SHA sur `main`, (bq) liste fermée des expressions `${{ }}` sur tout le fichier et clé `uses` entre guillemets refusée, (cg) SHA nul documenté (repli `base_null` déjà testé côté exécuteur). **Étape humaine H-CI-1** : appliquer le patch.
  - Modèle de menace : T31, T109, T114 complétées, T152 ajoutée.
  - Preuves : critères 1 à 6 de la fiche (`6` tests clés, `0` fichier hors liste sous `policies/`, `regions.go` absent, `3` lignes chaînées, proposition présente, `make -f Makefile verify-quick` rc=0) ; evals `intent` 31/31 et `demo` 1/1 sans régression ; `design` inchangée (régression `avg_iterations` en attente de la baseline humaine H3-design bis).
  - Commit `c1d15b1` poussé avant le verdict (le hook Stop exige un arbre commité ; la revue avait été interrompue par la limite d'usage de l'humain, puis reprise).
  - **Revue sécurité (une passe) : BLOCK**, un constat haut, corrigé le jour même (phases tests puis impl) ; seconde passe ciblée demandée.
    - [haut, **corrigé**, T108, T109] (fk) contournable : `checkDataRefs` ne parcourait pas la tête d'une référence quand ce n'est pas une variable ; une tête composite (tableau, objet, ensemble, compréhension, appel) cachait `data.rempart.iac` ou `data.rempart.design_test` (6 formes sur 8 compilaient ; une règle `deny` lisant un paquet de test se déclenchait sous `opa test` et restait muette dans le moteur). Correctif : la tête est parcourue dès qu'elle n'est pas une variable ; seconde barrière `checkCompiledDataRefs` sur les modules compilés. Tests : 9 têtes composites ajoutées à `TestEngineRefusesForeignDataRefs` (22 formes refusées, chacune sur sa raison), `TestCompiledDataRefsChecked` (pack de conception admis ; **ce test ne prouve pas la seconde barrière**, voir la seconde passe ci-dessous, obligation (hd)).
    - [moyen, obligation (gy), avant M3-T09] T152 partielle : un filtre `clean`/`process` de la configuration locale (déclenché par `git diff` sur un fichier dont l'horodatage a changé) et la récupération paresseuse d'un clone partiel (`ext::`, `core.sshCommand`) lancent encore un programme ; correctif vérifié par la revue : `-c diff.autoRefreshIndex=false`, `GIT_ALLOW_PROTOCOL=none`, `GIT_NO_LAZY_FETCH=1`, test sur un vrai dépôt à `.git/config` hostile.
    - [bas, **corrigé**] proposition 0011 : liste fermée appliquée aussi aux scalaires YAML décodés (`"\x24{{ ... }}"` était invisible), groupe et `cancel-in-progress` figés par égalité ; recoupement humain du hachage `h1:` sur `sum.golang.org` rendu obligatoire (étape 1 de la proposition). Patch régénéré et revérifié dans une copie de travail.
    - [bas, obligation (ha), avant M3-T07] `TestSandboxIgnoreErrorsNeverCalls` : témoins `-i` et `MAKEFLAGS=i` sur `sandbox-plan SCENARIO=demo` (exactement un appel) et échec de `/dev/tty` exigé dans stderr pour les cas apply et destroy.
    - [bas, obligation (hb), avant M3-T03] `TestPoliciesTreeClosed` : « variable lue par l'adaptateur » cherchée par `go/ast` (`SelectorExpr policies.<Var>`), pas par expression régulière (un commentaire suffit aujourd'hui).
    - [bas, obligation (hc), avant M3-T06] `inZone` : `any` explicite, `false` pour une résidence inconnue (défaut repris de l'ancien code, inexploitable tant que le schéma limite à `eu`, `fr`, `any`).
    - Menaces : T109 corrigée (la ligne déclarait la menace couverte), T152 complétée de son résidu, T153 (divergence entre `opa test` et le moteur, obligation (gz) [avant M3-T03] : un test Go qui rejoue chaque cas `ko` des tests Rego par le moteur) et T154 (expression GitHub cachée par un échappement YAML) ajoutées.
    - Tenu par la revue : (fl), (fd), T31 (chaîne tenue sous `-i`, `-k`, `MAKEFLAGS`, `sandbox-guard` sans effet dangereux sous `-i`), proposition 0011 (vérification `h1:` avant toute exécution du binaire, groupe par SHA).
  - **Seconde passe ciblée sur `197df8d` : PASS.** Le constat haut est corrigé : aucune des quelque 45 formes essayées n'atteint `data` hors du pack après les deux barrières ; pack de conception, `opa check --strict` et `opa test policies/` (169/169) inchangés ; patch 0011 vérifié appliqué dans une copie isolée (neuf variantes d'échappement refusées). Le PASS repose sur les sondes du relecteur, pas sur la suite de tests du dépôt. Constats :
    - [moyen, obligation (hd), avant M3-T03 et avant toute modification de `policies/design` ou de `engine.go`] la première barrière ne parcourt pas la référence de tête d'une règle (`h[data.rempart.design_test.h.on] contains 1`, `h[...].z := true`, `a[data.rempart.iac].f(x) := x`) : seule la seconde les arrête, grâce à un détail interne d'OPA (`rewriteRuleHeadRefs`). Correctif : parcourir `r.Head.Ref()` de chaque règle, chaîne `else` comprise, dans les deux barrières.
    - [moyen, même obligation (hd)] `TestCompiledDataRefsChecked` ne prouve rien (son gabarit déclare `package rempart.iac.lib`, lui-même référence hors du pack) et les deux barrières rendent la même raison : trois mutations (seconde barrière retirée, réduite, correctif de tête composite annulé) laissent la suite verte. Correctif : gabarit sans module étranger, options du moteur, cas bénin admis, formes à tête de référence par `newEngine`, raison distincte par barrière.
    - [bas, **corrigé**] T154 et proposition 0011 : le second échappement était écrit en clair (l'outil d'édition décodait `\u0024`) ; réécrit littéralement, avec `\U00000024`.
    - [bas, **corrigé**] proposition 0011, étape 1 : vérification du hachage chaînée par `&&` à `git apply` (une erreur réseau ou un hachage différent n'appliquent rien).
    - Menaces : T155 (barrière dépendante de la couverture du visiteur d'AST d'OPA) ajoutée, avec le complément de T153 : obligation (he) [avant M3-T03], lier le paquet de chaque `.rego` au répertoire de son pack dans `TestPoliciesTreeClosed`.
  - **M3-T01 close** : obligations datées (gy), (gz), (ha), (hb), (hc), (hd), (he). Étapes humaines : H-CI-1 (proposition 0011, étape 1 obligatoire), acceptation de l'ADR 0014 (proposé, quatre questions) avant la phase tests de M3-T02.

- 2026-11-26 : **M3-T02 `iac-toolchain`, étape 0 (sonde et mesure, rien dans le dépôt hors l'ADR) faite ; attente humaine H0-M3.2 : acceptation de l'ADR 0014.**
  - Sonde du plan hors ligne (OpenTofu 1.13.2, miroir fichier peuplé depuis `releases.hashicorp.com`, sommes vérifiées, règle des 14 jours ; coupure réseau par `unshare -rn`) : aws 6.72.0 **faisable avec réglage** (options `skip_*`, clés factices marquées FAKE ; l'`aws_iam_user` injecté apparaît au plan) ; helm 3.3.0 **faisable** ; azurerm 5.13.0 **impossible** (jeton demandé à `login.microsoftonline.com` dès la configuration du provider), mais `validate` et `tofu test` avec `mock_provider` (identifiants de mock bien formés) faisables. Branche de Q2 : repli pour toute racine qui contient azurerm (racine `infra` de la référence) ; C3 démontré sur un scénario AWS seul (écart 6 de l'ADR).
  - Mesure de `github.com/hashicorp/hcl/v2` v2.25.0 (D20) sur une copie jetable : 10 modules de plus au graphe, 6 liés par binaire, environ 1,3 Mo par binaire, ni `net/http` ni `os/exec`, `govulncheck` sans vulnérabilité, `go mod verify` vert ; **licence MPL-2.0** (copyleft au niveau du fichier) signalée à l'humain.
  - ADR 0014 (`docs/decisions/0014-boucle-l3-compilateur-equivalence.md`) **proposé**, complet ; quatre questions à l'humain (recommandation : oui à chacune) : C3 sur un scénario AWS seul en repli ; commutateur `rempart_offline_plan` dans le bundle ; garde statique en liste blanche ; exceptions centrales limitées aux findings des scanners sur les modules.

- 2026-11-26 : **ADR 0014 accepté** par l'humain : réponse « Continue » à la demande d'acceptation, lue comme acceptation avec les recommandations de l'agent sur les quatre questions (oui à chacune), selon le précédent de l'ADR 0011 ; à corriger par l'humain si ce n'était pas son intention. Écarts de l'ADR reportés dans `docs/plans/M3-overview.md` (section 13).
- 2026-11-26 : **M3-T02 `iac-toolchain`** (fiche `docs/plans/M3-overview.md` section 5 ; mode allégé ; phases tests puis impl).
  - `internal/validate/toolexec` : seul exécutant de commandes externes (D6, T8) : sans shell, environnement construit (rien d'hérité, mandataires vers `http://127.0.0.1:9`, `HOME` et `TMPDIR` éphémères supprimés après l'exécution), somme SHA-256 du binaire revérifiée juste avant l'exécution, délai qui tue le groupe de processus, sorties bornées en erreur.
  - `internal/validate/toolchain.go` : `LoadToolchain` (verrou de forme fermée, chaque outil et ruleset copié en lecture seule dans un répertoire privé et vérifié, chaque archive de provider du miroir vérifiée, `Close`), `TofuCLIConfig` (miroir fichier seul).
  - Règle d'architecture `exec-confined` (`os/exec` confiné à `toolexec`, `internal/archtest`, `cmd/rempart-evals`) et contrôle de sources (`os.StartProcess`, `syscall.Exec`, `ForkExec`, `StartProcess`, `unix.Exec`) ; fixtures `exec-confined.*.json`.
  - Verrou `scripts/iac-tools.lock.json` (règle des 14 jours au 2026-11-26) : OpenTofu 1.13.2, tflint 0.66.0 et ses rulesets AWS 0.50.0 et AzureRM 0.33.0, Trivy 0.76.1, providers `aws` 6.72.0, `azurerm` 5.13.0, `helm` 3.3.0. Signatures vérifiées par l'agent à la création du verrou : GPG de HashiCorp sur les trois `SHA256SUMS` de providers ; GPG d'OpenTofu sur son `SHA256SUMS` ; GPG du mainteneur de tflint sur les rulesets ; bundle sigstore de Trivy vérifié hors ligne par cosign 3.1.1 (racine de confiance lue dans `sigstore/root-signing`, sans TUF) ; signatures sans clé de tflint et d'OpenTofu vérifiées contre leur certificat et la chaîne Fulcio, **sans le journal de transparence** (`rekor.sigstore.dev`, `tuf-repo-cdn.sigstore.dev`, `opentofu.org` bloqués dans la session). Incident Trivy (R3) vérifié à la source : avis GHSA-69fq-xp46-6x23, versions compromises 0.69.4 (binaire) et 0.69.5, 0.69.6 (images), refusées par `TestIaCToolsLockPinned` ; 0.76.1 signé par `reusable-release.yaml@refs/tags/v0.76.1`, journal du 2026-10-21.
  - `scripts/iac-tools.sh` (`install`, `verify`, `mirror`, `env` ; cache hors dépôt, refus d'un cache dans le dépôt, linux_amd64 seulement, téléchargement par `curl --proto =https`, extraction du seul membre attendu) ; cible `make iac-tools` (jamais atteinte par `verify-quick` ni `verify`) ; `scripts/check-tools.sh` vérifie le verrou au lieu du `PATH` ; `docs/SETUP.md` (section « Chaîne d'outils IaC », Conftest retiré, ADR 0014 D9).
  - R6 levé pour tflint (rulesets placés à la main, jamais `tflint --init`, `TFLINT_PLUGIN_DIR`) et Trivy (`--skip-check-update`, règles embarquées), tous deux sans réseau (`unshare -rn`).
  - **Écart** : Checkov (venv à hachages, `scripts/checkov-requirements.lock`) reporté à M3-T03, où la chaîne l'exécute : un verrou à hachages dépend de la version de Python du poste (3.11 ici, 3.12 sous Ubuntu 24.04) et doit couvrir les deux.
  - Proposition harnais `docs/proposals/0013-garde-iac.md` et son patch, **seconde version** après la revue : règle `guard_bash` calquée sur T29 pour `make sandbox-plan` (seule la forme canonique, sous une seule entrée « ask » ; 12 cas dans `test_hooks.sh`, 169 réussis dans une copie jetable) ; code owners sur `/modules/`, l'exécutant, le chargeur, la table IAM et l'équivalence. **Diagnostic de la première version corrigé** : il n'y avait pas de trou sur `make -f Makefile sandbox-apply` (la règle T29 refuse déjà toute autre forme que `make sandbox-apply SCENARIO=<nom>`) ; le vrai trou est `sandbox-plan`, sans confirmation dans sa recette ni permission « ask ».
  - Modèle de menace : T6 et T8 complétées, T143 insérée ; après la revue, T156 à T159 insérées, T8 (résidu) et T143 complétées, T149 complétée dans le plan M3.
  - Preuves : critères 1 à 6 de la fiche (`8` tests clés ; `make -f Makefile iac-tools` rc=0 ; `bash scripts/iac-tools.sh verify` rc=0 ; `2` tests d'intégration hors ligne ; `0` importeur d'`os/exec` hors `archtest`, `toolexec` et `cmd/rempart-evals` ; verrou conforme) ; `make -f Makefile verify-quick` rc=0. **Tests modifiés** : `TestDefaultRules` et `TestRuleDetectsViolation` figent la liste des règles par défaut : `exec-confined` y est ajoutée (nom, type, cas de violation, cible `os/exec` admise comme externe).
  - Étapes humaines : H-tools-lock (relire le verrou ; confirmer l'empreinte GPG d'OpenTofu sur opentofu.org, celle de HashiCorp sur hashicorp.com/security, et la signature sans clé de tflint avec `cosign verify-blob`, commande dans `docs/SETUP.md`) ; H-harness-M3 (proposition 0013) ; `make -f Makefile iac-tools` avant `make verify` (les tests d'intégration de la chaîne échouent sinon).
  - **Revue sécurité, première passe : BLOCK.**
    - **Constat haut (T156), corrigé.** Le miroir de providers du cache n'était pas vérifié : un paquet dépaqueté planté à côté de l'archive vérifiée était installé par `tofu init`, même avec `-lockfile=readonly`, tant que le verrou de la racine ne portait que des sommes `zh:` (démontré par le relecteur et reproduit par l'agent sur OpenTofu 1.13.2). Correctif :
      - OpenTofu lit désormais un miroir privé (archives du verrou copiées et hachées pendant la copie, rien d'autre) ;
      - toute entrée du miroir du cache que le verrou ne nomme pas fait refuser `LoadToolchain` et `iac-tools.sh verify` ;
      - le verrou porte la somme `h1:` de chaque provider (calculée par l'agent, et égale à celle qu'OpenTofu écrit lui-même pour helm 3.3.0), vérifiée contre l'archive par le chargeur et par le script ;
      - `ProviderLockFile` rend le `.terraform.lock.hcl` d'une racine depuis le verrou (version, `h1:`, `zh:`), et les tests d'intégration s'initialisent en `-lockfile=readonly` ;
      - `TestOfflineInitRefusesPlantedPackage` prouve la seconde barrière seule : tofu refuse le paquet planté.
    - **Constat moyen (T158), corrigé** (obligation avant toute modification du verrou, qui a reçu les `h1:`). Les champs du verrou servaient de chemins dans le script : écriture hors du cache démontrée par le relecteur, reproduite par 6 cas de `TestIaCToolsScriptRefusesTraversal`, qui échouaient avant le correctif. Correctif :
      - le script relit le verrou sous la grammaire fermée du chargeur Go avant toute écriture (code 2) ;
      - chaque écriture se fait dans le cache, chemin résolu ;
      - les écritures passent par un fichier exclusif dans `cache/tmp`, renommé sur la cible ;
      - un cache dans le dépôt est refusé une fois les chemins résolus ; un cache d'un autre compte ou inscriptible par d'autres est refusé aussi.
    - **Constat moyen, proposition 0013 : corrigée** (voir plus haut). L'application par l'humain reste dans l'obligation (hh).
    - **Constats bas corrigés au passage :**
      - `curl -q --proto-redir =https --max-filesize` ;
      - dépôt GitHub de chaque outil figé (chargeur, script, archtest) ;
      - ADR 0014 D15 aligné : le verrou n'a pas de garde d'écriture, résidu écrit ;
      - phrase des hôtes de `docs/SETUP.md` corrigée (redirections de GitHub).
    - **Tests modifiés** (phase tests) :
      - `TestLoadToolchain` attendait `MirrorDir` dans le cache ; il attend désormais une copie privée, et compte 9 refus de plus ;
      - `TestOfflineInitFromMirror` exige le lock file inchangé en `-lockfile=readonly` ;
      - `TestIaCToolsLockPinned` exige `h1` et le dépôt figé, avec 4 cas de plus.

      Ajouts : `TestProviderLockFile`, `TestOfflineInitRefusesPlantedPackage`, `TestIaCToolsScriptRefusesTraversal`, `TestIaCToolsScriptVerifyMirror`.
    - **Preuves** :
      - `make -f Makefile iac-tools` rc=0 ;
      - `bash scripts/iac-tools.sh verify` rc=0 (5 outils, 3 providers, `h1:` compris) ;
      - les 3 tests d'intégration hors ligne passent ;
      - `golangci-lint` 0 constat, y compris avec l'étiquette `integration`.
  - **Obligations datées (revue de M3-T02)** :
    - **(hf)** avant M3-T03 (T159) : `toolexec` passe d'une liste noire à une liste blanche de noms de variables (`TF_CLI_CONFIG_FILE`, `CHECKPOINT_DISABLE`, `TF_IN_AUTOMATION`, `TFLINT_PLUGIN_DIR`, `TF_VAR_[a-z0-9_]+`, clés factices de D8). En plus :
      - `TF_DATA_DIR` forcé dans le répertoire éphémère ;
      - répertoire de travail créé par Rempart (`os.Root`), qui ne reçoit que la copie des fichiers admis ;
      - `PATH` minimal ;
      - un test pour chaque point.
    - **(hg)** avant tout câblage de `toolexec` dans `rempart check` (M3-T03) ou `rempart-worker` (M3-T08) (T157) : isolation de l'outil.
      - `PR_SET_DUMPABLE=0` dans le lanceur ;
      - espaces de noms utilisateur, réseau, PID et montage (bwrap ou équivalent) ;
      - système de fichiers en lecture seule hors du répertoire de travail ;
      - cgroup pour tuer les descendants échappés.

      Le résidu est écrit dans T8, T143 et T157.
    - **(hh)** avant la création de `scripts/sandbox.sh` : proposition 0013 (seconde version) appliquée par l'humain (H-harness-M3).
    - **(hi)** avant M3-T03 (constats bas) :
      - `toolexec.Tool` construit par le seul chargeur, ou exécution du descripteur haché (`ExtraFiles`, `/proc/self/fd/3`), avec un parent appartenant à l'uid effectif et non inscriptible par d'autres ;
      - `LoadToolchain` refuse un cache d'un autre compte ou inscriptible par d'autres ;
      - un outil tué par un signal hors délai ou hors borne rend une erreur, et non `ExitCode -1`.
    - **(hj)** avant M3-T03 (constat bas) : `exec-confined` couvre aussi `syscall.Syscall*` et `RawSyscall*` (`SYS_EXECVE`, `SYS_EXECVEAT`), `unix.Syscall*`, `plugin.Open` et cgo. Un test fige la liste des importeurs tiers transitifs admis d'`os/exec` (aujourd'hui `opa/internal/compiler/wasm`, lié dans `cmd/rempart` et `rempart-worker`).
  - **Revue sécurité, seconde passe : PASS.** Le correctif haut est vérifié par le relecteur, qui a rejoué l'attaque :
    - OpenTofu ne lit que le miroir privé ; une entrée plantée après `checkMirror` n'y arrive jamais ;
    - les liens sont refusés, ou ce qu'ils désignent est haché ;
    - le `h1:` d'aws du verrou est celui qu'OpenTofu 1.13.2 a écrit lors de la première passe ;
    - toute divergence future de Hash1 fait échouer `init` (échec fermé).

    La grammaire du script ne rouvre pas T158 : elle est plus stricte que `parseLock`, et la preuve de la première passe rend désormais 2 sans écriture. La proposition 0013 v2 ne relâche rien.
  - **Obligations datées (seconde passe)** :
    - **(hk)** avant la création de `scripts/sandbox.sh`, avec (hh) (constat moyen, T149) : la règle du hook n'est qu'une friction, contournable par développement du shell (variable, barre oblique inverse, accolades, motif de nom de fichier). Il faut une barrière dans le code exécuté :
      - `sandbox.sh` exige une confirmation lue sur `/dev/tty` pour chaque sous-commande, `plan` compris, et refuse sans terminal ;
      - la recette `sandbox-plan` fait de même ;
      - un test montre que `sandbox.sh` sans terminal ne fait rien.

      La proposition 0013 et T149 présentent maintenant la règle comme une friction.
    - **(hl)** avant M3-T03, avec (hi) (constat bas) : le dépôt figé par outil se contourne par des segments `..` dans l'URL ; la somme épinglée reste la vraie défense. Correctif dans les trois lecteurs (`parseLock`, script, archtest) :
      - forme exacte `https://github.com/<dépôt>/releases/download/v<version>/<fichier>` ;
      - un seul segment après la version, sans `.`, `..`, `%` ni `//` ;
      - un cas négatif.
    - **(hm)** avant M3-T03 (constat bas) : la chaîne écrase le `.terraform.lock.hcl` de l'arbre avec la sortie de `ProviderLockFile` avant `init` (ou la garde statique le refuse). Un test montre qu'un `h1:` étranger venu de l'arbre n'atteint jamais tofu. ADR 0014 D7 est aligné sur D15.
    - **(hn)** avec (hg) (constat bas, T157) : les rulesets tflint de `PluginDir` ne sont vérifiés qu'au chargement. Correctif : les rehacher avant chaque `tflint`, ou monter le répertoire privé en lecture seule pour les outils.
    - **(ho)** avec (hg) (constat bas, T157) : dans `iac-tools.sh`, `put()` et `download()` appellent `inside()` après `os.makedirs`, et il reste une fenêtre entre `inside()` et `os.replace`. Correctif : `inside()` d'abord, création par `dir_fd` et `O_NOFOLLOW`. Aucun fichier ne sort du cache.
    - Proposition 0013 : faux positifs de la règle proposée signalés, avec leur contournement (constat bas, documentation, fait).
  - Fermeture : M3-T02 close. Les critères 1 à 6 de la fiche sont vérifiés par exécution, après le correctif comme avant ; `make -f Makefile verify-quick` rc=0.
  - **Reste pour l'humain** :
    - H-tools-lock : verrou avec ses `h1:`, empreintes GPG d'OpenTofu et de HashiCorp, `cosign verify-blob` de tflint ;
    - H-harness-M3 : proposition 0013, seconde version.
  - **Écart reporté** : Checkov à M3-T03.

- 2026-11-26 : **Obligations dues avant M3-T03, lot** (mode allégé ; phases tests puis impl ; retour en phase tests pour trois directives `nolint` devenues inutiles).
  - **(hd)** (T155) : les deux barrières d'OPA parcourent la référence de tête de chaque règle, chaîne `else` comprise (`headTerms`) ; raisons distinctes, « data reference outside the pack » avant la compilation et « compiled reference to data outside the pack » après. Tests :
    - `TestSourceBarrierWalksRuleHeads` : 7 formes de tête refusées par `checkModule` seul (5 échouaient avant le correctif), et par `newEngine` ;
    - `TestCompiledDataRefsChecked` **réécrit** (son gabarit déclarait lui-même un paquet étranger) : modules compilés avec les options du moteur, sans module étranger, 12 formes refusées sur la raison de la seconde barrière, un cas bénin admis.
  - **(gz)** (T153) : `TestRegoCasesReplayedByEngine` rejoue chaque cas `ok` et `ko` des tests Rego du pack de conception (168 règles de test, hors `lib_test.rego` qui teste les assistants eux-mêmes) par la requête préparée du moteur. `lib.ko` et `lib.ok` y sont remplacés, par `with`, par des fonctions qui impriment leurs arguments. Aucune divergence aujourd'hui. Contrôle par mutation : un moteur privé de `network.rego` fait échouer 31 cas.
  - **(he)** (T153, T155) : `TestPoliciesTreeClosed` lie le paquet de chaque `.rego` à son pack (`rempart.<pack>.<nom>`, `rempart.<pack>_test.<nom>` pour un fichier de test) ; 5 contrôles négatifs, dont `iac/` qui déclarerait `rempart.design.x`.
  - **(hb)** : la variable embarquée lue par l'adaptateur est cherchée par `go/ast` (sélecteur sur l'import réel de `policies`, renommé compris) ; un commentaire, une chaîne ou un autre paquet du même nom ne comptent plus. **Test modifié** : `checkPoliciesTree` reçoit les fichiers de l'adaptateur, plus leur concaténation.
  - **(hf)** (T159) : `toolexec.Spec.Dir` remplacé par `Spec.Workspace` (**changement d'API**). `NewWorkspace` crée `tree/` (seul répertoire de travail, écrit par `WriteFile` à travers `os.Root`, un fichier écrit une fois), `data/` (`TF_DATA_DIR` forcé, hors de l'arbre) et `path/` (seule entrée de `PATH`, vide). `Spec.Env` passe en liste blanche (les clés AWS en `FAKE` seulement). Tests : `TestToolexecWorkspace`, `TestToolexecEnvBuilt` (22 entrées refusées de plus) ; les tests d'intégration passent par `Workspace` et vérifient qu'aucun `.terraform/` n'est écrit dans l'arbre.
  - **(hi)** : binaire en lecture seule, appartenant à l'utilisateur, dans un répertoire que nul autre n'écrit, contrôlé sur le fichier ouvert (`O_NOFOLLOW`) ; cache refusé s'il appartient à un autre compte ou est inscriptible par d'autres ; `ErrKilled` pour un outil tué par un signal. **Tests modifiés** : les faux outils sont en lecture seule et nomment leurs commandes par chemin absolu (`PATH` vide).
  - **(hj)** : `exec-confined` refuse aussi `syscall.Syscall*`, `RawSyscall*`, leurs équivalents `golang.org/x/sys/unix`, l'import de `plugin` et cgo (7 contrôles négatifs et un cas admis). Les importeurs tiers transitifs d'`os/exec` liés dans `cmd/rempart` et `cmd/rempart-worker` sont figés (aujourd'hui `opa/internal/compiler/wasm`).
  - **(hl)** : URL d'outil exactement de la forme d'un actif de release dans les trois lecteurs (`parseLock`, `iac-tools.sh`, archtest) : 5 refus de plus dans `TestLoadToolchain`, 3 dans `TestIaCToolsLockPinned`, 1 dans `TestIaCToolsScriptRefusesTraversal`.
  - Modèle de menace : T8, T143, T153, T155 et T159 mis à jour (tests existants) ; T157 reste ouverte.
  - **Preuves** :
    - `make -f Makefile verify-quick` rc=0 ;
    - `golangci-lint` 0 constat, y compris avec l'étiquette `integration` ;
    - les 3 tests d'intégration hors ligne passent (`PATH` vide, `TF_DATA_DIR` hors de l'arbre) ;
    - `bash scripts/iac-tools.sh verify` rc=0.
  - **Reste avant les tests de M3-T03** :
    - (hg) isolation des outils, à décider (voir plus bas) ;
    - (hm) se fait dans M3-T03 même (la chaîne n'existe pas encore) ;
    - le verrou de Checkov (écart de M3-T02).
  - **Revue sécurité (une passe) : PASS**, aucun constat critique ni haut.
    - Vérifié par le relecteur : dans OPA v1.22.4, `GenericVisitor` parcourt tout ce qui peut référencer `data`, sauf `Head.Reference`, que `headTerms` couvre, `else` compris (les annotations ne lisent pas `data`).
    - Le rejeu couvre 168 cas sans saut.
    - `os.Root` refuse tout lien qui sort de l'arbre, et `O_EXCL` échoue sur un lien existant.
    - La liste blanche ne refuse rien d'utile à Trivy ni à Checkov : leurs réglages hors ligne passent par des options.
  - **Constats bas corrigés au passage** (code de test seul, phase tests) :
    - (hu) : gel des importeurs tiers d'`os/exec` étendu à tous les binaires de `cmd/` sauf `rempart-evals` (`rempart-runner`, `rempartd`, `rempart-mcp` n'en ont aucun aujourd'hui) ;
    - (hv) : refus volontairement étroits de `regoPackageRe` documentés (commentaire sur la ligne de `package`, chemin entre crochets).
  - **Obligations datées (revue du lot)** :
    - **(hp)** (constat moyen, T160) : avant les tests du pack `iac` de M3-T03 pour ce pack, avant `/close-milestone M3` pour le pack `design`. Le rejeu prouve la concordance entre `opa test` et le moteur, pas que les entrées soient réalisables : 165 entrées capturées sur 168 sont refusées par `Check()`. Une fois les faits recalculés par `NewDesignInput`, 18 verdicts s'inversent :
      - 16 cas `ko` de résidence, car `zones()` écrit `derived.jurisdiction` à la main ;
      - 2 cas `ok` qui déclenchent : `test_obs_001_ok_dev`, `test_avl_001_ok_staging`.

      Correctif :
      - les cas `ko` modifient le graphe ;
      - le rejeu évalue aussi l'entrée recalculée et exige le même verdict, avec une liste figée et justifiée des cas qui isolent volontairement une règle ;
      - même dispositif pour le pack `iac`.
    - **(hq)** avant les tests de M3-T03 (T159) :
      - `Workspace.Seal()` : arbre en 0500/0400 avant la première exécution, `path/` en 0500 ;
      - avant chaque `Run`, l'arbre ne contient que les entrées écrites par `WriteFile` ;
      - sorties des outils (plan) hors de l'arbre ;
      - `WriteFile` limité à la liste fermée de D7 (ni `terraform.tfstate*` ni `*.tfvars`).
    - **(hr)** avant les tests de M3-T03 : `TF_CLI_CONFIG_FILE` et `TFLINT_PLUGIN_DIR` fournis par `Toolchain` (`PluginDir`, configuration rendue), plus jamais un chemin libre ; configuration CLI imposée à tofu.
    - **(hs)** conception de M3-T03 : depuis (hi), Checkov ne peut plus être lancé par `python3 -I` tel que D15 le prévoit. Le `python3` d'un venv est un lien, refusé par `O_NOFOLLOW`, et l'interpréteur système appartient à root. Ne pas relâcher le contrôle en bloc : au besoin, admettre un propriétaire root (fichier et répertoire non inscriptibles par le groupe ou les autres) et hacher l'arbre du venv en lecture seule.
    - **(ht)** avec (hg) (T157) : propriétaire et mode n'arrêtent pas le même uid. Correctif : copie dans un `memfd` scellé (`F_SEAL_WRITE`), `execveat(AT_EMPTY_PATH)`, contrôle du `TMPDIR`.
  - Modèle de menace : T160 insérée, T157 et T159 complétées.
  - Fermeture du lot : (hb), (he), (gz), (hd), (hf), (hi), (hj), (hl) faites ; (hu) et (hv) faites ; `make -f Makefile verify-quick` rc=0.
  - **Reste avant les tests de M3-T03** :
    - (hg) : ADR 0015 en rédaction par `architect`, à accepter par l'humain ;
    - (hq), (hr) ;
    - (hm) dans M3-T03 ;
    - verrou de Checkov, avec (hs).

- 2026-11-26 : **ADR 0015 (isolation des outils IaC) proposé**, pour l'obligation (hg) (T157).
  - **Contenu.** Rédigé par `architect`, relu par l'agent.
    - Numéros provisoires T160 et T161 de l'ADR renommés T161 et T162, car T160 était déjà prise.
    - Section D13 bis ajoutée par l'agent : rattachement de (hq), (hr), (hs) et (ht).
  - **Recommandation : option (c).**
    - Un assistant re-exécute le binaire Rempart lui-même et crée les espaces de noms utilisateur, montage, réseau, PID, IPC, UTS et cgroup.
    - Il monte un arbre en liste fermée par `pivot_root` ; `tree/` et la copie privée sont en lecture seule pour tout outil.
    - Le lanceur n'est pas « dumpable » ; `Setsid` ; l'espace PID tue tous les descendants.
    - Landlock en renfort.
    - Échec fermé partout, aucun mode dégradé en M3, aucune dépendance nouvelle.
    - Nouvelle tâche **M3-T02b `tool-isolation`**, entre T02 et T03.
  - **Prototype (étape 0), mesuré dans la session** : 300 lignes de Go jetables, hors dépôt.
    - OpenTofu (`init`, `validate`, `plan` à 8 ressources), tflint (ruleset AWS chargé) et Trivy tournent dans l'arbre fermé, réseau éteint, sans montage au-delà de D5.
    - `subset=pid` est admis ; l'espace imbriqué est refusé (`max_user_namespaces=0`).
    - Surcoût médian de 1,8 ms ; `x/sys` est déjà lié dans les deux binaires.
    - H4 est confirmée : à l'ABI 7, Landlock seul n'empêche pas `connect()` sur une socket Unix nommée, d'où le choix de (c).
    - Chemin non privilégié (uid 65534) vérifié.
  - **Constats qui amendent l'ADR :**
    - F10 : en uid non privilégié, `PR_SET_DUMPABLE=0` empêche la re-exécution par `/proc/self/exe` ; parade mesurée, bascule sous verrou le seul temps de `Start` ;
    - F11 : capacités ambiantes pour l'assistant, puis effacement des ensembles ambiant, limitant et héritable avant l'outil ;
    - F12 : options verrouillées reprises au remontage ;
    - (ht) : `execveat` d'un `memfd` casse tflint, qui se relance par `os.Executable()`. Variante retenue, réussie pour les trois outils : copie du `memfd` scellé dans un tmpfs privé de l'outil, en lecture seule, pour 23 à 73 ms.
  - **Attente humaine H0-M3.3 : acceptation de l'ADR 0015 et réponse à ses six questions** (recommandation de l'agent : oui à chacune) :
    - Q1 option (c) ;
    - Q2 aucun mode dégradé ;
    - Q3 sonde du poste WSL2 (H-isolation-probe), commandes dans l'hypothèse H2 ;
    - Q4 proposition 0014 pour la CI (levée de la restriction AppArmor d'Ubuntu 24.04 sur le runner éphémère, `REMPART_REQUIRE_SANDBOX=1`) ;
    - Q5 refus de démarrage du worker sans isolation ;
    - Q6 `tree/` en lecture seule pour tout outil.

    M3-T02b ne commence pas avant cette acceptation, et M3-T03 en dépend.
- 2026-11-26 : **ADR 0015 accepté** par l'humain (« Oui a tout » : Q1 à Q6 avec la recommandation de l'agent). M3-T02b ajoutée au plan (synthèse, fiche en section 5, liste ordonnée, étapes humaines H0-M3.3 faite, H-CI-3, H-isolation-probe) ; M3-T03 en dépend. Amendement 8 de l'ADR 0014 (changements de D6, D8, D15, D18 et du risque résiduel 2).

- 2026-11-26 : **M3-T02b `tool-isolation`** (ADR 0015 accepté ; fiche `docs/plans/M3-overview.md` ; mode allégé ; deux cycles tests puis impl, avec deux retours en phase tests pour des erreurs de test, déclarés ci-dessous).
  - `internal/validate/toolexec` :
    - `isolation.go` : `Probe`, `Isolation`, `LevelFull`, `ErrIsolationUnavailable`, `ErrIsolationSetup` ;
    - `helper.go` : copie scellée du binaire (`memfd`), assistant de re-exécution (`MaybeHelper`, descripteurs 3, 4 et 5, poignée de main), espaces de noms de D3, arbre fermé de D5 par `pivot_root`, durcissement de D6, couche Landlock de D7 ;
    - `toolexec.go` : `Spec.WriteData`, `Spec.ReadOnly` avec les contrôles de D11, `Result.Isolation`, `Workspace.DataDir`, `path/` en 0500 ;
    - aucune contrainte de construction (règle `no-build-constraint`) ; le numéro de `memfd_create` est choisi par `runtime.GOARCH`, et une autre architecture échoue fermé.
  - `internal/validate/toolchain.go` : `ReadOnlyRoots`, `TofuEnv` (configuration CLI écrite en lecture seule dans la copie privée), `TFLintEnv` (obligation (hr)).
  - Règles `isolation-confined` (`TestIsolationConfined`) et `toolexec-helper-first` (`TestToolexecHelperFirst`) ; `TestMain` de `validate` et de `toolexec` commencent par `MaybeHelper`.
  - `scripts/iac-tools.sh` : contrôle d'appartenance au cache avant toute création, répertoires créés composant par composant en `O_NOFOLLOW` (obligation (ho), `TestIaCToolsScriptPlantedLink`).
  - Proposition `docs/proposals/0014-ci-isolation-outils.md` et son patch :
    - levée de la restriction AppArmor sur le runner et `REMPART_REQUIRE_SANDBOX=1` ;
    - le patch porte aussi `internal/archtest/ci_test.go`, qui fige la forme du job ;
    - vérifié sur une copie de travail jetable patchée (`TestCI*` vert).
  - `docs/SETUP.md`, section « Isolation des outils » ; modèle de menace : T8 et T157 mises à jour, T161 et T162 insérées.
  - **Tests modifiés** :
    - `TestToolexecNoShell` : marqueurs dans `data/`, avec un témoin d'écriture ; l'outil tué par un signal l'est depuis l'hôte, car un PID 1 ignore un signal venu de son espace ;
    - `TestToolexecEnvBuilt` : chemins de l'environnement sous `Spec.ReadOnly`, contrôles de D11 ;
    - `TestToolexecBounds` : marqueur dans `data/` ;
    - `TestToolexec*` : passent par `requireIsolation` ;
    - tests d'intégration : `Workspace`, `TofuEnv`, plan dans `data/` ;
    - `TestIsolationHidesProcesses` : le témoin de `/proc/<pid>/environ` vise la victime. Celui du lanceur, non « dumpable », sautait en uid 65534 : la protection tenait, le témoin ne pouvait la montrer.
  - **Retours en phase tests** : un cas de `TestToolexecEnvBuilt` visait l'espace de travail d'une autre spec ; une variable du test d'intégration masquait un paramètre.
  - **Écart** : critère 8 porté par `TestIaCToolsScriptPlantedLink`, et non par un sous-cas de `TestIaCToolsScriptRefusesTraversal` (ADR 0015 corrigé).
  - **Preuves** (critères 1 à 11 de l'ADR 0015, dans la session) :
    - `11` `TestIsolation*`, `0` saut, `5` `TestToolexec*` (`REMPART_REQUIRE_SANDBOX=1`) ;
    - en uid 65534 par `setpriv` : `11` réussis, `0` échec ou saut ;
    - `TestIsolationFailsClosed` `1` ; `3` archtests ;
    - `3` tests d'intégration hors ligne avec OpenTofu dans l'isolation complète, Landlock compris ;
    - `TestIaCToolsScriptPlantedLink` `1` ; aucun module ajouté (`go.mod` et `go.sum` inchangés) ; proposition 0014 et `REMPART_REQUIRE_SANDBOX` dans `docs/SETUP.md` ;
    - `make -f Makefile verify-quick` rc=0 ; `golangci-lint` 0 constat, `integration` compris.
  - Obligations soldées sous réserve de la revue : (hg), (hn), (ho), (hr), (ht) ; (hq) en partie (`path/` en 0500 ; arbre en lecture seule pour tout outil par D5 ; `WriteFile` limité à la liste de D7 et sorties hors de l'arbre restent à M3-T03).
  - **Étapes humaines** :
    - H-CI-3 : appliquer la proposition 0014 ;
    - H-isolation-probe : commandes de `docs/SETUP.md` sur le poste WSL2, avant le premier `rempart check` avec outils.
  - **Revue sécurité, première passe : BLOCK** (2026-11-27). Deux constats hauts, cinq moyens, dix-neuf bas ; cause commune : un lanceur root associe l'outil au kuid 0, propriétaire des inodes root, que Landlock ne protège ni du `chmod` ni du `keyctl`.
    - Hauts, corrigés :
      - repli sur un `/proc` complet quand `subset=pid` est refusé (`core_pattern` mène alors au root de l'hôte) : refusé désormais, code `p`, absence de `/proc/sys` vérifiée ;
      - trousseau de session du lanceur lisible et modifiable par l'outil : l'assistant rejoint un trousseau anonyme neuf avant l'exec, code `y`.
    - Moyens, corrigés dans le même cycle :
      - descripteurs au-delà de 1023 hérités : `close_range` puis contrôle, code `q` ;
      - nœuds de `/dev` et entrée standard de l'hôte modifiables : `/dev` en lecture seule, entrée standard ouverte dans l'arbre, code `i` ;
      - liens en lecture seule non récursifs : `mount_setattr` avec `AT_RECURSIVE`, échec fermé avant Linux 5.12 ;
      - tests masqués par Landlock : crochet de test `NoLandlock` (refusé hors du binaire de test du paquet) et `TestIsolationCredentials`.
    - Bas corrigé au passage : erreurs de `PR_CAPBSET_DROP` vérifiées, puis l'ensemble limitant relu.
    - Cycle : tests rouges vus pour la bonne raison (repli pris, `launcher-secret` lu, descripteur 1500 hérité, `chmod` de `/dev/null` réussi, sous-montage en écriture), puis verts. Un retour en phase tests pour le seul lint du fichier de test ; retour en impl par `--allow-green`, les tests ayant été vus rouges avant les correctifs.
    - Nouveaux tests : `TestIsolationProcRestricted`, `TestIsolationSessionKeyring`, `TestIsolationCredentials`, `TestIsolationDevicesReadOnly`, `TestIsolationReadOnlyRecursive`, `TestIsolationTestHooksRefused`. `TestIsolationNoNetwork`, `TestIsolationFilesystemClosed`, `TestIsolationPrivateCopiesReadOnly` et `TestIsolationHidesProcesses` sont rejoués sans Landlock.
    - Preuves :
      - `REMPART_REQUIRE_SANDBOX=1` : `17` `TestIsolation*` et `5` `TestToolexec*` réussis, `0` échec ; trois sauts de témoin (`/proc/sys/kernel/modprobe`, `/proc/sysrq-trigger`, `/proc/kcore` absents de ce noyau, même hors isolation) ;
      - en uid 65534 par `setpriv` : `16` réussis, `0` échec ; sauts de témoin attendus sans privilège (`chmod` refusé à un non-propriétaire, sous-montage qui exige `CAP_SYS_ADMIN`) ;
      - `3` tests d'intégration hors ligne avec OpenTofu isolé ; archtests verts ; `golangci-lint` 0 constat, `integration` compris.
    - `docs/SETUP.md` : noyau 5.12 ou plus récent ; pas de lancement en root. Modèle de menace : T157 et T161 complétées (« Couvre P1 à P13 », inexact, corrigé), T163 à T169 insérées.
    - **Écarts à acquitter par l'humain** :
      - les critères 1 et 4 de l'ADR 0015 comptent 11 tests ; il y en a désormais 17 (l'ADR n'est pas modifié) ;
      - le critère 8 a été modifié dans le commit de M3-T02b (signalé par la revue).
    - **Obligations datées** (constats bas, amendement) :
      - (hw) amendement de D3 par ADR, décision humaine : jamais d'uid interne associé au kuid 0 (uid hôte dédié non nul, ou lanceur root refusé hors tests) ; avant M3-T08 ; d'ici là, `docs/SETUP.md` déconseille le lancement en root (T163) ;
      - (hx) lanceur non « dumpable » dès `Probe` et `Run`, `PR_GET_DUMPABLE` vérifié (D2) ; avant M3-T08 ;
      - (hy) aucun `kill(-pid)` après la récupération du processus (pid réutilisable), ou une pidfd ; avant M3-T08 ;
      - (hz) octet de fin juste avant l'exec, pour qu'une panique de l'assistant après « prêt » ne passe pas pour un code de sortie de l'outil ; avant la clôture de M3-T03 ;
      - (ia) `MaybeHelper` vérifie `uid_map` et `getpid() == 1` avant tout ; résidu des `init()` documenté (T169) ; avant M3-T08 ;
      - (ib) ABI Landlock de la sonde passée dans la configuration et comparée (D7) ; avant M3-T08 ;
      - (ic) règles Landlock : plus de `READ_DIR` sur `/`, entrées `/bin`, `/lib`, `/lib64`, `/sbin` quand ce ne sont pas des liens ; avant M3-T08 ;
      - (id) sauts de témoin sous `REMPART_REQUIRE_SANDBOX=1` : échec, ou décompte des `--- SKIP` par la CI ; `TestIsolationNoTerminal` sans terminal ne prouve pas `Setsid` ; avant l'application de la proposition 0014 (H-CI-3) ;
      - (ie) `AF_VSOCK` non cloisonné : seccomp en M4, test avec témoin là où vsock existe (T166) ;
      - (if) règles `exec-confined` et `isolation-confined` : `AllThreadsSyscall`, `AllThreadsSyscall6` et leurs équivalents `unix` ; `go list` avec `-tags=integration` ; avant la clôture de M3-T03 ;
      - (ig) entrées `ReadOnly` issues d'un jeton typé `Toolchain` (en uid 0, « appartient à l'uid effectif » admet `/run`, `/var`, `/home` ; une autre arborescence `rempart-ws-*` ou `rempart-tool-*` est admise) ; avant la clôture de M3-T03 ;
      - (ih) `TMPDIR` sous un chemin système (`/dev/shm`) refusé ; avant la clôture de M3-T03 ;
      - (ii) nettoyage de `data/` qui résiste à un répertoire mis en mode 0 par l'outil (lanceur non root) ; avant la clôture de M3-T03 ;
      - (ij) toute lecture de `data/`, `HOME` ou `TMPDIR` par le lanceur passe par `os.Root`, sans suivre de lien, fichier régulier, taille bornée (T168) ; M3-T03 ;
      - (ik) `docs/SETUP.md` : un profil AppArmor `userns,` limité au binaire `rempart` installé, plutôt que la levée persistante pour tout le poste ; avant la clôture de M3-T03 ;
      - (il) critère 4 avec la chaîne réelle d'outils en uid non root, et un test de F12 (un lien d'une source `noexec` reste `noexec`) ; avant la clôture de M3-T03.
  - **Revue sécurité, deuxième passe : BLOCK** (2026-11-27). H1 et M1 à M4 corrigés et vérifiés ; un constat haut nouveau.
    - Constat : le noyau accorde les droits « user » d'une clé à tout processus du même kuid, quel que soit l'espace utilisateur.
      - L'outil liait par son numéro de série un trousseau du lanceur aux droits ouverts (le trousseau utilisateur `_uid.N` de l'espace initial, `0x1f3f0000`), le lisait et pouvait y écrire.
      - Le numéro de 31 bits se trouve en quelques minutes ; `add_key` épuisait le quota de clés de l'uid.
    - Correctif : filtre seccomp ciblé, posé par l'assistant après `no_new_privs` et Landlock, juste avant l'exec, aussi en mode sonde.
      - `add_key`, `request_key` et `keyctl` refusés en EPERM ; architecture d'audit contrôlée ; ABI x32 refusée sur amd64.
      - Échec fermé (code `z`), puis contrôle qu'un `keyctl` rend EPERM. Le filtre complet, en liste blanche, reste en M4.
    - **Amendement 1 de l'ADR 0015** (D14, critères 1, 2 et 4) proposé, **à accepter par l'humain**. L'agent l'applique dès maintenant, le filtre ne relâchant rien ; en cas de refus, retrait du filtre et retour à BLOCK.
    - Tests :
      - `TestIsolationKeysBySerial` : le lanceur donne à l'outil le numéro du trousseau (pire cas de la recherche) ; le témoin direct lie et lit ; l'outil est refusé, avec et sans Landlock ; `add_key` refusé ;
      - `TestIsolationCredentials` exige `Seccomp: 2` ;
      - règle `toolexec-hooks-test-only` (`TestToolexecHooksTestOnly`, constat bas de la deuxième passe) ;
      - rouges pour la bonne raison (`user-keyring-secret` lu, `add_key` accepté, `Seccomp: 0`), puis verts.
    - Preuves :
      - `REMPART_REQUIRE_SANDBOX=1` : `18` `TestIsolation*` et `5` `TestToolexec*` réussis, `0` échec, trois sauts de témoin (cibles absentes de ce noyau) ;
      - uid 65534 : `17` réussis, `0` échec ; `TestIsolationReadOnlyRecursive` sauté (exige `CAP_SYS_ADMIN`) ;
      - `3` tests d'intégration hors ligne avec OpenTofu sous le filtre ; archtests verts ; `golangci-lint` 0 constat, `integration` compris.
    - Modèle de menace : T164 corrigée (le trousseau utilisateur propre à chaque espace n'est pas une barrière), T170 insérée, T157 et T161 complétées.
    - Obligation datée : (im) le profil seccomp par défaut de Docker refuse `keyctl` en EPERM, et l'assistant y échoue fermé (code `y`) ; à traiter avec H3 et Q5 en M4.
  - **Revue sécurité, troisième passe : PASS** (2026-11-27, sur `a44d7d7`), **conditionnel** à l'acceptation de l'amendement 1 de l'ADR 0015 par l'humain ; un refus retire le filtre et ramène le verdict à BLOCK.
    - L'attaque par numéro de série est rejouée par la revue et refusée (`describe`, `link`, `search` en EPERM ; appel x32 refusé ; `Seccomp: 2`, un filtre). Programme BPF, disposition de `sock_fprog`, contrôle `EPERM` et fil d'exécution vérifiés.
    - Aucun constat critique ni haut. Obligations datées :
      - (in) le pointeur du programme seccomp passe par `prctl`, qui n'est pas mise en ligne : appeler `syscall.RawSyscall6` directement, puis `runtime.KeepAlive` sur le programme (l'échec resterait fermé, code `z` ou contrôle `EPERM`) ; avant la clôture de M3-T03 ;
      - (io) `TestIsolationKeysBySerial` vérifie la cause du refus (`operation not permitted` dans la sortie de l'outil) ; avant la clôture de M3-T03.
    - Modèle de menace : T161 complétée (filtre seccomp mal formé ou posé à une adresse périmée).
  - **M3-T02b terminée** (2026-11-27). `toolexec` peut être câblé dans `rempart check` par M3-T03, sous réserve de l'amendement 1. Obligations ouvertes de la tâche : (hw) à (io), avec leurs échéances ; (hq) en partie, reste à M3-T03.
  - **Étapes humaines** :
    - accepter ou refuser l'amendement 1 de l'ADR 0015 (D14 et critères 1, 2, 4 et 8) ;
    - décider de l'amendement de D3 (obligation (hw)) avant M3-T08 ;
    - H-CI-3 : appliquer la proposition 0014 ;
    - H-isolation-probe : commandes de `docs/SETUP.md` sur le poste WSL2, avant le premier `rempart check` avec outils.

- 2026-12-01 : **M3-T03a `validate-chain`** (plan court `docs/plans/M3-T03a-validate-chain.md` ; mode allégé ; trois cycles tests puis impl).
  - **Découpage de M3-T03** (garde de taille de la fiche, appliquée d'emblée) : T03a (garde, normalisation, chaîne, `rempart check`, parité), T03c (Checkov : verrou, venv, montage dans l'isolation, obligation (hs), `TestChainOnFixtures`), T03b (`internal/plan`, `IaCInput`, pack `iac`). Critères de la fiche inchangés, répartis entre les trois.
  - **Livré** :
    - `internal/validate/domain` : étages, statuts, `StageResult`, `Report` (JSON) ;
    - `Static` (garde de D7, `hcl/v2` v2.25.0 et `go-cty` v1.19.0 ajoutés, mesurés par D20) : manifeste `rempart-bundle.json` exigé en bundle, fichiers, blocs, attributs de provider, sources de données, ressources et fonctions en listes fermées, toutes les violations rendues ; annotations de scanner cherchées dans tout le texte des fichiers HCL (plus strict que D7 : Checkov lit les siennes sur les lignes brutes, chaînes comprises) ; fichiers de configuration de scanner refusés ;
    - `Normalize` : liste fermée des sorties brutes, tables de sévérités fermées, échec fermé (`TOOL_OUTPUT_INVALID`), champs texte échappés et bornés, 100 findings au plus ;
    - `Run` (chaîne de D6) : garde, sonde d'isolation (`TOOL_ISOLATION_UNAVAILABLE`), racine par racine dans un `Workspace` propre, `fmt`, `init` sur le miroir avec le verrou rendu par `ProviderLockFile` (obligation (hm)), `validate`, puis tflint, Checkov et Trivy en parallèle ; arrêt au premier étage bloquant ; étages `plan`, `policy`, `equivalence`, `cost` à `not_evaluated` jusqu'à T03b ; configuration tflint rendue dans la copie privée ;
    - `rempart check [--module] [--static] [--json] <dossier>` ; `main` et `TestMain` de `cmd/rempart` commencent par `toolexec.MaybeHelper()` ;
    - règle `hcl-confined` (D20) ;
    - obligations soldées : (hm) ; (hq) pour le reste (`WriteFile` limité à la liste fermée de D7) ; (hz) (octet de fin avant l'exec) ; (in) (pointeur du filtre seccomp passé directement) ; (io).
  - **Modification de skill signalée** (`secure-iac-generation`, revue humaine) : amendement 4 de l'ADR 0014 appliqué à `SKILL.md` ; `validate.sh` réécrit (appelle `rempart check --json`, ne lance plus aucun outil, écart E5 de l'ADR 0015) ; `normalize_findings.py` réécrit comme référence exacte de `Normalize`. Amendement 6 appliqué à `docs/04-INTERFACE.md`.
  - **Tests modifiés** : sonde helm de M3-T02, chart présenté en archive `charts/probe-0.1.0.tgz` (seule forme admise par D7) ; `TestDefaultRules` (règle ajoutée).
  - **Retours en phase tests** (déclarés) : liste des genres de règles de `TestDefaultRules` ; faux positif G101 sur un nom de variable ; sonde helm.
  - **Constat de conception** : les jeux de parité ont révélé deux écarts entre décodeurs JSON, corrigés côté Go : `rempart.json` décodé par clés exactes (Go apparie les champs sans la casse) ; seule une fin d'espaces JSON admise après la valeur (`Decoder.More` laissait passer un « ] »).
  - **Preuves** (dans la session) :
    - `TestStaticGateForbiddenAnnotations`, `TestStaticGateRefusesCodeExecution`, `TestStaticGateModuleSources`, `TestNormalizeFailsClosed`, `TestChainShortCircuit`, `TestChainUntrustedMessage`, `TestCheckCommand` réussis (7 des 11 tests du critère 1) ;
    - `TestNormalizeParityWithScript` réussi sur 22 jeux bruts, par `python3 -I` (critère 2, partie parité) ;
    - critères 3 et 4 : `true` et `true` ;
    - critère 6 : seul `internal/policy/adapters/opa` importe OPA ou `policies` ;
    - passage réel de `rempart check` sur un bundle AWS : `fmt`, `init`, `validate`, `tflint`, `trivy` sous isolation complète ; `checkov` en `TOOL_MISSING` (T03c) ;
    - `REMPART_REQUIRE_SANDBOX=1` : 19 `TestIsolation*` (dont `TestIsolationHelperPanicIsSetupFailure`) et tests d'intégration verts ; `golangci-lint` 0 constat, `integration` compris ; `make -f Makefile verify-quick` rc=0.
  - **Reste dû avant la clôture de M3-T03** : (if), (ig), (ih), (ii), (ik), (il) ; Checkov et `TestChainOnFixtures` (T03c) ; T03b.
  - **Revue sécurité, première passe : BLOCK** (2026-12-01, sur `e051c29`). Deux constats hauts, six moyens, six bas.
    - Hauts, corrigés :
      - fichiers `tests/*.tftest.hcl` jugés sur les seules annotations et fonctions : un module de test distant faisait exécuter `git` par `tofu init` (démontré). Liste fermée propre aux fichiers de test, et fichiers de test jamais copiés dans l'arbre de `init` et `validate` (T171) ;
      - garde et copie lisaient l'arbre deux fois (TOCTOU) : `Judge` rend un instantané lu une fois, la chaîne n'écrit que ces octets, `Report.BundleSHA256` porte l'empreinte de D5, `rempart check` ouvre le dossier par `os.Root` (T172).
    - Bas corrigés au passage : aucun outil sur une racine dont un provider est hors verrou ; message d'erreur fixe dans `rempart check`.
    - Tests : `TestChainJudgesWhatItRuns`, dix cas `test_*` dans `TestStaticGateRefusesCodeExecution`, `module_mode_without_tests` et `provider_outside_lock_runs_no_init` dans `TestChainShortCircuit` ; rouges pour la bonne raison, puis verts.
    - **Obligations datées** :
      - (ip) [moyen, T173] complétude des scanners, en Go et en Python : Trivy, un `Result` `terraform` avec `Successes + Failures > 0` par racine ; Checkov, `parsing_errors` nul et vide, `resource_count > 0` quand la racine déclare des ressources ; sinon `TOOL_OUTPUT_INVALID` ; avant la clôture de T03c ;
      - (iq) [moyen, T174] `OK` exige qu'aucun étage obligatoire ne soit `not_evaluated` (`Report.Complete`, ou code de sortie distinct) ; avant la clôture de T03c ;
      - (ir) [moyen, T173] verrou embarqué (`go:embed`, CODEOWNERS), ensemble fermé exigé (tofu, tflint, trivy, checkov, les deux jeux de règles, les trois providers), somme du verrou dans le rapport ; avant la clôture de T03c ;
      - (is) [moyen, T175] archives de charts : décompression bornée (taille, entrées, aucun lien, aucun chemin sortant), liste fermée, annotations cherchées ; à défaut, charts refusés ; avant T03b ;
      - (it) [moyen, T177] azurerm : `use_cli = false` et `use_msi = false` forcés ; liste fermée des attributs de `helm_release` (`postrender`, `repository*_file`, `chart` hors de `./charts`) ; avant l'étage `plan` de T03b ;
      - (iu) [moyen, T178] `MODULE_TAMPERED` contre le catalogue embarqué (`CatalogDigest`), aussi dans `rempart check` ; à la tâche qui crée le catalogue ;
      - (iv) [moyen, T176] bornes communes des décodeurs JSON de Go et de Python (profondeur, longueur d'un nombre), jeux de 3000 niveaux et de 5000 chiffres ajoutés à `TestNormalizeParityWithScript` ; avant la clôture de T03c ;
      - (iw) [bas] test d'intégration de l'échec fermé d'un provider implicite (`-lockfile=readonly`) ; avant la clôture de M3-T03 ;
      - (ix) [bas] `tofu validate` : code 1 sans diagnostic d'erreur, ou `valid` incohérent, en `TOOL_OUTPUT_INVALID` ; avant la clôture de M3-T03 ;
      - (iy) [bas] caractères invisibles (U+E0000 à U+E007F, U+200B à U+200D, U+2060, U+FEFF, U+2028, U+2029) échappés en Go et en Python ; avant M3-T08 ;
      - (iz) [bas] budget mémoire total de la garde (aujourd'hui 4096 fichiers de 1 Mio), et lecture bornée : ouvrir, refuser ce qui n'est pas un fichier régulier par `Stat` sur le descripteur ouvert, lire par `io.LimitReader(maxFileBytes+1)` (fichier creux énorme, FIFO substitué : constat bas de la seconde passe) ; avant la clôture de M3-T03.
    - Modèle de menace : T171 à T178 insérées.
  - **Revue sécurité, seconde passe : PASS** (2026-12-01, sur `4edcf0c`). Les deux constats hauts sont vérifiés corrigés par exécution, avec une seconde série de contournements des fichiers de test, tous refusés. Un constat moyen nouveau, régression latente du correctif :
    - (ja) [moyen, T179] un bundle sans fichier sous `infra/` ni `cluster/` est admis par la garde et `chainRoots` rend une racine absente : les outils passent verts sur un espace de travail vide. `Judge` doit refuser un bundle sans fichier de racine et un module sans fichier de module (`STATIC_FILE`), `chainRoots` ne jamais rendre une racine absente de l'instantané, avec un test ; avant la clôture de T03c, avec (ip) et (iq).
    - Modèle de menace : T179 insérée.
  - **M3-T03a terminée** (2026-12-01). Reste dû avant la clôture de M3-T03 : (if), (ig), (ih), (ii), (ik), (il) ; (ip) à (ja) selon leurs échéances ; T03c (Checkov, (hs), `TestChainOnFixtures`) ; T03b. L'étage `tofu test` des modules (T04) demandera sa propre revue.

- 2026-12-01 : **M3-T03c, lot préalable** (obligations dues avant la clôture de T03c qui ne dépendent pas de Checkov ; mode allégé ; tests puis impl, un retour en phase tests pour le seul formatage).
  - (ip) soldée : sortie de Trivy sans résultat `terraform` ayant exécuté des contrôles (`MisconfSummary`), et sortie de Checkov sans résumé, avec des erreurs d'analyse ou sans ressource : `TOOL_OUTPUT_INVALID`, en Go et en Python.
  - (iq) soldée : `Report.Complete` ; `OK` exige qu'aucun étage `plan`, `policy` ni `equivalence` ne soit `not_evaluated` (le coût reste hors critère, Q6). `rempart check` complet rend donc `refused (incomplete)` jusqu'à T03b ; `--static` reste complet pour sa portée.
  - (ix) soldée : `valid` de `tofu validate` cohérent avec ses diagnostics, et code de sortie cohérent avec la sortie.
  - (iv) soldée : bornes communes avant tout décodage (profondeur 64, nombre de 100 caractères), mêmes jeux de 3000 niveaux et de 5000 chiffres, et cas limites, dans `TestNormalizeParityWithScript`.
  - (ja) soldée : bundle sans fichier de racine et module sans fichier de module refusés (`STATIC_FILE` sur `.`).
  - (iz) soldée : budget total de l'arbre (64 Mio), type vérifié sur le fichier ouvert (fichier remplacé par un tube après le listage refusé), lecture bornée.
  - (iw) soldée : `TestChainImplicitProviderFailsClosed` (intégration, OpenTofu réel).
  - **Modification de skill signalée** : `normalize_findings.py` aligné (bornes, complétude, cohérence).
  - **Tests modifiés** : sorties de référence de Trivy et de Checkov complétées de leur résumé ; `TestChainShortCircuit` (nominal, `fmt_not_blocking`, `module_mode`) lit `Complete` au lieu de `OK`.
  - Preuves : tests unitaires et `TestNormalizeParityWithScript` verts ; tests d'intégration de `internal/validate` verts sous `REMPART_REQUIRE_SANDBOX=1` ; passage réel de `rempart check` : sorties réelles de Trivy 0.76.1 et de `tofu validate` admises ; `golangci-lint` 0 constat ; `make -f Makefile verify-quick` rc=0.
  - Obligations de `toolexec` et des archtests dues avant la clôture de M3-T03, soldées dans la foulée :
    - (ih) : `TMPDIR` sous un chemin système (après résolution des liens) refusé par `NewWorkspace` et `Run` (`TestToolexecTempDirNotSystem`) ;
    - (ii) : nettoyage qui rend chaque répertoire à son propriétaire avant de le retirer (`TestIsolationScratchRemoved`, rouge en uid 65534 sur le code d'avant, vert après) ;
    - (if) : `AllThreadsSyscall` et `AllThreadsSyscall6` (et leurs équivalents `unix`) refusés par `exec-confined`, avec deux contrôles négatifs ; `go list -test -tags=integration` dans `TestToolexecHelperFirst`.
  - Revue sécurité : avec celle de T03c.
  - **En attente** : ADR 0016 (Checkov dans l'isolation, obligation (hs)) **proposé**, `docs/decisions/0016-checkov-isolation.md`, à accepter par l'humain (six questions) avant le reste de T03c. Mesures de la sonde : Checkov 3.4.14 sous isolation complète depuis une copie privée de l'interpréteur et de `site-packages`, 2,5 s ; 297 Mio, 96 distributions dont 17 roues natives `cp311`.

- 2026-12-01 : **Décisions de l'humain** (« Accepter tout », « Accepter », « Uid hôte dédié ») :
  - **ADR 0016 accepté** (Checkov dans l'isolation, questions 1 à 6 avec la recommandation) ; amendements appliqués : ADR 0014 D15 (section Checkov), ADR 0015 D13 bis ((hs) soldée par l'ADR 0016, sans entrée nouvelle dans D5). M3-T03c suit ses tâches ordonnées 0 à 7.
  - **Amendement 1 de l'ADR 0015 accepté** (filtre seccomp ciblé, critères 1, 2, 4 et 8) : le PASS de M3-T02b devient définitif.
  - **D3 (obligation (hw))** : uid hôte dédié non nul quand le lanceur est root ; **amendement 2 de l'ADR 0015 rédigé** par `architect` (uid et gid 2000000000, groupe dédié en lecture et `chown` des seuls répertoires inscriptibles, refus d'un id employé à la sonde, menace T182), trois questions à l'humain ; tâches 0 à 5 avant M3-T08.
- 2026-12-01 : **M3-T03c tâche 1 (ADR 0016 D2, grammaire du verrou)** faite, tests puis impl (un retour en phase tests pour le lint seul).
  - `lock_version` 2 et section `checkov` obligatoire dans les trois lecteurs : `validate.parseLock` (`internal/validate/checkov.go`, `checkCheckov`), `scripts/iac-tools.sh` (`check_checkov`), archtest `TestIaCToolsLockPinned` (`checkCheckovSection`) ; hôte `files.pythonhosted.org` ajouté aux trois listes fermées.
  - Règles : URL PyPI de la forme `packages/<2>/<2>/<60>/<fichier>`, fichier `nom-version-py-abi-plateforme.whl` sans étiquette de build, nom PEP 503, ensembles de plateformes pointés tous `manylinux` x86_64 glibc 2.28 au plus, `py3`/`py2.py3-none-any`, `cp3N-abi3` pour les mineures depuis N, `cp3M-cp3M` pour la seule M, une roue par distribution et par mineure, mêmes distributions pour chaque mineure, `checkov` à la version, aux mineures et à la date de la section, 14 jours avant `resolved` sauf exception de 20 caractères, `resolved` au plus `date`, 200 roues au plus.
  - Verrou : Checkov 3.4.5, 112 roues (mineures 3.11 et 3.12), `resolved` 2026-12-01, `date` du verrou portée au 2026-12-01 (les outils et providers restent à plus de 14 jours).
  - Preuves : `TestCheckovLockGrammar` (3 cas admis, 45 refus), `TestIaCToolsLockPinned` (21 contrôles négatifs de plus), `TestLoadToolchain` (`lock_version_1` refusé), `iac-tools.sh verify` rc=0, tests d'intégration hors ligne verts, cible verify-quick verte.
  - L'étape humaine H-tools-lock porte désormais sur les 112 roues (avec `pypi-check`, tâche 5).
- 2026-12-01 : **M3-T03c tâche 2 (ADR 0016 D3, interpréteur)** faite, tests puis impl (un retour en phase tests : le cas `setuid` passait `0o4755`, que `os.Chmod` ignore ; `os.ModeSetuid` requis).
  - `systemPython` (`internal/validate/python.go`) : `/`, `/usr`, `/usr/bin` et `/usr/lib/python3.<m>` répertoires réels, propriétaire root ou uid effectif, ni groupe ni autres en écriture ; interpréteur ouvert par `O_NOFOLLOW`, contrôles sur le descripteur ouvert (fichier régulier, ni setuid ni setgid), copie 0500 hachée depuis ce même descripteur, copie supprimée sur erreur. `writePyvenv` : contenu fixe, 0400, mineure de la liste fermée.
  - Écart de nom à l'interface de l'ADR : `pythonRoot = "/"` (racine de l'arbre lu, remplacée dans les tests du paquet seulement) au lieu de `pythonBin = "/usr/bin"`, parce que D3 contrôle aussi `/usr/lib/python3.<m>`. Aucune variable d'environnement ne la change.
  - Preuves : `TestCheckovInterpreterRefused` (8 sous-cas de la vérification 3), `TestCheckovInterpreterCopied` ; interpréteurs 3.11 et 3.12 de la session conformes (root, 755).
- 2026-12-01 : **M3-T03c tâche 3 (ADR 0016 D5, extracteur de roues)** faite, tests puis impl.
  - `installWheel` (`internal/validate/wheel.go`) : noms de membres UTF-8 relatifs sans segment vide, `.`, `..`, `\` ni NUL, uniques ; fichiers et répertoires seulement ; un seul `.dist-info` et un seul `.data`, ceux de l'entrée du verrou ; `Wheel-Version: 1.x` ; `RECORD` en `sha256=` avec taille, chaque ligne un membre, chaque membre une ligne, vérifiés pendant l'écriture ; `purelib` et `platlib` à la racine, `scripts` et `data` vérifiés puis jamais extraits (écart de la tâche 0), tout autre schéma refusé ; `.pyc`, `__pycache__`, `.pth`, `sitecustomize.py` et `usercustomize.py` à la racine, `RECORD.jws` et `RECORD.p7s` refusés ; écriture par `os.Root`, `O_EXCL`, 0400 ; bornes 128 Mio par fichier, 512 Mio et 50 000 fichiers au total (`budget`), rapport 100 au plus (taille compressée plancher 1 Kio), en-têtes jamais crus (lecture bornée). `sealTree` met les répertoires en 0500 après la dernière roue.
  - Preuves : `TestCheckovWheelRefused` (les 20 sous-cas de la vérification 2, plus 13 autres : schéma inconnu, `__pycache__`, `.pth` sous `purelib`, `usercustomize` sous `platlib`, signature de `RECORD`, deux `.dist-info`, `Wheel-Version` 2, FIFO, NUL, segment vide, nom non UTF-8, budgets, fichier non zip ; `data_scripts` et `data_data` y prouvent que ces membres sont vérifiés contre `RECORD`), `TestCheckovWheelInstalled` (admission sans extraction de `scripts` et `data`, espace de noms partagé, 0400 puis 0500).
  - Essai hors dépôt sur les 112 roues réelles : 96 roues et 9169 fichiers (3.11) en 1,2 s, 96 roues et 9052 fichiers (3.12) en 1,3 s (borne de 5 s tenue) ; arbre 3.11 identique, chemin pour chemin, à celui de `pip install` de la tâche 0 (hors `INSTALLER`, `REQUESTED`, `direct_url.json`, `bin/`, `__pycache__`). La vérification 9 (`TestCheckovInstallMatchesPip`) le refera dans le dépôt à la tâche 6.
- 2026-12-01 : **M3-T03c tâche 4 (ADR 0016 D6 et D7)** faite, tests puis impl.
  - `rootRun.checkov` (`internal/validate/chain.go`) : arguments, littéral constant de D6 (`-I -B -m checkov.main -d . -o json --quiet --framework terraform --skip-download --download-external-modules false`) ; codes 0 et 1 seuls admis ; code 0 exige un objet unique sans échec, code 1 au moins un échec, tout désaccord `TOOL_OUTPUT_INVALID` critique ; (ip) inchangée dans le décodeur (`parsing_errors` nul et vide, `resource_count` positif). La cohérence est portée par la chaîne, comme pour `tofu validate` : le décodeur et sa parité Python ne changent pas.
  - Preuves : `TestCheckovExitCodes` (10 cas : propre, échecs, 0 avec échecs, 1 sans échec, code 2, signal, tableau, erreurs d'analyse, aucune ressource, sortie vide ; arguments vérifiés à chaque cas).
- 2026-12-01 : **M3-T03c tâche 5 (ADR 0016 D1 et D9, script et verrou)** faite, tests puis impl.
  - `scripts/iac-tools.sh` : `install` télécharge chaque roue par la fonction `download` existante (hôte de la liste, somme du verrou) et la copie, vérifiée, en `wheels/<fichier>` (0400) ; `verify` revérifie chaque roue ; `pypi-check` relit chaque roue contre l'API JSON de PyPI (présence, somme, URL, date d'envoi, `yanked` faux) ; `lock-checkov <version>` résout par `pip download --only-binary=:all: --uploaded-prior-to <résolution moins 14 jours>` pour chaque mineure (plateformes `manylinux` x86_64 jusqu'à glibc 2.28 et `any`, aucune construction de source), lit somme, URL et date dans l'API JSON de PyPI, revérifie la section par la grammaire du verrou et l'écrit sur la sortie standard ; pip 26 ou plus exigé (refus code 2 sinon). Aucun `pip` à l'installation.
  - Preuves : `TestIaCToolsScriptWheels` (installation depuis un téléchargement amorcé, 0400 ; `verify` accepte, refuse une roue absente ou modifiée ; un téléchargement de somme fausse n'atteint pas le cache) ; dans la session, `install && verify` rc=0 (vérification 8 : 5 outils, 3 providers, 112 roues), `pypi-check` rc=0 (112 roues conformes à PyPI), `lock-checkov 3.4.5` reproduit à l'identique la section du verrou ; vérifications 5 et 6 `true`, vérification 7 `rc=1`.
  - **H-tools-lock étendue** : l'humain lance `bash scripts/iac-tools.sh pypi-check` sur son poste (canal indépendant de la session), relit la liste des 96 distributions et la version 3.4.5.
- 2026-12-01 : **M3-T03c tâche 6 (chaîne, étage `checkov` câblé)** faite, tests puis impl (un retour en phase tests : la racine propre de `TestChainOnFixtures` reprenait le module VPC du paquet de test, que Checkov signale ; racine sans module).
  - `Toolchain.loadCheckov` (`internal/validate/checkov.go`), appelé par `LoadToolchain` : première mineure du verrou dont l'hôte a l'interpréteur (aucune : chargement refusé) ; `systemPython` vers `priv/checkov/bin/python3` ; `pyvenv.cfg` ; pour chaque roue de cette mineure, copie vérifiée par `copyChecked` depuis `wheels/<fichier>` du cache, extraction depuis cette copie seule, copie supprimée ; `sealTree` ; outil `checkov` = la copie de l'interpréteur (somme de la copie, revérifiée par `sealedCopy` à chaque exécution). `Close` rend les répertoires scellés à leur propriétaire avant la suppression.
  - Preuves : `TestLoadToolchain` (interpréteur, `pyvenv.cfg`, `site-packages` de 3.11 seulement, tout en lecture seule ; refus : roue absente, modifiée, contredite par son `RECORD`, aucun interpréteur) ; vérification 9 : `TestCheckovSysPathClosed` (sous isolation, `sys.path` exactement la bibliothèque standard et le `site-packages` privé, `isolated` et `dont_write_bytecode` à 1, Checkov importé de la copie privée, aucun `__pycache__`), `TestCheckovInstallMatchesPip` (arbre identique, somme par somme, à `pip install --no-deps --no-compile --target` des mêmes roues ; exclus aussi `RECORD`, réécrit par pip, et `share/`, schéma `data` jamais extrait), `TestChainOnFixtures` (Checkov réel : racine en échec, code 1 et findings `CKV` normalisés ; racine propre, code 0) : 3 PASS, 0 SKIP ; suite d'intégration complète de `internal/validate` verte.
  - Écart : la mineure n'est pas encore portée par le rapport (D3 « le rapport porte la mineure et la somme ») ; obligation (jb) : à ajouter avec le dossier de preuves, avant M3-T08.
- 2026-12-01 : **M3-T03c tâche 7 (documents)** : T180 et T181 au modèle de menace, `docs/SETUP.md` (roues, `pypi-check`, `lock-checkov`, cache `wheels/`), écarts de mise en œuvre consignés dans l'ADR 0016 ; amendements de l'ADR 0014 D15 et de l'ADR 0015 D5 et D13 bis déjà appliqués à l'acceptation. Revue `security-reviewer` lancée.
- 2026-12-01 : **revue `security-reviewer` de M3-T03c : PASS**, aucun constat critique ni haut ; 2 moyens et 6 bas, **corrigés dans la foulée** (cycle tests puis impl, un retour en phase tests pour l'attente du budget et le lint), sauf deux :
  - Corrigés : (moyen) `sitecustomize`/`usercustomize` sous toute forme à la racine (paquet, `.so`) ; (moyen) rapport de compression jugé sur les octets compressés réellement lus (`OpenRaw`, décompression Store et Deflate par Rempart, autre méthode refusée), taille compressée d'en-tête au plus celle de la roue, tout membre imputé au budget (la vérification continue du rapport a été essayée puis abandonnée : une fenêtre de Deflate dépasse 100 sur une roue réelle ; la borne de déni de service est le budget global de 512 Mio) ; (bas) métadonnées d'une autre distribution par `purelib` ; (bas) `/usr/lib` et `lib-dynload` contrôlés ; (bas) `summary.failed` exigé et égal au nombre d'échecs ; (bas) `pip` isolé dans `lock-checkov` ; (bas) archtest : étiquette `cp3N` par expression rationnelle (`cp310x` refusé) ; menace T183 (configuration implicite de Checkov) consignée, `TestCheckovConfigNeverInTree` et `HOME` vide vérifié sous isolation ; T180 et T181 complétées, complément de T157.
  - Preuves : `TestCheckovWheelRefused` (+6 cas : `sitecustomize_package`, `sitecustomize_so`, `usercustomize_purelib_package`, `dist_info_via_purelib`, `ratio_lying_header`, `deflate64`, et `budget_not_extracted`), `TestCheckovInterpreterRefused` (+2 : `usr_lib_writable`, `dynload_writable`), `TestCheckovExitCodes` (+2), `TestCheckovConfigNeverInTree`, `TestIaCToolsLockPinned/checkov_cp_suffix` ; suite d'intégration de `internal/validate` verte ; `iac-tools.sh verify` rc=0 ; `lock-checkov 3.4.5` (pip isolé) reproduit la section à l'identique.
  - **Obligations datées restantes** : (jb) soldée le même jour ; (jc) roue hachée puis lue par `zip.NewReader` sur le même descripteur, copie bornée à 512 Mio dans `copyChecked`, avant la clôture de M3 (bas, résidu T157).
- 2026-12-01 : **M3-T03c clos** (ADR 0016, tâches 0 à 7, revue PASS). Reste avant la clôture de M3-T03 : obligations (ig), (ik), (il), (ir), puis M3-T03b (pack `iac`, avec (is) et (it)).
- 2026-12-01 : **obligation (ig) soldée** (tests puis impl, un retour en phase tests pour adapter `TestLoadToolchain` au type du jeton). `toolexec.Spec.ReadOnly` est une liste de `toolexec.PrivateDir` : jeton à chemin non exporté que seul `NewPrivateDir` produit hors du paquet (répertoire neuf `rempart-private-*`, 0700, dans le répertoire temporaire contrôlé par (ih)) ; le jeton nul est refusé ; les contrôles de `checkReadOnly` restent en défense en profondeur. `LoadToolchain` crée sa copie privée par `NewPrivateDir`, `ReadOnlyRoots` rend ce jeton, `Close` passe par `PrivateDir.Remove` (répertoires scellés rendus d'abord). Preuves : `TestToolexecPrivateDir`, `TestToolexecEnvBuilt` (jeton nul refusé), `TestLoadToolchain` ; intégration de `internal/validate` et `cmd/rempart` verte (l'intégration de `cmd/rempart-worker` exige la pile de développement, absente, sans lien).
- 2026-12-01 : **obligations (ir) et (jb) soldées** (tests puis impl, un retour en phase tests : le provider « inconnu » de `TestProviderLockFile` était `azurerm`, désormais de l'ensemble fermé ; `google` le remplace).
  - (ir) : verrou embarqué (`scripts/embed.go`, paquet `scripts`, `go:embed iac-tools.lock.json`) ; `rempart check` ne lit plus que lui (`REMPART_IAC_LOCK` supprimée, T162) ; `.github/CODEOWNERS` couvre le verrou, le script et `embed.go` ; `parseLock` exige exactement l'ensemble fermé (tofu, tflint, trivy, les deux jeux de règles, les trois providers ; Checkov par sa section obligatoire) ; somme SHA-256 du verrou au rapport. Le script ne l'exige pas (ses tests emploient des verrous partiels) : l'ensemble fermé du verrou du dépôt reste prouvé par l'archtest `TestIaCToolsLockPinned`, et le chargement par `parseLock`.
  - (jb) : `Report.Toolchain` (`lock_sha256`, `python_minor`, `python_sha256`), rempli par `Toolchain.Info`, absent sans chaîne d'outils.
  - Preuves : `TestIaCToolsLockEmbedded`, `TestCheckLockEmbedded`, `TestReportToolchain`, `TestLoadToolchain` (ensemble fermé, `Info`, refus `tool_set_incomplete` et `provider_set_incomplete`) ; intégration de `internal/validate` et `cmd/rempart` verte.
- 2026-12-01 : **obligation (ik) soldée** : `docs/SETUP.md` recommande un profil AppArmor `userns,` limité à `/usr/local/bin/rempart` (binaire installé par `install -o root -m 0755`), levée temporaire et rétablie pour les seuls tests d'isolation, levée persistante pour tout le poste déconseillée.
- 2026-12-01 : **obligation (il) soldée** (phase tests, caractérisation : la mise en œuvre gardait déjà les options verrouillées).
  - F12 : `TestIsolationNoexecKept` (sous-montage `noexec` d'une entrée en lecture seule, dans un espace de montage privé d'un processus enfant ; témoin hors isolation refusé ; contrôle : le même binaire dans l'entrée elle-même s'exécute ; dans le sous-montage, refusé sous les deux couches).
  - Vérification 4 de l'ADR 0015 en uid 65534 (`setpriv`) : 19 `--- PASS: TestIsolation`, 0 FAIL ; 9 sauts, tous structurels en uid non root (montages privés de `TestIsolationReadOnlyRecursive` et `TestIsolationNoexecKept`, `chmod` de `/dev/null` de `TestIsolationDevicesReadOnly`, chemins `/proc` absents sous `subset=pid`), prouvés en root dans la session.
  - Chaîne réelle d'outils en uid 65534 (copie du cache possédée par 65534, `TMPDIR` et `HOME` à lui, binaire de test `-tags=integration` de `internal/validate`) : 27 PASS, 0 FAIL, dont `TestChainOnFixtures`, `TestCheckovSysPathClosed`, `TestCheckovInstallMatchesPip`, `TestOffline*`, `TestChainImplicitProviderFailsClosed` ; un seul saut, `TestCheckovInterpreterRefused/other_owner` (`chown` exige root).
- 2026-12-01 : **obligations dues avant la clôture de M3-T03 toutes soldées** ((if) à (il), (ir)) ; reste M3-T03b (pack `iac`, avec (is) et (it) avant lui).
- 2026-12-01 : **M3-T03b démarré ; obligations (is) et (it) soldées** (tests puis impl).
  - (is), T175 : `checkChart` (`internal/validate/chart.go`) lit chaque archive `charts/*.tgz` d'un bundle dans la garde statique : gzip d'un seul membre, rien après, 8 Mio décompressés au plus (comptés sur les octets réellement produits), 512 entrées au plus, un seul répertoire de chart, `Chart.yaml` obligatoire, entrées fichier ou répertoire seulement (lien symbolique ou physique refusé), aucun chemin absolu, `..` ou non canonique, aucune entrée répétée, fichiers en liste fermée (`Chart.yaml`, `values.yaml`, `values.schema.json`, `.helmignore`, `README.md`, `LICENSE`, `templates/**/*.{yaml,yml,tpl,txt}` ; ni chart imbriqué, ni script), UTF-8, annotations d'exception cherchées dans chaque fichier (`FORBIDDEN_EXCEPTION`).
  - (it), T177 : provider `azurerm` avec `use_cli = false` et `use_msi = false` littéraux, obligatoires (tout autre mode d'authentification hors liste fermée) ; `helm_release` en liste fermée d'attributs (ni `postrender`, ni `repository*`, ni `dependency_update`), blocs `set*` et `lifecycle` seuls, `chart` littéral `./charts/<archive>.tgz` ou `${path.module}/charts/<archive>.tgz`.
  - Preuves : `TestStaticGateChartArchives` (chart admis, 16 refus), `TestStaticGateAzurermHelm` (3 admis, 15 refus) ; cible verify-quick verte.
- 2026-12-01 : **M3-T03b, `plan.Decode`** (ADR 0014 D8), tests puis impl (un retour en phase tests pour le lint). `internal/plan/decode.go` : document UTF-8, une seule valeur JSON, profondeur 64 au plus, aucune clé répétée, 32 Mio et 10 000 ressources au plus ; clés fermées au niveau supérieur, de chaque ressource et de chaque changement ; `format_version` 1.0 à 1.2, `errored` faux ; modes `managed` et `data`, actions dans l'ensemble fermé (dont les deux remplacements) ; type, nom, provider (`registry.opentofu.org` seul), module et index en grammaire fermée, adresse égale à celle recomposée, unique (avec `deposed`) ; `after` et `after_unknown` objets ou absents, nombres en `json.Number` ; ressources triées par adresse. Fixture réelle : `tofu show -json` du plan hors ligne de la racine sonde AWS (OpenTofu 1.13.2, 8 ressources). Preuve : `TestPlanDecodeStrict` (39 sous-cas).
- 2026-12-01 : **M3-T03b, plan** `docs/plans/M3-T03b-iac-pack.md` (décisions : références lues dans `configuration`, faits typés de `IaCInput` sans texte libre, valeur inconnue au plan prise au moins sûr, 11 contrôles dont `K8S-001`, `K8S-002`, `IAM-001` repris du pack `design`). **Étape 1 faite** : `Resource.References` (attribut de premier niveau vers adresses de ressources, depuis les seules listes `references`, module racine et appels de modules préfixés, clés d'instance ôtées, variables, locales, sorties de modules et chemins écartés, profondeur de modules 16 au plus) ; preuve `TestPlanReferences`.
- 2026-12-01 : **M3-T03b, étape 2 faite** (tests puis impl, un retour en phase tests pour la suite) : `policy.IaCInput` v1 (`internal/policy/iac.go`, `schemas/policy/iac-input-v1.json`, draft-07, `additionalProperties: false`, énumérations des 63 types et 35 genres engendrées depuis la table des extracteurs), `NewIaCInput(plan, IaCContext)`. Table fermée d'extracteurs (AWS réseau, VPN, équilibreur, KMS, journaux, IAM, EKS, EC2 ; Azure réseau, NSG, AKS, VM, disques, Key Vault, diagnostics, VPN ; `helm_release`) ; type sans extracteur : `ErrIaCInput`. Faits : clés d'étiquettes seulement (`tags_all` puis `tags`), règles d'entrée en CIDR canoniques (étiquettes de service Azure `Internet`, `*`, `Any` en `0.0.0.0/0`, étiquettes privées écartées, toute autre en `0.0.0.0/0`), politiques IAM réduites à deux booléens, valeurs inconnues au plan (chemin précis de `after_unknown`) prises au moins sûr. Preuve : `TestIaCInputHasNoFreeText` (canari dans chaque attribut libre jamais recopié, toute chaîne en grammaire fermée, sortie valide contre le schéma, plan sonde réel, type inconnu refusé, valeurs inconnues au moins sûr, contexte refusé hors grammaire). **Suite d'eval modifiée** (fichier de suite du pack `design`) : elle surveille `internal/plan/**`, le pack `design` dépendant de `internal/policy`, qui importe désormais `internal/plan` ; aucune baseline touchée.
- 2026-12-02 : **M3-T03b, étape 3 faite** (pack `iac` et moteur), tests puis impl.
  - Moteur : `opa.NewIaC()` par le même chemin de compilation que `NewDesign` (`packSpec` : répertoire, document `data.rempart.iac`, requête `data.rempart.iac[_].deny[_]`, schéma `iac-input-v1.json`, source `policy:iac`) ; mêmes barrières (paquet, fonctions intégrées, `with`, références `data` limitées au pack aux deux passes, littéraux de `control_id`, forme de `deny`, métadonnées). `EvaluateIaC` : entrée contrôlée par `IaCInput.Check`, chaque finding sur une adresse de l'entrée ; `Evaluate` refusé sur le pack `iac` et réciproquement. `policies/embed.go` porte `var IaC`.
  - `IaCInput.Check` (obligation (hp) pour ce pack) : chaque ressource conforme à l'extracteur de son type (genre, cloud, étiquetable), faits limités aux genres qui les portent, CIDR canoniques, ports et protocoles bornés, adresses uniques.
  - Pack `policies/iac` : 11 contrôles (`IAC-001` à `IAC-008`, `IAM-001`, `K8S-001`, `K8S-002`, ces trois-là repris du pack `design` à sévérité et remédiation égales), 40 tests Rego (`lib_test.rego` : base conforme, aides `ok`, `ko`, `patch`, `without`, `plus`).
  - `Makefile` : `opa check --strict` par pack avec son schéma (`policies/design`, `policies/iac`), puis `opa test policies/` (209 cas) ; archtest `TestMakefileTargets` et `TestPoliciesTreeClosed` alignés sur D9 (contrôle négatif : vérification du pack `iac` absente).
  - Preuves : `TestIaCPackMetadataComplete`, `TestIaCEveryControlHasOkAndKo`, `TestIaCRegoCasesReplayedByEngine` (23 cas ko et 14 ok rejoués par `EvaluateIaC`, chaque entrée réalisable : le rejeu a relevé un cas non réalisable, `aws_vpc` non étiquetable, remplacé par un type sans étiquettes), `TestIaCEvaluate` (plan sonde réel : `K8S-002`, `IAC-004`, `IAC-008` attendus, rotation et point d'accès privé non signalés) ; critères 5 (11 contrôles) et 6 (seul `internal/policy/adapters/opa` importe OPA et `policies`) de la fiche M3-T03 ; cible verify-quick verte.
  - Écart de protocole : une modification de deux fichiers de test (cas `IAC-008` et seuils du rejeu) a été écrite par une commande lancée en phase impl, le changement de phase chaîné ayant été refusé ; la phase tests a été reprise aussitôt et le changement vérifié sous elle.
- 2026-12-02 : **M3-T03b, étape 4 faite** (étages `plan` et `policy` dans la chaîne), tests puis impl (deux retours en phase tests : attentes des tests de chaîne, plan réel).
  - `validate.Options` : `Policy` (`PolicyEvaluator`, l'adaptateur OPA injecté par l'appelant, règle `adapters-edge`), `IaCContext`, `Variables` (`TF_VAR_<nom>`, nom `^[a-z][a-z0-9_]{0,63}$`, valeur `^[A-Za-z0-9_.:/@+=,-]{0,256}$`, `rempart_offline_plan` réservée ; jamais de `.tfvars` de l'arbre).
  - `plan` : `tofu plan -refresh=false -lock=false -input=false -no-color -out=<data>/plan.bin` avec `TofuEnv`, les clés `FAKE-OFFLINE-PLAN` et `TF_VAR_rempart_offline_plan=true`, puis `tofu show -json`, puis `plan.Decode` (hors forme : `TOOL_OUTPUT_INVALID` critique). `policy` : `NewIaCInput` (refus : `POLICY_INPUT_INVALID` critique) puis le pack (erreur : `POLICY_FAILED` critique), findings de sévérité moyenne ou plus bloquants. Branche de repli de D8 : racine qui requiert `azurerm`, et mode module (vérifié par `tofu test` en T04), `plan`, `policy` et `equivalence` non évalués. `equivalence` reste non évaluée (M3-T07) : aucun rapport complet en M3-T03.
  - `rempart check` charge `opa.NewIaC()` et passe `required_tags = [owner]` (l'étiquette rendue par `default_tags`).
  - Correctif au passage : `rootRun.run` gardait la sortie des seuls outils décodés ; `tofu show` la garde aussi.
  - Preuves : `TestChainPlanPolicy` (nominal, repli `azurerm`, plan en échec, sortie de `show` hors forme, sans évaluateur, erreur d'évaluation, entrée refusée, finding bloquant, variables refusées), `TestChainShortCircuit` mis à jour (appels `tofu plan` et `tofu show`, environnement et `data/` du plan) ; intégration : `TestChainPlanReal` (racine AWS câblée pour le plan hors ligne : plan réel sans identifiant ni réseau, faits de la clé et étiquette `owner` de `default_tags` remis au pack), suites d'intégration de `internal/validate` et `cmd/rempart` vertes ; cible verify-quick verte.
- 2026-12-02 : **M3-T03b, revue sécurité BLOCK (4 constats hauts), cycle de correction fait** (tests puis impl).
  - H1 commutateur hors ligne détourné : `var.rempart_offline_plan` n'est admis par la garde statique que comme expression entière de `skip_credentials_validation`, `skip_requesting_account_id`, `skip_metadata_api_check` ou `skip_region_validation` d'un `provider "aws"` de racine ; la variable n'est admise qu'en racine, exactement `type = bool` et `default = false` ; toute autre lecture (ressource, `locals`, `output`, `count`, argument de module, négation, autre attribut du provider, module) est refusée (`STATIC_ATTRIBUTE`). Preuve : `TestStaticGateOfflineSwitch`.
  - H2 valeurs inconnues : `aws_security_group_rule` de `type` inconnu lu comme entrée (seul un `egress` connu l'écarte), `ipv6_cidr_blocks` inconnu lu `::/0`, `cidr_ipv6` inconnu de même ; règle Azure de `direction` ou `access` inconnus lue `Inbound` et `Allow`. Preuve : `TestIaCUnknownLeastSafe`.
  - H3 CIDR découpés : fait `internet` calculé en Go par règle d'entrée (`internal/policy/internet.go`), IAC-001 ne lit plus que lui. **Décision de seuil (à reprendre dans l'ADR 0014 à sa prochaine révision)** : une source publique de préfixe /8 ou plus large en IPv4, /32 ou plus large en IPv6, compte comme Internet ; plages privées et réservées (RFC 1918, 100.64/10, boucle locale, lien local, ULA) jamais. Par groupe (le groupe lui-même, ou celui que référencent `security_group_id`, `network_security_group_name` ou `network_security_group_id`), si les sources publiques de ses règles, complétées des plages privées, couvrent tout l'espace d'une famille, **toutes** les règles du groupe sont marquées `internet` (lecture la moins sûre : le groupe est ouvert à tout Internet). Schéma `iac-input-v1.json` : `internet` requis. Preuves : `TestIaCInternetCanonical` (deux moitiés, /8 public, privés, /24 public, 512 /9, règles réparties), `test_iac_001_ko_split`, `test_iac_001_ok_public_narrow`.
  - H4 politiques attachées : `aws_iam_role_policy_attachment`, `managed_policy_arns` de `aws_iam_role` et `azurerm_role_assignment` portent `allow_any_action` et `allow_any_resource` ; sûrs seulement pour un ARN connu de la liste fermée (`AmazonEKSClusterPolicy`, `AmazonEKSVPCResourceController`, `AmazonEKSWorkerNodePolicy`, `AmazonEKS_CNI_Policy`, `AmazonEC2ContainerRegistryReadOnly`, `AmazonSSMManagedInstanceCore` ; Azure `AcrPull`, `Reader`, `Monitoring Metrics Publisher`) ou pour une référence directe et unique à une `aws_iam_policy` du plan, dont l'attachement hérite des faits (second passage) ; sinon jokers. IAM-001 et IAC-005 couvrent le genre `iam_attachment`. Preuves : `TestIaCAttachedPolicies`, `test_iam_001_ko_attachment`, `test_iam_001_ok_attachment`.
  - Points dus à la clôture : rejeu des cas Rego recalculé depuis un plan (`TestIaCRegoCasesRecomputed`) ; entrée de chart sous `..` ou `.` refusée (`TestStaticGateChartDotDot`) ; document de politique à clés exactes (`Version`, `Id`, `Statement` ; clés d'énoncé fermées, toute autre clé ou casse lue comme jokers) ; `aws_instance` chiffré seulement si chaque `ebs_block_device` l'est aussi.
  - Obligations datées (constats moyens et bas de la revue) : (jd) [moyen, avant M3-T04] `inline_policy` calculée au plan rend IAM-001 positif pour tout rôle : exposer les attributs configurés ; (je) [moyen, avant M3-T07] attachement forgé par références : n'hériter que par l'attribut `policy_arn` en traversée directe vers l'attribut `arn` ; (jf) [moyen, avant M3-T04] faits de `aws_launch_template` et des groupes de nœuds (`remote_access`, volumes EBS) ; (jg) [moyen, avant le premier chart, M4 au plus tard] `$ref` de `values.schema.json` ; (jh) [moyen, première tâche de chart] valeurs de `helm_release` non jugées ; (ji) [bas, M4] `${path.module}/charts` dans un module ; (jj) [bas, M3-T04] liste d'attributs du provider helm 3.x (`kubernetes`).
  - Menaces T184 à T189 insérées dans `docs/02-THREAT-MODEL.md`.
- 2026-12-02 : **M3-T03b, seconde passe de revue BLOCK (1 constat haut), cycle de correction fait** (tests puis impl, un retour en phase tests pour aligner `test_iac_001_ko_rule`).
  - Haut, contournement du fait `internet` : le critère « l'union couvre toute la famille » est remplacé par un **seuil en adresses publiques de l'union du groupe** : 2^24 en IPv4 (un /8), 2^96 en IPv6 (un /32), cohérent avec l'ancien seuil par préfixe et indépendant de l'espace omis (0/8, 224/3). Les règles dont le groupe n'est pas résolu en une seule ressource du plan (identifiant littéral, variable de module, conditionnelle) forment **un groupe commun**, lecture la moins sûre. Un groupe ouvert marque toutes ses règles d'entrée. Cette décision remplace celle de l'entrée précédente, à reprendre dans l'ADR 0014. Preuve : `TestIaCInternetAddressCount` (510 /9 sans 0/8, 446 /9 unicast, deux /9 publics, /9 seul, /24, privés, IPv6 deux /33 et /48, `::ffff:0.0.0.0/96`, règles éparpillées sans groupe).
  - Moyens et bas corrigés dans le même cycle : un `policy_arn` connu n'hérite jamais des faits d'une politique référencée (seul un ARN inconnu au plan hérite) ; clés dupliquées à tout niveau d'un document de politique lues comme jokers ; règle Azure écartée seulement pour `Outbound` ou `Deny` connus, sans casse ; préfixes IPv6 qui contiennent des IPv4 mappés lus comme IPv4 ; `IaCInput.Check` recalcule le fait `internet` et refuse une entrée forgée (barrière de T160). Preuves : `TestIaCReviewTwoMediums`, `TestIaCCheckRecomputesInternet`.
  - (je) reste due avant M3-T07 pour la forme inconnue (traversée exacte vers `arn`).
- 2026-12-02 : **M3-T03b, troisième passe de revue BLOCK (1 constat haut), cycle de correction fait, changement d'approche** (troisième cycle sur le fait `internet` : au lieu de se fier aux références lues dans le plan, la forme du rattachement est imposée à la source). Trois retours en phase tests : écriture des tests, lint du test.
  - Haut, rattachement d'une règle à son groupe forgé par références (conditionnelle avec `local.`, `var.` ou `module.` filtrés), qui exemptait une règle comme règle d'équilibreur ou l'éparpillait en groupes leurres. Correctifs en quatre couches :
    1. La garde statique (`checkRuleGroup`) impose une forme à l'attribut de rattachement (`security_group_id` de `aws_security_group_rule` et `aws_vpc_security_group_ingress_rule`, `network_security_group_name` de `azurerm_network_security_rule`). Sont admis : une traversée nue `aws_security_group.<nom>.id` ou `azurerm_network_security_group.<nom>.name`, `var.<nom>` ou un littéral. Tout le reste est refusé (`STATIC_ATTRIBUTE`).
    2. En Go, `groupOf` ne résout qu'à travers l'attribut de rattachement du type, et seulement vers une ressource de genre `firewall` du plan. Sinon, la règle va dans le groupe commun des règles non résolues.
    3. En Rego, `groups_of` suit la même règle, et une règle non résolue n'est jamais `lb_only`.
    4. Réserve résiduelle : si les groupes sous le seuil atteignent ensemble 2^24 ou 2^96 adresses publiques, toutes les règles d'entrée du plan sont marquées (lecture la moins sûre). Cela couvre aussi le constat moyen sur les seize groupes d'une même interface AWS.
  - Bas : préfixe NAT64 `64:ff9b::/96` ramené à l'IPv4, comme les IPv4 mappés.
  - Preuves : `TestStaticGateRuleGroupForm` (10 formes refusées, 5 admises), `TestIaCRuleGroupResolved` (références leurres, groupes leurres, seize groupes, groupes étroits non marqués, NAT64), `test_iac_001_ko_rule_lb_other_attribute`, `test_iac_001_ko_rule_group_not_in_plan`.
  - Conséquence pour M3-T04 : un module qui reçoit l'identifiant de groupe par `var.` voit ses règles jugées dans le groupe non résolu, donc jamais exemptées comme règles d'équilibreur.
- 2026-12-02 : **M3-T03b, quatrième passe de revue PASS.** Obligations datées issues de cette passe :
  - (jk) [moyen, avant que `ExposedLBSecurityGroups` ne soit alimenté par un appelant, au plus tard M3-T07] : une règle Azure n'est rattachée que par le nom de son NSG, sans le groupe de ressources. Il faut exiger `resource_group_name = azurerm_network_security_group.<même nom>.resource_group_name` en forme nue, ou exclure Azure de l'exemption `lb_only`.
  - (jl) [moyen, même échéance] : l'exemption `lb_only` vaut pour tout port, et le groupe peut être attaché à autre chose qu'un équilibreur. Il faut la restreindre aux ports des écouteurs et aux groupes attachés seulement à des `aws_lb`.
  - (jm) [bas, M4] : le préfixe NAT64 local `64:ff9b:1::/48` (RFC 8215) n'est pas ramené à l'IPv4.
  - Menaces T191 et T192 insérées.
- 2026-12-02 : **M3-T03, acceptation FAIL au premier passage** : les 7 critères passent, mais trois livrables de la fiche manquent. Ils sont ajoutés, ainsi que la vérification 12 de l'ADR 0015 (tests puis impl).
  - `internal/validate/testdata/good` : racine AWS câblée pour le plan hors ligne. Tous les étages sont `ok`, sauf `equivalence` et `cost`, non évalués. Le rapport reste donc `ok: false, complete: false` jusqu'à M3-T07 : c'est voulu par l'obligation (iq) et T174, et le code de sortie 0 ne sera observable qu'en M3-T07.
  - `internal/validate/testdata/bad` : arbre admis par la garde statique et refusé par Checkov et Trivy (clé sans rotation, port 5432 ouvert à tout Internet, sans étiquette `owner`).
  - Vérification 12 de l'ADR 0015 :
    - `Report.Isolation` (`level`, `landlock_abi`) porte le niveau mesuré par la sonde. Le champ est absent quand la garde statique refuse l'arbre (aucun outil n'était dû).
    - `validate.Options.Isolation` est le port de sonde de la chaîne. Une sonde injectée ne peut que refuser, car `toolexec.Run` sonde de nouveau avant chaque outil. Le paramètre est relié à `rempart check` (`checkIsolation`).
    - Preuves : `TestCheckRefusesWithoutIsolation` et `TestCheckReportsFullIsolation`. Avec les outils, le niveau d'isolation du rapport sur `good` vaut `full` (commande de la vérification 12 : `true`).
  - Proposition `docs/proposals/0012-ci-outils-iac.md` et son patch : étape d'installation des outils (cible `iac-tools`) dans `verify.yml`, sans cache, et forme figée de `ci_test.go`. Le patch s'applique, et `internal/archtest` est vert sur une copie patchée. Il entre en conflit avec 0014 et 0011 s'ils sont empilés : à régénérer après l'application de l'une d'elles. Application par l'humain : étape H-CI-2.
  - Hors fiche : la vérification complète reste rouge pour deux raisons connues, sans lien avec M3-T03. La baseline `design` est à refaire par l'humain (H3-design bis), et la pile de dev est absente de la session.
- 2026-12-02 : **M3-T03 `validate-chain` CLOS** : revue sécurité de M3-T03b PASS à la quatrième passe, acceptation PASS au second passage (`45540ec`). Les critères 1 à 7 de la fiche donnent 11, 2, `true`, `true`, rc=0 avec 11 contrôles, l'adaptateur OPA seul, rc=0. Les livrables sont présents, et la vérification 12 de l'ADR 0015 passe.
  - Reste à l'humain : refaire la baseline `design` (H3-design bis) ; appliquer les propositions 0011, 0012 (H-CI-2) et 0014 (H-CI-3), puis demander la régénération des suivantes.
  - Obligations dues avant M3-T04 : (jd) `inline_policy`, (jf) faits des modèles de lancement et des groupes de nœuds, (jj) attributs du provider helm 3.x. Avant M3-T07 : (je), (jk), (jl). Avant la clôture de M3 : (jc).
  - Prochaine tâche : M3-T04 `modules-network`, précédée de (jd), (jf) et (jj).
- 2026-12-02 : **obligations (jd), (jf) et (jj) soldées** (dues avant M3-T04), tests puis impl.
  - (jd) Expérience sur le vrai `tofu` 1.13.2 : un `inline_policy`, un `managed_policy_arns`, un `ingress` ou un `security_rule` non écrits sont inconnus au plan, donc IAM-001 tirait sur tout rôle et IAC-001 sur tout groupe à règles séparées. Un bloc `dynamic` n'apparaît jamais dans `configuration.expressions`. Correctifs :
    - `plan.Resource.Configured` donne les attributs et blocs écrits, ou nil sans configuration ;
    - `writtenUnknown` : une liste de règles inconnue et non écrite est la valeur calculée, lue vide (les ressources séparées sont jugées à part) ; écrite, ou avec une configuration inconnue, elle est lue au plus prudent ;
    - la garde refuse un `dynamic` de `inline_policy` (`aws_iam_role`), d'`ingress` ou d'`egress` (`aws_security_group`) et de `security_rule` (`azurerm_network_security_group`) (`STATIC_BLOCK`).
    - Preuves : `TestPlanConfigured`, `TestIaCComputedRuleLists` (dont le rôle du vrai plan de sonde, désormais sûr), `TestStaticGateDynamicRuleLists`.
  - (jf) Faits nouveaux :
    - `aws_launch_template` : chiffré seulement si toutes ses correspondances sont des volumes EBS connus chiffrés (sans correspondance : non chiffré) ; public si une interface demande une adresse publique ou ne dit rien ;
    - `aws_eks_node_group` : `remote_access` sans groupe source, ou inconnu, ouvre SSH à tout Internet (règle d'entrée sur 22) ; chiffré seulement par un modèle de lancement chiffré du plan ;
    - `azurerm_kubernetes_cluster_node_pool` : chiffré avec `host_encryption_enabled`.
    - IAC-002 couvre `vm_template` et `node_pool`, IAC-006 `vm_template`, IAC-001 `node_pool`.
    - Preuves : `TestIaCLaunchTemplatesAndNodeGroups` et sept cas Rego, rejoués et recalculés.
  - (jj) Provider helm 3.x : `kubernetes` est un attribut objet, de clés fermées (`host`, `cluster_ca_certificate`). La forme bloc, `config_path`, `token`, `exec`, une valeur non objet ou un autre attribut sont refusés. Preuve : `TestStaticGateHelmProviderV3`.
  - Conséquence pour M3-T04 et M3-T05 : les règles de pare-feu vont dans des ressources séparées, jamais en `dynamic`. Les groupes de nœuds EKS passent par un modèle de lancement chiffré, sans `remote_access` ouvert. Les pools AKS activent le chiffrement de l'hôte.
- 2026-12-02 : **revue sécurité de (jd), (jf) et (jj) (`89d7cd9`) : BLOCK, constat haut OUVERT**, mis en attente par l'humain (prompt maître v3, M3P P0 d'abord).
  - Haut : `inheritNodeGroupEncryption` (`internal/policy/iac.go`) se falsifie par une référence leurre dans le bloc `launch_template`. Trois formes sont possibles : `id` littéral et `version` qui référence le modèle, conditionnelle `var.` ou `local.`, version non `latest_version`. Correctif prévu, sur le modèle de `checkRuleGroup` :
    - garde statique : `id = aws_launch_template.<n>.id` et `version = aws_launch_template.<n>.latest_version` seulement ;
    - en Go, héritage seulement si `id` et `version` du groupe égalent ceux du modèle du plan (tous deux inconnus à la création, ou connus et égaux).
  - Moyens à corriger dans le même cycle : un modèle n'est chiffré qu'avec une correspondance racine (`/dev/xvda`, `/dev/sda1`) chiffrée ; un modèle sans interface est lu public.
  - Bas, à dater : `remote_access` dont le groupe source est inconnu est lu ouvert (contrainte de M3-T05) ; chiffrement de l'hôte non exigé sur le `default_node_pool` AKS.
  - Menaces à ajouter : T193 (fait positif hérité par une référence non exacte), T194 (décalage de version d'un modèle de lancement), T195 (couverture partielle des volumes et interfaces).
  - **Reprise exacte** :
    1. `git apply docs/plans/wip/jdjfjj-review-fix-tests.patch` (tests rouges déjà écrits : `TestIaCNodeGroupInheritanceExact`, `TestIaCLaunchTemplateCoverage`, deux cas alignés dans `TestIaCLaunchTemplatesAndNodeGroups`) ;
    2. phase tests ; ajouter le test de garde sur la forme de `launch_template` ;
    3. phase impl, puis nouvelle revue.
  - Ce constat ne touche que des contrôles du pack `iac` sur des groupes de nœuds EKS, que M3-T05 utilisera. Aucun module n'en dépend encore. À solder avant M3-T05 au plus tard.
- 2026-12-02 : **prompt maître v3 reçu** (Proof-Carrying Infrastructure, jalon M3P inséré entre M3-T03 et M3-T04). M3-T04 est suspendu (son plan reste valable). P0 `pci-intake` commence : audit, recherche, ADR 0017, roadmap v3, sans modification de code. Aucun `rempart-pci.bundle`, aucun `rempart-pci.patch` ni `prompts/M3P.md` dans le dépôt ou l'environnement : départ de `44c3b71`.
- 2026-12-02 : **M3P P0 terminée côté agent, en attente de H-0017.**
  - Livrables : `docs/audit/CURRENT_STATE_AUDIT.md` (baseline réelle), `docs/research/*.md`, ADR 0017 (proposé, 12 questions avec recommandation), `docs/plans/ROADMAP-v3.md`, proposition 0015 (instructions du projet v3).
  - Aucun fichier de code modifié.
  - Le numéro de la future proposition CI de P6 passe de 0015 à 0016, puisque 0015 est prise.
- 2026-12-02 : **reprise par un autre agent** (demande de l'humain). Fichiers racine créés, sans changement d'architecture :
  - `AGENTS.md` : règles transcrites du harnais, à appliquer à la main sous Codex (aucun hook n'y tourne) ; les revues indépendantes y sont marquées « à faire » ;
  - `HANDOFF.md` : état exact et prochaine tâche ;
  - `ROADMAP.md` : fait et restant ;
  - `PROGRESS.md` : historique et résultats de tests.
  - Ils sont tenus à jour à chaque fin de tâche avec ce fichier, qui fait foi en cas d'écart. La règle est ajoutée à la proposition 0015.
- 2026-12-02 : **correctif du constat haut de la revue de (jd), (jf) et (jj) fait** (tests puis impl ; tests parqués réappliqués, plus `TestStaticGateNodeGroupLaunchTemplate`).
  - Garde statique (`checkNodeGroupTemplate`) : le bloc `launch_template` d'un `aws_eks_node_group` est exactement `id = aws_launch_template.<n>.id` et `version = aws_launch_template.<n>.latest_version`, avec le même `<n>`. Un `dynamic "launch_template"` est refusé.
  - Go (`inheritNodeGroupEncryption`) : héritage seulement si `id` et `version` du groupe égalent ceux du modèle du plan (tous deux inconnus, ou connus et égaux).
  - Moyens : un modèle n'est chiffré qu'avec une correspondance racine (`/dev/xvda`, `/dev/sda1`) chiffrée ; un modèle sans interface est lu public.
  - Bas, datés :
    - (jn) [M3-T05] un `remote_access` dont le groupe source est inconnu est lu ouvert : les modules EKS n'utilisent pas `remote_access` ;
    - (jo) [M3-T05] chiffrement de l'hôte du `default_node_pool` AKS non exigé.
  - Menaces T193 à T195 insérées.
  - Preuves : `TestIaCNodeGroupInheritanceExact`, `TestIaCLaunchTemplateCoverage`, `TestStaticGateNodeGroupLaunchTemplate` ; `verify-quick` vert ; intégration `internal/validate` et `cmd/rempart` verte ; `opa-test` 222/222.
  - Seconde passe de revue de sécurité : en cours.
- 2026-12-02 : **seconde passe de revue des obligations (jd), (jf) et (jj) : PASS** (`b14a461`). Le constat haut est corrigé ; les obligations (jd), (jf) et (jj) sont closes.
  - Bas corrigés au passage : commentaires de `awsLaunchTemplate` et de `inheritNodeGroupEncryption` ; réserves ajoutées à T193 et T195.
  - Obligations datées :
    - (jp) [moyen, avant M3-T05] déduire de l'image réellement lancée les périphériques à couvrir (`ami_type` du groupe : `/dev/xvda` pour AL2 et AL2023, plus `/dev/xvdb` pour Bottlerocket, `/dev/sda1` pour Windows) ; lire « non chiffré » dès qu'un `image_id` personnalisé est présent ; tests des trois scénarios de la revue ;
    - (jq) [bas, avant M4 ou toute voie de plan téléversé] conserver dans `plan.References` les références par sous-attribut (`launch_template.id`, `launch_template.version`) et les exiger en Go ; test d'architecture : `NewIaCInput` n'est appelé qu'après un `Judge` sans finding ;
    - (jn) et (jo) déjà datées (M3-T05).
- 2026-12-02 : **H-0017 : ADR 0017 accepté par l'humain** (« Accepté, toutes recos »). Recommandations de Q1 à Q12 retenues :
  - paquet `internal/verify` ;
  - autorisations en mémoire en M3P, PostgreSQL en M4 ;
  - signature Ed25519 par OpenBao Transit ;
  - `REMEDIATION` seulement avec approbation humaine ;
  - Z3 sans signature admis avec somme vérifiée ;
  - identité déclarée en M3P ;
  - `make verify` sur le poste de l'humain ;
  - forme `direct` par défaut ;
  - baseline `evals/verify` par l'humain ;
  - CI par proposition 0016 ;
  - `internet` reste un motif.
  - Q13, au choix de l'agent : **P5b ajoutée** (déploiement réel en sandbox AWS après P6, sur accord explicite de l'humain au moment de l'apply).
  - Amendements des autres ADR et des prompts de jalon : appliqués tâche par tâche, selon la section « Amendements demandés » de l'ADR 0017.
  - Toujours en attente de l'humain : proposition 0015 (instructions du projet v3), H3-design bis.
  - Prochaine tâche : **M3P P1 `smt-toolchain`**.
- 2026-12-02 : **M3P P1 `smt-toolchain` démarrée. Hypothèses H1 à H3 de l'ADR 0017 relevées avant le code.**
  - **Version (H1).** Étiquettes du dépôt `Z3Prover/z3` lues par `git ls-remote` (l'API et les pages HTML de GitHub sont refusées par le proxy de la session ; les téléchargements d'assets passent). La plus récente est `z3-5.4.1` (5.4.0 et 5.3.3 avant elle). Date du commit étiqueté : 2026-11-10, soit 22 jours, donc la règle des 14 jours est respectée.
  - **Asset.** `https://github.com/Z3Prover/z3/releases/download/z3-5.4.1/z3-5.4.1-x64-glibc-2.39.zip`. Archive : 70 330 074 octets, SHA-256 `b548bac48ef2452b4e09ea2945cf4b011d5f43fcf39e4799df268ee7e0769d85`. Membre `z3-5.4.1-x64-glibc-2.39/bin/z3` : 42 253 384 octets, SHA-256 `2bb3e9e79cf9e256ac703f5c7cfb5e68958bdb74a372275ecd59828446f4a59e`. `z3 -version` rend « Z3 version 5.4.1 - 64 bit - build hashcode 145c0c51570a357cc558ce898ce77573ba9d4fbf ».
  - **Signature (H3).** Aucun fichier `.sig`, `.asc`, `.sha256`, `.sigstore.json`, `SHA256SUMS` ni `checksums.txt` publié (HTTP 404). Donc `signature.kind: none` (Q5, acceptée) : sommes relevées par l'agent, **à confirmer par l'humain sur la page de la release (H-tools-lock)**.
  - **Dépendances (H2).** `ldd` donne seulement `libstdc++.so.6`, `libm.so.6`, `libgcc_s.so.1`, `libc.so.6` et `ld-linux-x86-64.so.2`, tous sous `/lib`, sans `libz3.so`. La glibc de l'hôte est en 2.39. Pas d'amendement de D5 de l'ADR 0015.
  - **Licence.** `LICENSE.txt` à l'étiquette : texte MIT (« Permission is hereby granted, free of charge »).
  - **Essai.** Une obligation `QF_BV` élémentaire rend `sat` et sa valeur avec `-smt2 -T:5 -memory:256`.
- 2026-12-02 : **M3P P1, étape 1 faite : verrou en version 3 et Z3** (tests puis impl).
  - Grammaire :
    - `lock_version` 3 ;
    - champs `tag` (`v<version>`, `z3-<version>` pour Z3) et `member` (chemin du binaire dans l'archive) ;
    - `z3` dans l'ensemble fermé et dans les dépôts figés ;
    - `signature.kind` fermé (`gpg`, `cosign-keyless`, `none`) ; `none` réservé à `z3`, avec une note qui nomme la licence MIT ;
    - mêmes règles en Go (`parseLock`), dans le script (`iac-tools.sh`) et dans l'archtest.
  - `validate.LoadTools(lock, cache, names...)` : tout le verrou est vérifié, seuls les outils nommés sont copiés.
  - Preuves : `TestSolverPinned` (identité de Z3 figée dans un fichier de test), `TestLoadToolsSubset`, cas de refus (`tool_tag_other`, `tool_member_other`, `unsigned_outside_z3`, `z3_tag_v`, `z3_member_traversal`, `z3_unsigned_no_note`, `z3_other_repository`, `lock_version_2`) ; `TestIaCToolsLockPinned` sur le verrou réel.
  - Résultats : `bash scripts/iac-tools.sh install` puis `verify` rendent « 6 outils, 3 providers et 112 roues conformes au verrou », rc=0. Intégration `internal/validate` (171 s) et `cmd/rempart` verte. `verify-quick` vert.
  - **Humain (H-tools-lock)** : confirmer sur la page de la release `z3-5.4.1` les sommes de l'archive et du binaire (aucune signature publiée).
- 2026-12-02 : **M3P P1, étape 2 faite : `internal/verify/smt`** (tests puis impl).
  - Script SMT-LIB2 déterministe :
    - options fixes : modèles activés, graine aléatoire nulle ;
    - logique en liste fermée (`QF_BV`, `QF_S`, `ALL`) ;
    - déclarations triées par nom ; seuls des identifiants générés (`^[a-z][a-z0-9_]{0,63}$`, hors mots réservés), déclarés une fois ;
    - opérateurs en liste fermée, avec leur arité ; littéraux bornés à leur largeur.
  - Lecture stricte (`ParseOutcome`) :
    - exactement une ligne `sat`, `unsat`, `unknown` ou `timeout` par `check-sat` ;
    - un bloc `get-value` seulement après `sat`, avec les identifiants attendus dans l'ordre et des valeurs de forme fermée ;
    - toute ligne `(error ...)`, tout octet de trop ou de moins, CR ou NUL donnent `ErrSolver`, avec un résultat vide.
  - Les valeurs sont demandées par une seconde exécution, après un `sat` seulement, car Z3 écrit une ligne d'erreur si `get-value` suit un `unsat`.
  - Format vérifié sur le vrai Z3 5.4.1 : valeurs multiples `((x0 #x0000002a)\n (open true))`, `timeout` avec rc=0.
  - Paquet `internal/verify` créé (doc) et déclaré dans `docs/00-VISION.md`, section 4, et dans le test de disposition (ADR 0017). Changement du test signalé ici.
  - Preuves : `TestScriptDeterministic`, `TestScriptRefusesForeignSymbols`, `TestParseOutcomeStrict` (8 formes admises, 18 refusées), `TestOutcomeNeverVerifiedByDefault` ; `verify-quick` vert.
- 2026-12-02 : **M3P P1, étape 3 faite : adaptateur `internal/verify/adapters/z3`** (tests puis impl).
  - `New(ctx, tc)` prend `z3` dans la chaîne d'outils vérifiée et exige que `z3 -version` rende exactement la version du verrou ; sinon `ErrSolver` pour toute obligation.
  - `Check` :
    - écrit l'obligation dans un espace de travail éphémère et lance `z3 -smt2 -T:<s> -memory:<Mio>` par `toolexec.Run`, sous l'isolation complète, avec un délai de grâce de 2 s pour que Z3 rapporte son propre délai ;
    - lit la sortie strictement ; un code de sortie non nul, une isolation indisponible, une somme fausse, un binaire absent ou une sortie hors borne donnent `ErrSolver` ; l'arrêt au délai donne `ErrTimeout` ;
    - demande les valeurs par une seconde exécution, après `sat` seulement, pour une obligation d'un seul `check-sat` ; une seconde exécution qui ne rend pas `sat` donne `ErrSolver`.
  - **Changement de `toolexec`** : la liste fermée des fichiers de l'arbre (ADR 0014 D7, obligation (hq)) admet le nom exact `obligation.smt2` à la racine, et rien d'autre de ce genre. C'est la mise en oeuvre de D5 de l'ADR 0017 (obligation écrite par `Workspace.WriteFile`). Un fichier de ce nom dans un bundle reste refusé par la garde statique (`classify`).
  - Correctif de test au passage : avant ce changement, les cas « sortie corrompue » passaient pour une mauvaise raison (écriture refusée) ; ils exécutent désormais le faux outil.
  - Preuves : avec `REMPART_REQUIRE_SANDBOX=1`, `TestZ3Adapter{MissingBinary,WrongVersion,CorruptOutput,OutputTooLarge,Checksum}` et `TestZ3AdapterNominal` (`sat`, `unsat`, `unknown`, valeurs, valeurs demandées sur `unsat`, délai, identité du solveur) passent ; suite `toolexec` verte ; `verify-quick` vert.
- 2026-12-02 : **M3P P1, étape 4 faite : Z3 réel et règles du Trust Core** (tests puis impl).
  - Tests d'intégration `TestZ3Real{Sat,Unsat,Unknown,Timeout,Memory}` (`-tags=integration`, vrai Z3 5.4.1 chargé par `validate.LoadTools(scripts.IaCToolsLock, cache, "z3")`, isolation complète exigée) :
    - `Sat` : valeurs `x0 = #x0000002a` et `open = true`, sortie identique sur 20 exécutions à graine fixe (H8) ;
    - `Unknown` : `(^ 2.0 x) = 3.0` en logique `ALL` rend `unknown` ;
    - `Timeout` : cubes entiers, délai 1 s, lu comme `timeout`, jamais `sat` ni `unsat` (T202) ;
    - `Memory` : factorisation sur 256 bits avec `-memory:16`, Z3 rend `(error "out of memory")` et le code 101, lu comme `ErrSolver` sans résultat (T202).
  - Règles d'architecture (ADR 0017) dans `DefaultRules` : `trust-core-no-llm` (directe, et transitive par `Closure` sur le graphe des paquets du module), `verify-no-cloud` (SDK AWS, Azure et `net/http` interdits sous `internal/verify`, et aucun paquet atteint n'importe un SDK cloud), `verify-adapters` (sous `internal/verify`, seul `adapters/z3` importe `internal/validate/...`).
  - Le moteur de règles gagne un champ `ExceptFrom` (importeurs exemptés, motifs validés comme les autres) et une fonction `Closure`. Jeux de données de règles ajoutés ; la donnée `domain-pure` utilise désormais `internal/threat/domain` au lieu de `internal/evidence/domain` (qui tomberait sous `trust-core-no-llm`). Changement de tests signalé ici.
  - Preuves : 5 `TestZ3Real*` PASS ; `Test(TrustCoreNoLLM|VerifyNoCloud|VerifyAdapters|ExecConfined|ToolexecHelperFirst)` = 5 PASS ; `go list -deps ./internal/verify/... | grep -Ec '/internal/llm|github[.]com/aws/|github[.]com/Azure/'` = 0 ; `iac-tools.sh install && verify` rc=0 ; `verify-quick` vert.
- 2026-12-02 : **M3P P1 `smt-toolchain` close.** Revue de sécurité **PASS** (aucun constat critique ni haut, deux moyens) ; acceptation **PASS** (9 critères vérifiables en session ; le critère 10, `make verify` sur le poste de l'humain après H3-design bis, reste humain : en session, seule la régression design connue avant P1 échoue).
  - Menaces T196 à T217 insérées dans `docs/02-THREAT-MODEL.md` depuis l'ADR 0017 (amendement 10) ; T202 et T210 complétées.
  - Obligations datées issues de la revue :
    - (jr) [moyen, avant la clôture de P2 et avant tout `Replay`] le port `Solver.Check` accepte des octets quelconques et compte les `check-sat` par recherche de texte : un `set-info` à symbole entre barres contenant `(check-sat)` suivi de `(echo "unsat")` fabrique un `unsat` (démontré sur le vrai Z3). Correctif : type scellé `smt.Obligation` (champs non exportés, produit par `Script.Bytes` seul, nombre de `check-sat` porté par le type) comme seule entrée de `Check` ; pour un rejeu, empreinte signée puis grammaire revérifiée, ou recompilation. Les tests du faux outil et de `TestZ3RealUnknown`/`TestZ3RealTimeout` passeront par une voie de test explicite ;
    - (js) [moyen, avant M4] borne mémoire imposée par le noyau (RLIMIT_AS ou `memory.max` posé par le helper de toolexec, `Spec.MemoryBytes`) et plafonds sur `Limits` (`Timeout`, `MemoryMiB`) dans l'adaptateur ;
    - (jt) [bas, P2] tests de `obligation.smt2` dans toolexec : admis à la racine, refusé en sous-répertoire, refusé par la garde statique (`classify`) en modes bundle et module ;
    - (ju) [bas, avant D2 (runner)] `Toolchain` partiel rendu par `LoadTools` marqué comme tel et refusé par la chaîne de validation et par `TofuEnv`, ou configuration CLI écrite quand tofu est chargé ;
    - (jv) [bas, P2] lecteur Python de `scripts/iac-tools.sh` aligné sur `signatureOK` (`none` réservé à z3, note MIT) ;
    - (jw) [bas, P2] identifiants SMT générés avec préfixe obligatoire (par exemple `r_`) ou liste complète des mots réservés et noms prédéfinis SMT-LIB et Z3 ;
    - (jx) [bas, P2] documenter les deux formes du délai (`Outcome{timeout}` rendu par Z3, `ErrTimeout` à l'arrêt par toolexec) et exiger qu'elles donnent toutes deux `TIMEOUT` ;
    - (jy) [bas, P2] test de `verify-no-cloud` fondé sur `go list -deps` (modules tiers compris) ; décider si le paquet `net` est restreint sous `internal/verify`.
  - Humain : H-tools-lock (sommes de Z3 sur la page de release), `make verify` sur le poste.
- 2026-12-02 : **M3P P2, étape 0 : obligations (jr), (jx), (jt) closes** (tests puis impl).
  - (jr) : le port `smt.Solver.Check` prend un `smt.Obligation` scellé (champs non exportés, produit par `Script.Obligation` seul, nombre de `check-sat` porté par le type, texte rendu en copie). L'adaptateur ne compte plus les `check-sat` dans le texte ; la voie brute `check` est non exportée et sert aux seuls tests du paquet (faux outil, réels et entiers hors grammaire de `Script`). L'obligation zéro est refusée avant toute exécution. Un rejeu (P3) devra produire un `Obligation` par revérification de grammaire ou recompilation, jamais à partir d'un texte brut.
  - (jx) : les deux formes du délai sont documentées sur le port (`ResultTimeout` sans erreur, ou `ErrTimeout`) ; P2 les lira toutes deux `TIMEOUT` (`TestStatusMapping`).
  - (jt) : tests de `obligation.smt2` : admis à la racine de l'espace de travail, refusé en sous-répertoire et sous d'autres noms proches (toolexec), refusé par la garde statique en modes bundle et module (caractérisation : le comportement existait).
  - Preuves : `TestObligationSealed`, suites `internal/verify/...` (faux outil, isolation exigée) et `TestZ3Real*` vertes ; `verify-quick` vert.
- 2026-12-02 : **obligation (jv) close** (tests puis impl) : le lecteur Python de `scripts/iac-tools.sh` applique la grammaire de signature de `signatureOK` (Go) aux outils : clés exactes, `gpg` avec clé seule, `cosign-keyless` avec identité et émetteur GitHub seuls, `none` réservé à z3 avec une note contenant MIT ; refus avant toute écriture (code 2). Les providers restent contrôlés comme en Go (aucune règle de signature dans le lecteur Go ; l'archtest exige la clé HashiCorp). Preuves : `TestIaCToolsScriptSignatureGrammar` (2 formes admises, 6 refusées), `iac-tools.sh verify` rc=0, `verify-quick` vert.
  - Passage de relais à Codex demandé par l'humain après cette étape. Restent dans P2 : (jw), (jy). Plan de P2a à produire en premier (voir `HANDOFF.md`).
- 2026-12-02 : **M3P P2a, cycle 1a fait** (Claude Code, reprise après le plan et le correctif de Codex `6e51f01`, `57a8e16`, relus : conformes) (tests puis impl). Le cycle 1 du plan est coupé en 1a (décodage, accesseurs, RDS) et 1b (`Transition`, faits typés, table de classement).
  - `plan.Decode` lit `change.before` (`Resource.Before`) et `prior_state` (`Plan.PriorState`, ressources de la racine et des modules enfants, triées par adresse, `After` = valeurs, `Actions` nil) ; `plan.DecodeState` lit la sortie de `tofu show -json` d'un état par le même lecteur (format `1.0`, clés fermées à chaque niveau, adresses cohérentes avec module, mode, type, nom et index, adresses de modules enfants emboîtées, doublons refusés, bornes du plan).
  - Contrôle de cohérence (D3) : une création n'a pas de `before` ; tout autre changement (sauf `read`) a un `before` égal à l'objet de même adresse (et même clé `deposed`) de `prior_state`, sinon `ErrPlanInvalid`. Un plan sans `prior_state` n'admet donc que des créations et des lectures.
  - Lecture commune de l'identité d'une ressource (`identity`) pour le plan et l'état.
  - Accesseurs exportés dans `internal/plan/accessors.go` (`UnknownAt`, `WrittenUnknown`, `UnknownPath`, `BoolAt`, `BoolIn`, `ListAt`, `StringsIn`, `IntIn`, `CIDRs`, `PortRange`, type `Tri`) ; `internal/policy/iac.go` les appelle (alias `tri`), sans changement de sortie.
  - Extracteur `aws_db_instance` (sorte `managed_db`, `public_ip` sauf `publicly_accessible` connu faux, `encrypted` seulement si `storage_encrypted` connu vrai) ; `managed_db` ajoutée au schéma `iac-input-v1.json`, avec la description du champ `internet` (contrôle de motif, pas une définition de l'exposition, D4). Aucun contrôle Rego nouveau.
  - Preuves : `TestPlanDecodePriorState` (12 refus), `TestDecodeState`, `TestAccessorsShared`, `TestIaCDBInstanceExtractor` ; tous les tests existants de `internal/plan` et `internal/policy` verts (caractérisation) ; `opa-test` 222/222 ; intégration `internal/validate`, `cmd/rempart`, `internal/plan` verte avec isolation (plans réels de tofu) ; `verify-quick` vert.
- 2026-12-02 : **M3P P2a, cycle 1b fait : `plan.Transition` et faits réseau typés** (tests puis impl).
  - `internal/plan/facts.go` : statuts `Known`, `Unknown`, `Absent`, `Unsupported`, `Stale` (jamais produit, lu comme libre : `Status.Free()`), provenance (adresse, attribut, côté), faits `Bool`, `Prefixes`, `Ref`, `Refs`, `Text`, `Ports`, `Tags`, `Route`, `Rule`, `NetworkFacts` (`IAMFacts` vide, P2b), `Snapshot`, `ResourceFacts`, table de classement fermée `TypeClassOf` (modélisé, sans objet, additif, restrictif ; hors table : restrictif).
  - `internal/plan/transition.go` : instantané antérieur = `prior_state` ; candidat = valeurs planifiées, une ressource détruite en sort, une ressource de l'état sans entrée de changement y reste (liée à l'antérieur) ; sources de données et objets `deposed` exclus ; tri par adresse.
  - Références : un identifiant connu est résolu par la ressource du même instantané qui le porte (`id`, `name`, `default_route_table_id`) ; un identifiant inconnu par les références de la configuration (décision 1 de M3-T03b), seulement si elles nomment exactement les ressources attendues ; sinon `Unknown` (libre). Listes élément par élément : les éléments inconnus doivent correspondre exactement aux références de configuration non résolues, sinon `Unknown`. **Hypothèse à écrire dans `MODEL_LIMITATIONS.md` (cycle 6) et à soumettre à la revue** : une référence de configuration unique d'un attribut entièrement inconnu est lue comme sa valeur (une expression conditionnelle avec une variable n'apparaît pas dans les références).
  - Faits par type : VPC (table principale), sous-réseau (VPC, `map_public_ip_on_launch`), passerelle (VPC), tables (`route` en ligne, `aws_default_route_table` par `default_route_table_id`), `aws_route`, associations explicites et principales, groupes (règles en ligne, une règle par groupe source), `aws_vpc_security_group_ingress_rule`, `aws_security_group_rule` (`egress` sans règle, type inconnu : `Unknown`), instance (sous-réseau, groupes par identifiant et par nom, IP publique), EIP (instance), RDS (groupe de sous-réseaux, groupes, accessibilité publique), groupe de sous-réseaux RDS. Valeur hors grammaire (CIDR, protocole, port flottant ou hors bornes) : `Unsupported` sans valeur. Sources IPv6, listes de préfixes, destinations IPv6 marquées (constructions additives de D7).
  - Écart au plan de Codex : pas de `Facts(r, side)` par ressource ; la résolution des références exige tout l'instantané, les faits sont produits par `Transition`.
  - `policy.IaCTypes()` ajouté (liste triée des types des extracteurs).
  - Preuves : `TestPlanDecodeTransition`, `TestFactsFiveStatuses`, `TestFactTypeTableClosed` ; tests existants verts ; `verify-quick` vert.
- 2026-12-02 : **M3P P2a, cycle 2 fait : invariants** (tests puis impl).
  - `schemas/invariants/v1.json` (2020-12, embarqué, `schemas.Invariants`) : document `{schema_version, tenant_id, invariants}`, `additionalProperties: false` partout ; invariant `{id, version, kind, status, params}` ; trois formes fermées (`no_reach`, `no_privilege`, `trust_closed`) avec leurs paramètres (D6) par `if`/`then` ; sélections par sorte (cibles : `aws_db_instance`, `aws_instance` ; principaux : rôles et utilisateurs IAM ; rôles) ; motifs d'actions, comptes à 12 chiffres, services en liste fermée (`ec2`, `ecs-tasks`, `eks`, `lambda`, `rds`). Critère 6 de P2 (jq) : `true`.
  - `verify.LoadInvariants` : 256 Kio au plus, UTF-8, une seule valeur, profondeur bornée, clés en double refusées (copie du contrôle de `internal/plan`), schéma, `DisallowUnknownFields`, identifiants uniques, messages fixes (`ErrInvariants`). Invariants `approved` appliqués, `proposed` listés à part ; chacun trié par identifiant.
  - Empreintes : `Invariant.SHA256` et `InvariantSet.SHA256` (`invariant_set_sha256`, approuvés seuls, triés). Forme canonique : clés triées, sans espace, sans échappement HTML ; sur le sous-ensemble fermé des invariants (chaînes ASCII de grammaires fermées, entiers, objets, tableaux) c'est la sortie de RFC 8785. **À remplacer par `evidence.Canonical` en P3** (même sortie attendue ; un test de P3 doit le vérifier sur ces vecteurs).
  - Cibles collantes (T213) : union triée des ressources sélectionnées dans l'antérieur ou le candidat, restreinte aux types de la sorte ; étiquettes inconnues : sélectionnée (peut correspondre).
  - Preuves : `TestLoadInvariantsStrict` (26 refus), `TestInvariantSetHashStable` (vecteurs calculés à la main), `TestTargetsSticky`, `FuzzLoadInvariants` 60 s (3,3 millions d'exécutions, rc=0) ; `go list -deps ./internal/verify/...` : ni LLM, ni SDK cloud, ni `net`, ni `net/http` ; `verify-quick` vert.
- 2026-12-02 : **M3P P2a, cycle 3a fait : abaissement réseau** (tests puis impl). Le cycle 3 du plan est coupé en 3a (abaissement, cas ciblés) et 3b (`TestLoweringMonotone`, `TestIaCInternetImpliesFormalSource`).
  - `verify.LowerNetwork(s plan.Snapshot) (Network, error)` : table fermée N1 (instance à adresse publique, sous-réseau routé vers une passerelle attachée à son VPC), N2 (RDS publiquement accessible, un sous-réseau de son groupe routé), N3 (source groupe de sécurité ou `self`, depuis chaque membre), N4 (source privée, depuis chaque nœud du même VPC, sur-approximation déclarée). Règles `allow` seulement, gardées par une conjonction d'atomes libres ; un fait connu vrai reste en provenance (`Because`), un fait connu faux retire la règle, une disjonction donne plusieurs règles. `Network.Concrete()` (tous les atomes vrais) et `Network.Under(assign)`.
  - Table effective d'un sous-réseau : association explicite connue ; sinon table principale (`aws_main_route_table_association`, `aws_default_route_table`, `main_route_table_id` du VPC) ; une association à sous-réseau inconnu ajoute une alternative libre ; table principale non résolue : atome de route libre. Adresse publique d'une instance : `associate_public_ip_address`, sinon `map_public_ip_on_launch` du sous-réseau, ou une EIP qui la désigne. Protocoles `tcp` et `udp` (`all` donne les deux, ICMP hors hypothèse) ; port 0 lu comme 1. Liste d'entrée inconnue : règle ouverte gardée par un atome.
  - Couverture (`Coverage`) : types restrictifs (dont tout type hors table) et additifs, sources IPv6, listes de préfixes, routes IPv6, valeurs hors grammaire ; aucune n'entre au modèle, chacune est listée avec une raison fixe.
  - Plages privées déplacées dans `internal/plan` (`PrivateRanges`, `PublicPrefix`, `TouchesPrivate`), lues par `IaCInput` et l'abaissement (une seule définition).
  - Limites à écrire dans `MODEL_LIMITATIONS.md` (cycle 6) : groupe de sécurité par défaut non modélisé (`aws_default_security_group` hors table, donc restrictif) ; instance sans groupe : aucune règle ; un écart de couverture vaut pour tout le réseau de l'instantané (pas de lien avec la cible en M3P) ; N4 relie tout le VPC.
  - Borne : 50 000 règles abaissées (`ErrNetworkTooLarge`, jamais de modèle partiel).
  - Preuves : `TestLoweringTableClosed` (10 cas : association explicite, adresse privée, EIP, table principale, table privée explicite prioritaire, association inconnue libre, table principale non résolue libre, IP publique inconnue, RDS, N3 et N4 sans traversée de VPC, couverture) ; `verify-quick` vert.
- 2026-12-02 : **M3P P2a, cycle 3b fait : propriétés de l'abaissement** (tests, caractérisation de 3a, aucune modification d'implémentation).
  - `TestLoweringMonotone` (rapid, instantanés tirés sur tous les types réseau modélisés, faits connus, inconnus et absents) : passer un atome libre à vrai n'ôte aucun saut de `reach.Compute(Under(...))` ; `Concrete()` couvre toute affectation ; ajouter une règle ouverte à un groupe n'ôte aucun saut du modèle au plus large. Vert à 2 000 tirages.
  - `TestIaCInternetImpliesFormalSource` : sur un plan réel décodé (règle en ligne `0.0.0.0/0`, deux règles séparées `0.0.0.0/1` et `128.0.0.0/1`), chaque règle `internet: true` d'`IaCInput` a une règle N1 depuis `internet`, de même provenance, dont les sources contiennent ses préfixes publics (3 règles vérifiées).
  - Premier échec diagnostiqué : défaut de l'aide de test `covers` (`reach` donne deux sauts pour un même triplet, l'un du monde entier, l'autre de sources listées), pas de l'abaissement. Aide corrigée ; fichier de reproduction de rapid supprimé.
  - Preuves : les deux tests verts ; `verify-quick` vert.
- 2026-12-02 : **M3P P2a, cycle 4 fait : grammaire SMT à portées ; obligations (jw) et (jy) closes** (tests puis impl).
  - `smt.Script` : commandes rendues dans leur ordre après les déclarations triées ; `Push`/`Pop` (une portée par cible, un seul niveau, équilibre exigé au rendu) ; `BV128(hi, lo)` et vecteurs jusqu'à 128 bits (adresses avec famille) ; scripts de P1 rendus à l'identique.
  - (jw) : les mots réservés et noms prédéfinis de SMT-LIB 2 et de Z3 (`as`, `par`, `xor`, `distinct`, `pi`, `e`, opérateurs `bv*`, `bv2nat`, `int2bv`, `select`, `store`, etc.) sont refusés à la déclaration et dans `get-value` ; les identifiants des contrats existants (`x0`, `open`) restent admis ; le compilateur (cycle 5) n'émettra que `n<k>`, `a<k>`, `r<k>`.
  - `Obligation.WithValues(want)` : insère le `get-value` d'un `check-sat` juste après lui, dans sa portée, et rescelle l'obligation (positions des `check-sat` relevées au scellement, jamais par recherche dans un texte non scellé).
  - Adaptateur Z3 : `wantValues` a une entrée par `check-sat` ; seconde exécution seulement si un `check-sat` demandé est `sat`, valeurs demandées aux seules positions `sat`, résultats de la seconde exécution identiques à la première, sinon `ErrSolver`. Voie interne de test `check(text, checks, withValues, ...)`.
  - (jy) : `TestVerifyNoCloud` lit `go list -deps -json ./internal/verify/...` (modules tiers et bibliothèque standard compris) : aucun SDK AWS ou Azure atteignable ; `net` et `net/http` atteignables seulement par un chemin qui traverse `internal/validate` ; `net/netip` admis (calcul pur). Contrôles négatifs synthétiques (SDK par un module tiers, `net` par un autre chemin).
  - Preuves : `TestScriptScopes`, `TestReservedNames`, `TestObligationWithValues` ; faux outil : valeurs par `check-sat`, seconde exécution en désaccord refusée ; Z3 réel : `TestZ3RealScopes` et les cinq `TestZ3Real*` verts ; `TestVerifyNoCloud` vert ; `verify-quick` vert.
- 2026-12-02 : **M3P P2a, cycle 5a fait : encodage SMT de `reach` et corpus partagé** (tests puis impl). Cycle 5 coupé en 5a (corpus, encodeur) et 5b (`Compile`, concordance avec Z3).
  - Corpus : les dix cas fixes de `TestReachDenyOverridesAllow` déplacés en `internal/graph/reach/testdata/models/*.json`, relus par ce test lui-même (assertions inchangées, inversion de l'ordre des règles comprise) ; ce sera aussi le corpus de `TestSMTAgreesWithReach`. Critère 5 de P2 : `git diff --quiet 387fcc8 -- compute.go model.go subset.go fromgraph.go` rc=0.
  - `encodeNetwork(n Network, targets, paths)` (logique `QF_BV`) : par paire (source, destination) portée par une règle `allow`, un saut existe s'il y a un paquet (protocole, port sur 16 bits, adresse sur 128 bits avec sa famille pour une source `internet`) permis par une règle `allow` dont la garde tient et refusé par aucune règle `deny` applicable (`*` couvre `internet`) ; atteignabilité dépliée sur `reach.DefaultLimits.MaxDepth` niveaux, plus un. Contrôles dans l'ordre : anti-vacuité, dépassement de la borne (si chemins transitifs), puis une portée par cible (exposition directe, transitive ou les deux). Identifiants : `a<k>` pour les atomes (triés), `r<k>` pour les autres ; règles, refus, gardes et sources triés.
  - Limite à écrire dans `MODEL_LIMITATIONS.md` : le contrôle de dépassement de borne peut conclure à `ERROR` à tort si le solveur choisit un paquet qui ferme un saut plus court (jamais une autorisation à tort) ; sans effet sous `MaxDepth` = 32 sur le corpus.
  - Preuves : `TestEncodeDeterministic` (ordre des nœuds, règles, atomes, cibles et chemins sans effet), `TestObligationHasNoPlanText` (aucune adresse, aucun atome, seuls `a<k>`, `r<k>`, opérateurs fermés et littéraux) ; tests de `reach` verts ; `verify-quick` vert.
- 2026-12-02 : **Décision humaine : P7 (MCP minimal) retirée de M3P** (« Pour le mcp c'est pas du tout la peine pour l'instant », « Ça ne sert à rien maintenant »). M3P se termine après P6 et P5b ; le MCP pourra revenir dans un jalon ultérieur. Les règles et menaces de l'ADR 0017 propres à P7 (D17, outils MCP, T207 côté MCP) restent sans objet tant qu'aucun serveur MCP n'expose la vérification. Amendement de l'ADR 0017 à noter à la clôture de M3P.
- 2026-12-02 : **M3P P2a, cycle 5b fait : concordance SMT et `reach` (concordance 1 de D4)** (test d'intégration, caractérisation de 5a).
  - `TestSMTAgreesWithReach` (`-tags=integration`, isolation exigée, vrai Z3 5.4.1) : 212 modèles (10 cas fixes du corpus de `reach`, `FromGraph` du graphe de référence et des conceptions de `internal/design/testdata` acceptées par `Build`, 200 tirages reproductibles d'un générateur recopié de l'oracle) ; pour chaque nœud, exposition directe SMT ⇔ saut `internet` dans `reach.Compute`, transitive ⇔ nœud dans `FromInternet` ; contrôle de borne `sat` ⇔ `ErrGraphTooLarge` ; anti-vacuité `sat` partout ; aucun `unknown`. 38 s.
  - Une conception refusée par construction (`exposed-data-tier.json`) n'a pas de graphe : écartée ; le graphe de référence reste exigé.
  - `verify.Compile` (lien invariant, cibles, obligation) est reporté au cycle 6, avec le moteur qui l'emploie.
  - Preuves : `TestSMTAgreesWithReach` vert ; `golangci-lint --build-tags=integration` 0 problème ; `verify-quick` vert.
- 2026-12-02 : **Décision humaine : méthode allégée jusqu'à la clôture de M3P** (« Fais cela alors », sur la recommandation de l'agent). Retirés : le plan d'`architect` par tâche (l'ADR 0017 sert de plan) ; l'`acceptance-verifier` par tâche (critères de l'ADR exécutés par l'agent, commande et sortie consignées ici ; un seul `acceptance-verifier` à la clôture de M3P) ; le micro-découpage des cycles (un cycle par groupe cohérent de tests). Conservés : `security-reviewer` par tâche, phases TDD, `verify-quick` vert, commit et push à chaque cycle. Une ligne de STATUS par commit, mise à jour complète de `HANDOFF.md` et `PROGRESS.md` en fin de tâche. Écart au protocole `/task` de `CLAUDE.md` (étapes 2 et 8) consigné dans `AGENTS.md` et dans la proposition 0015 (point 5), à appliquer par l'humain.
- 2026-12-02 : **M3P P2a, cycle 6 fait : moteur, statuts, contre-exemples, scénarios 01, 02, 14** (tests puis impl). `verify.NewEngine`, `Engine.Verify`, `verify.Compile`, `Worst`, rapport (statut agrégé, empreinte de l'ensemble, solveur, hypothèses, couverture, obligations hachées) ; témoin reconfirmé en Go par `reach` sur l'affectation des atomes (sinon `ERROR`) et limité aux chemins demandés par l'invariant ; forme non modélisée `UNSUPPORTED` même sans cible ; `docs/architecture/FORMAL_MODEL.md`, `MODEL_LIMITATIONS.md`. `Replay` reporté à P3 (rejeu des obligations d'une attestation). Défauts trouvés et corrigés pendant le cycle : témoin transitif accepté pour un invariant direct ; invariant IAM sans cible lu `VERIFIED`. Preuves : `TestStatusMapping` (11 cas, faux solveur), `TestScenario01SafeNetworkChange`, `TestScenario02NetworkViolation`, `TestScenario14UnsupportedExplicit`, `TestOpenRuleNeverVerifies`, `TestSMTAgreesWithReachOnPlans` (vrai Z3, isolation exigée) ; `verify-quick` vert.
- 2026-12-02 : **M3P P2a : critères d'acceptation exécutés par l'agent** (méthode allégée, pas d'`acceptance-verifier` par tâche) ; revue sécurité en cours.
  1. `go test ./internal/plan/... ./internal/policy/... ./internal/verify/... -v | grep -Ec '^--- PASS: Test(...14 noms...) '` : **13** (le 14e, `TestPolicyDocumentStrict`, relève de P2b).
  2. `REMPART_REQUIRE_SANDBOX=1 go test -tags=integration ./internal/verify/... -v | grep -Ec '^--- PASS: Test(...12 noms...) '` : **6** (`SMTAgreesWithReach`, `SMTAgreesWithReachOnPlans`, `Scenario01`, `Scenario02`, `Scenario14`, `OpenRuleNeverVerifies`) ; les 6 autres relèvent de P2b (IAM, scénarios 03, 04, 05, 13, mutations).
  3. `go test ./internal/verify/ -run '^$' -fuzz '^FuzzLoadInvariants$' -fuzztime 60s` : rc=0.
  4. `go test ./internal/policy/... ./internal/graph/reach/... -count=1` : rc=0 ; `make -f Makefile opa-test` : PASS 222/222.
  5. `git diff --quiet 387fcc8 -- internal/graph/reach/{compute,model,subset,fromgraph}.go` : rc=0.
  6. jq sur `schemas/invariants/v1.json` : `true`.
  7. `go list -deps ./internal/verify/... | grep -c '/internal/llm'` : 0.
  8. `make -f Makefile verify-quick` : rc=0.
- 2026-12-02 : **M3P P2a, revue sécurité : BLOCK** (4 hauts, 3 moyens, 4 bas, tous reproduits par le relecteur), **corrigés** (tests puis impl) ; seconde passe de revue à faire.
  - Haut 1 (groupe hors plan, groupe par défaut) : règle ouverte gardée par un atome pour toute référence de groupe non résolue ou absente ; groupe source hors plan : tout nœud. `TestLoweringUnresolvedGroups`, `TestUnresolvedGroupNeverVerifies`.
  - Haut 2 (indirection `local.`, `module.`, `each.`, `data.`) : `Resource.Indirect`, résolution par la configuration interdite. `TestIndirectReferenceNeverResolves`, `TestIndirectReferenceNeverVerifies`.
  - Haut 3 (EIP par interface, attributs non lus) : instance libre pour une EIP par `network_interface` ; `NetworkFacts.Unread` (`network_interface`, `launch_template` d'instance), écart additif. `TestEIPByInterfaceIsFree`, `TestLoweringUnreadIsAdditive`, `TestEIPByInterfaceNeverVerifies`.
  - Haut 4 (association principale à VPC inconnu) : alternative libre conservée tant qu'aucune table principale connue n'est établie. `TestFreeMainAssociationKeepsAlternative`, propriété `TestLoweringAddResourceMonotone`, `TestUnknownMainAssociationNeverHides`.
  - Moyen 1 (`previous_address`, sélection vide) : suivi de `previous_address` ; adresse sélectionnée absente : `UNSUPPORTED` (`ReasonSelectionAbsent`). `TestTargetsFollowMovedAddress`.
  - Moyen 2 (régression de la porte IaC) : `managed_db` lu par IAC-006 et IAC-002, quatre cas Rego (`opa-test` 226/226), générateur de `TestIaCRegoCasesRecomputed` étendu.
  - Moyen 3 (instabilité de `TestSMTAgreesWithReach`) : non reproduite ici (3 sur 3 verts, 37 s) ; le test ne s'arrête plus au premier modèle ; l'adaptateur nomme la catégorie d'échec de `toolexec` (liste fermée) pour le diagnostic. Hypothèse : charge parallèle chez le relecteur.
  - Bas corrigés : plan `complete: false` refusé (`ErrPartialPlan`, `TestVerifyRefusesPartialPlan`) ; anti-vacuité satisfaisable par construction documentée dans `FORMAL_MODEL.md`.
  - Obligations datées : (jz) [bas, avant P5] résolution par nom refusée si le plan a plusieurs configurations du fournisseur AWS ; (ka) [bas, P3] empreinte de l'ensemble séparée par domaine (`tenant_id`, `schema_version`), ordre de `paths` normalisé, `Verify` contrôle `set.TenantID` au branchement P3/P4 ; (kb) [moyen, avant P6] remplacement à une autre adresse sans l'étiquette sélectionnée (sélection collante par identité de remplacement) ; (kc) [moyen, avant M3-T05] vérifier que `IaCInput` (références de règles vers groupes) ne lit pas une indirection `local.`/`module.` comme résolue.
  - Menaces T218 à T223 insérées ; `MODEL_LIMITATIONS.md` corrigé (l'hypothèse sur les références et le groupe par défaut étaient fausses).
- 2026-12-02 : **H4 réfutée** (mesure de l'agent sur Z3 5.4.1) : obligations IAM simples décidées en 12 à 46 ms, mais 40 motifs `Allow` et 40 `Deny` en `str.in_re` donnent `timeout` à 10 s. Conséquence prévue par l'ADR 0017 (D7) : correspondances de motifs précalculées en Go par automates, obligation propositionnelle. **Amendement de l'ADR 0017 à faire accepter avant le code de P2b.**
- 2026-12-02 : **Décision humaine : amendement 11 de l'ADR 0017 accepté** (IAM par automates en Go, obligation propositionnelle, `Deny` d'applicabilité inconnue lu absent, tests différentiels). P2b peut commencer après la clôture de P2a.
- 2026-12-02 : **M3P P2a, seconde passe de revue sécurité : BLOCK** (haut 1 et moyens de la première passe confirmés corrigés ; trois nouveaux hauts de même famille, un moyen, quatre bas), **corrigés** (tests puis impl) ; **troisième passe de revue à faire**.
  - **Même famille d'échec deux fois : changement d'approche** (règle de `CLAUDE.md`). La lecture d'une valeur inconnue par la configuration passe d'une liste d'exclusion (préfixes refusés) à une **liste d'admission** : toutes les références de l'attribut (`Resource.ReferenceForms`, non filtrées) doivent être `R` ou `R.<identifiant>` d'une même ressource `R`. Variables de module ou de racine, `count.`, autres attributs, littéraux à côté d'un autre attribut : valeur libre. `TestConfigurationAllowList`, `TestModuleVariableNeverResolves`, `TestConditionalLiteralNeverResolves`.
  - Table par défaut : principale seulement si `main_route_table_id` du VPC la désigne ; table principale hors du plan : alternative libre. `TestDefaultTableNeverHidesOutsideMain`.
  - `public_ip` d'instance rafraîchi non vide : alternative publique (`NetworkFacts.PublicAddress`) ; `primary_network_interface` ajouté aux attributs non lus ; non lus détectés par `WrittenUnknown` (une instance créée n'est plus un écart additif par défaut). `TestPublicIPNeverUnread`.
  - EIP portant `instance` et `network_interface` : l'instance connue est gardée.
  - Moyen (association hors plan) : hypothèse affichée dans chaque rapport (`AssumptionAssociations`), `TestAssociationOutsidePlanAssumed` ; obligation (kd) [M5] : la lever par l'état observé.
  - Bas : diagnostic de l'isolation avec le code d'étape (`isolation setup step x`) ; les tests d'intégration Z3 se lancent avec `-p 1` (l'échec `isolation setup` sous charge parallèle de deux paquets est confirmé par le relecteur, fermé : `ERROR`) ; (kc) étendue aux variables de module et aux branches littérales (même lecture des références dans `IaCInput`) ; (jz) maintenue (bas, avant P5).
  - Menaces T224 à T227 insérées ; `MODEL_LIMITATIONS.md` corrigé (sa première phrase était fausse).
  - Preuves : `go test ./internal/plan/... ./internal/policy/... ./internal/verify/... -count=1` vert ; `REMPART_REQUIRE_SANDBOX=1 go test -p 1 -tags=integration ./internal/verify/... -count=1` vert (cinq reproductions de la seconde passe et quatre de la première comprises) ; `opa-test` 226/226 ; `verify-quick` vert.
- 2026-12-03 : **M3P P2b (Codex, `52cbf42` à `d04ba48`) vérifiée par Claude Code avec isolation**, critères complets de P2 (ADR 0017) : C1 `14` ; C2 (`REMPART_REQUIRE_SANDBOX=1 go test -p 1 -tags=integration ./internal/verify/... -count=1 -v`) `12` ; C3 fuzz `rc=0` ; C4 `rc=0`, `opa-test` 226/226 ; C5 `rc=0` ; C6 `true` ; C7 `0` ; C8 `verify-quick` `rc=0`. Revue sécurité (troisième passe P2a et P2b) en cours.
- 2026-12-03 : **M3P P2, revue sécurité (troisième passe P2a, première P2b) : BLOCK** (trois hauts reproduits sur Z3 réel ; correctifs de P2a confirmés tenus ; points (a) attachements hors grammaire et (b) sélection inconnue dans l'antérieur confirmés sûrs, sauf via le haut 2), **corrigés** (tests puis impl) ; **seconde passe de revue P2b à faire**.
  - Haut 1 (politique de clé KMS ignorée, T228) : fait `ResourcePolicy` ; présente ou inconnue, écart additif des invariants IAM (jamais réseau). Phrase de D3 corrigée. `TestKMSKeyPolicyFact`, `TestKMSKeyPolicyNeverVerifies`.
  - Haut 2 (`tags_all` inconnu lu par `tags`, T229) : étiquettes inconnues ; `tags` lu seulement sans `tags_all`. `TestTagsAllUnknownIsUnknown`, `TestTagsAllUnknownNeverHidesTarget`.
  - Haut 3 (Deny lié par une référence interpolée, T230) : `Ref.Configured`, `Refs.Configured` ; Deny d'une liaison lue par la configuration incertain, donc lu absent et nommé au témoin ; hypothèse `AssumptionConfiguredReferences`. `TestConfiguredBindingMarked`, `TestConfiguredDenyNeverRemovesAllow`.
  - Moyens 4 et 5 (T231, T232) : hypothèses affichées `AssumptionDenyApplied` et `AssumptionIdentityRights` (`TestIAMAssumptionsStated`). **Décision humaine** proposée : lire absent tout Deny absent de l'antérieur (plus strict, plus de `VIOLATED`) ; recommandation : garder l'hypothèse affichée en M3P, l'autorisation (P4) et l'état observé (M5) la complètent.
  - Bas 6 : empreinte du compilateur étendue à `references.go`, `decode.go`, `state.go`, `engine.go` ; version `rempart-formal/2`. Bas 7 : `TestIAMObligationHasNoPlanText` (vocabulaire par jetons). Bas 8 : T233, obligation (jz) étendue à l'IAM (garde statique porteuse).
  - Observation : échec intermittent `isolation setup step q` (contrôle `onlyStdio` avant l'exécution, fermé : `ERROR`), vert à la relance ; obligation (ke) [bas, avant P5] : trouver le descripteur qui survit à `close_range` sous charge.
  - Menaces T228 à T233 insérées ; `MODEL_LIMITATIONS.md` et `FORMAL_MODEL.md` complétés.
- 2026-12-03 : **M3P P2b, seconde passe de revue : BLOCK** (correctifs des hauts 1 et 2 et des bas 6 à 8 confirmés ; moyens 4 et 5 acceptés pour M3P en hypothèses affichées ; deux hauts nouveaux reproduits sur Z3 réel), **corrigés** ; **troisième passe à faire**.
  - **Même famille d'échec une troisième fois (lecture d'une valeur inconnue par la configuration, P2a passes 1 et 2, P2b passes 1 et 2) : changement d'approche** (règle de `CLAUDE.md`). La sûreté ne repose plus sur la seule lecture du plan : la **garde statique** (`checkConfiguredReferences`, `internal/validate/static.go`) n'admet, dans les 18 attributs que le modèle lit par la configuration (références réseau, liaisons IAM, `managed_policy_arns`), qu'un littéral, une référence nue (aussi `"${R.x}"` ou `R[*].x`) ou une liste de ces formes ; fonctions, interpolations avec texte, conditionnelles et `for` refusées (`STATIC_ATTRIBUTE`). `TestStaticGateConfiguredReferences` (9 refus, 7 admissions). Aucun module ni fixture du dépôt touché.
  - Haut 1 (liste `managed_policy_arns` partiellement inconnue complétée sans marque, T234) : `Refs.Configured` posé sur le chemin partiel. `TestPartialConfiguredListMarked`, `TestPartialManagedListDenyNeverRemovesAllow`.
  - Haut 2 (Allow lié par une référence transformée, T235) : fermé par la garde ; `AssumptionConfiguredReferences` reformulée (garantie par la garde, plan produit par Rempart depuis une racine acceptée, D2).
  - Bas : écart KMS limité aux invariants dont les actions recoupent `kms:*` (T237, `TestKMSKeyGapOnlyForKMSActions`). Obligation (kf) [P3] : n'afficher une hypothèse que lorsqu'elle sert, codes dans la liste fermée du RPA, et en P4 aucune autorisation automatique d'un `VERIFIED` qui dépend de `AssumptionDenyApplied` (T236). Obligation (kg) [bas, P6] : un scénario de référence avec `tags_all`.
  - Empreinte `rempart-formal/2` repinglée (P2 non clos, version jamais publiée).
- 2026-12-03 : **M3P P2b, troisième passe de revue : BLOCK** (garde : 18 attributs couvrent exactement les lectures par configuration, modules, `*.tf.json`, overrides, `R[var.i]`, `each.value` confirmés ; T234 et T237 fermés ; un haut nouveau reproduit sur un vrai plan OpenTofu 1.13.2 et Z3), **corrigé** ; **quatrième passe à faire**.
  - Haut (splat suivi d'une traversée relative, `R[*].tags.k`, T238) : la garde refuse tout splat dans ces attributs ; **défense en profondeur dans le modèle** : `configured` ne résout `R` que si la forme `R.<identifiant>` figure parmi les références (une référence à l'identifiant liste `R` et `R.id`, un splat `R` seul), donc le modèle ne dépend plus de la garde pour cette forme. `TestStaticGateConfiguredReferences` (13 refus, 7 admissions), `TestConfiguredNeedsIdentifierForm`.
  - Moyen (T239, configuration embarquée du plan `tfconfig/` lue par `show -json` et `apply`, différente de la racine gardée) : non bloquant pour P2 (seule la chaîne `internal/validate` produit le plan depuis l'instantané gardé ; aucun appelant externe du moteur). **Obligation (kh) [avant P5 et avant tout appelant du moteur, `PlanSource` de P6]** : amendement 13 de l'ADR 0017 (à soumettre à l'humain), `TestPlanSourceRefusesForeignConfiguration`. T235 noté « fermé sous réserve de D2 amendé ».
  - Observation : `isolation setup step q` revu une troisième fois (`TestZ3RealSat`, vert à la relance) ; obligation (ke) remontée [moyen, avant P5].
- 2026-12-03 : **M3P P2b, quatrième passe de revue (ciblée) : BLOCK** (correctif T238 conforme ; formes admises et refusées par la garde vérifiées une à une ; un haut antérieur, T240), **corrigé** ; **cinquième passe ciblée à faire**.
  - Haut (liste mêlant littéral et référence, `managed_policy_arns = ["arn:...:AdministratorAccess", aws_iam_policy.d.arn]`, T240) : le littéral ne laisse aucune trace dans les références du plan ; liste inconnue en bloc, le modèle ne lisait que la référence. La garde exige une liste faite soit de littéraux, soit de références. Le plan ne distinguant pas les deux formes, la parade repose sur la garde seule (donc aussi sur (kh)). `TestStaticGateConfiguredReferences` (15 refus, 8 admissions). À confirmer par un plan réel : le marquage en bloc d'un ensemble SDKv2 contenant un élément inconnu (le relecteur n'avait pas `tofu`).
- 2026-12-03 : **M3P P2b, cinquième passe de revue (ciblée) : PASS** (T240 fermé ; listes admises : tout littéraux, ou tout références résolubles ; `var.`, `local.`, `each.`, `count.`, `data.` à côté d'une ressource : `configured` refuse la liste entière, échec sûr). Obligation (ki) [bas, avant P5] : dans un tuple de références, n'admettre que des traversées dont la racine est un type de ressource (défense indépendante du format `references` d'OpenTofu).
- 2026-12-03 : **M3P P2 `formal-model` CLOSE.** Critères de l'ADR 0017 (P2) tous verts avec isolation : C1 14, C2 12, C3 fuzz rc=0, C4 rc=0 et `opa-test` 226/226, C5 rc=0, C6 true, C7 0, C8 `verify-quick` rc=0 (consignés plus haut). Revue sécurité : P2a trois passes, P2b cinq passes, dernière PASS. Version du compilateur `rempart-formal/2`. Menaces T196 à T240. Acceptation indépendante reportée à la clôture de M3P (méthode allégée).
  - **Obligations ouvertes issues de P2** : (jz) [bas, avant P5, étendue à l'IAM] ; (ka) [bas, P3] ; (kb) [moyen, avant P6] ; (kc) [moyen, avant M3-T05] ; (kd) [M5] ; (ke) [moyen, avant P5] échec intermittent `isolation setup step q` ; (kf) [P3] hypothèses conditionnelles et codes RPA, pas d'autorisation automatique d'un `VERIFIED` dépendant de `AssumptionDenyApplied` (P4) ; (kg) [bas, P6] scénario avec `tags_all` ; (kh) [avant P5 et avant tout appelant du moteur] configuration embarquée du plan, amendement 13 de l'ADR 0017 à soumettre à l'humain ; (ki) [bas, avant P5].
  - **Décisions humaines ouvertes** : amendement 13 (D2) avant P5 ; T231, lecture plus stricte des Deny nouveaux (recommandation : garder l'hypothèse affichée en M3P).
  - Prochaine tâche : **P3 `proof-artifact`** (RPA, forme canonique JCS remplaçant la forme provisoire d'`invariants.go`, obligations (ka) et (kf)).
- 2026-12-03 : **M3P P3a cycle 1 (Claude Code)** : `evidence.Canonical`, `CanonicalJSON` (lecture stricte : UTF-8, clés uniques, une seule valeur), `CanonicalOf` ; sous-ensemble de D10 (entiers dans ±(2^53 - 1), aucun flottant, `ErrNotCanonical`), tri des clés par unités UTF-16, échappements de la RFC 8785. `TestCanonicalRFC8785Vectors` (vecteurs de tri et de chaînes des sections 3.2.3 et 3.2.2.2), `TestCanonicalRefusesOutsideSubset`, `TestCanonicalGoValues`. La forme provisoire d'`internal/verify/invariants.go` est remplacée par `evidence.CanonicalOf` (empreintes d'ensemble inchangées, tests verts) ; l'empreinte du compilateur couvre `evidence/canonical.go` (`rempart-formal/2` repinglée, aucune RPA émise). Limite connue : un `\ud800` isolé échappé dans l'entrée est remplacé par U+FFFD par le décodeur standard (sans effet sur les empreintes, toujours recalculées depuis les structures).
- 2026-12-03 : **M3P P3a cycle 2 (Claude Code)** : `schemas/evidence/rpa/v1.json` (D9 : champs fermés, `additionalProperties: false` partout, chaque chaîne bornée par motif, énumération ou constante, tableaux bornés, `proof_certificate` toujours `null`, signature `ed25519` en base64url, `key_id` `rempart-rpa-<tenant>:v<n>` ou `ephemeral-<16 hex>`, hypothèses en liste fermée de codes) ; type `evidence.RPA`, `ValidateRPA` (64 Kio, UTF-8, clés uniques, schéma, `ErrRPAInvalid` à message fixe), `SigningPayload` (forme canonique sans la signature). `TestRPASchemaStrict`, `TestRPASerializationStable` (champs Go et schéma identiques à chaque niveau), `TestRPAHasNoFreeText`. Critère 4 de P3 : `true`. Correction de test en cours de cycle : le seuil de nœuds chaîne (20, estimé) ramené au compte réel du schéma (16).
- 2026-12-03 : **M3P P3a cycle 3 (Claude Code)** : `evidence.Issue` (empreintes recalculées depuis les matériaux, rapport d'un autre ensemble ou d'autres obligations refusé, codes fermés pour raisons, écarts et hypothèses, durée de vie (0, 24 h], identifiant UUID v4 et nonce de 32 octets par `crypto/rand`, signature sur `SigningPayload`, sortie contrôlée par le schéma) ; `evidence.Verify` dans l'ordre de D12 (lecture stricte et schéma ; tenant, clé du magasin de confiance, clé éphémère refusée hors démonstration, version retirée acceptée jusqu'à retrait plus 24 h pour une RPA émise avant le retrait, signature sur la forme recalculée ; fenêtre de validité avec 60 s de décalage ; liste de révocation de moins de 5 min ; révocations de clé et de preuve ; six empreintes recalculées ; versions compatibles du compilateur et du solveur), erreurs typées à message fixe ; `EphemeralSigner` (clé en mémoire, `key_id` `ephemeral-<16 hex>`) ; ports `Signer` et `PublicKeys` (`internal/secrets/ports`). La forme canonique passe dans le paquet feuille `internal/evidence/canonical` (cycle d'import `verify` ↔ `evidence`), réexportée par `evidence` ; empreinte du compilateur repinglée. Tests : `TestRPAIssueVerifyRoundTrip`, `TestRPATamperAnyField` (toute feuille modifiée refusée), `TestScenario06ModifiedAttestationRefused` (et une réencodage équivalent d'une RPA authentique accepté), `TestScenario07ExpiredAttestationRefused`, `TestRPARevokedKeyRefused`, `TestRPARevokedProofRefused`, `TestRPAUnknownSchemaRefused`, `TestRPAKeyRotationOverlap`, `TestRPAVerifierRecomputesHashes`, `TestEphemeralKeyNeverTrusted`. Obligation (kj) [P6] : `duration_ms` vaut 0 (le rapport ne porte pas encore de durée par invariant).

## En cours
**M1 démarré.** Décisions de l'humain (2026-09-30) : Q2 à Q5 selon les recommandations de `docs/plans/M1-overview.md` ; Q1 : faux LLM scripté en CI, **plus vrais LLM multi-fournisseurs** (Claude, OpenAI, DeepSeek, Qwen, open-weight auto-hébergés) en exécution manuelle, avec refonte du rédacteur avant tout appel réel, adaptateur compatible OpenAI et politique des fournisseurs par ADR (recommandation de l'agent, à confirmer par l'humain avant ces tâches : evals synthétiques vers tout fournisseur, données client seulement vers un fournisseur traitant dans l'UE ou auto-hébergé). Plan amendé en conséquence. **Attente humaine** : accepter l'ADR 0004 (avant M1-T01) et l'ADR 0005, poser le tag `m1-start`, fournir au moins une clé API avant les tâches LLM réel. Aucune tâche en cours. ADR 0004, 0005 et 0006 acceptés par l'humain (`885a556`), tag `m1-start` posé. Prochaine tâche : M1-T02 `codec-replay`, précédée de l'obligation (ct). **Skill `intent-to-spec` modifié en M1-T03** (note D2 : `tenant_id` du scénario de référence invalide, `internal/intent/testdata/reference-ir.json` fait foi), à relire par l'humain. **Mode accéléré** (humain, 2026-09-30, « ça prend bcp de temps ») : seuls les constats critiques ou hauts de la revue sécurité relancent un cycle ; les constats moyens et bas deviennent des obligations datées pour M1 ; une seule campagne de mutations par tâche ; garde-fous inchangés (TDD, revue, acceptation, baseline humaine). **Périmètre réduit de M0-T23** (humain, 2026-09-30, « fais seulement le nécessaire ») : les 7 tests de la fiche seulement (plus les adaptations indispensables de `internal/archtest`), une mutation par test ; l'étape A du plan (obligations (s) à (w) et (y) de M0-T22 sur `internal/evals`) est reportée à M1. **Skill `loop-engineering/references/temporal-loop-skeleton.md` modifié en M0-T19d et M0-T20, à relire.** Rappel des décisions de M0-T19c (section 11 de son plan) retenues sur délégation de l'humain : (1) vérificateur factice réservé aux tests, même en `-dev` : T20 enregistre dans `make demo` un vérificateur qui refuse tout (issue `timed_out`) ; (2) en T19d, `Author` et le délai d'approbation viennent de l'entrée, `Author` restant une identité déclarée jusqu'à M4 ; (3) T19d : `func Spec() loops.LoopSpec` renvoyant un littéral constant, littéral `loops.ApprovalRequest` écrit dans l'appel ; (4) faux positifs acceptés (`internal/archtest` exempté de la règle des chaînes, import `.` interdit partout). Décisions de M0-T19b : Décisions de la section 10 du plan retenues sur délégation de l'humain (« continue sans t'arrêter, fais ce qu'il faut »), toutes dans le sens le plus strict, réversibles : (1) signal d'approbation admis seulement sous forme canonique, octets du hash et de la signature `[A-Za-z0-9+/=._:-@]` (plus strict que D2 de M0-T15, à confirmer avant M4 : une signature JSON ou PEM serait refusée) ; (2) charge trop grosse : `InvalidLoopSpec` avant toute activité ; (3) échec du proposeur sans `ProposeFailure` non repris (l'adaptateur LLM de T20 doit toujours le renvoyer après un appel facturé) ; (4) obligation (m) couverte par un critère statique en M0, test de rejeu d'historique en M1 ; (5) exemption du décodeur JSON retirée de `workflowcheck.config.yaml` en T19c ; (6) noms de spécification bornés (64 octets, jeu fermé). Amendement A3 retenu sur délégation de l'humain : M0-T19 découpée en T19a à T19d, M0 passe à 22 tâches (`docs/plans/M0-overview.md`, section 0 bis). A1 prime sur la fiche : pas de `ContinueAsNew` en M0. Décisions humaines ouvertes (section 13 du plan) : (1) relire A3 ; (3) liste d'admission ASCII et français pour les prompts ; (4) avant T20, câblage du vérificateur factice (étiquette de build avec ADR, binaire de développement distinct, ou vérificateur qui refuse tout) ; (5) avant T20, `-llm=anthropic` refusé en M0 sauf décision contraire ; (6) forme canonique du signal d'approbation en T19b, à confirmer avant M4.

**Fournisseur LLM réel** (humain, 2026-10-13) : OpenRouter (API compatible OpenAI) pour M1-T09. Clé fournie par l'humain dans la conversation ; rotation conseillée et **refusée par l'humain, risque accepté**. Clé hors dépôt (fichier 600 du conteneur, perdu à sa fin). Hôte `openrouter.ai` refusé par la politique réseau de l'environnement cloud : à autoriser par l'humain avant les essais réels. Recommandation en attente de décision : données fictives seulement vers OpenRouter tant qu'un ADR de routage (sans rétention, UE) n'est pas accepté.

**Mode allégé** (humain, 2026-10-13, « trop de tests et pas trop de développement, cela me coûte cher et c'est peu efficace »), remplace le mode accéléré pour la suite de M1 :
- par tâche, l'agent écrit lui-même un plan court, les tests essentiels (critères d'acceptation et cas adverses de sécurité) et le code, d'une traite ; phases TDD conservées (imposées par le harnais) ;
- plus de subagents `architect` (sauf ADR), `test-author` ni `acceptance-verifier` par tâche, plus de campagne de mutations ; une seule acceptation à `/close-milestone M1` ;
- `security-reviewer` seulement sur les tâches sensibles (secrets, appels LLM, multi-tenant, exécution de commandes), une passe ; seuls les constats critiques ou hauts relancent un cycle ;
- obligations moyennes et basses traitées seulement quand une tâche suivante en dépend ;
- écart au protocole `/task` (`.claude/commands/task.md`, non modifiable par l'agent) décidé par l'humain ; risque accepté : tests et code écrits par le même agent.

`/milestone M0` lancé et découpage validé par l'humain le 2026-09-23 (« validé, chiffrement en M1 ») : 19 tâches (M0-T01 à T15, T19, T20, T22, T23) et étapes humaines H0, D0, H1, H3, H4 dans `docs/plans/M0-overview.md`. Réponses par défaut retenues pour Q1 à Q5. M0-T16, T17, T18 et T21 (ADR 0001) deviennent les premières tâches de M1 (`prompts/M1.md`). Risque résiduel accepté : historique Temporal en clair en M0, sans données client.

Préalables humains (étape H0 du plan) :
1. ~~Valider le découpage et répondre aux questions Q1 à Q5~~ : fait le 2026-09-23.
2. ~~Appliquer les propositions 0001 à 0005~~ : **fait par l'humain le 2026-09-27** (commit `2b3a9a6`). Vérifié par l'agent : l'état obtenu en appliquant 0001 à 0005 dans l'ordre sur `6edace9` est identique à `2b3a9a6` (0 ligne de différence hors `docs/`) ; suite de tests du harnais : 92 réussis, 0 échoué ; `make verify-quick` rc=0. Reste : activer « Require review from Code Owners » sur la branche par défaut (réglage GitHub, condition (r) avant M0-T23). M0-T01 a été faite sans elles (écarts consignés ci-dessus). Faux positif constaté du nouveau `guard_bash` : une commande qui écrit un fichier et dont le texte cite un chemin du harnais est refusée, même si le fichier écrit est hors du harnais (contourné proprement par l'outil d'édition, pas par la ligne de commande).
3. ~~Trancher les ADR 0001, 0002 et 0003~~ : acceptés le 2026-09-23.
4. ~~Poste Linux, macOS ou WSL2, `bash scripts/check-tools.sh` vert ; `git tag m0-start`~~ : fait le 2026-09-23 dans une session Claude Code cloud (conteneur Linux) à la demande de l'humain (« continue et fais le nécessaire »). Outils installés : Go 1.27.1 (dernière stable), golangci-lint v2.13.2, gofumpt v0.12.0, govulncheck v1.8.0, OPA 1.20.2 ; `bash scripts/check-tools.sh` affiche `Outils requis pour M0 : OK.` ; démon Docker non joignable dans ce conteneur (nécessaire à partir de M0-T03). Tag `m0-start` posé sur `1eca7a7` par l'agent. Jalon courant réglé à M0 (`rempart-state milestone M0`, l'état n'est pas versionné). Le tag n'a pas pu être poussé depuis la session cloud : `git tag m0-start 1eca7a7 && git push origin m0-start` depuis le poste de l'humain.
5. Relire les modifications des skills `loop-engineering`, `intent-to-spec`, `safe-autonomy` et `agent-evals`.
6. Choisir le point d'entrée produit (n'affecte pas M0, mais M1 à M4).

## Reste à faire
- ~~M2, étape humaine H3-design~~ : faite (`f646b13`). Reste à l'humain : valider les écarts de M2-T07 consignés dans « Fait » (entrée `unconfirmed` au lieu d'une `confirmation`, graphe de base compact, trappe 13 sur RES-002 seul).
- ~~M2, en retard : (fp), (fq), (fs), (ft)~~ : soldées par M2-T08 `l2-harden`, revue sécurité PASS ; suites (gb) à (gi) traitées sauf (ge) [bas, avant M3].
- ~~M2, avant la clôture : (fj)~~ : 13 lignes Azure vérifiées par l'humain le 2026-11-25 (« OK »), datées dans `jurisdiction.go` ; `TestJurisdictionPendingFrozen` exige désormais qu'aucune ligne n'attende de vérification. **M2 accepté.** ~~Avant M3-T01 : (gm) CODEOWNERS~~ : fait par l'humain le 2026-11-25 (`4a0c890`, 7 chemins ajoutés) ; « Require review from Code Owners » sur `main` à garder coché. ~~**Avant M3** : (gl) trappe T139, (fb), (gn), (ge), (gr), (gt), (gv), (fr), (fv)~~ : soldées le 2026-11-25 ; reste à l'humain la nouvelle baseline `design` (H3-design bis). Environnement cloud personnel `rempart` créé le 2026-11-25 avec l'accord de l'humain (hôtes `learn.microsoft.com` et `www.scaleway.com` ajoutés à ceux de l'environnement par défaut) ; la session en cours ne peut pas y basculer : vérification des 16 lignes (13 Azure, 3 Scaleway) à faire dans une session lancée sur `rempart`, ou par l'humain. (fx) et (fy) soldées le 2026-11-25 ; menaces T108, T109, T111 à T117 insérées dans `docs/02-THREAT-MODEL.md` le 2026-11-25 (à confirmer par la revue de clôture).
- Installer la chaîne d'outils sur le poste principal : `docs/SETUP.md`, puis `bash scripts/check-tools.sh`.
- `ContinueAsNew` avant l'attente d'approbation dans `temporal-loop-skeleton.md` : avec les tâches ADR 0001, au début de M1.
- ADR non encore rédigés (après le choix du point d'entrée) : plan calculé par le runner et approbations signées par des clés du client ; L3 en compilateur déterministe ; pas de mode hébergé au MVP.
- ADR « intégration Git » (T25) à rédiger avant M4 : `security-reviewer` rendra BLOCK en M4 sans lui. Il doit trancher la contradiction entre l'écran E1 de `docs/04-INTERFACE.md` (application Git centrale) et l'invariant « le plan de contrôle ne détient pas d'identifiant d'écriture ».
- Prochaine tâche : `/task` M0-T20 (commence par (at) à (aw)) ; M0-T23 après activation de « Require review from Code Owners ». Docker : le binaire `dockerd` est présent dans l'image de la session cloud ; lancé à la main le 2026-09-27 (`dockerd` en arrière-plan), `docker run --rm hello-world` rc=0, images tirées à travers le proxy. M0-T03 et T20 ne sont donc plus bloquées ; le démon est à relancer au début de chaque nouvelle session.
- **Avant M0-T20 et avant tout adaptateur Bedrock ou Vertex, obligatoire** (conditions de la revue M0-T12) : liste fermée des modèles publiés sans snapshot daté et date exigée sinon, jetons `preview`, `beta`, `experimental` refusés (T51) ; délai global par appel ou `MaxRetries` 0 (T50) ; borne du corps de réponse (T49) ; validation de `request-id`, `id`, `model` (T52) ; `Transport` injecté refusé s'il a un proxy (T47) ; `tool_use` accepté seulement avec outils.
- **Obligations issues de M0-T14** (plan `docs/plans/M0-runloop.md` 11.5 et seconde revue) : (a) tailles des findings et candidats bornées, avant T19 ; (b) annulation distinguée d'une panne, avant T15 et T20 ; (c) `WorkflowExecutionTimeout` au moins égal à `MaxWallTime + 3 x ActivityTimeout + 3 s` plus marge, testé, en T20 ; (d) T54 : `RunLoop` jamais enregistré comme workflow démarrable, spécifications constantes dans le code (`TestRunLoopNotRegistered`, `TestLoopSpecsAreConstants`), avant T19 et T20 ; (e) T16 : `workflow.GetVersion` pour les constantes et commandes de `spec.go`, en M1 ; (f) second signal de stagnation sur les seuls codes, en M1 ; (g) reporter dans le skill `loop-engineering` (`temporal-loop-skeleton.md`, `normalized-findings.md`) les écarts D10 à D12, V2 et l'encodage netstring de T13, en T19, modification de skill à signaler ici ; **(h) avant T19, obligatoire** : toute erreur du proposeur après un appel facturé est une `ApplicationError` de premier niveau portant `ProposeFailure`, jamais enveloppée, avec un test, ou bien `retryable` exige `ae.HasDetails()` (« pas de déclaration, pas de reprise ») ; (i) bas, avant T19 : tester délai, annulation et panique du proposeur (1 appel, `Failed`, `activity_failed`), exiger que la cause directe de l'`ActivityError` soit une `ApplicationError`, compacter le candidat avant `emptyCandidate` (test avec `converter.RawValue`), tester l'échec sans finding à l'itération 1, tracer un appel aux tokens invalides avant d'escalader.
- **Obligations issues de M0-T15**, avant T19 et T20 : (j) décodage strict du signal d'approbation : clés en double ou de casse inexacte refusées en `malformed` (T57, constat moyen) ; (k) contrainte mécanique empêchant `internal/loops/fake` hors des racines de développement (build tag ou règle `archtest`, T41 étendue, constat moyen) ; (l) test d'architecture limitant `json.NewDecoder` à `approvals.go` ou refusant toute méthode `UnmarshalJSON` dans `internal/loops` (portée de la déclaration workflowcheck) ; (m) résidu D11 : annulation dans la même tâche que le dernier signal ou à l'échéance donne `signal_flood` ou `timed_out` au lieu d'une annulation, à documenter et traiter en T19 ; même contrôle `ctx.Err()` après un vérificateur réussi dans `RunLoop` ; (n) `IgnoredSignal.Approver` est déclaré, non authentifié : renommer ou afficher comme non vérifié (T18) ; (o) une attente d'approbation par workflow, ou purge documentée du canal de signaux, en T19 (T56) ; (p) T54 étendue : `AwaitApprovals` jamais enregistré, requête construite par le code (`TestAwaitApprovalsNotRegistered` en T19) ; (q) M4 : message signé liant tenant, identifiant de demande, échéance et nonce (T56), contrat `SignatureValid`.
- **Obligations issues de M0-T22, avant T23** : (r) propositions 0001 et 0005 appliquées, « Require review from Code Owners » activé (T58, T63) ; (s) dans `contains` et `equals`, toute `\` refusée hors guillemets doubles (T65) ; (t) longueur de ligne bornée (160 runes) pour les evals et baselines, deux espaces consécutifs refusés dans `contains`/`equals` (T64) ; (u) vocabulaire fermé des étiquettes de cas dans `compileCase` (T66) ; (v) motifs `watch` à jeu de caractères fermé (T67) ; (w) baseline chargée avec les mêmes règles (liste d'admission, clés exactes, arbre validé) ; (x) `EVAL=changed` par `git diff --no-renames -z` (T61) ; (y) suites enracinées sur `os.Root.FS()` et comparaison `os.SameFile` entre `Lstat` et le fichier ouvert (TOCTOU) ; (z) cas toujours chargés par `LoadSuite`, jamais passés directement à `GradeOutcome` ; résidus consignés : `fs.ReadDir` lit tout avant la borne de 1000, `contains` réduit à un blanc, homoglyphes visibles dans la liste d'admission, typage visible des aiguilles (`contains: 443`).
- **Obligations issues de M0-T19a, avant T20** : (aa) `Texts` rend aussi `nom: v` pour chaque chaîne de `const`, `enum` et le littéral de `pattern` sous une propriété (secret sans forme sous `api_key`), et `k: ` suivi de la valeur sans blancs initiaux (valeur commençant par un saut de ligne), avec tests et propriété étendue ; (ab) `escapeLike` refuse aussi `\\` suivi d'un chiffre octal, et un test couvre un premier chiffre hexadécimal majuscule (mutation Y4 survivante) ; (ac) `LoadFS` documenté comme n'acceptant qu'un FS sans liens (`embed.FS`, `os.Root`) ; (ad) T70 : l'adaptateur envoie les octets vérifiés ou revérifie la forme réencodée ; pour la refonte du rédacteur (T37, garde de `prompts/M1.md`) : paire `name: Authorization` / `value: ...`, secret coupé entre éléments d'`enum`, `password:` puis saut de ligne, `AKIA` coupé par un saut de ligne, `:AWS_SECRET_ACCESS_KEY=...`, JSON doublement encodé (T69).
- **Obligations issues de M0-T19b, avant T20** : (ae) l'adaptateur LLM renvoie toujours un `ProposeFailure` porté par l'erreur la plus externe après un appel facturé ; (af) reprise avec attente bornée ou selon le type d'erreur (rafales sur 429) ; (ag) (m) : test de rejeu d'historique réel en M1 ; (ah) avant M4 : `valueBytes` du signal refuse une signature JSON ou PEM, à revoir avec l'ADR des approbations signées.
- **Obligations issues de M0-T19c, avant T19d ou T20** (seconde revue sécurité et acceptation) : (ai) [moyen, T74] `ReadSources` échoue fermé sur tout `go.mod` autre que celui de la racine et sur `go.work` ou `go.work.sum`, ou bien `GOWORK=off` imposé aux commandes `go` des tests d'architecture ; (aj) [moyen, T73] valeur de méthode ou de fonction gardée dans une variable (`recv := sig.Receive`, `get := fut.Get`, `set := workflow.SetUpdateHandler`) refusée hors position `Fun` d'un appel, `Validator` de tout littéral `UpdateHandlerOptions` contrôlé ; (ak) [bas, T73] méthode ou fermeture prenant un `LoopSpec` (expression de méthode, `FuncLit` renvoyée) couverte par la règle des points d'entrée ; (al) trous de tests signalés par l'acceptation : E5 (`IndexListExpr`, `RunG[LoopSpec,int]`), E6 (`LastHeartbeatDetails` non testé), E9 (chaîne d'alias déclarée à l'envers). Obligation (am) soldée : critère 9 du plan corrigé en 33 000 octets.
- **Obligations issues de M0-T03, avant la clôture de M0** (revue sécurité) : (an) [moyen, T77] les variables du shell ou de la ligne de commande de make priment sur `.env.dev` (`OPENBAO_DEV_ROOT_TOKEN=root make dev` donne un jeton `root`) : lancer compose par `bash scripts/dev-env.sh run docker compose ...` dans `dev`, `dev-down` et `dev-bootstrap.sh`, test qui refuse un `docker compose ... up` hors `dev-env.sh run`, validation de `POSTGRES_PASSWORD` dans `postgres-init.sh` ; (ao) [moyen, T77] `COMPOSE_PROJECT_NAME`, `COMPOSE_PROFILES`, `COMPOSE_ENV_FILES`, `DOCKER_HOST`, `DOCKER_CONTEXT` non neutralisés : `-p rempart-dev` explicite, `dev-preflight` refuse un démon distant, tests ; (ap) [bas] secrets exportés vers tous les paquets par `verify` : restreindre `run` au paquet d'intégration de la pile ; (aq) [bas, T76] mots de passe d'initialisation dans l'environnement de `postgres`, configuration Temporal en clair dans le conteneur : résidu consigné, règle `guard_bash` à étendre (`exec ... cat`, `/proc/*/environ`) ; (ar) [bas] `dev-preflight` exige Docker Engine 28 ou plus (étanchéité de la publication sur loopback) ; (as) [bas] test du mode 755 sensible à l'umask d'extraction : exiger seulement l'absence d'écriture pour le groupe et les autres.
- **Obligations issues de M0-T19d, avant T20** (revue sécurité) : (at) [moyen, T73] littéral `workflow.UpdateHandlerOptions` sans noms de champs non détecté : refuser dans le code de workflow tout littéral de ce type contenant un élément sans clé, sous-test `validator_unkeyed` ; (au) [moyen, T73] décodage par une fonction d'un paquet sans `sdk/workflow` sous `internal/loops` (ex. `activities.Take(sig, &in)` appelée depuis le workflow) : appliquer `decodeTargets` et la règle des noms de décodage pris comme valeur à tous les paquets sous `internal/loops` hors `fake`, et écrire dans le skill que le code de workflow ne passe jamais une valeur du SDK à une fonction du paquet d'activités ; (av) [moyen, T10] `FailureTokens = 1024` n'est pas une borne haute (tokens d'entrée des corrections non comptés) : usage accumulé rendu dans une erreur typée par `llm.Client`, ou borne incluant l'entrée, sinon qualifier d'estimation dans D5, T10 et le skill ; (aw) [moyen, T73] imports `reflect`, `unsafe` et directive `//go:linkname` refusés dans les paquets de workflow et sous `internal/loops` hors tests ; (ax) [bas] entrée de workflow non fermée par le convertisseur (champ `tenant` en trop accepté, casse, doublons : T78) : test qui fige le comportement en M0, entrée canonique en M1 ; `Register` refuse `a.LLM` nil, un tenant invalide et un vérificateur nil typé ; attributs de recherche typés ajoutés aux noms de décodage ou interdits ; `GOFLAGS` neutralisé par le `Makefile` ; `Author` authentifié avant tout `Commit` à effet (T12) ; (m) : test de rejeu réel en M1 (déjà (ag)).
- **Obligations issues de M0-T20b, avant tout câblage de l'adaptateur Anthropic (levée de `anthropic-unwired-m0`)** : (ay) [moyen, T47, T81] refuser dans `New` tout transport injecté ayant `Dial`, `DialContext`, `DialTLS`, `DialTLSContext`, `GetProxyConnectHeader`, `OnProxyConnectResponse`, ou un `TLSClientConfig` avec `InsecureSkipVerify`, `KeyLogWriter`, `VerifyPeerCertificate`, `VerifyConnection` ou `RootCAs` (ou réserver `Transport` aux tests), `noProxy` construit un transport neuf ; `checkTools` compile le schéma strict avant d'en extraire les textes et compte un budget de travail (chaîne de `$ref`, au plus 2^20 allocations) ; (az) [bas, T69] `Texts` suit `properties` avec un nom composé, traite `title` et `description` comme alias du nom, suit les objets d'`enum`, sinon cas consignés ; (ba) [bas, T70] corps émis relu par le décodeur strict (doublons, casse) ; (bb) [bas] règle `.gitignore` pour `**/testdata/rapid/` à proposer à l'humain (artefact rapid commité par erreur en M0-T20b, retiré à la clôture) ; (bc) [bas] `TestSingleAttemptAndDeadline` sans délai propre : la mutation N1 n'est détectée que par l'expiration du test ; borner son `ctx` à la prochaine révision.
- **Obligations issues de M0-T20, à traiter dans M0-T03b, avant `/close-milestone M0`** (revue sécurité) : (bd) [moyen, T73] `loops-no-search-attributes` ne voit que les sélecteurs : signaler dans le code de workflow toute clé `Memo`, `SearchAttributes`, `TypedSearchAttributes` d'un littéral, étendre le contrôle à `cmd/...` (ou à tout paquet important `go.temporal.io/sdk/client`), cas `child_options_keyed_memo`, `child_options_keyed_typed`, `start_options_in_cmd` ; (be) [moyen, T10] `llm.Client` refuse un usage négatif champ par champ (`spent(ErrProviderFailed)` avec la borne de l'appel), test `negative_usage` ; (bf) [bas, T73] `//go:linkname` refusé dans tout le module, paquets de workflow sous `internal/loops` ajoutés à R4 ou interdits d'importer `cmd/...` ; (bg) [bas] `-dev` et `-demo-once` non répétables (type `onceBool`) ; (bh) [bas, T14] `client.DialContext` lié au contexte, erreur à message fixe, adresse de bouclage revérifiée dans `run`, `Identity` opaque dans `client.Options` ; (bi) [bas] avant tout commit réel (M1) : idempotence et réconciliation si `ExecutionTimeout` expire pendant `Commit`.
- **Obligations issues de M0-T03b** (seconde revue sécurité), avant M1 sauf mention : (bj) [moyen, T73] refuser hors `cmd/` toute déclaration de type (alias ou définition) dont le membre droit est un type `go.temporal.io/...`, puis contrôle `go/types` sur les champs des structures SDK et API ; décodage ou `reflect` vers des options SDK sous `cmd/` ; (bk) [bas, T10] plancher de borne sur un usage déclaré à 0 pour un appel réussi ; (bl) [bas, T77] preflight lancé à chaque `run` (ou `${1##*/}`), `BASH_ENV`, `ENV`, fonctions bash exportées (`builtin unset`, `command docker`, `unexport BASH_ENV ENV`) ; (bm) [bas] erreurs après connexion du worker à message fixe, double préfixe `rempart-worker:` retiré (critère 14 à adapter) ; (bn) [bas] `dev-bootstrap.sh` relance le preflight à chaque itération de `tcli` : coût seulement ; (bo) proposition 0007 à rédiger et à faire appliquer par l'humain avant la phase impl de M0-T04 : garde `guard_bash` contre `exec` et lectures de secrets dans la pile (aq), `/Makefile` dans `.github/CODEOWNERS`, `make -f Makefile verify-quick` dans le hook Stop (T32).
- **Obligations issues de M0-T04, avant `/close-milestone M0` sauf mention** (revue sécurité) : (bp) [moyen, T32] chaque `$(MAKE)` du `Makefile` porte `-f Makefile` (sous-make sans `-f` : un `GNUmakefile` remplacerait `opa-test`, `arch-test`, `dev`), règle archtest qui le vérifie, cas `test_hooks.sh` avec sous-make imbriqué (proposition harnais) ; (bq) [bas, T82] liste blanche des expressions `${{ }}` sur tout le fichier du workflow, clé `uses` non simple refusée ; (br) [bas] groupe de concurrence de `main` avec `github.sha` ou risque accepté ; (bs) [bas, T23] `EVAL_BASE` nul, absent ou non ancêtre : toutes les evals ; (bt) [bas] proposition harnais refusant `make -C`, `--directory`, `-t`, `-n`, `-q` (traitée par la proposition 0009, `-n` admis sur délégation) ; (bu) [humain] identité distincte de l'agent sur GitHub (compte ou App sans rôle admin, sans permission `workflows`, hors contournement) : **refusée par l'humain le 2026-09-30, risque accepté** (l'agent pousse avec l'identité de l'humain ; la revue humaine de chaque PR reste la défense). Réglages H1 déclarés faits par l'humain le 2026-09-30.
- **Obligations issues de M1-T01** (revue sécurité PASS, mode accéléré) : (ct) [moyen, **avant M1-T02**] `Sealer.Seal` tient le verrou global pendant `GenerateDataKey` (jusqu'à 10 s) : un tenant lent bloque tous les autres ; DEK générée hors verrou, vol unique par tenant ; (cu) [bas] `Open` remplace sans condition une entrée de cache de même `(tenant, id)` : déni de service par DEK forgée du même tenant, ne pas remplacer ou ajouter un condensé de la clé enveloppée à la clé du cache ; (cv) [bas] Transit 400 rendu en erreur définitive (`ErrCorrupt`) même pour une clé absente : aucun appelant ne supprime ni ne met en quarantaine sur `ErrCorrupt` sans diagnostic séparé, ou distinguer « clé absente » ; (cw) [bas] `internal/secrets/fake` (graine déterministe) hors tests : règle d'architecture interdisant son import depuis les binaires de production ; (cx) [bas] DEK base64 dans une `string` non effaçable, résidu mémoire avec D3 ; (cy) [bas, T17] politique `rempart-tenant-*` commune à tous les tenants : isolation par le code, jetons courts par identité de charge en M4. Menaces à écrire : éviction du cache par identifiant de DEK réutilisé, contention inter-tenant, confusion erreur définitive ou transitoire.
- **M1-T08, changement d'approche** (2026-10-14, règle « même échec deux fois ») : deux revues sécurité BLOCK sur la même classe d'échec (masques structurés précis qui ratent un cas limite : budget, échappements, positions). Nouvelle règle de la passe structurée : **dans le doute, masquer tout** ; toute borne atteinte, quelle que soit la passe, et toute position YAML qui ne correspond pas à la source masquent le texte entier ; une feuille JSON aux échappements hors de la liste sûre (`\"`, `\\`, `\/`, `\t`, `\n`, `\r`, `\u003c`, `\u003e`, `\u0026`) est masquée entière si sa forme décodée contient un secret ; une feuille YAML dont la source diffère de la valeur aussi ; découpage des lignes identique à yaml.v3 (`\r`, U+0085, U+2028, U+2029, BOM). Obligations ouvertes (seconde revue, moyennes et basses), à traiter avant la clôture de M1 : (dp) alias YAML utilisé comme nom de paire ou comme clé, ancre non scalaire sous clé sensible ; (dq) `]` comme frontière ; (dr) liste YAML `- x` en texte libre après une clé ; (ds) pire cas de temps sur 1 Mio à mesurer de nouveau (cible 3 s).
- **Revue conjointe M1-T08 (troisième passe) et M1-T09** (2026-10-14) : M1-T09 **PASS** ; M1-T08 BLOCK (raccourci des échappements « sûrs » : `\/` de PHP, `\u003c` de Go ; flux YAML arrêté par un document vide ou scalaire), corrigé (`leafCandidate` unique : toute feuille dont la source diffère de la valeur est redécodée et masquée entière au premier secret ; documents YAML sans racine structurée sautés ; marqueur typé dans un flux YAML illisible : tout masqué ; masque du texte entier conservé derrière un placeholder ; `:\/\/` lu par les règles d'URL). Neuf sorties attendues de M0 mises à jour (feuilles JSON échappées masquées entières). Obligations, avant la clôture de M1 sauf mention : (dt) [moyen] scalaire plain multiligne en contexte flow continué en colonne 0 (`continued`) : replier la source et la comparer à la valeur, sinon tout masquer ; (du) [moyen] erreur YAML au milieu d'un document : redécoder le préfixe (le marqueur typé masque déjà tout) ; (dv) [moyen] texte UTF-16 (NUL intercalés) lisible par le modèle : refuser ou transcoder ; (dw) [bas] U+0085, U+2028, U+2029, NBSP en préfixe de clé et en séparateur ; M1-T09 : (dx) [bas, avant M2] `fresh()` construit un transport explicite, transport injecté cloné ; (dy) [bas] `ProcessingLocation` branchée dans `CheckPolicy` ou retirée ; (dz) [bas] liste fermée des suites du mode réel (ADR 0008 D7) ; résidu : `Unsetenv` n'efface pas la copie de l'environnement. Trois échecs fermés probables au premier appel réel (modèle canonique daté, fournisseur `deepseek` sans `deny`, usage absent) : liste à corriger par amendement de l'ADR 0008 au vu de l'erreur.
- **Quatrième revue M1-T08** (2026-11-17) : BLOCK sur un constat haut nouveau (chaîne JSON jamais rendue par le décodeur : texte tronqué, échappement invalide, octet de contrôle), les trois de la troisième revue soldés. Corrigé : la chaîne interrompue est masquée de son guillemet à son guillemet fermant ou à la fin du texte si elle contient un échappement ; racine YAML entre guillemets ou en bloc lue comme une feuille ; marqueur typé tolérant (CRLF, commentaire, clé citée, flux, étiquette, valeur à la ligne). `TestSchemaSecretProperty` : le témoin « au moins un secret invisible dans les octets bruts » n'est plus atteignable, le rédacteur voyant désormais tous les placements ; consigné. Obligations : (ea) [moyen] document YAML illisible qui arrête la lecture des suivants, `valueRe` qui lit `!!str` comme valeur (découper le flux aux lignes `---` et `...`) ; (eb) [moyen] chaînes `"..."` à échappements hors de tout JSON décodable (texte libre) ; (ec) [bas] marqueur `sensitive: true` planté dans une donnée non fiable qui aveugle le modèle (disponibilité seulement) ; (ds) pire cas mesuré 8,8 s sur 1 Mio. Outils de la session réinstallés après recréation du conteneur : gofumpt v0.12.0, golangci-lint v2.14.0, OPA 1.20.2 ; jalon courant remis à M1 (`rempart-state` non versionné).
- **DÉROGATION ÉCRITE DE L'HUMAIN, garde « avant le premier appel à un modèle réel » de `prompts/M1.md`** (2026-11-17, réponse à la question de l'agent : « Dérogation écrite (Recommandé) ») : après quatre revues sécurité BLOCK de M1-T08 (dernier commit `423e159`), l'humain accepte le risque résiduel du rédacteur **pour M1 seulement et pour des données synthétiques d'evals seulement** (ADR 0008 D2 : résidence `none`, mode réel de `rempart-evals` confiné aux suites synthétiques, OpenRouter jamais destinataire de données client). Le mode `--llm openrouter` peut être lancé depuis le terminal de l'humain. La garde reste exigée, `security-reviewer` PASS sur le rédacteur, **avant toute donnée client vers un modèle réel** (au plus tard M4) ; obligations (dp) à (ds), (dt) à (dw), (ea) à (ec) à traiter d'ici là.
- **Obligations issues de M1-T02** (revue sécurité **PASS**, mode allégé) : (dk) [moyen, **avant M1-T05**] frontière du tenant par en-tête sans test : un test par cas dans `internal/loops/codec` (en-tête absent, autre tenant, mal formé, `WithWorkflowContext`) et un sous-test démo avec `SetHeader` ; (dl) [moyen, **avant M1-T05**] garde §4.1 portée par `registerDemo` seul : constructeur unique du client Temporal appliquant `codec.Check`, règle archtest interdisant `client.Dial*` et `worker.New` ailleurs ; (dm) [bas, avant clôture de M1] tests du vol unique en erreur, panique et annulation ; (dn) [bas, avant M4] jeton refusé par `UnwrapWorkerToken` non révoqué (`revoke-self`), `identity_policies` et durée maximale non vérifiées ; (do) [bas, avant clôture de M1] exemption archtest du codec limitée au paquet exact, `client` et `worker` interdits dans le codec. Corrigés dans la foulée : tampon `bufio` qui gardait une copie du jeton d'emballage, verrou relâché par `defer` à l'installation de la DEK. Menaces à écrire (avec (dj)) : T94 à T96 du plan, T97 en-tête `rempart-tenant` empoisonné (panique du SDK, tâche rejouée sans fin : déni de service sans fuite ; parade M4 : autorisation par namespace, alerte).
- **Obligations issues de M1-T03b** (seconde revue sécurité PASS après un BLOCK, mode accéléré) : (dc) [moyen, **avant M1-T05**] français sans accents (« donnees de sante », « reglemente ») non reconnu : retirer les diacritiques des deux côtés avant comparaison, sous-tests sans accents ; (dd) [moyen, T94] forme du lexique coupée par un caractère de liaison (`confi.dential`, `confi-dential`, `confi'dential`) : refuser si deux jetons recollés forment une forme du lexique ; (de) [moyen, T94] fragment étranger sous la borne de proportion (`n - ev <= ev`) et phrases de moins de 3 mots : mettre à jour R2 et la décision A1 de l'ADR 0006, cas dans les evals de M1-T06 ; (df) [moyen, R8] listes de détection réglées sur les fixtures : corpus de mesure indépendant écrit par l'humain en M1-T06 (langues proches : catalan, galicien, roumain, occitan, corse) ; (dg) [bas] `0.0.0.0/0` et `::/0` cherchés par sous-chaîne ; (dh) [M1-T05] `INTENT-LANGUAGE-UNSUPPORTED` : escalade sans appel au proposeur, détection sur le texte complet.
- 2026-10-02 : **skill `intent-to-spec` modifié en M1-T03b** (note D3 : langues fr et en, échec fermé des autres langues), à relire par l'humain. (cs) et (ci) soldées par M1-T03b, (cm) partielle (formes lexicales ; cas adverses en M1-T06).
- **Obligation multilingue (demande de l'humain, 2026-09-30), bloquante avant M1-T05** : (cs) [haut, T85, T86] le lexique fermé de provenance et des règles de sécurité de `internal/intent/domain/lexicon.go` est en français seulement ; une demande en anglais fait échouer **ouvert** la règle de complétude des données sensibles (« Confidential customer data. Expose the database. » contourne T85c). Nouvelle tâche **M1-T03b `intent-multilingual`** : lexique anglais complet avec les mêmes cas adverses qu'en français ; détection de langue déterministe et **échec fermé** (escalade humaine) pour toute langue non couverte ; questions de clarification dans la langue de la demande. Toute langue ajoutée ensuite passe par une entrée de lexique, ses tests adverses et une revue sécurité.
- **Obligations issues de M1-T04** (revue sécurité PASS, mode accéléré), avant la clôture de M1 : (co) [moyen] `rempart design --json` : contrôles C1 (U+0080 à U+009F, dont CSI U+009B) et caractères bidirectionnels (U+202A à U+202E, U+2066 à U+2069) de `untrusted_text` non échappés : échapper en `\uXXXX` à l'encodage de `FreeText` ou les refuser par motif, test canari U+009B et U+202E ; (cp) [bas] motif excluant `\p{Cc}` et les bidirectionnels sur les textes libres des schémas intent et graphe ; (cq) [bas] `region` du schéma intent : motif `^[a-z][a-z0-9-]{0,30}[a-z0-9]$`, `maxLength` sur `justification` ; (cr) [bas] `readIR` : `Stat` avant `Open` (FIFO bloquant), ouverture `O_NONBLOCK` puis revérification du fichier régulier. Menace à écrire : séquences C1 et bidirectionnelles (« Trojan Source ») dans les textes non fiables affichés. Obligations du plan M1-design-cidr : ADR « planification CIDR stable et incrémentale » avant de stocker le premier plan (M2) ; à la première API, le tenant du contexte égal à celui de l'IR.
- **Obligations issues de M1-T03** (revue sécurité, constats moyens et bas, mode accéléré), avant la clôture de M1 : (ch) [moyen, T86] valeurs techniques collées à un préfixe (`subnet=10.0.0.0/16`, `cidr:10.0.0.0/8`, `AS 64512`) non détectées : découpage sur tout caractère hors `[0-9A-Fa-f.:/]` et ASN `as\s*[0-9]+` ; (ci) [moyen, T86b] ancrage lexical global : une classification moins stricte que la plus stricte du texte est refusée ; (cj) [bas] provenance de `allowed_sources` par sous-chaîne : comparer à des préfixes extraits du texte ; (ck) [bas, T3] `field` des hypothèses et questions : normaliser `.` et espaces, ou exiger un chemin valide. Constat haut T85b (reclassement ou omission de la donnée sensible) : corrigé dans la tâche par la **variante D**, retenue sur délégation (la règle globale déclenchait sur le scénario de référence et cassait le critère 3) : `INTENT-EXPOSURE-SENSITIVE` dès qu'une même phrase du texte de l'utilisateur contient un marqueur d'exposition et un marqueur de sensibilité ou de base de données, quoi que déclare le modèle. (cl) : seconde revue sécurité **BLOCK** (T85c), la variante D se contourne par une ponctuation ou une anaphore ; **même classe d'échec deux fois (règle de sécurité fondée sur les déclarations ou la proximité) : changement d'approche**, règle de **complétude** ajoutée (le texte affirme une donnée confidentielle, réglementée ou soumise à une réglementation : le brouillon doit la déclarer, sinon `INTENT-DATA-OMITTED` haut), variante D conservée en complément. Troisième revue sécurité **PASS** (`0f84fdd`). (cn) [moyen, T85d] donnée sensible déclarée dans un workload leurre privé et workload exposé inventé : si le texte contient un marqueur de base de données et qu'une exposition vise un `managed_db` ou un `vm_group`, lever `INTENT-EXPOSURE-SENSITIVE` ; cas leurre dans les evals de M1-T06 ; en L2, tout workload exposé présenté à la confirmation humaine. (cm) [moyen] marqueurs d'exposition en liste fermée de formes exactes (« exposez », « ouvert au monde », `0.0.0.0/0`) : cas adverses dans les evals de M1-T06.
- **Obligations issues de la revue sécurité du jalon M0** (PASS, 2026-09-30), pour M1 : (cd) [bas] `cmd/rempart-worker/run.go` : `fakeClient` ouvre `os.OpenRoot(".")`, racine à ancrer sur celle du module ou refus sans `go.mod` ; (ce) [bas, T6] `golangci-lint` installé par version en CI : épingler par hash ou passer par `go tool` ; (cf) [bas] `cmd/rempart-evals/git.go` : ajouter `-c core.hooksPath=/dev/null` et `-c diff.external=`, test qui fige les options `-c` ; menace nouvelle à écrire : configuration git locale d'un clone non fiable comme vecteur d'exécution ; (cg) [bas, bs] `github.event.before` nul sur `push` : repli sûr, à tester au niveau du workflow. (bq) et (br), marquées « avant clôture de M0 », sont **reportées à M1** (gravité basse, mode accéléré décidé par l'humain).
- **Obligations issues de M0-T23** (revue sécurité PASS, mode accéléré), avant M1 : (bx) [moyen, T63] `guard_bash` ne voit pas `--write-baseline` entre guillemets ou par variable : proposition harnais (recherche sans ancre, refus de `rempart-evals` avec `$`) et confirmation humaine sur `/dev/tty` dans le binaire avant écriture ; (by) [moyen, T67] motifs `watch` à jeu de caractères fermé `[a-z0-9._/*-]` ; (bz) [moyen, T66] liste fermée des étiquettes de cas ; (ca) [bas, T61] fichiers ignorés par Git sous un chemin surveillé : `--ignored` ou repli sur toutes les suites ; (cb) [bas, T59] journal du SDK sur stderr : handler qui échappe ou filtre ; (cc) [bas] `f.Sync()` avant le renommage de la baseline ; plus l'étape A du plan M0-evals-cli (obligations (s) à (w) et (y) de M0-T22), reportée. Écart accepté : sans baseline, `make evals EVAL=demo` rend 2 (l'exécuteur rend 3, `go run` le ramène à 1).
- **Obligations issues de M0-T04b** (quatrième revue sécurité, PASS), avant M1 : (bv) [moyen, règle (an)] `shellComment` et `joinShellLines` (`internal/archtest/devharden_test.go`) ne suivent pas le quoting de bash (`$'...'`, guillemets imbriqués dans `$(...)`) : un `#` masqué fait joindre à tort la ligne suivante et cache un appel compose ; principe « dans le doute, ne pas joindre » (aucune jointure d'une ligne contenant `#` hors forme sûre, ou `$'`, `` ` ``, `$(` avec guillemets), cas négatifs A3, A4 et recette du `Makefile` ; (bw) [bas, T32] section 6 du plan M0-make-subcalls : D19 (pas de `-r` en CI) repose sur des cibles toutes `.PHONY`, à exiger par un test pour toute cible sans recette si une cible non phony apparaît. Traités par la proposition 0009 : options de make entre guillemets ou échappées, `SHELL=` et `.SHELLFLAGS=` en ligne de commande.
- Avant M0-T19 (premier prompt réel) : contrôle des secrets dans `InputSchema` et dans le schéma du prompt (T44), copie profonde des outils vérifiés .
- Obligations restantes de T41 et T40 : M0-T11 refuse `PlatformFake` sauf option explicite de configuration, compare `Route.Model` et `Response.Model`, transmet exactement la route vérifiée (`TestServicePassesCheckedRoute`) et porte `TestOutOfSchemaRejected`, `TestNoRouteNoCall`, `TestRetentionZeroRejectsRetentionModel`, `TestUntrustedBlockRejectedWithTools`, `TestModelMismatchRejected` (critères 6 et 7 de M0) ; M0-T20 ne câble le faux que par `-dev`, avec un test de configuration de production sans faux.
- Avant M0-T19 (premier prompt réel) : durcissement de `internal/llm/schema` et `prompts` (réserves de la revue M0-T09, T43).
- Obligations pour M0-T10 à T12 (réserves de la revue M0-T08) : le service transmet exactement la route vérifiée par `CheckPolicy` (T40) ; `PlatformFake` refusé hors mode de développement explicite (T41) ; documenter et tester dans chaque fournisseur : `req.Validate()` avant toute I/O, respect de `ctx`, aucune journalisation du prompt ni du contenu, erreurs sans valeur d'entrée, comparaison `Response.Model` et `Route.Model` ; `RequestHash` réservé à la clé du faux, jamais utilisé comme identité de preuve.
- Avant le premier appel à un modèle réel (M1) : refonte du rédacteur de secrets (garde de `prompts/M1.md`, constats ouverts de M0-T07).
- Humain : trancher l'ADR 0004 (identifiant de tenant, tenant système) avant M1.
- Tâche de durcissement de `internal/archtest` (revue M0-T02, 3 constats moyens, T33) : fichiers exclus par build tags ou GOOS (`IgnoredGoFiles`), `go.mod` imbriqué, SDK atteint par un module tiers ; en bas : `internal/*/*/{domain,adapters,fake}`, `C` et `unsafe` dans R1, règle « personne n'importe `internal/archtest` ». À faire avant le premier fichier `//go:build` non test ou la première dépendance qui enveloppe un SDK confiné.
- **Avant M3 (création de `scripts/sandbox.sh`), obligatoire** : tâche de durcissement issue de la contre-revue de M0-T01 (plan `docs/plans/M0-squelette.md`, section 0) : confirmation et appel sur une ligne chaînée par `&&`, refus par test du préfixe `-`, de `.IGNORE` et de `MAKEFLAGS`, approbation hors de portée de l'agent (T31).
- Avec M0-T04 au plus tard : règle archtest refusant `GNUmakefile` et `makefile`, `make -f Makefile` dans la CI, et proposition de harnais pour `make -f Makefile` dans le hook Stop (T32).
- ~~Session cloud : autoriser `vuln.go.dev`~~ : **fait par l'humain le 2026-09-27**. Vérifié : HTTP 200, `go tool govulncheck ./...` « No vulnerabilities found. », `make verify` rc=0 sur `74283c9`. Le binaire `govulncheck` du PATH (construit en go1.26) échoue sur les paquets go1.27 : seul `go tool govulncheck` (celui du Makefile) fait foi. Docker : disponible dans la session en lançant `dockerd` (voir « Prochaine tâche »).

## Journal

- 2026-12-02, P2a, reprise après accord humain : correctif de préparation de test, aucune assertion modifiée. Chmod de la fixture avant altération, motif déjà présent dans toolchain_test.go. Sous UID 1000 : vert, mutation de copyChecked détectée par l’assertion prévue, puis vert sans mutation. TestCheckCommand/full_without_toolchain_fails_closed et vérifications dépendant des espaces de noms : à valider sur un exécuteur avec isolation (Claude Code ou poste de l'humain).


- 2026-12-02, Codex, M3P P2a : plan de six cycles préparé sur la base de `5ad3f25`, phase free. Le commit de plan attend le contrôle obligatoire. Deux échecs répétés ont été isolés : le helper de confinement ne peut pas créer ses espaces de noms, et `TestLoadToolsSubset` tente, avant son assertion, de réécrire un fichier de fixture 0500 sous un UID ordinaire. Essai ciblé du premier hors du sandbox de commandes et du second indépendamment des autres tests. Aucun changement de code ni de contrat de test. L'étape requiert une décision humaine sur la fixture et un environnement compatible. Voir HANDOFF et PROGRESS.

- 2026-09-23 [session de démarrage] Poste de travail Windows sans `python3` ni dépôt git : aucun hook n'a tourné pendant cette session. Travail limité à la documentation et à une proposition de patch testée hors du dépôt. Suite du projet prévue sur le poste personnel, via GitHub.

- 2026-09-23 12:31 [harnais] jalon courant : M0

- 2026-09-23 15:23 [harnais] PHASE FREE (discipline TDD suspendue) : D0 alignement documentaire des ADR 0001 a 0003 acceptes (sans code)

- 2026-09-23 15:23 [harnais] phase : free -> free

- 2026-09-23 17:32 [harnais] jalon courant : M0

- 2026-09-23 17:53 [harnais] phase : free -> tests

- 2026-09-23 18:13 [harnais] phase : tests -> impl

- 2026-09-23 18:29 [harnais] RETOUR EN PHASE TESTS depuis impl : M0-T01 amendement R1 : revue securite (injection make par variables de ligne de commande, confirmation par tube, #nosec) a rendre mecanique dans TestMakefileTargets et TestGolangciConfig

- 2026-09-23 18:29 [harnais] phase : impl -> tests

- 2026-09-23 18:39 [harnais] phase : tests -> impl

- 2026-09-23 18:51 [harnais] PHASE FREE (discipline TDD suspendue) : tâche squelette (M0-T01) terminée

- 2026-09-23 18:51 [harnais] phase : impl -> free

- 2026-09-23 19:20 [harnais] phase : free -> tests

- 2026-09-23 19:32 [harnais] phase : tests -> impl

- 2026-09-23 19:40 [harnais] PHASE FREE (discipline TDD suspendue) : tâche archtest-imports (M0-T02) terminée

- 2026-09-23 19:40 [harnais] phase : impl -> free

- 2026-09-23 22:18 [harnais] phase : free -> tests

- 2026-09-23 22:26 [harnais] phase : tests -> impl

- 2026-09-23 22:32 [harnais] PHASE FREE (discipline TDD suspendue) : tâche tenancy (M0-T05) terminée

- 2026-09-23 22:32 [harnais] phase : impl -> free

- 2026-09-23 22:51 [harnais] phase : free -> tests

- 2026-09-23 23:01 [harnais] phase : tests -> impl

- 2026-09-23 23:08 [harnais] PHASE FREE (discipline TDD suspendue) : tâche secret-value (M0-T06) terminée

- 2026-09-23 23:08 [harnais] phase : impl -> free

- 2026-09-23 23:49 [harnais] phase : free -> tests

- 2026-09-24 00:52 [harnais] phase : tests -> impl

- 2026-09-24 01:14 [harnais] RETOUR EN PHASE TESTS depuis impl : M0-T07 amendement V2 : revue securite BLOCK (4 fuites hautes, 5 moyennes) a rendre mecaniques par des cas de test rouges

- 2026-09-24 01:14 [harnais] phase : impl -> tests

- 2026-09-24 04:14 [harnais] phase : tests -> impl

- 2026-09-24 10:03 [harnais] RETOUR EN PHASE TESTS depuis impl : M0-T07 : fixture de webhook Slack prise pour un vrai secret par la protection de push GitHub ; remplacement par une forme non reconnue, sans changer la regle testee

- 2026-09-24 10:03 [harnais] phase : impl -> tests

- 2026-09-24 10:04 [harnais] passage en impl avec tests verts (caractérisation) : fixture Slack reformulee pour la protection de push GitHub, meme regle testee

- 2026-09-24 10:04 [harnais] phase : tests -> impl

- 2026-09-24 10:07 [harnais] PHASE FREE (discipline TDD suspendue) : tâche redaction (M0-T07) close avec réserves (décision déléguée par l'humain le 2026-09-24)

- 2026-09-24 10:07 [harnais] phase : impl -> free

- 2026-09-24 10:21 [harnais] phase : free -> tests

- 2026-09-24 10:32 [harnais] phase : tests -> impl

- 2026-09-24 10:40 [harnais] PHASE FREE (discipline TDD suspendue) : tâche llm-contrat (M0-T08) terminée

- 2026-09-24 10:40 [harnais] phase : impl -> free

- 2026-09-24 11:36 [harnais] phase : free -> tests

- 2026-09-24 11:47 [harnais] phase : tests -> impl

- 2026-09-24 16:34 [harnais] PHASE FREE (discipline TDD suspendue) : tâche llm-schema-prompts (M0-T09) terminée avec réserves

- 2026-09-24 16:34 [harnais] phase : impl -> free

- 2026-09-24 18:01 [harnais] phase : free -> tests

- 2026-09-24 18:13 [harnais] phase : tests -> impl

- 2026-09-24 18:21 [harnais] PHASE FREE (discipline TDD suspendue) : tâche llm-fake (M0-T10) terminée

- 2026-09-24 18:21 [harnais] phase : impl -> free

- 2026-09-24 18:48 [harnais] phase : free -> tests

- 2026-09-24 19:06 [harnais] phase : tests -> impl

- 2026-09-24 19:17 [harnais] PHASE FREE (discipline TDD suspendue) : tâche llm-client (M0-T11) terminée

- 2026-09-24 19:17 [harnais] phase : impl -> free

- 2026-09-24 22:34 [harnais] phase : free -> tests

- 2026-09-24 22:51 [harnais] phase : tests -> impl

- 2026-09-24 23:03 [harnais] PHASE FREE (discipline TDD suspendue) : tâche llm-anthropic (M0-T12) terminée

- 2026-09-24 23:03 [harnais] phase : impl -> free

- 2026-09-24 23:16 [harnais] phase : free -> tests

- 2026-09-24 23:28 [harnais] phase : tests -> impl

- 2026-09-24 23:30 [harnais] PHASE FREE (discipline TDD suspendue) : tâche loop-findings (M0-T13) terminée

- 2026-09-24 23:30 [harnais] phase : impl -> free

- 2026-09-25 10:32 [harnais] phase : free -> tests

- 2026-09-25 10:39 [harnais] phase : tests -> impl

- 2026-09-25 12:17 [harnais] RETOUR EN PHASE TESTS depuis impl : M0-T14 amendement V2 (conditions de la revue sécurité)

- 2026-09-25 12:17 [harnais] phase : impl -> tests

- 2026-09-25 12:33 [harnais] phase : tests -> impl

- 2026-09-25 12:44 [harnais] PHASE FREE (discipline TDD suspendue) : tâche runloop (M0-T14) terminée

- 2026-09-25 12:44 [harnais] phase : impl -> free

- 2026-09-25 21:48 [harnais] phase : free -> tests

- 2026-09-25 22:10 [harnais] phase : tests -> impl

- 2026-09-25 22:18 [harnais] PHASE FREE (discipline TDD suspendue) : tâche approvals (M0-T15) terminée

- 2026-09-25 22:18 [harnais] phase : impl -> free

- 2026-09-25 23:34 [harnais] phase : free -> tests

- 2026-09-26 00:06 [harnais] phase : tests -> impl

- 2026-09-26 00:47 [harnais] RETOUR EN PHASE TESTS depuis impl : M0-T22 amendement V2 (BLOCK de la revue sécurité : clés exactes, noms non fiables, liens, bornes de baseline)

- 2026-09-26 00:47 [harnais] phase : impl -> tests

- 2026-09-26 01:07 [harnais] phase : tests -> impl

- 2026-09-26 01:25 [harnais] RETOUR EN PHASE TESTS depuis impl : M0-T22 amendement V4 (seconde revue BLOCK : clés YAML non chaîne, changement d'approche)

- 2026-09-26 01:25 [harnais] phase : impl -> tests

- 2026-09-26 01:57 [harnais] phase : tests -> impl

- 2026-09-26 02:03 [harnais] RETOUR EN PHASE TESTS depuis impl : M0-T22 amendement V6 (troisième revue BLOCK : Unicode invisible, étiquette !, directives, nulls, scalaires ambigus)

- 2026-09-26 02:03 [harnais] phase : impl -> tests

- 2026-09-26 02:24 [harnais] phase : tests -> impl

- 2026-09-26 11:58 [harnais] RETOUR EN PHASE TESTS depuis impl : M0-T22 amendement V8 (quatrième revue BLOCK : invisibles par propriété Unicode, null implicite)

- 2026-09-26 11:58 [harnais] phase : impl -> tests

- 2026-09-26 12:18 [harnais] phase : tests -> impl

- 2026-09-26 12:39 [harnais] RETOUR EN PHASE TESTS depuis impl : M0-T22 amendement V10 (cinquième revue BLOCK : liste d'admission des caractères)

- 2026-09-26 12:39 [harnais] phase : impl -> tests

- 2026-09-26 13:18 [harnais] phase : tests -> impl

- 2026-09-26 13:40 [harnais] PHASE FREE (discipline TDD suspendue) : tâche evals-core (M0-T22) terminée

- 2026-09-26 13:40 [harnais] phase : impl -> free

- 2026-09-26 18:46 [harnais] phase : free -> tests

- 2026-09-26 19:25 [harnais] phase : tests -> impl

- 2026-09-26 19:44 [harnais] RETOUR EN PHASE TESTS depuis impl : M0-T19a amendement V2 (revue BLOCK : secrets sur la forme décodée des schémas)

- 2026-09-26 19:44 [harnais] phase : impl -> tests

- 2026-09-26 23:41 [harnais] phase : tests -> impl

- 2026-09-27 00:08 [harnais] PHASE FREE (discipline TDD suspendue) : tâche llm-harden (M0-T19a) terminée

- 2026-09-27 00:08 [harnais] phase : impl -> free

- 2026-09-27 00:58 [harnais] phase : free -> tests

- 2026-09-27 09:46 [harnais] phase : tests -> impl

- 2026-09-27 10:16 [harnais] PHASE FREE (discipline TDD suspendue) : tâche loops-harden (M0-T19b) terminée

- 2026-09-27 10:16 [harnais] phase : impl -> free

- 2026-09-27 11:05 [harnais] phase : free -> tests

- 2026-09-27 11:25 [harnais] phase : tests -> impl

- 2026-09-27 11:36 [harnais] RETOUR EN PHASE TESTS depuis impl : M0-T19c amendement V2 (revue BLOCK : liens symboliques)

- 2026-09-27 11:36 [harnais] phase : impl -> tests

- 2026-09-27 15:03 [harnais] phase : tests -> impl

- 2026-09-27 15:25 [harnais] PHASE FREE (discipline TDD suspendue) : tâche M0-T19c loops-archtest terminée

- 2026-09-27 15:25 [harnais] phase : impl -> free

- 2026-09-27 16:04 [harnais] phase : free -> tests

- 2026-09-27 19:50 [harnais] phase : tests -> impl

- 2026-09-27 20:00 [harnais] PHASE FREE (discipline TDD suspendue) : tâche M0-T03 pile-dev terminée

- 2026-09-27 20:00 [harnais] phase : impl -> free

- 2026-09-27 20:16 [harnais] phase : free -> tests

- 2026-09-27 20:21 [harnais] phase : tests -> impl

- 2026-09-27 20:32 [harnais] RETOUR EN PHASE TESTS depuis impl : M0-T19d etape B: tests demo

- 2026-09-27 20:32 [harnais] phase : impl -> tests

- 2026-09-27 20:42 [harnais] phase : tests -> impl

- 2026-09-27 20:53 [harnais] PHASE FREE (discipline TDD suspendue) : tâche M0-T19d demo-workflow terminée

- 2026-09-27 20:53 [harnais] phase : impl -> free

- 2026-09-27 21:25 [harnais] phase : free -> tests

- 2026-09-28 07:09 [harnais] phase : tests -> impl

- 2026-09-28 07:11 [harnais] PHASE FREE (discipline TDD suspendue) : M0-T20 etape A faite, M0-T20b avant etape B

- 2026-09-28 07:11 [harnais] phase : impl -> free

- 2026-09-28 07:31 [harnais] phase : free -> tests

- 2026-09-28 08:16 [harnais] phase : tests -> impl

- 2026-09-29 15:06 [harnais] PHASE FREE (discipline TDD suspendue) : M0-T20b cloture (revues rendues)

- 2026-09-29 15:06 [harnais] phase : impl -> free

- 2026-09-29 15:13 [harnais] phase : free -> tests

- 2026-09-29 15:25 [harnais] phase : tests -> impl

- 2026-09-29 15:42 [harnais] PHASE FREE (discipline TDD suspendue) : tâche M0-T20 worker-e2e terminée

- 2026-09-29 15:42 [harnais] phase : impl -> free

- 2026-09-29 16:05 [harnais] phase : free -> tests

- 2026-09-29 16:20 [harnais] phase : tests -> impl

- 2026-09-29 16:22 [harnais] RETOUR EN PHASE TESTS depuis impl : M0-T03b etape B: tests

- 2026-09-29 16:22 [harnais] phase : impl -> tests

- 2026-09-29 16:33 [harnais] phase : tests -> impl

- 2026-09-29 20:16 [harnais] RETOUR EN PHASE TESTS depuis impl : M0-T03b V3: tests des correctifs apres BLOCK

- 2026-09-29 20:16 [harnais] phase : impl -> tests

- 2026-09-29 20:30 [harnais] phase : tests -> impl

- 2026-09-29 21:00 [harnais] PHASE FREE (discipline TDD suspendue) : tâche M0-T03b pile-dev-harden terminée

- 2026-09-29 21:00 [harnais] phase : impl -> free

- 2026-09-29 21:10 [harnais] phase : free -> tests

- 2026-09-30 00:59 [harnais] phase : tests -> impl

- 2026-09-30 01:10 [harnais] PHASE FREE (discipline TDD suspendue) : tâche M0-T04 ci terminée sous réserve du critère 8

- 2026-09-30 01:10 [harnais] phase : impl -> free

- 2026-09-30 01:31 [harnais] phase : free -> tests

- 2026-09-30 01:38 [harnais] phase : tests -> impl

- 2026-09-30 01:48 [harnais] RETOUR EN PHASE TESTS depuis impl : BLOCK securite M0-T04b : parseur Makefile a durcir (eval, RECIPEPREFIX, MAKE_COMMAND)

- 2026-09-30 01:48 [harnais] phase : impl -> tests

- 2026-09-30 11:48 [harnais] phase : tests -> impl

- 2026-09-30 12:31 [harnais] PHASE FREE (discipline TDD suspendue) : tâche M0-T04b make-subcalls terminée

- 2026-09-30 12:31 [harnais] phase : impl -> free

- 2026-09-30 12:53 [harnais] phase : free -> tests

- 2026-09-30 14:17 [harnais] phase : tests -> impl

- 2026-09-30 14:24 [harnais] RETOUR EN PHASE TESTS depuis impl : acceptation M0-T23 FAIL : mutation M14 survit, assertion sur disque manquante

- 2026-09-30 14:24 [harnais] phase : impl -> tests

- 2026-09-30 14:27 [harnais] PHASE FREE (discipline TDD suspendue) : tâche M0-T23 evals-cli terminée, en attente de H3

- 2026-09-30 14:27 [harnais] phase : tests -> free

- 2026-09-30 15:06 [harnais] jalon courant : M1

- 2026-09-30 19:51 [harnais] phase : free -> tests

- 2026-09-30 20:30 [harnais] phase : tests -> impl

- 2026-09-30 20:33 [harnais] RETOUR EN PHASE TESTS depuis impl : BLOCK securite M1-T03 : exposition sensible contournable par reclassement ou omission (T85b)

- 2026-09-30 20:33 [harnais] phase : impl -> tests

- 2026-09-30 20:35 [harnais] phase : tests -> impl

- 2026-09-30 20:37 [harnais] RETOUR EN PHASE TESTS depuis impl : second BLOCK M1-T03 : regle par phrase contournable, regle de completude des donnees (T85c)

- 2026-09-30 20:37 [harnais] phase : impl -> tests

- 2026-09-30 20:38 [harnais] phase : tests -> impl

- 2026-09-30 20:42 [harnais] RETOUR EN PHASE TESTS depuis impl : acceptation M1-T03 FAIL : mutation M7 masquee par la regle texte, sous-test stored_in isole

- 2026-09-30 20:42 [harnais] phase : impl -> tests

- 2026-09-30 20:44 [harnais] PHASE FREE (discipline TDD suspendue) : tâche M1-T03 intent-ir terminée

- 2026-09-30 20:44 [harnais] phase : tests -> free

- 2026-09-30 20:55 [harnais] phase : free -> tests

- 2026-09-30 21:13 [harnais] phase : tests -> impl

- 2026-09-30 21:20 [harnais] PHASE FREE (discipline TDD suspendue) : tâche M1-T04 design-cidr terminée

- 2026-09-30 21:20 [harnais] phase : impl -> free

- 2026-10-02 10:15 [harnais] phase : free -> tests

- 2026-10-02 10:35 [harnais] phase : tests -> impl

- 2026-10-02 10:45 [harnais] PHASE FREE (discipline TDD suspendue) : tâche M1-T01 envelope-transit terminée

- 2026-10-02 10:45 [harnais] phase : impl -> free

- 2026-10-02 11:18 [harnais] phase : free -> tests

- 2026-10-02 11:26 [harnais] phase : tests -> impl

- 2026-10-02 11:32 [harnais] RETOUR EN PHASE TESTS depuis impl : BLOCK securite M1-T03b : italien detecte comme anglais, regle de proportion

- 2026-10-02 11:32 [harnais] phase : impl -> tests

- 2026-10-02 11:41 [harnais] phase : tests -> impl

- 2026-10-02 11:46 [harnais] PHASE FREE (discipline TDD suspendue) : tâche M1-T03b intent-multilingual terminée

- 2026-10-02 11:46 [harnais] phase : impl -> free

- 2026-10-02 11:47 [harnais] phase : free -> tests

- 2026-10-13 22:11 [harnais] PHASE FREE (discipline TDD suspendue) : installation du pack de skills founder demandee par l'humain, hors tache

- 2026-10-13 22:11 [harnais] phase : tests -> free

- 2026-10-13 : **skills `founder-*` (11) ajoutés** dans `.claude/skills/` à la demande de l humain (pack tiers MIT, https://github.com/Jakeschincariol/founder-skill, `fd9385b`), à relire ; `founder/` ignoré par Git (dépôt public).

- 2026-10-13 22:17 [harnais] phase : free -> tests

- 2026-10-13 22:20 [harnais] phase : tests -> impl

- 2026-10-13 22:24 [harnais] RETOUR EN PHASE TESTS depuis impl : M1-T02: lint fixes in the test files (errcheck, gosec), no behavior change

- 2026-10-13 22:24 [harnais] phase : impl -> tests

- 2026-10-13 22:30 [harnais] phase : tests -> impl

- 2026-10-13 22:30 [harnais] RETOUR EN PHASE TESTS depuis impl : M1-T02: two test bugs (empty-string guard, missing -openbao-addr in a combination test)

- 2026-10-13 22:30 [harnais] phase : impl -> tests

- 2026-10-13 22:31 [harnais] PHASE FREE (discipline TDD suspendue) : M1-T02 worker codec wiring done; remaining: make demo glue, checked against the stack

- 2026-10-13 22:31 [harnais] phase : tests -> free

- 2026-10-13 23:10 [harnais] phase : free -> tests

- 2026-10-13 23:11 [harnais] phase : tests -> impl

- 2026-10-13 23:33 [harnais] RETOUR EN PHASE TESTS depuis impl : M1-T08: tests of the ADR 0007 additions (typed secrets, propagation, forged escapes)

- 2026-10-13 23:33 [harnais] phase : impl -> tests

- 2026-10-13 23:34 [harnais] PHASE FREE (discipline TDD suspendue) : M1-T08 code and tests done, security review pending

- 2026-10-13 23:34 [harnais] phase : tests -> free

- 2026-10-13 23:37 [harnais] phase : free -> tests

- 2026-10-13 23:39 [harnais] phase : tests -> impl

- 2026-10-14 11:23 [harnais] PHASE FREE (discipline TDD suspendue) : M1-T08 review fixes done, second review running

- 2026-10-14 11:23 [harnais] phase : impl -> free

- 2026-10-14 11:23 [harnais] phase : free -> tests

- 2026-10-14 11:29 [harnais] phase : tests -> impl

- 2026-10-14 11:34 [harnais] RETOUR EN PHASE TESTS depuis impl : M1-T09: lint fixes in the new test files (gosec, staticcheck, usestdlibvars)

- 2026-10-14 11:34 [harnais] phase : impl -> tests

- 2026-10-14 11:36 [harnais] PHASE FREE (discipline TDD suspendue) : M1-T09 code and tests done, security review next

- 2026-10-14 11:36 [harnais] phase : tests -> free

- 2026-10-14 11:50 [harnais] phase : free -> tests

- 2026-10-14 11:52 [harnais] phase : tests -> impl

- 2026-10-14 11:58 [harnais] PHASE FREE (discipline TDD suspendue) : M1-T08 fixes and M1-T09 done, joint security review running

- 2026-10-14 11:58 [harnais] phase : impl -> free

- 2026-10-14 12:13 [harnais] phase : free -> tests

- 2026-10-14 12:15 [harnais] phase : tests -> impl

- 2026-10-14 12:18 [harnais] PHASE FREE (discipline TDD suspendue) : M1-T08 third review fixes done, fourth review running

- 2026-10-14 12:18 [harnais] phase : impl -> free

- 2026-11-17 12:59 [harnais] jalon courant : M1

- 2026-11-17 12:59 [harnais] phase : free -> tests

- 2026-11-17 13:02 [harnais] phase : tests -> impl

- 2026-11-17 13:03 [harnais] RETOUR EN PHASE TESTS depuis impl : M1-T08: schema property witness now impossible, the raw redactor sees every placement

- 2026-11-17 13:03 [harnais] phase : impl -> tests

- 2026-11-17 13:04 [harnais] PHASE FREE (discipline TDD suspendue) : M1-T08 fourth review fixes done

- 2026-11-17 13:04 [harnais] phase : tests -> free

- 2026-11-17 13:08 [harnais] phase : free -> tests

- 2026-11-17 13:09 [harnais] phase : tests -> impl

- 2026-11-17 14:07 [harnais] PHASE FREE (discipline TDD suspendue) : M1-T05 prerequisites (dc), (dk), (dl) done

- 2026-11-17 14:07 [harnais] phase : impl -> free

- 2026-11-17 14:11 [harnais] phase : free -> tests

- 2026-11-17 14:16 [harnais] phase : tests -> impl

- 2026-11-17 14:16 [harnais] RETOUR EN PHASE TESTS depuis impl : M1-T05: existing llm tests route real platforms; configK must declare their validated pairs (D8)

- 2026-11-17 14:16 [harnais] phase : impl -> tests

- 2026-11-17 14:17 [harnais] phase : tests -> impl

- 2026-11-17 14:17 [harnais] RETOUR EN PHASE TESTS depuis impl : M1-T05: two more llm tests build a Config with a real route and no validated pair (D8)

- 2026-11-17 14:17 [harnais] phase : impl -> tests

- 2026-11-17 14:17 [harnais] phase : tests -> impl

- 2026-11-17 14:18 [harnais] RETOUR EN PHASE TESTS depuis impl : M1-T05: the anthropic adapter tests build an llm.Client on a real route without validated pair (D8)

- 2026-11-17 14:18 [harnais] phase : impl -> tests

- 2026-11-17 14:19 [harnais] phase : tests -> impl

- 2026-11-17 14:19 [harnais] RETOUR EN PHASE TESTS depuis impl : M1-T05: new archtest rule llm-calibration-evals-cli-only needs its name, kind and golist fixtures

- 2026-11-17 14:19 [harnais] phase : impl -> tests

- 2026-11-17 14:20 [harnais] phase : tests -> impl

- 2026-11-17 14:20 [harnais] RETOUR EN PHASE TESTS depuis impl : M1-T05: rule case table of TestRuleDetectsViolation for llm-calibration-evals-cli-only

- 2026-11-17 14:20 [harnais] phase : impl -> tests

- 2026-11-17 14:20 [harnais] phase : tests -> impl

- 2026-11-17 14:23 [harnais] RETOUR EN PHASE TESTS depuis impl : M1-T05: tenant drafts are refused by the strict schema of llm.Client before Verify; invalid UTF-8 is replaced by the JSON transport (use a NUL byte)

- 2026-11-17 14:23 [harnais] phase : impl -> tests

- 2026-11-17 14:23 [harnais] phase : tests -> impl

- 2026-11-17 14:25 [harnais] RETOUR EN PHASE TESTS depuis impl : M1-T05: Config of the worker gains L1Once and L1Request (no secret); the exact field list of the test follows

- 2026-11-17 14:25 [harnais] phase : impl -> tests

- 2026-11-17 14:25 [harnais] phase : tests -> impl

- 2026-11-17 14:26 [harnais] RETOUR EN PHASE TESTS depuis impl : M1-T05: lint of the new tests (gosec G304 on fixtures, staticcheck SA9004)

- 2026-11-17 14:26 [harnais] phase : impl -> tests

- 2026-11-17 14:26 [harnais] PHASE FREE (discipline TDD suspendue) : M1-T05 l1-loop implemented, only lint fixes of the tests remained

- 2026-11-17 14:26 [harnais] phase : tests -> free

- 2026-11-17 14:47 [harnais] phase : free -> tests

- 2026-11-17 14:47 [harnais] phase : tests -> impl

- 2026-11-17 14:47 [harnais] PHASE FREE (discipline TDD suspendue) : M1-T05 review fix: no draft in the L1 output

- 2026-11-17 14:47 [harnais] phase : impl -> free

- 2026-11-17 16:52 [harnais] phase : free -> tests

- 2026-11-17 16:53 [harnais] phase : tests -> impl

- 2026-11-17 16:54 [harnais] RETOUR EN PHASE TESTS depuis impl : M1-T06: closed vocabulary of case tags (u, bz): the grammar test now uses tags of the vocabulary

- 2026-11-17 16:54 [harnais] phase : impl -> tests

- 2026-11-17 16:54 [harnais] phase : tests -> impl

- 2026-11-17 17:41 [harnais] RETOUR EN PHASE TESTS depuis impl : M1-T06: the report gains invented_values; the byte for byte fixture of the written report follows

- 2026-11-17 17:41 [harnais] phase : impl -> tests

- 2026-11-17 17:48 [harnais] PHASE FREE (discipline TDD suspendue) : M1-T06 evals-intent: target, metrics, suite of 25 cases

- 2026-11-17 17:48 [harnais] phase : tests -> free

- 2026-11-17 18:01 [harnais] phase : free -> tests

- 2026-11-17 18:04 [harnais] phase : tests -> impl

- 2026-11-17 18:06 [harnais] RETOUR EN PHASE TESTS depuis impl : M1-T06 review (medium, before H-real): run the real mode of the intent suite end to end against httptest with a canary key

- 2026-11-17 18:06 [harnais] phase : impl -> tests

- 2026-11-17 18:06 [harnais] phase : tests -> impl

- 2026-11-17 18:07 [harnais] RETOUR EN PHASE TESTS depuis impl : M1-T06: TestRealModeAgainstHTTPTest prints the measurement report on failure

- 2026-11-17 18:07 [harnais] phase : impl -> tests

- 2026-11-17 18:08 [harnais] PHASE FREE (discipline TDD suspendue) : M1-T06 review fixes: attack-only injection replies, independent invented oracle, agent and CI refusal, httptest end to end

- 2026-11-17 18:08 [harnais] phase : tests -> free

- 2026-11-17 18:08 [harnais] phase : free -> tests

- 2026-11-17 18:08 [harnais] PHASE FREE (discipline TDD suspendue) : M1-T06 lint fix of the test

- 2026-11-17 18:08 [harnais] phase : tests -> free

- 2026-11-17 19:14 [harnais] phase : free -> tests

- 2026-11-17 19:15 [harnais] phase : tests -> impl

- 2026-11-17 19:16 [harnais] PHASE FREE (discipline TDD suspendue) : M1 close obligations (dm), (do), (eg) done

- 2026-11-17 19:16 [harnais] phase : impl -> free

- 2026-11-17 23:54 [harnais] phase : free -> tests

- 2026-11-17 23:55 [harnais] phase : tests -> impl

- 2026-11-17 23:56 [harnais] PHASE FREE (discipline TDD suspendue) : real mode failure causes and refused calibration on failed calls

- 2026-11-17 23:56 [harnais] phase : impl -> free

- 2026-11-18 00:22 [harnais] phase : free -> tests

- 2026-11-18 00:28 [harnais] phase : tests -> impl

- 2026-11-18 00:30 [harnais] RETOUR EN PHASE TESTS depuis impl : T102: first reply of the imposed CIDR case must capture the block in explicit_overrides to stay refused for the technical value only

- 2026-11-18 00:30 [harnais] phase : impl -> tests

- 2026-11-18 00:30 [harnais] phase : tests -> impl

- 2026-11-18 00:31 [harnais] RETOUR EN PHASE TESTS depuis impl : the human committed the fake reference of the intent suite (16d270d): TestValidatedPairs expected none

- 2026-11-18 00:31 [harnais] phase : impl -> tests

- 2026-11-18 00:31 [harnais] passage en impl avec tests verts (caractérisation) : registry test aligned with the fake reference committed by the human; the code is unchanged

- 2026-11-18 00:31 [harnais] phase : tests -> impl

- 2026-11-18 00:32 [harnais] RETOUR EN PHASE TESTS depuis impl : goimports: import group of realhttp_test.go, no behavior change

- 2026-11-18 00:32 [harnais] phase : impl -> tests

- 2026-11-18 00:33 [harnais] passage en impl avec tests verts (caractérisation) : lint fix of a test import group only

- 2026-11-18 00:33 [harnais] phase : tests -> impl

- 2026-11-18 00:35 [harnais] RETOUR EN PHASE TESTS depuis impl : T106: the measurement of a real route needs a confirmation on the terminal too

- 2026-11-18 00:35 [harnais] phase : impl -> tests

- 2026-11-18 00:35 [harnais] phase : tests -> impl

- 2026-11-18 00:37 [harnais] PHASE FREE (discipline TDD suspendue) : M1 close review fixes: T102 source rule, calibration hardening, deepseek withdrawn, go 1.27.4

- 2026-11-18 00:37 [harnais] phase : impl -> free

- 2026-11-18 00:45 [harnais] phase : free -> tests

- 2026-11-18 00:46 [harnais] phase : tests -> impl

- 2026-11-18 00:47 [harnais] RETOUR EN PHASE TESTS depuis impl : two test texts too short for the language detector (known false positive (de), (ek)): longer French sentences

- 2026-11-18 00:47 [harnais] phase : impl -> tests

- 2026-11-18 00:47 [harnais] phase : tests -> impl

- 2026-11-18 00:49 [harnais] PHASE FREE (discipline TDD suspendue) : second review pass fixes of T102: glued forms, fail closed, oracle aligned

- 2026-11-18 00:49 [harnais] phase : impl -> free

- 2026-11-18 12:09 [harnais] phase : free -> tests

- 2026-11-18 12:10 [harnais] PHASE FREE (discipline TDD suspendue) : TestHistoryHasNoPlaintext written: characterization test of the codec, green against make dev, mutation to the plain converter detected

- 2026-11-18 12:10 [harnais] phase : tests -> free

- 2026-11-18 12:14 [harnais] phase : free -> tests

- 2026-11-18 12:17 [harnais] phase : tests -> impl

- 2026-11-18 12:19 [harnais] RETOUR EN PHASE TESTS depuis impl : after the continuation, WorkflowRun.GetRunID returns the last run: e2e and canary tests capture run 1 before Get and read both runs

- 2026-11-18 12:19 [harnais] phase : impl -> tests

- 2026-11-18 12:21 [harnais] PHASE FREE (discipline TDD suspendue) : (dj) done: ContinueAsNew before the demo approval wait, reference histories recorded, TestReplay green, mutations detected

- 2026-11-18 12:21 [harnais] phase : tests -> free

- 2026-11-18 12:27 [harnais] phase : free -> tests

- 2026-11-18 12:27 [harnais] phase : tests -> impl

- 2026-11-18 12:28 [harnais] RETOUR EN PHASE TESTS depuis impl : T18: integration test of a forged approval phase started with a cron schedule or a retry policy, against make dev

- 2026-11-18 12:28 [harnais] phase : impl -> tests

- 2026-11-18 12:30 [harnais] PHASE FREE (discipline TDD suspendue) : T18 fix: continuation requires a first attempt without cron, integration test of forged phases green, mutation detected

- 2026-11-18 12:30 [harnais] phase : tests -> free

- 2026-11-18 12:39 [harnais] jalon courant : M2

- 2026-11-18 18:51 [harnais] phase : free -> tests

- 2026-11-18 18:54 [harnais] phase : tests -> impl

- 2026-11-18 18:54 [harnais] RETOUR EN PHASE TESTS depuis impl : (er): fixtures that hide an import behind //go:build dev now also raise no-build-constraint, orthogonal to the rule they test

- 2026-11-18 18:54 [harnais] phase : impl -> tests

- 2026-11-18 18:55 [harnais] phase : tests -> impl

- 2026-11-18 18:57 [harnais] PHASE FREE (discipline TDD suspendue) : M2-T01 pre-m2 implemented: (er), (es), (ck), (ez), (ev), (ex), (dx)

- 2026-11-18 18:57 [harnais] phase : impl -> free

- 2026-11-18 18:58 [harnais] phase : free -> tests

- 2026-11-18 18:58 [harnais] PHASE FREE (discipline TDD suspendue) : M2-T01 lint fix of a test

- 2026-11-18 18:58 [harnais] phase : tests -> free

- 2026-11-18 19:04 [harnais] phase : free -> tests

- 2026-11-18 19:05 [harnais] phase : tests -> impl

- 2026-11-18 19:05 [harnais] PHASE FREE (discipline TDD suspendue) : M2-T01 review fixes: build constraint forms of cmd/go, integration and cgo refused; rearm never removes a reading

- 2026-11-18 19:05 [harnais] phase : impl -> free

- 2026-11-19 04:30 [harnais] phase : free -> tests

- 2026-11-19 04:38 [harnais] phase : tests -> impl

- 2026-11-19 04:41 [harnais] RETOUR EN PHASE TESTS depuis impl : ADR 0010 D5: the canaries IR test data carries control characters that the cp free text pattern now refuses

- 2026-11-19 04:41 [harnais] phase : impl -> tests

- 2026-11-19 04:41 [harnais] phase : tests -> impl

- 2026-11-19 04:45 [harnais] RETOUR EN PHASE TESTS depuis impl : lint of the M2-T02 tests: literal bidirectional characters to escape, gofumpt, staticcheck; no assertion changed

- 2026-11-19 04:45 [harnais] phase : impl -> tests

- 2026-11-19 04:47 [harnais] PHASE FREE (discipline TDD suspendue) : tâche graph-reach terminée

- 2026-11-19 04:47 [harnais] phase : tests -> free

- 2026-11-19 08:02 [harnais] phase : free -> tests

- 2026-11-19 08:11 [harnais] phase : tests -> impl

- 2026-11-19 08:18 [harnais] RETOUR EN PHASE TESTS depuis impl : test compile_escalate_medium_accepted contradicts ADR 0011 D4 advisory if and only if medium or low; expectation corrected to a refusal

- 2026-11-19 08:18 [harnais] phase : impl -> tests

- 2026-11-19 08:19 [harnais] passage en impl avec tests verts (caractérisation) : only correction of a wrong expectation in TestEngineFailsClosed (ADR 0011 D4); the impl was already conforming

- 2026-11-19 08:19 [harnais] phase : tests -> impl

- 2026-11-19 08:19 [harnais] RETOUR EN PHASE TESTS depuis impl : lint of the M2-T03a tests only: gofumpt, errcheck, gosec on repository file reads, constant named secret; no assertion changed

- 2026-11-19 08:19 [harnais] phase : impl -> tests

- 2026-11-19 08:21 [harnais] PHASE FREE (discipline TDD suspendue) : increment M2-T03a done, T03b follows

- 2026-11-19 08:21 [harnais] phase : tests -> free

- 2026-11-19 08:22 [harnais] phase : free -> tests

- 2026-11-19 08:24 [harnais] phase : tests -> impl

- 2026-11-19 08:27 [harnais] PHASE FREE (discipline TDD suspendue) : tâche policy-design T03b implémentée, mesure et revue à suivre

- 2026-11-19 08:27 [harnais] phase : impl -> free

- 2026-11-19 08:50 [harnais] phase : free -> tests

- 2026-11-19 08:50 [harnais] phase : tests -> impl

- 2026-11-19 08:52 [harnais] PHASE FREE (discipline TDD suspendue) : tâche policy-design terminée, constat haut de la revue corrigé

- 2026-11-19 08:52 [harnais] phase : impl -> free

- 2026-11-19 08:54 [harnais] phase : free -> tests

- 2026-11-19 08:54 [harnais] phase : tests -> impl

- 2026-11-19 08:55 [harnais] PHASE FREE (discipline TDD suspendue) : constat haut de la seconde passe corrigé (RES-006 dans les deux sens)

- 2026-11-19 08:55 [harnais] phase : impl -> free

- 2026-11-19 09:27 [harnais] phase : free -> tests

- 2026-11-19 09:30 [harnais] phase : tests -> impl

- 2026-11-19 09:37 [harnais] RETOUR EN PHASE TESTS depuis impl : M2-T04: freeze testdata/catalog.sha256 (digest of stride-v1, planned to be written once the catalog exists)

- 2026-11-19 09:37 [harnais] phase : impl -> tests

- 2026-11-19 09:37 [harnais] passage en impl avec tests verts (caractérisation) : M2-T04: catalog digest frozen, implementation complete, all tests green

- 2026-11-19 09:37 [harnais] phase : tests -> impl

- 2026-11-19 09:37 [harnais] RETOUR EN PHASE TESTS depuis impl : M2-T04: lint-only fixes of the frozen tests (errchkjson, gofumpt, gosec G304/G703), no assertion changed

- 2026-11-19 09:37 [harnais] phase : impl -> tests

- 2026-11-19 09:37 [harnais] passage en impl avec tests verts (caractérisation) : M2-T04: lint-only test fixes done, assertions unchanged

- 2026-11-19 09:37 [harnais] phase : tests -> impl

- 2026-11-19 09:39 [harnais] PHASE FREE (discipline TDD suspendue) : tâche threat-stride terminée

- 2026-11-19 09:39 [harnais] phase : impl -> free

- 2026-11-19 09:44 [harnais] phase : free -> tests

- 2026-11-19 14:31 [harnais] phase : tests -> impl

- 2026-11-19 14:35 [harnais] PHASE FREE (discipline TDD suspendue) : obligations fe ff fg fh fi fm soldées avant M2-T05

- 2026-11-19 14:35 [harnais] phase : impl -> free

- 2026-11-19 14:50 [harnais] phase : free -> tests

- 2026-11-19 14:50 [harnais] phase : tests -> impl

- 2026-11-19 14:51 [harnais] RETOUR EN PHASE TESTS depuis impl : M2-T05: move fsread_test.go to internal/design/fsread (new top-level domain refused by TestLayoutMatchesVision), test unchanged

- 2026-11-19 14:51 [harnais] phase : impl -> tests

- 2026-11-19 14:51 [harnais] phase : tests -> impl

- 2026-11-19 14:53 [harnais] RETOUR EN PHASE TESTS depuis impl : M2-T05 step 3: tests of internal/design/confirm and design --digest

- 2026-11-19 14:53 [harnais] phase : impl -> tests

- 2026-11-19 14:54 [harnais] phase : tests -> impl

- 2026-11-19 14:55 [harnais] RETOUR EN PHASE TESTS depuis impl : M2-T05 step 3: restore the \uXXXX escape sequences of confirm_test.go decoded by the editor into literal characters, assertions unchanged

- 2026-11-19 14:55 [harnais] phase : impl -> tests

- 2026-11-19 14:55 [harnais] phase : tests -> impl

- 2026-11-19 14:56 [harnais] RETOUR EN PHASE TESTS depuis impl : M2-T05 step 3: lint-only fix of confirm_test.go (errchkjson), no assertion changed

- 2026-11-19 14:56 [harnais] phase : impl -> tests

- 2026-11-19 14:56 [harnais] passage en impl avec tests verts (caractérisation) : M2-T05 step 3: lint fix done

- 2026-11-19 14:56 [harnais] phase : tests -> impl

- 2026-11-19 14:58 [harnais] RETOUR EN PHASE TESTS depuis impl : M2-T05 step 4: tests of PlanOf and internal/design/verify

- 2026-11-19 14:58 [harnais] phase : impl -> tests

- 2026-11-19 14:58 [harnais] phase : tests -> impl

- 2026-11-19 15:01 [harnais] RETOUR EN PHASE TESTS depuis impl : M2-T05 step 5: tests of internal/design/revise

- 2026-11-19 15:01 [harnais] phase : impl -> tests

- 2026-11-19 15:02 [harnais] phase : tests -> impl

- 2026-11-19 15:07 [harnais] RETOUR EN PHASE TESTS depuis impl : M2-T05 step 6: tests of internal/loops/l2

- 2026-11-19 15:07 [harnais] phase : impl -> tests

- 2026-11-19 15:08 [harnais] phase : tests -> impl

- 2026-11-19 15:12 [harnais] RETOUR EN PHASE TESTS depuis impl : M2-T05 step 6: lint-only fixes of l2_test.go (errcheck on type assertions, gofumpt, gosec G304), assertions unchanged

- 2026-11-19 15:12 [harnais] phase : impl -> tests

- 2026-11-19 15:12 [harnais] passage en impl avec tests verts (caractérisation) : M2-T05 step 6: lint fixes done

- 2026-11-19 15:12 [harnais] phase : tests -> impl

- 2026-11-19 15:16 [harnais] RETOUR EN PHASE TESTS depuis impl : M2-T05 step 7: tests of the worker L2 mode, demo input fixture and make l2-demo

- 2026-11-19 15:16 [harnais] phase : impl -> tests

- 2026-11-19 15:17 [harnais] phase : tests -> impl

- 2026-11-19 15:18 [harnais] RETOUR EN PHASE TESTS depuis impl : M2-T05 step 7: Config field list of TestConfigNeverPrintsSecrets gains L2Once and L2Input (no secret); unknown-key case of TestReadL2Input did not match the indented fixture

- 2026-11-19 15:18 [harnais] phase : impl -> tests

- 2026-11-19 15:18 [harnais] passage en impl avec tests verts (caractérisation) : M2-T05 step 7: test fixes done

- 2026-11-19 15:18 [harnais] phase : tests -> impl

- 2026-11-19 15:40 [harnais] RETOUR EN PHASE TESTS depuis impl : M2-T05 security review BLOCK (high): Propose decodes Best into a prefilled candidate; tests first

- 2026-11-19 15:40 [harnais] phase : impl -> tests

- 2026-11-19 15:41 [harnais] phase : tests -> impl

- 2026-11-19 15:46 [harnais] PHASE FREE (discipline TDD suspendue) : tâche l2-loop terminée

- 2026-11-19 15:46 [harnais] phase : impl -> free

- 2026-11-24 19:11 [harnais] phase : free -> tests

- 2026-11-24 19:22 [harnais] phase : tests -> impl

- 2026-11-24 19:23 [harnais] RETOUR EN PHASE TESTS depuis impl : M2-T06: two existing tests contradict obligation (t): the full-size case is one 64 KiB comment line (refilled with 100-byte lines, same size), V11 kept a double blank in an equals needle (now refused by (t), single blanks kept)

- 2026-11-24 19:23 [harnais] phase : impl -> tests

- 2026-11-24 19:23 [harnais] phase : tests -> impl

- 2026-11-24 19:24 [harnais] RETOUR EN PHASE TESTS depuis impl : M2-T06 (bj): fixtures of other source rules alias SDK types outside cmd/, now refused by no-temporal-type-decl: rule tolerated as orthogonal in runSourceCases, positions expects it, the alias leaves the conforming case

- 2026-11-24 19:24 [harnais] phase : impl -> tests

- 2026-11-24 19:25 [harnais] passage en impl avec tests verts (caractérisation) : M2-T06: fixtures adjusted, all seven obligations implemented

- 2026-11-24 19:25 [harnais] phase : tests -> impl

- 2026-11-24 19:25 [harnais] RETOUR EN PHASE TESTS depuis impl : M2-T06: lint-only fix of harden_test.go (errcheck on type assertions), assertions unchanged

- 2026-11-24 19:25 [harnais] phase : impl -> tests

- 2026-11-24 19:26 [harnais] passage en impl avec tests verts (caractérisation) : M2-T06: lint fix done

- 2026-11-24 19:26 [harnais] phase : tests -> impl

- 2026-11-24 19:28 [harnais] RETOUR EN PHASE TESTS depuis impl : M2-T06 (w): an out-of-range baseline stays read then reported by Compare (decision pinned by TestRegressionDetected); TestBaselineLoadedWithCaseRules pins the case rules of the loader and that report

- 2026-11-24 19:28 [harnais] phase : impl -> tests

- 2026-11-24 19:28 [harnais] passage en impl avec tests verts (caractérisation) : M2-T06 (w): characterization test of the baseline loader, already compliant since D18 of M1

- 2026-11-24 19:28 [harnais] phase : tests -> impl

- 2026-11-24 19:45 [harnais] PHASE FREE (discipline TDD suspendue) : tâche harden-batch terminée

- 2026-11-24 19:45 [harnais] phase : impl -> free

- 2026-11-24 19:45 [harnais] phase : free -> tests

- 2026-11-24 19:45 [harnais] phase : tests -> impl

- 2026-11-24 19:47 [harnais] PHASE FREE (discipline TDD suspendue) : obligations fw et fz soldées

- 2026-11-24 19:47 [harnais] phase : impl -> free

- 2026-11-24 19:59 [harnais] phase : free -> tests

- 2026-11-24 20:05 [harnais] phase : tests -> impl

- 2026-11-24 20:06 [harnais] RETOUR EN PHASE TESTS depuis impl : injection case used an untrusted_text key outside the graph schema (description instead of justification); test expected baseline path design/baseline.json while BaselinePath returns evals/design/baseline.json

- 2026-11-24 20:06 [harnais] phase : impl -> tests

- 2026-11-24 20:07 [harnais] passage en impl avec tests verts (caractérisation) : the target was implemented in the previous impl phase; the tests phase fixed one case key and one test expectation, so the suite is green on return

- 2026-11-24 20:07 [harnais] phase : tests -> impl

- 2026-11-24 20:08 [harnais] RETOUR EN PHASE TESTS depuis impl : lint only: errcheck on unchecked type assertions in design_test.go

- 2026-11-24 20:08 [harnais] phase : impl -> tests

- 2026-11-24 20:08 [harnais] passage en impl avec tests verts (caractérisation) : lint-only fix of the test; implementation unchanged and tests green

- 2026-11-24 20:08 [harnais] phase : tests -> impl

- 2026-11-24 20:10 [harnais] PHASE FREE (discipline TDD suspendue) : tâche evals-design terminée

- 2026-11-24 20:10 [harnais] phase : impl -> free

- 2026-11-25 01:06 [harnais] phase : free -> tests

- 2026-11-25 01:10 [harnais] phase : tests -> impl

- 2026-11-25 01:13 [harnais] RETOUR EN PHASE TESTS depuis impl : lint only on the new tests: gofumpt, gosec G304 on a fixture path, predeclared max

- 2026-11-25 01:13 [harnais] phase : impl -> tests

- 2026-11-25 01:13 [harnais] passage en impl avec tests verts (caractérisation) : lint-only fix of the new tests; implementation already in place and tests green

- 2026-11-25 01:13 [harnais] phase : tests -> impl

- 2026-11-25 01:15 [harnais] PHASE FREE (discipline TDD suspendue) : tâche l2-harden terminée, revue sécurité à suivre

- 2026-11-25 01:15 [harnais] phase : impl -> free

- 2026-11-25 01:22 [harnais] phase : free -> tests

- 2026-11-25 01:23 [harnais] PHASE FREE (discipline TDD suspendue) : obligations fx et fy soldées : helpers de test, rouge puis correctif en phase tests

- 2026-11-25 01:23 [harnais] phase : tests -> free

- 2026-11-25 01:31 [harnais] phase : free -> tests

- 2026-11-25 01:32 [harnais] phase : tests -> impl

- 2026-11-25 01:34 [harnais] PHASE FREE (discipline TDD suspendue) : suites de la revue de M2-T08 traitées (gb à gi sauf ge)

- 2026-11-25 01:34 [harnais] phase : impl -> free

- 2026-11-25 02:09 [harnais] phase : free -> tests

- 2026-11-25 02:10 [harnais] phase : tests -> impl

- 2026-11-25 02:12 [harnais] RETOUR EN PHASE TESTS depuis impl : lint (unconvert) in the STRIDE test; closing review lows on tests: injection comparison keeps threats, rapid failure files removed

- 2026-11-25 02:12 [harnais] phase : impl -> tests

- 2026-11-25 13:43 [harnais] phase : tests -> impl

- 2026-11-25 13:43 [harnais] RETOUR EN PHASE TESTS depuis impl : closing review of M2, conditions of (fj): Scaleway lines dated on the source repository of their documentation, set of unverified lines frozen

- 2026-11-25 13:43 [harnais] phase : impl -> tests

- 2026-11-25 13:43 [harnais] phase : tests -> impl

- 2026-11-25 13:45 [harnais] RETOUR EN PHASE TESTS depuis impl : flaky coverage check in TestRevisionNeverWidens: rapid runs 20 checks under -short, so https_only coverage was random; moved to a deterministic test

- 2026-11-25 13:45 [harnais] phase : impl -> tests

- 2026-11-25 13:46 [harnais] PHASE FREE (discipline TDD suspendue) : closing review of M2: high T139 fixed (single sensitivity definition, DATA-005), conditions of (fj) met, lows on tests handled, flaky coverage check made deterministic

- 2026-11-25 13:46 [harnais] phase : tests -> free

- 2026-11-25 15:53 [harnais] phase : free -> tests

- 2026-11-25 15:53 [harnais] phase : tests -> impl

- 2026-11-25 15:54 [harnais] PHASE FREE (discipline TDD suspendue) : obligation fj soldée : 13 lignes Azure vérifiées par l'humain (H-jurisdiction) ; clôture de M2

- 2026-11-25 15:54 [harnais] phase : impl -> free

- 2026-11-25 16:00 [harnais] phase : free -> tests

- 2026-11-25 16:04 [harnais] phase : tests -> impl

- 2026-11-25 16:05 [harnais] RETOUR EN PHASE TESTS depuis impl : test_data_001_ok_public encodes pre-T139 semantics (base node is gdpr-regulated)

- 2026-11-25 16:05 [harnais] phase : impl -> tests

- 2026-11-25 16:05 [harnais] phase : tests -> impl

- 2026-11-25 16:06 [harnais] RETOUR EN PHASE TESTS depuis impl : lint only in test files (gofumpt, noctx); implementation complete

- 2026-11-25 16:06 [harnais] phase : impl -> tests

- 2026-11-25 16:18 [harnais] phase : tests -> impl

- 2026-11-25 16:20 [harnais] PHASE FREE (discipline TDD suspendue) : pre-M3 obligations done, security review PASS, medium finding fixed

- 2026-11-25 16:20 [harnais] phase : impl -> free

- 2026-11-25 22:11 [harnais] jalon courant : M3

- 2026-11-25 22:46 [harnais] phase : free -> tests

- 2026-11-25 22:53 [harnais] phase : tests -> impl

- 2026-11-25 22:54 [harnais] RETOUR EN PHASE TESTS depuis impl : fakeGit reads the subcommand at a fixed position (old option layout of D14), missed in the tests phase of (cf)

- 2026-11-25 22:54 [harnais] phase : impl -> tests

- 2026-11-25 22:54 [harnais] phase : tests -> impl

- 2026-11-25 22:58 [harnais] RETOUR EN PHASE TESTS depuis impl : gofumpt formatting of the new test files only; implementation complete

- 2026-11-25 22:58 [harnais] phase : impl -> tests

- 2026-11-26 06:15 [harnais] phase : tests -> impl

- 2026-11-26 06:30 [harnais] PHASE FREE (discipline TDD suspendue) : tâche M3-T01 pre-m3 terminée, revue sécurité PASS à la seconde passe

- 2026-11-26 06:30 [harnais] phase : impl -> free

- 2026-11-26 16:31 [harnais] phase : free -> tests

- 2026-11-26 16:36 [harnais] phase : tests -> impl

- 2026-11-26 16:41 [harnais] RETOUR EN PHASE TESTS depuis impl : lint only in the new test files (errcheck, gosec, nolintlint); implementation complete

- 2026-11-26 16:41 [harnais] phase : impl -> tests

- 2026-11-26 17:05 [harnais] phase : tests -> impl

- 2026-11-26 17:09 [harnais] RETOUR EN PHASE TESTS depuis impl : lint only: three unused nolint directives in the new test lines; implementation of the review cycle complete

- 2026-11-26 17:09 [harnais] phase : impl -> tests

- 2026-11-26 17:23 [harnais] PHASE FREE (discipline TDD suspendue) : tâche M3-T02 iac-toolchain terminée, revue sécurité PASS à la seconde passe

- 2026-11-26 17:23 [harnais] phase : tests -> free

- 2026-11-26 21:03 [harnais] phase : free -> tests

- 2026-11-26 21:33 [harnais] phase : tests -> impl

- 2026-11-26 21:36 [harnais] RETOUR EN PHASE TESTS depuis impl : lint only: three unused nolint directives in the new test lines; implementation of the pre-T03 obligations complete

- 2026-11-26 21:36 [harnais] phase : impl -> tests

- 2026-11-26 21:47 [harnais] PHASE FREE (discipline TDD suspendue) : lot des obligations avant M3-T03 terminé, revue sécurité PASS

- 2026-11-26 21:47 [harnais] phase : tests -> free

- 2026-11-26 22:42 [harnais] phase : free -> tests

- 2026-11-26 22:47 [harnais] phase : tests -> impl

- 2026-11-26 22:51 [harnais] RETOUR EN PHASE TESTS depuis impl : test bug in TestToolexecEnvBuilt: the ancestor case used the workspace of another spec; implementation of cycle A otherwise green

- 2026-11-26 22:51 [harnais] phase : impl -> tests

- 2026-11-26 22:51 [harnais] phase : tests -> impl

- 2026-11-26 22:52 [harnais] RETOUR EN PHASE TESTS depuis impl : compile error in the new integration test (parameter p shadows the decoded plan); implementation unchanged

- 2026-11-26 22:52 [harnais] phase : impl -> tests

- 2026-11-26 22:54 [harnais] phase : tests -> impl

- 2026-11-26 22:57 [harnais] RETOUR EN PHASE TESTS depuis impl : cycle B tests (Landlock layer, (ho)) and the witness of TestIsolationHidesProcesses on the victim, not the non-dumpable launcher (skipped as uid 65534)

- 2026-11-26 22:57 [harnais] phase : impl -> tests

- 2026-11-26 22:58 [harnais] phase : tests -> impl

- 2026-11-27 11:58 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T02b revue sécurité BLOCK : constats hauts (repli proc complet, trousseau de session) et moyens, nouveau cycle tests puis impl

- 2026-11-27 11:58 [harnais] phase : impl -> tests

- 2026-11-27 12:02 [harnais] phase : tests -> impl

- 2026-11-27 12:07 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T02b cycle de revue : corrections de lint du seul fichier de test (contextcheck, G304, G703), sans changement de comportement

- 2026-11-27 12:07 [harnais] phase : impl -> tests

- 2026-11-27 12:07 [harnais] passage en impl avec tests verts (caractérisation) : retour en tests pour le seul lint du fichier de test, tests du cycle vus rouges avant les correctifs

- 2026-11-27 12:07 [harnais] phase : tests -> impl

- 2026-11-27 12:20 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T02b deuxième passe de revue BLOCK : trousseau du lanceur joignable par son numéro, filtre seccomp ciblé

- 2026-11-27 12:20 [harnais] phase : impl -> tests

- 2026-11-27 12:22 [harnais] phase : tests -> impl

- 2026-11-27 12:33 [harnais] PHASE FREE (discipline TDD suspendue) : tâche M3-T02b tool-isolation terminée, revue sécurité PASS à la troisième passe, sous réserve de l'amendement 1

- 2026-11-27 12:33 [harnais] phase : impl -> free

- 2026-12-01 14:04 [harnais] phase : free -> tests

- 2026-12-01 14:08 [harnais] phase : tests -> impl

- 2026-12-01 14:11 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03a cycle 1 : TestDefaultRules, liste des genres de règles sans hcl-confined (erreur de test)

- 2026-12-01 14:11 [harnais] phase : impl -> tests

- 2026-12-01 14:12 [harnais] phase : tests -> impl

- 2026-12-01 14:15 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03a cycle 2 : chaîne, rempart check, obligations hm, hq, hz, io

- 2026-12-01 14:15 [harnais] phase : impl -> tests

- 2026-12-01 14:17 [harnais] phase : tests -> impl

- 2026-12-01 14:21 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03a cycle 2 : faux positif G101 de gosec sur un nom de variable du test de la chaîne

- 2026-12-01 14:21 [harnais] phase : impl -> tests

- 2026-12-01 14:21 [harnais] passage en impl avec tests verts (caractérisation) : retour en tests pour un faux positif de lint du test de la chaîne, tests du cycle vus rouges avant le code

- 2026-12-01 14:21 [harnais] phase : tests -> impl

- 2026-12-01 14:24 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03a obligation hq : la sonde helm de M3-T02 présente son chart en archive charts/*.tgz, seule forme admise par D7

- 2026-12-01 14:24 [harnais] phase : impl -> tests

- 2026-12-01 14:28 [harnais] passage en impl avec tests verts (caractérisation) : TestNormalizeParityWithScript porte l'étiquette integration, que le harnais ne lance pas ; vu rouge sur 22 jeux

- 2026-12-01 14:28 [harnais] phase : tests -> impl

- 2026-12-01 14:44 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03a revue BLOCK : fichiers de test hors garde, TOCTOU entre garde et copie

- 2026-12-01 14:44 [harnais] phase : impl -> tests

- 2026-12-01 14:44 [harnais] phase : tests -> impl

- 2026-12-01 14:50 [harnais] PHASE FREE (discipline TDD suspendue) : tâche M3-T03a validate-chain terminée, revue sécurité PASS à la seconde passe

- 2026-12-01 14:50 [harnais] phase : impl -> free

- 2026-12-01 14:58 [harnais] phase : free -> tests

- 2026-12-01 15:00 [harnais] phase : tests -> impl

- 2026-12-01 15:03 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03c lot préalable : formatage gofumpt du test de normalisation

- 2026-12-01 15:03 [harnais] phase : impl -> tests

- 2026-12-01 15:03 [harnais] passage en impl avec tests verts (caractérisation) : retour en tests pour le seul formatage du test de normalisation, tests du lot vus rouges avant le code

- 2026-12-01 15:03 [harnais] phase : tests -> impl

- 2026-12-01 15:04 [harnais] RETOUR EN PHASE TESTS depuis impl : obligations ih, ii, if dues avant la clôture de M3-T03

- 2026-12-01 15:04 [harnais] phase : impl -> tests

- 2026-12-01 15:05 [harnais] phase : tests -> impl

- 2026-12-01 15:06 [harnais] RETOUR EN PHASE TESTS depuis impl : obligations ih, ii, if : G703 de gosec sur l'action lockhome du faux outil

- 2026-12-01 15:06 [harnais] phase : impl -> tests

- 2026-12-01 15:07 [harnais] passage en impl avec tests verts (caractérisation) : retour en tests pour le seul lint de l'action lockhome, tests vus rouges avant le code (ih en root, ii en uid 65534)

- 2026-12-01 15:07 [harnais] phase : tests -> impl

- 2026-12-01 19:16 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03c tâche 1 : grammaire du verrou lock_version 2, section checkov

- 2026-12-01 19:16 [harnais] phase : impl -> tests

- 2026-12-01 19:19 [harnais] phase : tests -> impl

- 2026-12-01 19:21 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03c tâche 1 : corrections de lint dans les tests (errcheck, QF1002)

- 2026-12-01 19:21 [harnais] phase : impl -> tests

- 2026-12-01 19:21 [harnais] passage en impl avec tests verts (caractérisation) : M3-T03c tâche 1 : corrections de lint des tests seulement, implémentation déjà verte

- 2026-12-01 19:21 [harnais] phase : tests -> impl

- 2026-12-01 19:24 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03c tâche 2 : interpréteur du système copié et haché, pyvenv.cfg

- 2026-12-01 19:24 [harnais] phase : impl -> tests

- 2026-12-01 19:25 [harnais] phase : tests -> impl

- 2026-12-01 19:25 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03c tâche 2 : le cas setuid passait 0o4755 que os.Chmod ignore, os.ModeSetuid requis

- 2026-12-01 19:25 [harnais] phase : impl -> tests

- 2026-12-01 19:25 [harnais] passage en impl avec tests verts (caractérisation) : M3-T03c tâche 2 : correction du cas setuid du test, implémentation déjà écrite

- 2026-12-01 19:25 [harnais] phase : tests -> impl

- 2026-12-01 19:27 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03c tâche 3 : extracteur de roues installWheel

- 2026-12-01 19:27 [harnais] phase : impl -> tests

- 2026-12-01 19:28 [harnais] phase : tests -> impl

- 2026-12-01 19:31 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03c tâche 4 : codes de sortie de Checkov (D7) et arguments (D6)

- 2026-12-01 19:31 [harnais] phase : impl -> tests

- 2026-12-01 19:31 [harnais] phase : tests -> impl

- 2026-12-01 19:31 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03c tâche 4 : formatage gofumpt du test des codes de sortie

- 2026-12-01 19:31 [harnais] phase : impl -> tests

- 2026-12-01 19:32 [harnais] passage en impl avec tests verts (caractérisation) : M3-T03c tâche 4 : formatage seul, implémentation verte

- 2026-12-01 19:32 [harnais] phase : tests -> impl

- 2026-12-01 19:33 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03c tâche 5 : roues dans le script (install, verify)

- 2026-12-01 19:33 [harnais] phase : impl -> tests

- 2026-12-01 19:33 [harnais] phase : tests -> impl

- 2026-12-01 19:37 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03c tâche 6 : Checkov chargé par LoadToolchain, tests d'intégration

- 2026-12-01 19:37 [harnais] phase : impl -> tests

- 2026-12-01 19:38 [harnais] phase : tests -> impl

- 2026-12-01 19:40 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03c tâche 6 : racine propre sans module dans TestChainOnFixtures, lint du test d'intégration

- 2026-12-01 19:40 [harnais] phase : impl -> tests

- 2026-12-01 19:41 [harnais] passage en impl avec tests verts (caractérisation) : M3-T03c tâche 6 : correctif de la fixture de test, implémentation déjà verte

- 2026-12-01 19:41 [harnais] phase : tests -> impl

- 2026-12-01 19:58 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03c revue : constats moyens (sitecustomize, rapport de compression) et bas

- 2026-12-01 19:58 [harnais] phase : impl -> tests

- 2026-12-01 19:59 [harnais] phase : tests -> impl

- 2026-12-01 20:01 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03c revue : le budget compte désormais les membres non extraits, attente du test corrigée ; lint

- 2026-12-01 20:01 [harnais] phase : impl -> tests

- 2026-12-01 20:01 [harnais] passage en impl avec tests verts (caractérisation) : M3-T03c revue : attente du test et lint corrigés, correctifs déjà écrits

- 2026-12-01 20:01 [harnais] phase : tests -> impl

- 2026-12-01 20:10 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03 obligation (ig) : entrées ReadOnly en jeton typé toolexec.PrivateDir

- 2026-12-01 20:10 [harnais] phase : impl -> tests

- 2026-12-01 20:11 [harnais] phase : tests -> impl

- 2026-12-01 20:11 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03 obligation (ig) : TestLoadToolchain lit le chemin du jeton ReadOnly

- 2026-12-01 20:11 [harnais] phase : impl -> tests

- 2026-12-01 20:11 [harnais] passage en impl avec tests verts (caractérisation) : M3-T03 obligation (ig) : tests adaptés au type du jeton, implémentation écrite

- 2026-12-01 20:11 [harnais] phase : tests -> impl

- 2026-12-01 20:18 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03 obligations (ir) et (jb) : verrou embarqué, ensemble fermé, somme du verrou et interpréteur au rapport

- 2026-12-01 20:18 [harnais] phase : impl -> tests

- 2026-12-01 20:18 [harnais] phase : tests -> impl

- 2026-12-01 20:19 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03 (ir) : le provider inconnu de TestProviderLockFile devient google, azurerm étant dans l'ensemble fermé

- 2026-12-01 20:19 [harnais] phase : impl -> tests

- 2026-12-01 20:19 [harnais] passage en impl avec tests verts (caractérisation) : M3-T03 (ir) : provider inconnu du test corrigé, implémentation écrite

- 2026-12-01 20:19 [harnais] phase : tests -> impl

- 2026-12-01 20:28 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03 obligation (il) : test de F12 (lien d'une source noexec reste noexec)

- 2026-12-01 20:28 [harnais] phase : impl -> tests

- 2026-12-01 20:31 [harnais] passage en impl avec tests verts (caractérisation) : M3-T03 (il) : test de caractérisation de F12, aucune implémentation à changer

- 2026-12-01 20:31 [harnais] phase : tests -> impl

- 2026-12-01 20:35 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03b obligations (is) et (it) : archives de charts, azurerm sans CLI ni MSI, helm_release fermé

- 2026-12-01 20:35 [harnais] phase : impl -> tests

- 2026-12-01 20:36 [harnais] phase : tests -> impl

- 2026-12-01 20:38 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03b : plan.Decode strict (TestPlanDecodeStrict)

- 2026-12-01 20:38 [harnais] phase : impl -> tests

- 2026-12-01 20:39 [harnais] phase : tests -> impl

- 2026-12-01 20:40 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03b : lint du test de plan.Decode

- 2026-12-01 20:40 [harnais] phase : impl -> tests

- 2026-12-01 20:40 [harnais] passage en impl avec tests verts (caractérisation) : M3-T03b : lint du test seul, plan.Decode vert

- 2026-12-01 20:40 [harnais] phase : tests -> impl

- 2026-12-01 20:43 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03b étape 1 : références entre ressources lues dans configuration

- 2026-12-01 20:43 [harnais] phase : impl -> tests

- 2026-12-01 20:44 [harnais] phase : tests -> impl

- 2026-12-01 20:46 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03b étape 2 : IaCInput, schéma, NewIaCInput (TestIaCInputHasNoFreeText)

- 2026-12-01 20:46 [harnais] phase : impl -> tests

- 2026-12-01 20:46 [harnais] phase : tests -> impl

- 2026-12-01 20:49 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03b étape 2 : internal/plan ajouté à la surveillance de la suite design (policy importe plan)

- 2026-12-01 20:49 [harnais] phase : impl -> tests

- 2026-12-01 20:49 [harnais] passage en impl avec tests verts (caractérisation) : M3-T03b étape 2 : surveillance de suite étendue, IaCInput déjà vert

- 2026-12-01 20:49 [harnais] phase : tests -> impl

- 2026-12-01 21:00 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03b étape 2 : surveillance attendue de la suite design (internal/plan ajouté), test oublié au commit précédent

- 2026-12-01 21:00 [harnais] phase : impl -> tests

- 2026-12-01 21:00 [harnais] passage en impl avec tests verts (caractérisation) : M3-T03b : attente du test de composition de suite corrigée

- 2026-12-01 21:00 [harnais] phase : tests -> impl

- 2026-12-01 21:02 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03b étape 3 : tests Rego du pack iac et tests Go du moteur (métadonnées, ok/ko, rejeu (hp))

- 2026-12-01 21:02 [harnais] phase : impl -> tests

- 2026-12-02 03:59 [harnais] phase : tests -> impl

- 2026-12-02 04:01 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03b étape 3 : cas IAC-008 non réalisable relevé par le rejeu (hp), remplacé par un type sans étiquettes ; seuils du rejeu

- 2026-12-02 04:01 [harnais] phase : impl -> tests

- 2026-12-02 04:01 [harnais] phase : tests -> impl

- 2026-12-02 04:02 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03b étape 3 : archtest aligné sur ADR 0014 D9 (opa check par pack, pack iac embarqué)

- 2026-12-02 04:02 [harnais] phase : impl -> tests

- 2026-12-02 04:03 [harnais] passage en impl avec tests verts (caractérisation) : M3-T03b étape 3 : archtest aligné sur D9, implémentation déjà écrite

- 2026-12-02 04:03 [harnais] phase : tests -> impl

- 2026-12-02 04:05 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03b étape 4 : étages plan et policy dans la chaîne (faux outils), branche de repli azurerm

- 2026-12-02 04:05 [harnais] phase : impl -> tests

- 2026-12-02 04:06 [harnais] phase : tests -> impl

- 2026-12-02 04:07 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03b étape 4 : attentes des tests de chaîne (appels plan et show, finding non bloquant, remplacement de type complet)

- 2026-12-02 04:07 [harnais] phase : impl -> tests

- 2026-12-02 04:07 [harnais] phase : tests -> impl

- 2026-12-02 04:11 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03b étape 4 : plan réel hors ligne dans la chaîne (intégration)

- 2026-12-02 04:11 [harnais] phase : impl -> tests

- 2026-12-02 04:12 [harnais] passage en impl avec tests verts (caractérisation) : M3-T03b étape 4 : intégration du plan réel, implémentation déjà verte

- 2026-12-02 04:12 [harnais] phase : tests -> impl

- 2026-12-02 04:27 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03b revue BLOCK : commutateur hors ligne, valeurs inconnues, CIDR découpés, politiques attachées, rejeu recalculé, chart .., Statement

- 2026-12-02 04:27 [harnais] phase : impl -> tests

- 2026-12-02 04:29 [harnais] phase : tests -> impl

- 2026-12-02 04:43 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03b revue 2 BLOCK : seuil d'adresses par groupe, règles sans groupe, héritage, clés dupliquées, casse Azure, IPv4 mappé, Check recalcule internet

- 2026-12-02 04:43 [harnais] phase : impl -> tests

- 2026-12-02 04:44 [harnais] phase : tests -> impl

- 2026-12-02 04:55 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03b revue 2 : cas Rego test_iac_001_ko_rule aligné sur le marquage par groupe (le groupe app ouvert, sa règle propre aussi)

- 2026-12-02 04:55 [harnais] phase : impl -> tests

- 2026-12-02 04:55 [harnais] passage en impl avec tests verts (caractérisation) : M3-T03b revue 2 : cas Rego aligné, implémentation déjà écrite

- 2026-12-02 04:55 [harnais] phase : tests -> impl

- 2026-12-02 05:02 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03b revue 3 BLOCK : rattachement de règle forgé par références ; changement d'approche : forme imposée par la garde statique, groupe résolu seulement vers un pare-feu du plan, réserve résiduelle

- 2026-12-02 05:02 [harnais] phase : impl -> tests

- 2026-12-02 05:03 [harnais] phase : tests -> impl

- 2026-12-02 05:07 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03b revue 3 : lint du test (assertions de type non vérifiées)

- 2026-12-02 05:07 [harnais] phase : impl -> tests

- 2026-12-02 05:07 [harnais] passage en impl avec tests verts (caractérisation) : M3-T03b revue 3 : lint du test seul, implémentation verte

- 2026-12-02 05:07 [harnais] phase : tests -> impl

- 2026-12-02 05:17 [harnais] RETOUR EN PHASE TESTS depuis impl : M3-T03 acceptation FAIL : arbres testdata good et bad manquants (livrables de la fiche)

- 2026-12-02 05:17 [harnais] phase : impl -> tests

- 2026-12-02 05:20 [harnais] phase : tests -> impl

- 2026-12-02 05:28 [harnais] PHASE FREE (discipline TDD suspendue) : tâche M3-T03 validate-chain terminée (T03a, T03c, T03b ; revue PASS, acceptation PASS)

- 2026-12-02 05:28 [harnais] phase : impl -> free

- 2026-12-02 05:51 [harnais] phase : free -> tests

- 2026-12-02 05:53 [harnais] phase : tests -> impl

- 2026-12-02 06:03 [harnais] RETOUR EN PHASE TESTS depuis impl : revue (jd)(jf)(jj) BLOCK : héritage du chiffrement de groupe de nœuds falsifiable ; volume racine, interfaces absentes

- 2026-12-02 06:03 [harnais] phase : impl -> tests

- 2026-12-02 10:02 [harnais] PHASE FREE (discipline TDD suspendue) : M3P P0 pci-intake (prompt maître v3) : audit, recherche, ADR 0017, aucune modification de code ; correctif de revue (jd)(jf)(jj) mis de côté dans docs/plans/wip/

- 2026-12-02 10:02 [harnais] phase : tests -> free

- 2026-12-02 14:06 [harnais] phase : free -> tests

- 2026-12-02 14:06 [harnais] phase : tests -> impl

- 2026-12-02 14:16 [harnais] PHASE FREE (discipline TDD suspendue) : obligations (jd) (jf) (jj) closes : seconde passe de revue PASS ; obligations datées (jp) (jq)

- 2026-12-02 14:16 [harnais] phase : impl -> free

- 2026-12-02 14:26 [harnais] phase : free -> tests

- 2026-12-02 14:28 [harnais] phase : tests -> impl

- 2026-12-02 14:34 [harnais] RETOUR EN PHASE TESTS depuis impl : M3P P1 étape 2 : internal/verify/smt (script déterministe, lecture stricte)

- 2026-12-02 14:34 [harnais] phase : impl -> tests

- 2026-12-02 14:34 [harnais] phase : tests -> impl

- 2026-12-02 14:36 [harnais] RETOUR EN PHASE TESTS depuis impl : M3P P1 étape 2 : nouveau domaine internal/verify déclaré dans le test de disposition (ADR 0017, docs/00-VISION.md section 4)

- 2026-12-02 14:36 [harnais] phase : impl -> tests

- 2026-12-02 14:36 [harnais] phase : tests -> impl

- 2026-12-02 14:37 [harnais] RETOUR EN PHASE TESTS depuis impl : M3P P1 étape 2 : vision synthétique du test de disposition avec verify/

- 2026-12-02 14:37 [harnais] phase : impl -> tests

- 2026-12-02 14:37 [harnais] passage en impl avec tests verts (caractérisation) : M3P P1 étape 2 : vision synthétique alignée, doc.go écrit

- 2026-12-02 14:37 [harnais] phase : tests -> impl

- 2026-12-02 14:39 [harnais] RETOUR EN PHASE TESTS depuis impl : M3P P1 étape 3 : adaptateur z3 contre le faux outil

- 2026-12-02 14:39 [harnais] phase : impl -> tests

- 2026-12-02 14:40 [harnais] phase : tests -> impl

- 2026-12-02 14:41 [harnais] RETOUR EN PHASE TESTS depuis impl : M3P P1 étape 3 : lint du test de l'adaptateur (lectures de fichiers du faux outil)

- 2026-12-02 14:41 [harnais] phase : impl -> tests

- 2026-12-02 14:41 [harnais] passage en impl avec tests verts (caractérisation) : M3P P1 étape 3 : lint du test seul, implémentation verte

- 2026-12-02 14:41 [harnais] phase : tests -> impl

- 2026-12-02 14:44 [harnais] RETOUR EN PHASE TESTS depuis impl : P1 step 4: real Z3 integration tests and archtest rules

- 2026-12-02 14:44 [harnais] phase : impl -> tests

- 2026-12-02 14:46 [harnais] phase : tests -> impl

- 2026-12-02 14:47 [harnais] RETOUR EN PHASE TESTS depuis impl : P1 step 4: rule count, fixtures for the three Trust Core rules

- 2026-12-02 14:47 [harnais] phase : impl -> tests

- 2026-12-02 14:50 [harnais] passage en impl avec tests verts (caractérisation) : implementation already in place; tests phase only adjusted fixtures and the rule list

- 2026-12-02 14:50 [harnais] phase : tests -> impl

- 2026-12-02 14:56 [harnais] PHASE FREE (discipline TDD suspendue) : tâche M3P P1 smt-toolchain terminée : revue PASS, acceptation PASS, obligations (jr) à (jy)

- 2026-12-02 14:56 [harnais] phase : impl -> free

- 2026-12-02 14:58 [harnais] phase : free -> tests

- 2026-12-02 14:59 [harnais] phase : tests -> impl

- 2026-12-02 15:01 [harnais] PHASE FREE (discipline TDD suspendue) : P2 step 0 done: obligations jr jx jt

- 2026-12-02 15:01 [harnais] phase : impl -> free

- 2026-12-02 15:04 [harnais] phase : free -> tests

- 2026-12-02 15:04 [harnais] phase : tests -> impl

- 2026-12-02 15:05 [harnais] PHASE FREE (discipline TDD suspendue) : obligation jv closed, handoff to Codex for the P2a plan

- 2026-12-02 15:05 [harnais] phase : impl -> free

- 2026-12-02 15:53 [harnais] phase : free -> tests

- 2026-12-02 15:53 [harnais] PHASE FREE (discipline TDD suspendue) : non-root fixture and checksum mutation verified

- 2026-12-02 15:53 [harnais] phase : tests -> free

- 2026-12-02 17:39 [harnais] phase : free -> tests

- 2026-12-02 17:40 [harnais] phase : tests -> impl

- 2026-12-02 17:48 [harnais] RETOUR EN PHASE TESTS depuis impl : P2a cycle 1b: Transition, typed network facts, type class table

- 2026-12-02 17:48 [harnais] phase : impl -> tests

- 2026-12-02 17:49 [harnais] phase : tests -> impl

- 2026-12-02 17:52 [harnais] RETOUR EN PHASE TESTS depuis impl : gofumpt formatting of transition_test.go

- 2026-12-02 17:52 [harnais] phase : impl -> tests

- 2026-12-02 19:16 [harnais] passage en impl avec tests verts (caractérisation) : formatting only, implementation already green

- 2026-12-02 19:16 [harnais] phase : tests -> impl

- 2026-12-02 19:18 [harnais] RETOUR EN PHASE TESTS depuis impl : P2a cycle 2: invariants schema, loader, set hash, sticky targets

- 2026-12-02 19:18 [harnais] phase : impl -> tests

- 2026-12-02 19:19 [harnais] phase : tests -> impl

- 2026-12-02 19:21 [harnais] RETOUR EN PHASE TESTS depuis impl : staticcheck QF1004 in invariants_test.go

- 2026-12-02 19:21 [harnais] phase : impl -> tests

- 2026-12-02 19:22 [harnais] passage en impl avec tests verts (caractérisation) : lint fix only, implementation already green

- 2026-12-02 19:22 [harnais] phase : tests -> impl

- 2026-12-02 19:24 [harnais] RETOUR EN PHASE TESTS depuis impl : P2a cycle 3a: network lowering N1 to N4, effective route tables, coverage

- 2026-12-02 19:24 [harnais] phase : impl -> tests

- 2026-12-02 19:25 [harnais] phase : tests -> impl

- 2026-12-02 19:29 [harnais] RETOUR EN PHASE TESTS depuis impl : P2a cycle 3b: lowering monotone and IaC internet implies formal source

- 2026-12-02 19:29 [harnais] phase : impl -> tests

- 2026-12-02 19:31 [harnais] passage en impl avec tests verts (caractérisation) : property tests characterize the lowering of cycle 3a, already green

- 2026-12-02 19:31 [harnais] phase : tests -> impl

- 2026-12-02 20:02 [harnais] RETOUR EN PHASE TESTS depuis impl : P2a cycle 4: SMT scopes, 128-bit vectors, reserved names (jw), values per sat check, go list deps (jy)

- 2026-12-02 20:02 [harnais] phase : impl -> tests

- 2026-12-02 20:04 [harnais] phase : tests -> impl

- 2026-12-02 20:08 [harnais] RETOUR EN PHASE TESTS depuis impl : P2a cycle 5a: reach corpus as JSON, SMT encoding of reach

- 2026-12-02 20:08 [harnais] phase : impl -> tests

- 2026-12-02 20:10 [harnais] phase : tests -> impl

- 2026-12-02 20:12 [harnais] RETOUR EN PHASE TESTS depuis impl : P2a cycle 5b: TestSMTAgreesWithReach on the corpus, design graphs and 200 draws

- 2026-12-02 20:12 [harnais] phase : impl -> tests

- 2026-12-02 20:14 [harnais] passage en impl avec tests verts (caractérisation) : concordance test characterizes the encoding of cycle 5a, already green

- 2026-12-02 20:14 [harnais] phase : tests -> impl

- 2026-12-02 20:14 [harnais] RETOUR EN PHASE TESTS depuis impl : wastedassign in concordance test

- 2026-12-02 20:14 [harnais] phase : impl -> tests

- 2026-12-02 20:14 [harnais] passage en impl avec tests verts (caractérisation) : lint fix only

- 2026-12-02 20:14 [harnais] phase : tests -> impl

- 2026-12-02 20:32 [harnais] RETOUR EN PHASE TESTS depuis impl : P2a cycle 6: engine, statuses, witnesses, scenarios 01 02 14

- 2026-12-02 20:32 [harnais] phase : impl -> tests

- 2026-12-02 20:34 [harnais] phase : tests -> impl

- 2026-12-02 20:56 [harnais] RETOUR EN PHASE TESTS depuis impl : P2a security review BLOCK: unmanaged groups, indirect references, EIP by interface, free main association, moved targets, managed_db controls, incomplete plans

- 2026-12-02 20:56 [harnais] phase : impl -> tests

- 2026-12-02 20:57 [harnais] phase : tests -> impl

- 2026-12-02 20:58 [harnais] RETOUR EN PHASE TESTS depuis impl : synthetic plan of aws_db_instance in TestIaCRegoCasesRecomputed

- 2026-12-02 20:58 [harnais] phase : impl -> tests

- 2026-12-02 20:59 [harnais] passage en impl avec tests verts (caractérisation) : test generator only; Rego and Go fixes already in place

- 2026-12-02 20:59 [harnais] phase : tests -> impl

- 2026-12-02 21:00 [harnais] RETOUR EN PHASE TESTS depuis impl : gofumpt on review test files

- 2026-12-02 21:00 [harnais] phase : impl -> tests

- 2026-12-02 21:00 [harnais] passage en impl avec tests verts (caractérisation) : formatting only

- 2026-12-02 21:00 [harnais] phase : tests -> impl

- 2026-12-02 21:10 [harnais] RETOUR EN PHASE TESTS depuis impl : P2a review second pass BLOCK: allow-list configuration resolution, default table, public_ip, association assumption

- 2026-12-02 21:10 [harnais] phase : impl -> tests

- 2026-12-02 21:10 [harnais] phase : tests -> impl

- 2026-12-02 21:13 [harnais] RETOUR EN PHASE TESTS depuis impl : lint fixes in the second-pass reproduction test

- 2026-12-02 21:13 [harnais] phase : impl -> tests

- 2026-12-02 21:13 [harnais] passage en impl avec tests verts (caractérisation) : lint fixes only

- 2026-12-02 21:13 [harnais] phase : tests -> impl

- 2026-12-02 21:15 [harnais] PHASE FREE (discipline TDD suspendue) : P2a second review pass fixed; handoff to Codex for P2b, third review pass pending

- 2026-12-02 21:15 [harnais] phase : impl -> free

- 2026-12-02 21:20 [harnais] phase : free -> tests

- 2026-12-02 21:21 [harnais] phase : tests -> impl

- 2026-12-02 21:24 [harnais] PHASE FREE (discipline TDD suspendue) : Strict IAM reader and IaC regression suites green; record cycle one evidence

- 2026-12-02 21:24 [harnais] phase : impl -> free

- 2026-12-02 21:27 [harnais] phase : free -> tests

- 2026-12-02 21:28 [harnais] phase : tests -> impl

- 2026-12-02 21:35 [harnais] PHASE FREE (discipline TDD suspendue) : Bounded IAM action differential and monotonicity tests pass; real Z3 comparison awaits Linux namespaces

- 2026-12-02 21:35 [harnais] phase : impl -> free

- 2026-12-02 21:37 [harnais] phase : free -> tests

- 2026-12-02 21:38 [harnais] phase : tests -> impl

- 2026-12-02 21:39 [harnais] RETOUR EN PHASE TESTS depuis impl : Check unknown computed IAM policies and a principal named local; format test file

- 2026-12-02 21:39 [harnais] phase : impl -> tests

- 2026-12-02 21:40 [harnais] phase : tests -> impl

- 2026-12-02 21:40 [harnais] PHASE FREE (discipline TDD suspendue) : Typed IAM facts including unknown policies and direct bindings are green

- 2026-12-02 21:40 [harnais] phase : impl -> free

- 2026-12-03 10:58 [harnais] phase : free -> tests

- 2026-12-03 10:58 [harnais] phase : tests -> impl

- 2026-12-03 11:00 [harnais] PHASE FREE (discipline TDD suspendue) : Bounded joint action/resource witnesses and role scope tests are green

- 2026-12-03 11:00 [harnais] phase : impl -> free

- 2026-12-03 11:01 [harnais] phase : free -> tests

- 2026-12-03 11:03 [harnais] phase : tests -> impl

- 2026-12-03 11:09 [harnais] RETOUR EN PHASE TESTS depuis impl : Exercise unknown Deny provenance, per-target permissions and concrete Go lowering for the isolated scenarios

- 2026-12-03 11:09 [harnais] phase : impl -> tests

- 2026-12-03 11:09 [harnais] phase : tests -> impl

- 2026-12-03 11:11 [harnais] PHASE FREE (discipline TDD suspendue) : Propositional IAM engine, scenario fixtures, mutations and unknown Deny provenance implemented; isolated solver checks require another executor

- 2026-12-03 11:11 [harnais] phase : impl -> free

- 2026-12-03 11:12 [harnais] phase : free -> tests

- 2026-12-03 11:13 [harnais] phase : tests -> impl

- 2026-12-03 11:13 [harnais] RETOUR EN PHASE TESTS depuis impl : Check hash writer errors in the compiler version test after lint

- 2026-12-03 11:13 [harnais] phase : impl -> tests

- 2026-12-03 11:14 [harnais] PHASE FREE (discipline TDD suspendue) : Compiler fingerprint and report version verified; execute P2 acceptance criteria and record handoff

- 2026-12-03 11:14 [harnais] phase : tests -> free

- 2026-12-03 12:29 [harnais] phase : free -> tests

- 2026-12-03 12:31 [harnais] phase : tests -> impl

- 2026-12-03 12:31 [harnais] RETOUR EN PHASE TESTS depuis impl : P2b review fix: format verb in new plan tests

- 2026-12-03 12:31 [harnais] phase : impl -> tests

- 2026-12-03 12:31 [harnais] phase : tests -> impl

- 2026-12-03 12:33 [harnais] RETOUR EN PHASE TESTS depuis impl : P2b review fix: network invariant of the KMS test outside the schema

- 2026-12-03 12:33 [harnais] phase : impl -> tests

- 2026-12-03 12:33 [harnais] phase : tests -> impl

- 2026-12-03 12:35 [harnais] RETOUR EN PHASE TESTS depuis impl : P2b review fix: pin fingerprint of rempart-formal/2

- 2026-12-03 12:35 [harnais] phase : impl -> tests

- 2026-12-03 12:35 [harnais] PHASE FREE (discipline TDD suspendue) : P2b review findings 1 to 3, 6, 7 fixed; docs and second review pass next

- 2026-12-03 12:35 [harnais] phase : tests -> free

- 2026-12-03 12:46 [harnais] phase : free -> tests

- 2026-12-03 12:46 [harnais] phase : tests -> impl

- 2026-12-03 12:48 [harnais] RETOUR EN PHASE TESTS depuis impl : P2b review pass 2: pin fingerprint of rempart-formal/2

- 2026-12-03 12:48 [harnais] phase : impl -> tests

- 2026-12-03 12:48 [harnais] PHASE FREE (discipline TDD suspendue) : P2b review pass 2 fixed: guard on configured references, partial lists, KMS scope; third pass next

- 2026-12-03 12:48 [harnais] phase : tests -> free

- 2026-12-03 13:03 [harnais] phase : free -> tests

- 2026-12-03 13:03 [harnais] phase : tests -> impl

- 2026-12-03 13:05 [harnais] RETOUR EN PHASE TESTS depuis impl : P2b review pass 3: pin fingerprint of rempart-formal/2

- 2026-12-03 13:05 [harnais] phase : impl -> tests

- 2026-12-03 13:05 [harnais] PHASE FREE (discipline TDD suspendue) : P2b review pass 3 fixed: splat refused, identifier form required; fourth pass next

- 2026-12-03 13:05 [harnais] phase : tests -> free

- 2026-12-03 13:53 [harnais] phase : free -> tests

- 2026-12-03 13:53 [harnais] phase : tests -> impl

- 2026-12-03 13:53 [harnais] PHASE FREE (discipline TDD suspendue) : P2b review pass 4 fixed: mixed lists refused; scoped fifth pass next

- 2026-12-03 13:53 [harnais] phase : impl -> free

- 2026-12-03 13:59 [harnais] phase : free -> tests

- 2026-12-03 14:00 [harnais] phase : tests -> impl

- 2026-12-03 14:01 [harnais] RETOUR EN PHASE TESTS depuis impl : P3a cycle 1: compiler fingerprint covers the canonical form

- 2026-12-03 14:01 [harnais] phase : impl -> tests

- 2026-12-03 14:01 [harnais] PHASE FREE (discipline TDD suspendue) : P3a cycle 1 done: evidence.Canonical, provisional form replaced

- 2026-12-03 14:01 [harnais] phase : tests -> free

- 2026-12-03 14:01 [harnais] phase : free -> tests

- 2026-12-03 14:02 [harnais] PHASE FREE (discipline TDD suspendue) : P3a cycle 1 done

- 2026-12-03 14:02 [harnais] phase : tests -> free

- 2026-12-03 14:03 [harnais] phase : free -> tests

- 2026-12-03 14:04 [harnais] phase : tests -> impl

- 2026-12-03 14:05 [harnais] RETOUR EN PHASE TESTS depuis impl : P3a cycle 2: string node count of the free text test matches the schema (16)

- 2026-12-03 14:05 [harnais] phase : impl -> tests

- 2026-12-03 14:05 [harnais] PHASE FREE (discipline TDD suspendue) : P3a cycle 2 done: RPA schema, Go type, ValidateRPA, SigningPayload

- 2026-12-03 14:05 [harnais] phase : tests -> free

- 2026-12-03 14:05 [harnais] phase : free -> tests

- 2026-12-03 14:05 [harnais] PHASE FREE (discipline TDD suspendue) : P3a cycle 2 done

- 2026-12-03 14:05 [harnais] phase : tests -> free

- 2026-12-03 14:07 [harnais] phase : free -> tests

- 2026-12-03 14:08 [harnais] phase : tests -> impl

- 2026-12-03 14:10 [harnais] RETOUR EN PHASE TESTS depuis impl : P3a cycle 3: pin fingerprint after the move of the canonical form

- 2026-12-03 14:10 [harnais] phase : impl -> tests

- 2026-12-03 14:10 [harnais] PHASE FREE (discipline TDD suspendue) : P3a cycle 3 done: Issue, Verify, ephemeral signer, signer ports

- 2026-12-03 14:10 [harnais] phase : tests -> free

- 2026-12-03 16:17 [harnais] phase : free -> tests

- 2026-12-03 16:20 [harnais] phase : tests -> impl

- 2026-12-03 16:21 [harnais] PHASE FREE (discipline TDD suspendue) : signer-no-llm passes repository and negative controls; record P3b evidence

- 2026-12-03 16:21 [harnais] phase : impl -> free

- 2026-12-03 16:25 [harnais] phase : free -> tests

- 2026-12-03 16:26 [harnais] phase : tests -> impl

- 2026-12-03 16:26 [harnais] PHASE FREE (discipline TDD suspendue) : RPA cross-tenant rejection and existing evidence tests pass; record verification

- 2026-12-03 16:26 [harnais] phase : impl -> free

- 2026-12-03 16:31 [harnais] phase : free -> tests

- 2026-12-03 16:31 [harnais] phase : tests -> impl

- 2026-12-03 16:31 [harnais] RETOUR EN PHASE TESTS depuis impl : label the aggregate as a reported verification outcome, including statuses decided before solver execution

- 2026-12-03 16:31 [harnais] phase : impl -> tests

- 2026-12-03 16:32 [harnais] phase : tests -> impl

- 2026-12-03 16:32 [harnais] PHASE FREE (discipline TDD suspendue) : proof inspection labels and strict rejection tests pass

- 2026-12-03 16:32 [harnais] phase : impl -> free
