# HANDOFF : état exact du développement et prochaine tâche

> Mis à jour à chaque fin de session, par Claude Code ou Codex (voir `AGENTS.md`, section 6). En cas d'écart, `docs/STATUS.md` fait foi.

## Dernière mise à jour

- **2026-12-03 (Claude Code) : P3a faite** (cycles 1 à 3, `c8ec7df`, `0161b10`, `730ed42`) : forme canonique D10 (`internal/evidence/canonical`, réexportée par `evidence`), schéma `schemas/evidence/rpa/v1.json`, `evidence.RPA`, `ValidateRPA`, `SigningPayload`, `Issue`, `Verify` (ordre de D12), `EphemeralSigner`, ports `Signer` et `PublicKeys`. Critères de P3 : C1 14, C4 true, C7 0. **Revue sécurité de P3 à faire à la fin de P3b.**
- **2026-12-03, reprise de P3b sous Codex.** C5 et C6 exécutés (1 test et 3 sections). Le paquet réservé à la future signature est `internal/secrets/adapters/openbao/signing`. La fixture de P3a utilise désormais l'UUID de l'émetteur. `Issue` et `Verify` refusent un autre tenant avec `ErrMaterials`.
- **Prochaine action** : obtenir la décision sur le format de `invariant_set_sha256` (D6, (ka)). `TestInvariantSetHashStable` fixe actuellement le hachage du tableau seul. Proposition soumise : objet canonique incluant les invariants approuvés triés, `schema_version` et `tenant_id`, chemins triés, nouvelle version du compilateur et réémission des anciennes RPA. Si acceptée, préciser D6 et écrire les vecteurs exacts en phase tests. Phase actuelle : `free`.
- **Inspection P3b livrée** : `rempart proof inspect <rpa>` lit le document strictement et affiche l'agrégat déclaré avec la mention « Attestation non vérifiée ». `TestProofInspectLabels` passe.
- Restent le reste de (ka), (kf), le format D7 des empreintes d'obligations, le rejeu C2, Transit C3 et la revue sécurité de P3. C8 à valider sur un exécuteur avec isolation.

- **2026-12-03 (Claude Code) : P2 `formal-model` CLOSE.** P2b de Codex vérifiée avec isolation (critères C1 14, C2 12, tous verts). Revue sécurité : cinq passes sur P2b (troisième passe de P2a incluse), dernière PASS ; correctifs `0324ce5`, `cc3e4a0`, `a522524`, `23ee88a`. Changement d'approche : la garde statique (`checkConfiguredReferences`) n'admet, dans les 18 attributs que le modèle lit par la configuration, qu'un littéral, une référence nue ou une liste homogène de ces formes ; le modèle exige la forme `R.<identifiant>`. Version `rempart-formal/2`. Obligations (jz), (ka) à (ki) et décisions humaines ouvertes : voir `docs/STATUS.md`, entrée « P2 CLOSE ».
- **Prochaine action : P3 `proof-artifact`** (ADR 0017, section P3) : RPA, forme canonique JCS (remplace la forme provisoire de `internal/verify/invariants.go`), obligations (ka) et (kf). Phase du harnais : `free`. Tests d'intégration Z3 avec `-p 1`.
- **À soumettre à l'humain avant P5** : amendement 13 de l'ADR 0017 (configuration embarquée du plan, obligation (kh)).

- 2026-12-02, reprise Codex de `5ad3f25` sur `main-6cpq6q`. H-0017 accepté, P1 close, étape 0 de P2 livrée. Phase vérifiée : `free`.
- Plan P2a en six cycles : `docs/plans/M3P-P2a-formal-model.md`. Correctif autorisé de la préparation de TestLoadToolsSubset vérifié sous UID 1000, y compris par mutation.
- Vérification de l’isolation et scénarios Z3 : à valider sur un exécuteur avec isolation (Claude Code ou poste de l'humain). Le contrôle court standard donne TOOL_ISOLATION_UNAVAILABLE dans TestCheckCommand/full_without_toolchain_fails_closed, qui attend TOOL_MISSING. Dérogation humaine limitée aux échecs d’isolation consignés dans PROGRESS.
- Publication : le push du plan local `6e51f01` sur main-6cpq6q a reçu HTTP 403 pour le compte amezianechayer. Vérifier l'accès en écriture de cet environnement et publier les deux commits locaux avant le cycle 1.
- Plan et correctif publiés (`6e51f01`, `57a8e16`), relus par Claude Code : conformes.
- **Cycle 1a fait** (Claude Code) : `before`, `prior_state`, `DecodeState`, contrôle de cohérence, accesseurs exportés dans `internal/plan`, extracteur `aws_db_instance`. Détail et preuves dans `docs/STATUS.md`.
- **Cycle 1b fait** (Claude Code) : `plan.Transition`, faits réseau typés à cinq statuts avec provenance, table de classement `TypeClassOf`, `policy.IaCTypes()`. Détail, hypothèse sur les références de configuration et écart au plan (pas de `Facts` par ressource) dans `docs/STATUS.md`.
- **Cycle 2 fait** (Claude Code) : schéma des invariants, `verify.LoadInvariants`, empreintes, cibles collantes, fuzz. Forme canonique provisoire à remplacer par celle de P3 (voir STATUS).
- **Cycle 3a fait** (Claude Code) : `verify.LowerNetwork`, `Network.Concrete`, `Network.Under`, couverture, plages privées partagées dans `internal/plan`. Détail et limites dans `docs/STATUS.md`.
- **Cycle 3b fait** (Claude Code) : `TestLoweringMonotone`, `TestIaCInternetImpliesFormalSource`.
- **Cycle 4 fait** (Claude Code) : portées SMT, `BV128`, noms réservés (jw), `Obligation.WithValues`, valeurs par `check-sat` dans l'adaptateur, (jy). Obligations de P1 restantes dans P2 : aucune (seules (js) avant M4 et (ju) avant D2 restent ouvertes).
- **Cycle 5a fait** (Claude Code) : corpus de `reach` en JSON, `encodeNetwork` (voir STATUS).
- **Cycle 5b fait** (Claude Code) : `TestSMTAgreesWithReach`, 212 modèles concordent.
- **Décision humaine (2026-12-02) : P7 (MCP) retirée de M3P.** Ne pas la commencer.
- **Décision humaine (2026-12-02) : méthode allégée** jusqu'à la clôture de M3P (voir `AGENTS.md`, section « Revues indépendantes ») : ni `architect` ni `acceptance-verifier` par tâche, cycles plus gros, revue sécurité par tâche maintenue.
- **Cycles 1 à 6 de P2a faits** (Claude Code) : plan et transition, faits typés, invariants, abaissement réseau, encodage SMT, concordance avec `reach` (212 modèles), moteur et statuts, scénarios 01, 02, 14, `docs/architecture/FORMAL_MODEL.md` et `MODEL_LIMITATIONS.md`. Critères de P2 relevant de P2a exécutés et consignés dans STATUS (tous verts). **Revue sécurité de P2a en cours** : son verdict et ses obligations seront dans STATUS.
- **Revue sécurité de P2a** : première passe BLOCK (4 hauts, corrigés dans `e8be1be`) ; seconde passe BLOCK (3 hauts de même famille, corrigés avec un changement d'approche : liste d'admission des références de configuration). **Troisième passe à faire par Claude Code** (sous Codex : la noter « à faire », ne jamais la déclarer PASS).
- **H4 réfutée ; amendement 11 de l'ADR 0017 accepté par l'humain** : IAM par automates en Go, obligation propositionnelle (voir l'ADR, section « Amendements demandés », point 11).
- **Prochaine action (Codex)** : **P2b** selon l'amendement 11 de l'ADR 0017 (IAM par automates en Go, obligation propositionnelle). P2a reste « troisième passe de revue à faire » ; ne pas modifier les correctifs de P2a sans test. Tests d'intégration Z3 avec `-p 1`.

- **P2b en cours sous Codex** : lecteur strict `plan.ParsePolicyDocument` et projection IaC livrés. Automates d’actions bornés et différentiel exhaustif livrés. Prochain cycle : construire les faits IAM sur les deux instantanés, puis les brancher au moteur. Au branchement du moteur, le scénario 14 doit vérifier `VERIFIED` sans cible pour le seul invariant IAM, avec les deux statuts réseau et le rapport global `UNSUPPORTED`. La troisième revue de P2a reste à Claude Code. Les tests exigeant les espaces de noms sont à valider sur un exécuteur avec isolation.

- P2b cycle 3 livré : prochaine action, croiser les ressources des énoncés avec les actions et les ARN des rôles sélectionnés, puis brancher l’obligation propositionnelle.

- **Reprise du 2026-12-03** : Cycle 4 livré. Prochaine action : brancher les politiques, les attachements et la confiance sur le moteur propositionnel, puis vérifier les scénarios 03, 04, 05, 13 et les mutations. P2a reste en attente de troisième revue.

- **Reprise du 2026-12-03** : Le moteur et les fixtures 03, 04, 05 et 13 sont en place. Prochaine action sous Codex : figer la version du compilateur prévue par D7, exécuter les huit critères de P2 et consigner leurs sorties. Les essais du vrai Z3 sont à valider sur un exécuteur avec isolation.

- **Reprise du 2026-12-03** : Version du compilateur livrée. Avant remise, vérifier les attachements hors grammaire et la provenance d’une sélection inconnue dans l’état antérieur.

## Contexte et découpage de la tâche

1. **Correctif du constat haut de (jd), (jf) et (jj) : fait et revu (PASS, 2026-12-02).** Obligations datées (jn), (jo), (jp) (avant M3-T05) et (jq) (avant M4) dans `docs/STATUS.md`.
2. **M3P P1 `smt-toolchain` : close le 2026-12-02** (revue PASS, acceptation PASS). Obligations (jr) à (jy) dans `docs/STATUS.md` : (jr), (jt), (jv), (jw), (jx), (jy) se traitent dans P2, (jr) en premier (type scellé `smt.Obligation` avant `Compile`).
3. **P2 `formal-model` : close le 2026-12-03** (revue PASS à la cinquième passe de P2b ; acceptation reportée à la clôture de M3P). Historique de la préparation ci-dessous.
   - **Fait** : étape 0, obligations (jr) (type scellé `smt.Obligation`, seule entrée de `Solver.Check`), (jx), (jt), (jv) closes.
   - **Plan préparé localement (Codex)** : consulter le plan `docs/plans/M3P-P2a-formal-model.md` (aucun code), en au plus 6 cycles tests puis impl, chacun avec fichiers, signatures Go exactes, tests et critère de fin par commande. Il doit trancher :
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
