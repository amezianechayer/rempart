# PROGRESS : historique des modifications et résultats des tests

> Une entrée par session ou par tâche, la plus récente en haut. Résultats réels seulement : commande, code de retour, durée. Le journal détaillé (preuves, décisions, obligations) reste `docs/STATUS.md`, qui fait foi.

## 2026-12-03 : P3b, inspection locale d'une RPA

- `go test ./cmd/rempart -run '^TestProofInspectLabels$' -count=1` : rouge (commande absente, code 2), puis rc=0. Quatre refus vérifiés : double clé, champ inconnu, valeur après le document, fichier dépassant 64 Kio.
- `go run ./cmd/rempart proof inspect cmd/rempart/testdata/unverified-rpa.json` : rc=0, « Attestation non vérifiée », « Résultat agrégé déclaré : VERIFIED », « Certificat de preuve : absent ». La signature de la fixture contient 64 octets nuls.
- `make -f Makefile verify-quick` : rc=2, compilation réussie, lint `0 issues.`. Unique échec : `TestCheckCommand/full_without_toolchain_fails_closed`, sortie `check_test.go:151: no toolchain: exit 1, ok false, findings [{Code:TOOL_ISOLATION_UNAVAILABLE Severity:critical Source:rempart}]; want 1, false, TOOL_MISSING`. À valider sur un exécuteur avec isolation.

## 2026-12-03 : P3b, contrôle du tenant des invariants

- `go test ./internal/evidence -run '^TestRPAInvariantTenantBinding$' -count=1` : rouge, `Issue` et `Verify` renvoyaient tous deux une erreur nulle pour un UUID différent. Après correction, `go test ./internal/evidence/... -count=1` : rc=0 pour les deux paquets. C1 relancé avec la commande de l'ADR : `14`.
- `make -f Makefile verify-quick` : rc=2, compilation réussie, lint `0 issues.`. Unique échec : `TestCheckCommand/full_without_toolchain_fails_closed`, sortie `check_test.go:151: no toolchain: exit 1, ok false, findings [{Code:TOOL_ISOLATION_UNAVAILABLE Severity:critical Source:rempart}]; want 1, false, TOOL_MISSING`. À valider sur un exécuteur avec isolation.

## 2026-12-03 : P3b, séparation du signataire et base de confiance

- `go test ./internal/archtest -run '^TestSignerNoLLM$' -count=1` : rouge, `undefined: linksSignerAndLLM`, puis vert (5 contrôles synthétiques et dépendances des commandes). Le filtre C5 rend `1`. Le contrôle C6 rend `3`.
- `make -f Makefile verify-quick` : rc=2, compilation réussie, lint `0 issues.`. Unique échec de la suite courte : `TestCheckCommand/full_without_toolchain_fails_closed`, sortie `check_test.go:151: no toolchain: exit 1, ok false, findings [{Code:TOOL_ISOLATION_UNAVAILABLE Severity:critical Source:rempart}]; want 1, false, TOOL_MISSING`. À valider sur un exécuteur avec isolation.
- `make -f Makefile opa-test` : `PASS: 226/226`. Le test long `TestPackageDirsRealModule` rencontre un faux répertoire VCS de l'environnement dans `/tmp` (`error obtaining VCS status: exit status 128`). Relancé dans un répertoire temporaire Git initialisé : rc=0. Avec ce même TMPDIR, `make -f Makefile arch-test` entier : rc=0, paquet archtest en 22,761 s et workflowcheck réussi.

## 2026-12-03 : P3a, canonisation, schéma RPA, émission et vérification (Claude Code)

- Cycles 1 à 3 en tests puis impl. `go test ./internal/evidence/... ./internal/verify/ -count=1` rc=0 ; `golangci-lint run ./internal/evidence/... ./internal/secrets/... ./internal/verify/...` `0 issues.` ; `make -f Makefile verify-quick` rc=0 après chaque cycle.
- Critères de P3 : C1 `14`, C4 `true`, C7 `0`. C2, C3, C5, C6 relèvent de P3b.

## 2026-12-03 : P2 close, revues de P2b (Claude Code)

- Vérification de P2b avec isolation : `REMPART_REQUIRE_SANDBOX=1 go test -p 1 -tags=integration ./internal/verify/... -count=1` rc=0 ; critères P2 : C1 14, C2 12, C3 rc=0, C4 rc=0 (`opa-test` 226/226), C5 rc=0, C6 true, C7 0, C8 rc=0.
- Revue sécurité : passes 1 à 4 BLOCK (hauts T228 à T230, T234, T235, T238, T240), corrigées en tests puis impl (`0324ce5`, `cc3e4a0`, `a522524`, `23ee88a`) ; passe 5 PASS.
- Après chaque correctif : `make -f Makefile verify-quick` rc=0. `isolation setup step q` vu trois fois (`TestSMTAgreesWithReach`, `TestZ3RealSat`), vert à chaque relance, obligation (ke).

## 2026-12-03 : P2b, version du compilateur

- `TestModelCompilerVersion` rouge sur `undefined: ModelCompilerVersion`, puis vert avec `go test ./internal/verify -run '^TestModelCompilerVersion$' -count=1`. `golangci-lint run ./internal/verify/...` : `0 issues.`.
- `make -f Makefile verify-quick` : rc=2, lint `0 issues.`. Seul échec `TestCheckCommand/full_without_toolchain_fails_closed`, sortie `check_test.go:151: no toolchain: exit 1, ok false, findings [{Code:TOOL_ISOLATION_UNAVAILABLE Severity:critical Source:rempart}]; want 1, false, TOOL_MISSING`. À valider sur un exécuteur avec isolation.

## 2026-12-03 : P2b, moteur propositionnel et scénarios

- Rouge initial : `TestIAMCompileScenarios` donnait `03: 0 obligations`, les trois contrôles de couverture étaient vides. Un autre test a reproduit la perte de provenance du Deny inconnu. Après correction, `go test ./internal/plan/... ./internal/policy/... ./internal/verify/... -count=1` : rc=0 sur huit paquets. `golangci-lint run ./internal/verify/...` : `0 issues.`.
- `REMPART_REQUIRE_SANDBOX=1 go test -tags=integration -p 1 ./internal/verify/...` avec sélection des scénarios IAM, des mutations, du scénario 14 et du différentiel : `TestScenario14UnsupportedExplicit` passe. `TestScenario03SafeIAMChange`, `TestScenario04IAMViolation`, `TestScenario05UnknownStatus`, `TestScenario13IncoherentModelNeverSucceeds`, `TestMutationAntiVacuityDetected`, `TestMutationConstraintDropDetected` et `TestIAMAutomataAgainstZ3` échouent à la sonde avec `isolation unavailable (helper start refused: namespaces unavailable) and REMPART_REQUIRE_SANDBOX=1`. Essai du scénario 03 sur l’hôte : `isolation unavailable (helper setup failed) and REMPART_REQUIRE_SANDBOX=1`. À valider sur un exécuteur avec isolation.
- `make -f Makefile verify-quick` : rc=2, lint `0 issues.`. Seul échec `TestCheckCommand/full_without_toolchain_fails_closed`, sortie `check_test.go:151: no toolchain: exit 1, ok false, findings [{Code:TOOL_ISOLATION_UNAVAILABLE Severity:critical Source:rempart}]; want 1, false, TOOL_MISSING`. À valider sur un exécuteur avec isolation.

## 2026-12-03 : P2b, intersection des actions et ressources

- `go test ./internal/verify/iam -run 'TestIAM(ResourceDifference|EscalationRoleScope)' -count=1` : rouge sur `undefined: PermissionWitness` avant implémentation. `go test ./internal/verify/iam ./internal/plan -count=1` : deux paquets verts. `golangci-lint run ./internal/verify/iam` : `0 issues.`.
- `make -f Makefile verify-quick` : rc=2, lint `0 issues.`. Seul échec `TestCheckCommand/full_without_toolchain_fails_closed`, sortie `check_test.go:151: no toolchain: exit 1, ok false, findings [{Code:TOOL_ISOLATION_UNAVAILABLE Severity:critical Source:rempart}]; want 1, false, TOOL_MISSING`. À valider sur un exécuteur avec isolation.

## 2026-12-02 : M3P P2b, faits IAM des instantanés (Codex)

- `go test ./internal/plan -run '^TestIAM' -count=1` : rouge sur `r.ARN undefined`, le type `IAMFacts` était vide. Le deuxième test ciblé a reproduit la perte des politiques calculées inconnues et la confusion du nom de rôle `local` avec une cible de routage.
- `go test ./internal/plan/... ./internal/verify/... -count=1` après correctif : rc=0 sur cinq paquets. Les documents formels conservent les attributs de provenance, l’ordre des énoncés, la présence de conditions et les valeurs en grammaire fermée. Les politiques calculées inconnues restent visibles.
- `make -f Makefile verify-quick` : rc=2, lint sans constat, seul échec `TestCheckCommand/full_without_toolchain_fails_closed` : `check_test.go:151: no toolchain: exit 1, ok false, findings [{Code:TOOL_ISOLATION_UNAVAILABLE Severity:critical Source:rempart}]; want 1, false, TOOL_MISSING`. À valider sur un exécuteur avec isolation.

## 2026-12-02 : M3P P2b, automates d’actions (Codex)

- `go test ./internal/verify/iam -count=1` avant implémentation : rc=1, `undefined: Patterns`, `undefined: ActionWitness`. Après implémentation : trois tests verts, dont 100 comparaisons à une énumération exhaustive sur un alphabet réduit, les deux monotonies et le refus explicite au dépassement de borne.
- `golangci-lint run ./internal/verify/iam ./internal/verify/adapters/z3` : `0 issues.`
- `REMPART_REQUIRE_SANDBOX=1 go test -tags=integration -p 1 ./internal/verify/adapters/z3 -run '^TestIAMAutomataAgainstZ3$' -count=1 -v` : rc=1, `TestIAMAutomataAgainstZ3: isolation unavailable (helper start refused: namespaces unavailable) and REMPART_REQUIRE_SANDBOX=1`. À valider sur un exécuteur avec isolation.
- `make -f Makefile verify-quick` : rc=2, lint sans constat, seul échec `TestCheckCommand/full_without_toolchain_fails_closed` : `check_test.go:151: no toolchain: exit 1, ok false, findings [{Code:TOOL_ISOLATION_UNAVAILABLE Severity:critical Source:rempart}]; want 1, false, TOOL_MISSING`. À valider sur un exécuteur avec isolation.

## 2026-12-02 : M3P P2b, lecteur de politiques IAM (Codex)

- Base de reprise `fd41108`. Le premier cycle porte sur le lecteur et sur la projection du pack IaC.
- `go test ./internal/plan ./internal/policy -run 'TestPolicy(DocumentStrict|WildcardProjection)' -count=1` avant implémentation : rc=1, `undefined: ParsePolicyDocument`. Le test de caractérisation du pack passait déjà.
- `go test ./internal/plan/... ./internal/policy/... -count=1` après implémentation : rc=0 sur les quatre paquets. `make -f Makefile opa-test` : `PASS: 226/226`.
- Précontrôle : `REMPART_REQUIRE_SANDBOX=1 go test -tags=integration -p 1 ./internal/verify/... -run '^TestScenario(01SafeNetworkChange|14UnsupportedExplicit)$' -count=1 -v` : rc=1. `TestScenario14UnsupportedExplicit` passe. `TestScenario01SafeNetworkChange` échoue avec `isolation unavailable (helper start refused: namespaces unavailable) and REMPART_REQUIRE_SANDBOX=1`. À valider sur un exécuteur avec isolation.
- `make -f Makefile verify-quick` avec accès aux sockets de boucle locale : rc=2, construction réussie, lint `0 issues.`. Seul échec : `TestCheckCommand/full_without_toolchain_fails_closed`, sortie `check_test.go:151: no toolchain: exit 1, ok false, findings [{Code:TOOL_ISOLATION_UNAVAILABLE Severity:critical Source:rempart}]; want 1, false, TOOL_MISSING`. À valider sur un exécuteur avec isolation. Le premier lancement refusait aussi les sockets des tests HTTP et Temporal. Ces tests passent au second lancement.

## 2026-12-02 : M3P P2a, deux passes de revue sécurité corrigées (Claude Code)

- **Revue** : première passe BLOCK (4 hauts), seconde passe BLOCK (3 hauts de même famille), tous corrigés et reproduits par des tests d'intégration sur le vrai Z3 ; troisième passe à faire.
- **H4 réfutée**, amendement 11 de l'ADR 0017 accepté par l'humain (IAM par automates en Go).
- **Tests** :

  | Commande | Résultat |
  |---|---|
  | `go test ./internal/plan/... ./internal/policy/... ./internal/verify/... -count=1` | ok |
  | `REMPART_REQUIRE_SANDBOX=1 go test -p 1 -tags=integration ./internal/verify/... -count=1` | ok (41 s) |
  | `make -f Makefile opa-test` | PASS 226/226 |
  | `make -f Makefile verify-quick` | rc=0 |

## 2026-12-02 : M3P P2a cycles 4 à 6 et critères (Claude Code)

- **Livré** : grammaire SMT à portées et valeurs par `check-sat` ; encodage SMT de `reach` et corpus partagé ; concordance (212 modèles) ; moteur, statuts, contre-exemples ; scénarios 01, 02, 14 ; documents du modèle et de ses limites. P7 retirée et méthode allégée, par décision humaine.
- **Critères de P2 (part P2a)** :

  | Critère | Résultat |
  |---|---|
  | 1 (tests unitaires) | 13 (14e en P2b) |
  | 2 (intégration, vrai Z3) | 6 (6 autres en P2b) |
  | 3 (fuzz 60 s) | rc=0 |
  | 4 (`policy`, `reach`, `opa-test`) | rc=0, 222/222 |
  | 5 (sources de `reach` inchangées) | rc=0 |
  | 6 (schéma des invariants) | `true` |
  | 7 (aucune dépendance LLM) | 0 |
  | 8 (`verify-quick`) | rc=0 |

## 2026-12-02 : M3P P2a cycle 5b, P7 retirée (Claude Code)

- **Livré** : concordance SMT et `reach` vérifiée ; P7 retirée de M3P par décision humaine.
- **Tests** :

  | Commande | Résultat |
  |---|---|
  | `REMPART_REQUIRE_SANDBOX=1 go test -tags=integration ./internal/verify/ -run '^TestSMTAgreesWithReach$' -v` | PASS, 212 modèles, 38 s |
  | `make -f Makefile verify-quick` | rc=0 |

## 2026-12-02 : M3P P2a cycle 5a (Claude Code)

- **Livré** : corpus de `reach` en JSON, encodage SMT de `reach`.
- **Tests** :

  | Commande | Résultat |
  |---|---|
  | `go test ./internal/graph/reach/ -count=1` | ok (11 sous-cas de `TestReachDenyOverridesAllow`) |
  | critère 5 de P2 (`git diff --quiet 387fcc8 -- ...`) | rc=0 |
  | `go test ./internal/verify/ -count=1` | ok |
  | `make -f Makefile verify-quick` | rc=0 |

## 2026-12-02 : M3P P2a cycle 4 (Claude Code)

- **Livré** : portées SMT, vecteurs de 128 bits, noms réservés (jw), valeurs par `check-sat`, contrôle des dépendances par `go list -deps` (jy).
- **Tests** :

  | Commande | Résultat |
  |---|---|
  | `REMPART_REQUIRE_SANDBOX=1 go test ./internal/verify/... -count=1` | ok |
  | `REMPART_REQUIRE_SANDBOX=1 go test -tags=integration ./internal/verify/adapters/z3/ -run TestZ3Real -v` | 6 PASS |
  | `go test ./internal/archtest/ -run '^TestVerifyNoCloud$' -v` | PASS (3 sous-tests) |
  | `make -f Makefile verify-quick` | rc=0 |

## 2026-12-02 : M3P P2a cycle 3b (Claude Code)

- **Livré** : deux tests de propriété de l'abaissement.
- **Tests** :

  | Commande | Résultat |
  |---|---|
  | `go test ./internal/verify/ -run 'TestLoweringMonotone\|TestIaCInternetImpliesFormalSource' -rapid.checks=2000 -v` | 2 PASS |
  | `make -f Makefile verify-quick` | rc=0 |

## 2026-12-02 : M3P P2a cycle 3a (Claude Code)

- **Livré** : abaissement réseau N1 à N4, couverture, plages privées partagées.
- **Tests** :

  | Commande | Résultat |
  |---|---|
  | `go test ./internal/verify/ -count=1` | ok |
  | `go test ./internal/policy/... ./internal/plan/ -count=1` | ok |
  | `make -f Makefile verify-quick` | rc=0 |

## 2026-12-02 : M3P P2a cycle 2 (Claude Code)

- **Livré** : `schemas/invariants/v1.json`, `verify.LoadInvariants`, empreintes d'invariant et d'ensemble, cibles collantes.
- **Tests** :

  | Commande | Résultat |
  |---|---|
  | `go test ./internal/verify/ -count=1 -v` | 4 PASS (26 sous-cas de refus) |
  | `go test ./internal/verify/ -run '^$' -fuzz '^FuzzLoadInvariants$' -fuzztime 60s` | PASS, rc=0 |
  | critère 6 de P2 (jq sur le schéma) | `true` |
  | `make -f Makefile verify-quick` | rc=0 |

## 2026-12-02 : M3P P2a cycle 1b (Claude Code)

- **Livré** : `plan.Transition`, faits réseau typés, table de classement, `policy.IaCTypes()`.
- **Tests** :

  | Commande | Résultat |
  |---|---|
  | `go test ./internal/plan/ ./internal/policy/ -count=1` | ok |
  | `golangci-lint run ./internal/plan/ ./internal/policy/` | 0 issues |
  | `make -f Makefile verify-quick` | rc=0 |

## 2026-12-02 : M3P P2a cycle 1a (Claude Code)

- **Livré** : `before` et `prior_state` décodés, `DecodeState`, contrôle de cohérence, accesseurs exportés dans `internal/plan`, extracteur `aws_db_instance`.
- **Tests** :

  | Commande | Résultat |
  |---|---|
  | `go test ./internal/plan/ ./internal/policy/... -count=1` | ok |
  | `make -f Makefile opa-test` | PASS 222/222 |
  | `make -f Makefile verify-quick` | rc=0 |
  | `REMPART_REQUIRE_SANDBOX=1 go test -tags=integration ./internal/validate/ ./cmd/rempart/ ./internal/plan/` | ok (167 s, 8 s, 0,2 s) |

## 2026-12-02 : préparation de TestLoadToolsSubset sous UID 1000

- Plan en commit local `6e51f01`. `git push origin main-6cpq6q` : rc=128, HTTP 403. La vérification des droits de push de l’environnement ne confirme pas l’accès.
- Tests en phase tests. `go test -count=1 -run '^TestLoadToolsSubset$' ./internal/validate` : rc=0 (0,061 s). Mutation isolée avec `go test -overlay`, comparaison d'empreinte désactivée dans une copie temporaire de copyChecked : rc=1, `solver_lock_test.go:96: z3 changed in the cache accepted`. Commande initiale sans overlay : rc=0 (0,049 s).
- `go test -short ./...` avec REMPART_REQUIRE_SANDBOX absent : rc=1. Unique échec : `TestCheckCommand/full_without_toolchain_fails_closed` dans cmd/rempart. Sortie exacte :

      check_test.go:151: no toolchain: exit 1, ok false, findings [{Code:TOOL_ISOLATION_UNAVAILABLE Severity:critical Source:rempart}]; want 1, false, TOOL_MISSING

- `make -f Makefile verify-quick` standard : rc=2, build réussi, lint `0 issues.`, seul échec du test court ci-dessus. Vérification du workspace comprenant le plan et le correctif avant leurs deux commits séparés.
- Contrôle standard relancé après le commit du plan, avant le commit du correctif : rc=2, même sous-test et même message, lint `0 issues.`.
- `go test -short -v ./internal/verify/adapters/z3` : rc=0, six tests TestZ3Adapter* en SKIP (MissingBinary, WrongVersion, CorruptOutput, OutputTooLarge, Checksum, Nominal). Les tests du Z3 réel portent le tag integration.

## 2026-12-02 : plan P2a local et diagnostic de la vérification initiale (Codex)

Configuration : branche `main-6cpq6q`, HEAD `5ad3f25`, Go 1.27.4, golangci-lint 2.14.0, UID 1000. Le plan est documentaire ; aucun verdict de revue ou d'acceptation.

| Commande | Résultat observé |
|---|---|
| `python3 .claude/bin/rempart-state show` | `jalon=- phase=free` |
| `make -f Makefile verify-quick` | rc=2 au test court. Compilation réussie et lint : `0 issues.` |
| `make -f Makefile opa-test` (lancé séparément) | rc=0, `PASS: 222/222`. |
| `REMPART_REQUIRE_SANDBOX=1 make -f Makefile verify-quick` (GOMAXPROCS=2) | rc=2. Build et lint verts ; échec des paquets cmd/rempart, internal/validate, internal/validate/toolexec et internal/verify/adapters/z3. Les paquets archtest et llm/redact passent dans cette exécution. |
| `REMPART_REQUIRE_SANDBOX=1 go test -count=1 -tags=integration -run '^TestZ3RealSat$' ./internal/verify/adapters/z3` | rc=1, 0,064 s ; `helper start refused: namespaces unavailable`. Aucune mesure du solveur. |
| `REMPART_REQUIRE_SANDBOX=1 go test -count=1 -run '^TestCheckCommand$/^full_without_toolchain_fails_closed$' ./cmd/rempart` | rc=1, 0,208 s même hors sandbox de commandes. Obtient TOOL_ISOLATION_UNAVAILABLE, attend TOOL_MISSING. |
| `REMPART_REQUIRE_SANDBOX=1 go test -count=1 -run '^TestLoadToolsSubset$' ./internal/validate` | rc=1, 0,027 s ; solver_lock_test.go:89, permission denied lors de la réécriture de la fixture 0500. |
| `go test -count=1 -run '^TestDevEnvScript$/^repository$/^scripts_mode_755$' ./internal/archtest` | rc=0, 0,005 s après restitution du mode local 0755 de postgres-init.sh, que le checkout sous umask 0077 avait restreint. |
| `go test -count=1 -run '^(TestStructuredDecodeBounded\|TestRedactReviewFindings)$' ./internal/llm/redact` | rc=0, 7,826 s pour le paquet en exécution isolée (GOMAXPROCS=2). Les deux tests avaient dépassé leurs délais lors du premier passage concurrent. |

L'essai de création d'espaces de noms avec un conteneur Debian local non privilégié retourne également « Operation not permitted ». Pour la reprise, voir HANDOFF.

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
