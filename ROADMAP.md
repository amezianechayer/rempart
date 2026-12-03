# ROADMAP : fonctionnalités terminées et restantes

> Vue synthétique, tenue à jour à chaque fin de tâche. Le détail fait foi ailleurs :
> - `docs/plans/ROADMAP-v3.md` : roadmap v3, matrice et analyse d'impact ;
> - `docs/plans/M3-overview.md` : fiches de M3 ;
> - `prompts/Mx.md` : critères de chaque jalon ;
> - ADR 0017 : M3P.
>
> État au 2026-12-03.

## Terminé

| Jalon | Contenu | Preuve |
|---|---|---|
| M0 (accepté le 2026-09-30) | Fondations, harnais, CI, evals, chiffrement des payloads Temporal, rédaction, `ModelProvider` | Tag `m0-done`, `docs/STATUS.md` |
| M1 (accepté le 2026-11-18) | L1 Intention : texte vers Intent IR, clarifications, evals `intent` (31 cas) | Tag `m1-done` |
| M2 (accepté le 2026-11-25) | L2 Conception sécurisée : graphe, CIDR déterministe, atteignabilité `reach`, STRIDE, moteur OPA embarqué (pack `design`), evals `design` | `docs/STATUS.md` (tag `m2-done` à poser par l'humain) |
| M3-T01 | Prérequis de M3 (barrière AST OPA, Makefile durci) | `docs/STATUS.md` |
| M3-T02 et T02b | Toolchain IaC verrouillée et vérifiée (`scripts/iac-tools.lock.json`), exécution confinée sous isolation (`internal/validate/toolexec`, ADR 0015) | idem |
| M3-T03 (T03a, T03c, T03b) | Chaîne `internal/validate` : garde statique, scanners (Checkov isolé, ADR 0016), plan hors ligne, décodeur `internal/plan`, `IaCInput`, pack `policies/iac` (11 contrôles), `rempart check` | Revue PASS (4e passe), acceptation PASS |
| M3P P0 | Audit, recherche, ADR 0017 (proposé), roadmap v3 | `docs/audit/`, `docs/research/`, `docs/decisions/0017-*.md`, `docs/plans/ROADMAP-v3.md` |
| M3P P1 | Z3 verrouillé, exécuté sous isolation, `internal/verify/smt` | Revue PASS, acceptation PASS |
| M3P P2 | Modèle formel : transition, faits typés, invariants, réseau (concordance `reach`), IAM par automates, statuts, scénarios 1 à 5, 13, 14 | Revue PASS (5e passe), critères verts, `docs/architecture/FORMAL_MODEL.md` |

## En cours ou bloqué

| Élément | État | Prochaine action |
|---|---|---|
| M3P P3 `proof-artifact` | P3a faite (canonisation, schéma RPA, `Issue`, `Verify`) ; P3b à faire | P3b : règle `signer-no-llm`, `TRUSTED_COMPUTING_BASE.md`, rejeu Z3, adaptateur OpenBao Transit ; puis revue sécurité de P3 |
| Amendement 13 de l'ADR 0017 (configuration embarquée du plan, obligation (kh)) | À décider par l'humain | Avant P5 |
| T231 (Deny créé dans le même plan) | Décision humaine ouverte | Recommandation : garder l'hypothèse affichée en M3P |
| Obligations issues de P2 : (jz), (ka) à (ki) | Ouvertes | Échéances dans `docs/STATUS.md` (entrée « P2 CLOSE ») ; (kj) [P6] issue de P3a |
| Proposition 0015 | À appliquer par l'humain | Nouvelle version des instructions permanentes |
| Obligations datées (jn), (jo), (jp) et (jq) | Ouvertes, issues des revues du 2026-12-02 | (jn), (jo) et (jp) avant M3-T05, (jq) avant M4 |
| H3-design bis | Baseline `design` à refaire par l'humain | Sans elle, `make verify` échoue |
| Propositions 0011, 0012, 0014 (CI) et 0013 (garde IaC) | À appliquer par l'humain | H-CI-2, H-CI-3 |

## Restant

| Jalon | Contenu |
|---|---|
| **M3P P3 à P6** | Attestation RPA signée et vérificateur ; autorisation (modes, usage unique, break-glass) ; exécuteur de confiance (adaptateur factice) ; CLI et `make pci-demo` ; MCP minimal retiré par décision humaine du 2026-12-02 (P7 non faite) |
| M3-T04 à T09 | Modules OpenTofu (réseau, cluster), `iacgen`, équivalence graphe et plan, boucle L3, evals IaC. Dettes à solder avant T04 : D16 (exceptions centrales), étage `test` du mode module |
| M4 | Plan, preuves (journal chaîné, RPA au cœur), runner réel en sandbox, application, retour arrière, commentaires de PR, premier adaptateur PostgreSQL (autorisations) |
| M5 | Inventaire en lecture seule, graphe réel, permissions effectives, chemins d'attaque ; IAM formel étendu ; sous-ensemble Azure |
| M6 | Remédiation fermée, dérive, FinOps ; assurance continue (invalidation des preuves, revérification incrémentale) |
| M7 | Clouds souverains (Scaleway, OVHcloud), conformité (NIS2, DORA, SecNumCloud, ISO 27001, CIS) avec attestations |
| M8 | Produit : web (E1 à E15), API publique, MCP complet sans application ni approbation, notifications |
| M9 | GCP, posture IA, identités non humaines |
| Après M9 | Datacenters, certificats de preuve indépendants, second solveur, benchmarks à grande échelle (un ADR par sujet) |
