# Innovation et avantage durable (M3P P0)

- Date : 2026-12-02. Ces hypothèses sont à confronter en découverte (section 12 du prompt v3) et aux recherches restantes de `COMPETITIVE_LANDSCAPE.md`.

## 1. Ce qui n'est pas un avantage

- **Le solveur.** AWS raisonne en SMT et en Datalog en production depuis 2018 (Zelkova, Tiros).
- **Les politiques sur plan.** Sentinel et OPA dans HCP Terraform, Spacelift et Pulumi CrossGuard les proposent déjà.
- **L'agent de provisionnement.** Pulumi Neo, Spacelift Intent et les agents de code se le disputent déjà.
- **La détection et la remédiation.** Wiz (Green Agent, Red Agent) les couvre, avec transmission à un agent de code.

## 2. Ce qui peut l'être, sous conditions mesurables

| Avantage candidat | Condition pour qu'il soit réel | Mesure |
|---|---|---|
| Liaison de bout en bout : état de référence, plan exact, invariants, attestation, autorisation à usage unique, exécution | Le runner refuse chacun des cas de la section 5.6 du prompt v3, et seul le runner a l'écriture | Scénarios MVP 6 à 12 ; scénario F en laboratoire (M4) |
| Invariants relationnels vérifiés sur la **transition**, pas sur l'état seul | Anti-vacuité, concordance avec `reach`, `UNSUPPORTED` explicite | `TestSMTAgreesWithReach`, mutations, scénarios 13 et 14 |
| Indépendance de l'agent | Même contrôle pour la CLI, la CI et le MCP ; décision sans LLM | P6, P7, evals d'injection sur `evals/verify/` |
| Indépendance du fournisseur (à terme) | Sous-ensembles formels Azure (M5), Scaleway et OVHcloud (M7), GCP (M9) | Un corpus par fournisseur |
| Client propriétaire des clés (mode runner) | Le plan de contrôle ne détient aucun identifiant d'écriture | Test existant de l'invariant produit (CLAUDE.md), à étendre en P5 |
| Preuves pour l'auditeur européen (DORA, NIS2) | Attestations versées aux rapports | M7 |

## 3. Ce que Rempart doit construire lui-même (aucune brique ouverte trouvée)

- Le modèle formel de la **transition d'un plan OpenTofu** (avant et après, valeurs inconnues), branché sur `IaCInput` et `internal/plan`.
- Le format d'attestation lié au plan exact (RPA), son vérificateur et le protocole d'autorisation à usage unique.
- L'exécuteur de confiance, avec ses refus typés.

## 4. Briques réutilisables (licence à vérifier à l'intégration)

- Z3 (MIT), en binaire.
- cvc5 (BSD 3 clauses), plus tard.
- Ed25519 et SHA-256 de la bibliothèque standard Go.
- Une canonisation JSON (RFC 8785) : à écrire en Go sur un sous-ensemble strict, ou à prendre d'une bibliothèque, licence vérifiée par ADR.

## 5. Risques sur la thèse

- **Les plateformes peuvent ajouter la liaison.** HCP Terraform et Spacelift peuvent ajouter une approbation liée au hash du plan, et HCP Terraform applique déjà des plans enregistrés. L'avantage tient alors à la vérification formelle des invariants et à l'indépendance du fournisseur et de la plateforme.
- **AWS peut exposer Zelkova et Tiros sur des plans.** `CheckNoNewAccess` s'appelle déjà avant attachement : la frontière n'est pas loin. L'avantage tient alors au multicloud et à la liaison avec l'exécution.
- **Les modèles peuvent rester trop étroits.** Un modèle trop étroit donne trop d'`UNSUPPORTED` pour être utile. Il faut mesurer le taux d'`UNSUPPORTED` sur des plans réels (benchmarks après le MVP).
