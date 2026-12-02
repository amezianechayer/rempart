# Vérification formelle : état de l'art utile à Rempart (M3P P0)

- Date : 2026-12-02. Recherche bornée. Toute affirmation sans source est signalée comme connaissance générale à vérifier.

## 1. Fondations

| Travail | Ce qu'il établit | Usage pour Rempart | Source |
|---|---|---|---|
| Proof-Carrying Code (Necula) | Un hôte vérifie qu'un programme d'une source non fiable est sûr, sans faire confiance au producteur | Origine du terme PCI. Chez Rempart, le changement porte une **attestation signée** (pas un certificat vérifiable par un tiers, règle d'honnêteté 4) | Necula, POPL 1997, pp. 106-119, DOI 10.1145/263699.263712 ([résumé CMU](https://www.cs.cmu.edu/%7Efox/foxnet/papers/necula-popl97.abstract)) |
| Proof-Carrying Authentication (Appel, Felten) | Le client construit la preuve, le serveur la vérifie seulement | Modèle de l'autorisation : le runner vérifie, il ne décide pas | Appel, Felten, CCS 1999 ([Princeton](https://www.cs.princeton.edu/~appel/fpcc.html)) |
| Zelkova | Politiques AWS traduites en SMT ; problème PSPACE-complet ; usage industriel massif | Valide l'approche SMT pour l'IAM et la comparaison de politiques | FMCAD 2018 ([PDF](https://cs.utexas.edu/~hunt/FMCAD/FMCAD18/papers/paper3.pdf)) |
| Tiros | Atteignabilité réseau statique, combinant Datalog (Soufflé), MonoSAT et Vampire | Le réseau peut se traiter en Datalog ou par atteignabilité de graphe, pas forcément en SMT | CAV 2019 ([PDF](https://cdn.amazon.science/3c/1d/f40c8400440ab085e8bd77b61e45/reachability-analysis-for-aws-based-networks.pdf)) |
| Cedar (vérification guidée) | Modèles Lean, preuves mécanisées, **tests différentiels** du code de production contre le modèle | Méthode retenue pour la correction du modèle : différentiel SMT contre `reach`, propriétés, mutations | arXiv 2407.01688 ([lien](https://arxiv.org/abs/2407.01688)) |

## 2. Solveurs

| Solveur | Licence | Points pertinents | Source |
|---|---|---|---|
| Z3 | MIT | Binaires officiels sur la page des releases GitHub. Dernière version stable **à confirmer** : les sources se contredisent (4.15.x, mentions de 5.x non vérifiées). À fixer en P1 sur la page des releases | [README](https://raw.githubusercontent.com/Z3Prover/z3/master/README.md), [releases](https://github.com/Z3Prover/z3/releases) |
| cvc5 | BSD 3 clauses | Production de preuves (Alethe, LFSC, Lean 4), donc piste vers des certificats vérifiables indépendamment (après M9) | [cvc5](https://cvc5.github.io), Barbosa et al., TACAS 2022 |

**Décisions qui en découlent (recommandations pour l'ADR 0017)** :
- **Z3 en binaire épinglé**, sous `toolexec`, entrée SMT-LIB2 en texte. Pas de cgo (interdit par `internal/archtest`) ni de binding tiers. Le texte SMT est l'obligation, hachée et rejouable.
- **cvc5 plus tard**, en second solveur différentiel puis pour les certificats.

## 3. Choix de modélisation pour le MVP

- **Réseau** : la sémantique « allow moins deny » de `internal/graph/reach` (ADR 0010) est une sémantique d'atteignabilité ensembliste. L'encoder en SMT sur des intervalles de ports et des préfixes CIDR, en bitvecteurs 32 bits, est classique. Il faut seulement prouver que l'encodage **concorde** avec `reach`, par un test différentiel. Le précédent de Tiros montre que Datalog suffirait. La recherche de contre-exemples sur une transition, avec des valeurs inconnues libres, justifie cependant le SMT.
- **IAM** : le sous-ensemble « Allow et Deny explicites, jokers d'action, sans condition » s'encode en logique propositionnelle sur des chaînes, avec motifs à joker. Les conditions donnent `UNSUPPORTED` (pas de simplification silencieuse), comme le prévoit la section 5.3 du prompt v3.
- **Anti-vacuité** : vérifier la satisfaisabilité de `État ∧ Transition` avant `¬Invariant`. C'est une pratique standard contre les preuves vacues, et elle se teste par mutation.
- **Valeurs inconnues** (`after_unknown`) : variables libres. Elles rejoignent la lecture « la moins sûre » du pack `iac` (revue de M3-T03b), mais par quantification plutôt que par valeur imposée.

## 4. Datalog, Alloy, TLA+, Lean

| Outil | Besoin précis où il servirait | Décision proposée |
|---|---|---|
| Datalog (Soufflé) | Graphe de permissions IAM transitif (AssumeRole en chaîne) en M5 | À étudier en M5, pas au MVP |
| TLA+ | Protocole d'autorisation et d'exécution (usage unique, expiration, révocation, concurrence) | Spécification courte recommandée en P4 si le temps le permet ; sinon après M3P. Connaissance générale, non recherchée en profondeur |
| Alloy | Modèle relationnel de l'autorisation | Redondant avec TLA+ pour ce besoin |
| Lean | Certificats et preuves du compilateur d'invariants | Après M9 |

## 5. Recherches restantes

- Publication de VPC Reachability Analyzer (Springer, DOI 10.1007/978-3-030-81688-9_39) : non lue.
- Encodages SMT des politiques IAM publiés hors AWS (corpus de test) : non recherchés.
- Dernière version stable de Z3, son asset Linux x64 et sa somme : à relever en P1.
- Méthodes de vérification incrémentale (assomptions et push/pop de Z3) : non recherchées, utiles en M6.
