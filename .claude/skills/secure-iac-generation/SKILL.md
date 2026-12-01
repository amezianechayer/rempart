---
name: secure-iac-generation
description: Génération et validation d'IaC OpenTofu sécurisée pour Rempart (modules internes, composition typée, garde statique, chaîne fmt/init/validate/tflint/checkov/trivy, plan hors ligne, pack policies/iac du moteur OPA embarqué, findings normalisés, équivalence graphe/plan, état chiffré, FinOps). À utiliser pour toute tâche touchant les boucles L3, L7, L8, L10, les modules dans modules/, internal/iacgen, internal/validate, internal/plan, ou tout fichier .tf, même une petite modification.
---

# Génération IaC sécurisée

## Références et outils
- `scripts/validate.sh [--module] <dossier_iac> <dossier_sortie>` : appelle `rempart check --json` et écrit `report.json`, `findings.json`, `fingerprint.txt` et `score.txt` ; il ne lance aucun outil lui-même (ADR 0015, écart E5). Un outil absent ou en échec donne un finding critique ; garde statique seule par `rempart check --static`.
- `scripts/normalize_findings.py` : tofu validate, tflint, Checkov, Trivy et findings de Rempart ; sévérité inconnue critique ; empreinte en netstrings de `loopsdomain` ; même sortie que `internal/validate.Normalize` sur les mêmes sorties brutes (`TestNormalizeParityWithScript`). Les exceptions centrales seront appliquées avec `modules/scanner-exceptions.json` (D16).
- Contrat d'un module interne : `references/module-contract.md`

## Principe : assembler plutôt qu'inventer
Le proposeur de L3 est déterministe : `iacgen.Compile` traduit le graphe en composition typée de modules internes épinglés, rendue en HCL par Go, sans aucun texte libre. Le HCL libre (`modules_plus_freeform`) exige un ADR. Un bloc `extra` qui revient dans trois compositions devient un candidat module (ADR).

## Ordre de la chaîne
1. Équivalence de composition (Go, avant le rendu).
2. Garde statique sur l'arbre analysé (`hclsyntax`), en liste blanche : fichiers, blocs, attributs de provider, sources de données, fonctions. Annotations de scanner et fichiers de configuration refusés. Aucun outil sur un arbre refusé.
3. `tofu fmt -check -recursive`.
4. `tofu init -backend=false -input=false -lockfile=readonly` sur le miroir de providers seul, puis `tofu validate -json`.
5. En parallèle : `tflint --format json` (rulesets du verrou, jamais `--init`), `checkov -d . -o json --skip-download`, `trivy config --format json` (règles embarquées).
6. Plan hors ligne : `tofu plan -refresh=false -lock=false -input=false -out` sur un état vide éphémère, sans identifiant, réseau coupé (`rempart_offline_plan`), puis `tofu show -json`.
7. Pack `policies/iac` du moteur OPA embarqué, sur `IaCInput` (faits extraits du plan en Go).
8. **Équivalence graphe/plan** (`internal/plan/equivalence`) : chaque ressource du plan correspond à un nœud ou une arête du graphe validé ; aucune ressource orpheline, aucune permission IAM, règle réseau ou exposition absente du graphe. C'est la barrière qui empêche d'ajouter discrètement quelque chose. Rattachement par adresse de module, jamais par nom ni étiquette ; tout le graphe réalisé.
9. Coût : `not_evaluated` en L3 ; bloquant en L4 sur le plan réel ; Infracost seulement dans `scripts/sandbox.sh`, avec la clé de l'humain.

Arrêt au premier étage bloquant. Échec fermé : outil absent, somme fausse ou sortie illisible donnent un finding critique. Chaque outil tourne par `toolexec`, dans l'isolation complète de l'ADR 0015.

## Interdits
Pour tout candidat (composition compilée, réparée ou initiale) :
- aucune annotation d'exception (`checkov:skip`, `trivy:ignore`, `tflint-ignore`, `tfsec:ignore`, `#nosec`, dans tout commentaire et toute casse ; la garde les cherche dans tout le texte des fichiers HCL, chaînes comprises, car Checkov lit ses annotations sur les lignes brutes) ;
- aucun fichier de configuration de scanner.

Une exception exige une entrée de `modules/scanner-exceptions.json` (outil, check, module, adresse, justification, expiration de 180 jours au plus, approbateur humain). Elle ne couvre que les findings de scanners sur le code des modules et figure dans le rapport.
- Mettre un secret, une clé ou un mot de passe en dur. Références OpenBao uniquement.
- Désépingler une version de provider ou de module.

## État
Le bundle ne contient ni `backend`, ni `cloud`, ni `encryption`, ni `terraform_remote_state`. L'exécutant fournit backend et chiffrement (`TF_ENCRYPTION`) : l'humain en M3, le runner en M4. L3 planifie sur un état vide éphémère. En mode runner, l'état vit côté client : distant par tenant et environnement, chiffré, verrouillé, versionné.

## FinOps (L10)
Chaque changement porte son delta de coût, calculé hors du plan de contrôle et bloquant en L4 sur le plan réel. Les recommandations d'économie (redimensionnement, réservations, arrêt hors heures en dev) passent par la même chaîne et ne doivent violer aucune politique de sécurité.
