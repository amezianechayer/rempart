# Proposition 0012 : outils IaC en CI (ADR 0014, M3-T03)

- Date : 2026-12-02
- Statut : proposé, **à appliquer par l'humain** (`.github/` est protégé). Étape H-CI-2 de `docs/plans/M3-overview.md`, à la fin de M3-T03.
- Patch : `docs/proposals/0012-ci-outils-iac.patch`. Il touche `.github/workflows/verify.yml` et son test d'architecture `internal/archtest/ci_test.go`, qui fige la forme du job et doit changer dans le même commit.
  - Vérifié par l'agent sur la tête de `main-6cpq6q` : le patch s'applique (`git apply --check`).
  - Dans une copie de travail jetable patchée, `go test ./internal/archtest/` est vert. Il l'est aussi sur le dépôt non patché.
- Origine : ADR 0014 (D2, D6), ADR 0016 (Checkov) ; menaces T8, T142, T157.
- **Ordre avec les propositions 0011 et 0014** (en attente de l'humain) : elles modifient aussi `verify.yml` et `ci_test.go`, au même endroit (après l'installation de golangci-lint). Les trois patchs ne s'empilent pas tels quels. Appliquer d'abord celle que l'humain choisit, puis demander à l'agent de régénérer les suivantes sur la nouvelle tête. Appliquée seule, celle-ci ne dépend d'aucune autre.

## Pourquoi

1. **Tests d'intégration des outils.** `make verify` lance les tests d'intégration de `internal/validate` et de `cmd/rempart` : chaîne réelle, parité avec `validate.sh`, plan hors ligne, Checkov. Sans les outils, ils échouent fermé (`TOOL_MISSING`, ou le chargement du verrou), comme depuis M3-T02.
2. **Mêmes outils qu'en local.** Les outils viennent de `scripts/iac-tools.sh`, vérifiés par empreinte contre `scripts/iac-tools.lock.json` (OpenTofu, tflint et ses jeux de règles, Trivy, providers en miroir, Checkov et ses roues). Il n'y a ni autre source ni version flottante.

## Ce qui change

- **`verify.yml`** : une étape « IaC tools (ADR 0014, proposal 0012) », après golangci-lint et avant `dev-preflight`. Elle lance `make -f Makefile iac-tools` (`install` puis `verify`). Le cache par défaut est `~/.cache/rempart/iac-tools`, sur le runner éphémère.
- **`ci_test.go`** :
  - la forme figée du job admet cette étape (`run:make -f Makefile iac-tools`) ;
  - le workflow synthétique des contrôles en tient compte : 7 étapes, la dernière à l'indice 6.

## Écarté

- **Cache d'Actions** (`actions/cache`) : un cache partagé entre exécutions pourrait servir un outil planté, alors que la vérification par empreinte n'a lieu qu'à l'installation. Sans cache, chaque job retélécharge et revérifie (coût : quelques minutes).
- **Image de runner préparée** : elle sort du dépôt et du verrou.

## Limites

- **Réseau du runner** : l'installation joint `releases.hashicorp.com`, `github.com` (tflint, Trivy, jeux de règles), `files.pythonhosted.org` et `pypi.org`. Une panne de l'un d'eux rend le job rouge : c'est un échec fermé, pas un vert vide.
- **Isolation des outils** : sur Ubuntu 24.04, les outils ne tournent qu'avec la proposition 0014 (levée de la restriction AppArmor). Sans elle, la chaîne échoue fermé (`TOOL_ISOLATION_UNAVAILABLE`).
- **Python** : l'interpréteur système du runner (3.12) doit figurer dans les versions mineures du verrou (3.11 et 3.12 au 2026-12-01).

## Appliquer

```bash
git apply docs/proposals/0012-ci-outils-iac.patch
go test -count=1 ./internal/archtest/
git add .github/workflows/verify.yml internal/archtest/ci_test.go
git commit -m "ci: install the IaC tools of the lock before make verify"
git push
```
