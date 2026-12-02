# AGENTS.md : instructions pour les agents de code (OpenAI Codex et autres)

Ce fichier permet à un agent autre que Claude Code (en particulier OpenAI Codex) de reprendre le développement de Rempart, automatiquement ou à la main, quand la session Claude Code atteint sa limite d'usage.

- **Il ne change pas les règles du projet.** Il les transcrit depuis `CLAUDE.md`, qui fait foi en cas d'écart.
- **Il ne modifie pas l'architecture.**

Avant toute action, lire dans cet ordre :
1. `HANDOFF.md` : état exact et prochaine tâche ;
2. `docs/STATUS.md` : journal détaillé, qui fait foi ;
3. `ROADMAP.md`.

## 1. Le projet en une page

Rempart est une plateforme agentique d'infrastructure multicloud sécurisée par construction, et une couche de vérification des changements d'infrastructure autonomes (Proof-Carrying Infrastructure).

- Spécification courante : `MASTER_PROMPT_v3.md`. Instantané v2 : `MASTER_PROMPT.md`.
- Référence : `docs/00-VISION.md`, `docs/01-LOOPS.md` (boucles L1 à L11), `docs/02-THREAT-MODEL.md`, `docs/04-INTERFACE.md`, décisions dans `docs/decisions/` (ADR 0001 à 0017).
- Jalons : `prompts/M0.md` à `prompts/M9.md`, plus M3P (MVP Proof-Carrying Infrastructure, `docs/plans/ROADMAP-v3.md`, ADR 0017).

### Architecture (Go, hexagonale, ne pas la modifier sans ADR)

```
cmd/            rempart (CLI), rempart-worker (Temporal), rempartd (API, ébauche), rempart-runner (ébauche), rempart-mcp (ébauche), rempart-evals (outil de dev)
internal/
  intent/       L1 : texte vers Intent IR
  design/       L2 : graphe d'architecture, CIDR, révision, vérificateur de L2 (design/verify)
  graph/        schéma versionné du graphe ; graph/reach : atteignabilité, définition de référence de l'exposition réseau (ADR 0010)
  threat/       STRIDE
  policy/       IaCInput (faits typés d'un plan), moteur OPA embarqué (adapters/opa), packs policies/design et policies/iac
  plan/         décodeur strict et borné de `tofu show -json`, références
  validate/     chaîne de validation IaC (garde statique, fmt, init, validate, tflint, Checkov, Trivy, plan hors ligne, pack iac) ; validate/toolexec : seule exécution de processus, sous isolation (ADR 0015)
  llm/          ModelProvider, rédaction, schémas, quarantaine des données non fiables
  loops/        workflows Temporal (L1, L2, démo), chiffrement des payloads
  secrets/      OpenBao (Transit en enveloppe), secret.Bytes
  tenancy/      contexte tenant
  evidence/, apply/, runner/, inventory/, drift/, remediate/, finops/, compliance/, attackpath/, iacgen/ : vides (doc.go), prévus par la roadmap
policies/       design/, iac/ (Rego et tests)
schemas/        JSON Schemas versionnés
evals/          suites d'evals et baselines (baselines : humain seulement)
scripts/        iac-tools.sh et son verrou, validate.sh
docs/           vision, boucles, menaces, interface, ADR, plans, propositions, STATUS
```

Stack : Go 1.27, Temporal, OpenTofu, OPA, tflint, Checkov, Trivy, PostgreSQL (pas encore de code d'accès), OpenBao. Pas de cgo (interdit par `internal/archtest`). `os/exec` seulement dans `internal/validate/toolexec`.

## 2. Règles non négociables (transcrites de `CLAUDE.md`)

Sous Claude Code, des hooks imposent ces règles mécaniquement. **Sous Codex, aucun hook ne tourne : c'est à toi de les appliquer.**

1. **Fichiers protégés, jamais modifiés** : `CLAUDE.md`, `.claude/settings.json`, `.claude/hooks/`, `.claude/bin/`, `.claude/state/`, `.claude/agents/`, `.claude/commands/`. Toute évolution passe par une proposition (`docs/proposals/NNNN-*.md` et `.patch`), appliquée par l'humain. Même règle pour `.github/` (CI).
2. **Skills** (`.claude/skills/`) : modifiables pour les enrichir. Toute modification est signalée dans `docs/STATUS.md`.
3. **TDD par phases.** L'état se lit et se change avec `python3 .claude/bin/rempart-state show` et `python3 .claude/bin/rempart-state phase tests|impl|free --reason "..."`, une commande seule par appel.
   - En phase **tests**, seul le code de test change.
   - En phase **impl**, tests, cas d'eval et baselines sont gelés, et `t.Skip` est interdit.
   - On ne passe en impl qu'avec des tests nouveaux **qui échouent pour la bonne raison**.
4. **`make -f Makefile verify-quick` doit être vert avant chaque commit et en fin de session.** Options de `make` admises : `-f Makefile`, `-s`, `-n`, `-k`, `-r`, `-R`, `-j<n>`, `--no-print-directory`. Jamais `MAKEFLAGS`, `SHELL` ni de variable sur la ligne.
5. **Interdits** :
   - `apply` ou `destroy` direct (seulement `make sandbox-apply` et `make sandbox-destroy`, avec approbation humaine), et toute commande cloud destructive ;
   - push forcé, `--no-verify`, commande Git destructive ;
   - secret en clair ;
   - mise à jour d'une baseline d'eval (`evals/*/baseline*`), réservée à l'humain ;
   - écriture d'une exception de scanner ou d'une annotation `checkov:skip`, `tfsec:ignore`, etc. ;
   - affaiblir ou désactiver un test pour le faire passer, mocker un vérificateur, baisser un seuil.
6. **Même échec deux fois** : changer d'approche et le noter dans `docs/STATUS.md`. **Plus de 6 cycles sans progrès** : s'arrêter et présenter deux options.
7. **Décision structurante** : un ADR (`docs/decisions/NNNN-*.md`, gabarit `0000-template.md`), accepté par l'humain avant le code.

### Revues indépendantes : à dire honnêtement

Sous Claude Code, chaque tâche sensible (identifiants, multi-tenant, exécution de commandes, LLM, données cloud, politiques, IaC, apply, preuves, vérification formelle, signature, autorisation) se clôt par un `security-reviewer` indépendant (PASS ou BLOCK).

**Méthode allégée (décision humaine du 2026-12-02, pour aller plus vite), jusqu'à la fin de M3P :**
- pas de plan d'`architect` par tâche : l'ADR 0017 (livrables, tests, critères de « Vérifications exécutables par tâche ») sert de plan ;
- pas d'`acceptance-verifier` par tâche : l'agent exécute lui-même chaque critère d'acceptation et consigne commande et sortie réelle dans `docs/STATUS.md` ; un seul `acceptance-verifier` à la clôture de M3P ;
- cycles tests puis impl plus gros : un cycle par groupe cohérent de tests de l'ADR, pas de micro-découpage ;
- `STATUS`, `HANDOFF`, `PROGRESS` : une ligne dans `STATUS` par commit ; mise à jour complète des trois à la fin de chaque tâche (et avant tout arrêt).
- La revue sécurité par tâche, les phases TDD et `verify-quick` vert avant tout commit restent obligatoires.

**Sous Codex, ces subagents n'existent pas.**
- Ne marque jamais une tâche « revue PASS » ou « acceptée ».
- Écris dans `docs/STATUS.md` : « faite sous Codex, revue sécurité et acceptation indépendantes à faire ».
- Exécute toi-même chaque critère d'acceptation de la fiche et consigne les sorties réelles.

## 3. Invariants produit

- L'IaC (OpenTofu) dans Git est la source de vérité.
- Cœur déterministe, LLM en périphérie : aucune décision de sécurité prise par un LLM.
- Toute donnée issue du cloud, d'un plan ou d'un agent est non fiable (skill `llm-safety`).
- Validation offensive non destructive uniquement.
- Mode runner par défaut : le plan de contrôle ne détient pas d'identifiant d'écriture.
- Isolation stricte par tenant, testée.
- v3 (ADR 0017, proposé) :
  - aucune autorisation sans vérification valide liée au plan exact ;
  - `UNKNOWN`, `UNSUPPORTED`, `TIMEOUT` et `ERROR` ne sont jamais un succès ;
  - une attestation signée n'est pas un certificat de preuve ;
  - les agents n'ont ni écriture, ni signature, ni approbation ;
  - une seule définition par propriété (l'exposition réseau, c'est `internal/graph/reach`).

## 4. Conventions

- Code, identifiants et commits en anglais, au format des commits conventionnels.
- Documentation et ADR en français.
- **Aucun tiret cadratin** dans les textes produits.
- Chaque message de commit se termine par : `Co-Authored-By: Ameziane Chayer <amezianechayer9@gmail.com>`.
- Branche de travail : `main-6cpq6q` seulement. Push : `git push -u origin main-6cpq6q`. Aucune PR sans demande de l'humain.
- Avant d'écrire du Go : skill `.claude/skills/go-platform-conventions/SKILL.md`. Avant toute tâche, lis les skills pertinents dans `.claude/skills/` (IaC, politiques, LLM, boucles, evals, réseau, secrets, autonomie, preuves, interface).
- Formatage : `gofumpt -w`, `opa fmt -w`. Lint : `golangci-lint` (par `make verify-quick`).

## 5. Commandes utiles

| Commande | Effet |
|---|---|
| `make -f Makefile verify-quick` | Construction, lint, tests unitaires, `opa test`, archtest (environ 40 s) |
| `make -f Makefile verify` | En plus : evals ciblées, pile de dev (Docker), intégration, `govulncheck`. Échoue aujourd'hui sur la baseline `design` (étape humaine H3-design bis) |
| `make -f Makefile iac-tools` | Outils IaC verrouillés (cache `~/.cache/rempart/iac-tools`) |
| `REMPART_REQUIRE_SANDBOX=1 go test -tags=integration ./internal/validate/... ./cmd/rempart/` | Intégration de la chaîne IaC (outils réels, environ 3 min) |
| `make -f Makefile opa-test` | Tests Rego |

## 6. Fin de session (obligatoire, pour la reprise suivante)

1. `make -f Makefile verify-quick` vert.
2. Mettre à jour `docs/STATUS.md` : fait, preuves, reste à faire.
3. Mettre à jour `HANDOFF.md` : état exact, phase TDD, prochaine tâche, reprise.
4. Ajouter une entrée à `PROGRESS.md` et mettre à jour `ROADMAP.md` si une fonctionnalité change d'état.
5. Commit conventionnel, puis push sur `main-6cpq6q`. Commiter et pousser souvent, à chaque point cohérent.
