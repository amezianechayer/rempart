# Rempart : vérification et outillage. Issu de Makefile.template (M0-T01).
# Le hook Stop exige `make verify-quick` : cette cible ne demande ni réseau ni Docker
# (hors premier téléchargement des modules Go et de la chaîne d'outils).
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := verify-quick

EVAL ?= all
POLICIES_DIR ?= policies

# Variables fournies par l'appelant (menace T8). $(value ...) fige le texte brut : une valeur
# passée en ligne de commande, par exemple SCENARIO='$(shell ...)', n'est jamais développée
# par make. Les recettes les lisent par le shell ("$$VAR"), jamais par make.
override SCENARIO := $(value SCENARIO)
override EVAL := $(value EVAL)
override EVAL_BASE := $(value EVAL_BASE)
override POLICIES_DIR := $(value POLICIES_DIR)
export SCENARIO EVAL EVAL_BASE POLICIES_DIR
export GOWORK := off
override GOFLAGS := -mod=readonly
export GOFLAGS

.PHONY: verify-quick verify opa-test arch-test evals update-baseline iac-tools
.PHONY: dev dev-preflight dev-down demo l1-demo l2-demo sandbox-guard sandbox-plan sandbox-apply sandbox-destroy

# Menace T32 : sans règle explicite pour lui, GNU make referait le Makefile par une règle
# implicite intégrée (Makefile.sh, Makefile,v, RCS/, SCCS/) avant toute recette, même sous -n.
# Cette règle sans prérequis ni recette l'en empêche (M0-make-subcalls D16).
Makefile: ;

verify-quick:
	go build ./...
	golangci-lint run ./...
	go test -short ./...
	$(MAKE) -f Makefile --no-print-directory opa-test
	$(MAKE) -f Makefile --no-print-directory arch-test

verify: verify-quick
	go run ./cmd/rempart-evals --suite changed --base "$${EVAL_BASE:-}"
	$(MAKE) -f Makefile --no-print-directory dev
	go test -tags=integration $$(go list ./... | grep -v '/internal/archtest$$')
	bash scripts/dev-env.sh run go test -count=1 -tags=integration ./internal/archtest
	go tool govulncheck ./...

# Étape OPA active seulement s'il existe au moins un fichier .rego sous POLICIES_DIR.
# OPA est celui de go.mod (go tool opa, ADR 0011) : jamais un binaire choisi par l'appelant.
opa-test:
	@if [ -z "$$(find "$$POLICIES_DIR" -type f -name '*.rego' -print -quit 2>/dev/null)" ]; then \
		echo "opa-test : aucun fichier .rego sous $$POLICIES_DIR, étape OPA sans objet."; \
	else \
		go tool opa check --strict --capabilities internal/policy/adapters/opa/capabilities.json --schema schemas/policy/design-input-v1.json "$$POLICIES_DIR/design" && \
		go tool opa check --strict --capabilities internal/policy/adapters/opa/capabilities.json --schema schemas/policy/iac-input-v1.json "$$POLICIES_DIR/iac" && \
		go tool opa test "$$POLICIES_DIR"; \
	fi

arch-test:
	go test -count=1 ./internal/archtest/...
	go tool workflowcheck ./internal/loops/...

# Chaîne d'outils IaC (M3-T02, ADR 0014 D15) : outils, rulesets et providers du verrou
# scripts/iac-tools.lock.json, téléchargés et vérifiés par sommes dans un cache hors dépôt.
# Jamais lancée par verify-quick ni verify (aucun téléchargement pendant une vérification).
iac-tools:
	bash scripts/iac-tools.sh install
	bash scripts/iac-tools.sh verify

# Evals (M0-T23) : EVAL=<suite>, all ou changed ; changed lit EVAL_BASE (SHA de base, sinon toutes les suites).
evals:
	@test -d cmd/rempart-evals || { echo "evals : indisponible avant M0-T23 (cmd/rempart-evals absent) ; aucune action." >&2; exit 2; }
	@[[ "$${EVAL:-}" =~ ^[a-z0-9][a-z0-9/_-]{0,126}$$ ]] || { echo "EVAL requis, au format [a-z0-9/_-] (ex. EVAL=demo)." >&2; exit 2; }
	@if [ "$$EVAL" = changed ]; then go run ./cmd/rempart-evals --suite changed --base "$${EVAL_BASE:-}"; else go run ./cmd/rempart-evals --suite "$$EVAL"; fi

# Réservé aux humains (bloqué pour l'agent par le hook guard_bash). Fonctionnel à partir de M0-T23.
update-baseline:
	@test -d cmd/rempart-evals || { echo "update-baseline : indisponible avant M0-T23 (cmd/rempart-evals absent) ; aucune action." >&2; exit 2; }
	@[[ "$${EVAL:-}" =~ ^[a-z0-9][a-z0-9/_-]{0,126}$$ ]] || { echo "EVAL requis, au format [a-z0-9/_-] (ex. EVAL=demo)." >&2; exit 2; }
	go run ./cmd/rempart-evals --suite "$$EVAL" --write-baseline

# Pile de développement (M0-T03) : dev-preflight, .env.dev, up --wait, bootstrap.
dev: dev-preflight
	@test -f .env.dev || ! docker volume inspect rempart-dev_pgdata >/dev/null 2>&1 || { echo "dev : .env.dev absent mais le volume rempart-dev_pgdata existe (voir docs/SETUP.md)." >&2; exit 2; }
	bash scripts/dev-env.sh ensure
	bash scripts/dev-env.sh run docker compose -p rempart-dev --env-file .env.dev -f docker-compose.yml up -d --wait --wait-timeout 240 --quiet-pull
	bash scripts/dev-bootstrap.sh

# Démo de bout en bout (M0-T20) : faux LLM derrière -dev, vérificateur qui refuse tout,
# tenant de démo fixe. Sortie standard : un seul document JSON.
demo:
	@$(MAKE) -f Makefile --no-print-directory dev >&2
	@bash scripts/dev-bootstrap.sh worker-token | go run ./cmd/rempart-worker -dev -demo-once -llm=fake \
		-tenant=0d3e0000-0000-4000-8000-000000000001 -temporal-address=127.0.0.1:7233 -namespace=rempart \
		-openbao-addr=http://127.0.0.1:8200 -fake-script=internal/loops/demo/testdata/scripts/converge.json

# Boucle L1 de bout en bout (M1-T05) : demande de référence, Intent IR puis graphe,
# faux LLM derrière -dev, tenant de démo fixe. Sortie standard : un seul document JSON.
l1-demo:
	@$(MAKE) -f Makefile --no-print-directory dev >&2
	@bash scripts/dev-bootstrap.sh worker-token | go run ./cmd/rempart-worker -dev -l1-once -llm=fake \
		-tenant=0d3e0000-0000-4000-8000-000000000001 -temporal-address=127.0.0.1:7233 -namespace=rempart \
		-openbao-addr=http://127.0.0.1:8200 -fake-script=internal/loops/l1/testdata/scripts/converge.json \
		-l1-request=internal/intent/testdata/reference-request.txt

# Boucle L2 de bout en bout (M2-T05) : IR de référence confirmée pour le tenant de démo,
# réviseur déterministe et pack OPA embarqué, sans modèle. Sortie standard : un seul document JSON.
l2-demo:
	@$(MAKE) -f Makefile --no-print-directory dev >&2
	@bash scripts/dev-bootstrap.sh worker-token | go run ./cmd/rempart-worker -dev -l2-once -llm=fake \
		-tenant=0d3e0000-0000-4000-8000-000000000001 -temporal-address=127.0.0.1:7233 -namespace=rempart \
		-openbao-addr=http://127.0.0.1:8200 -fake-script=internal/loops/demo/testdata/scripts/converge.json \
		-l2-input=internal/loops/l2/testdata/demo-input.json

# Vérifie Docker Engine, le plugin compose v2 et l'accès au démon, sans rien démarrer.
dev-preflight:
	@bash scripts/dev-preflight.sh

# Arrêt idempotent ; volume conservé (réinitialisation : docs/SETUP.md).
dev-down: dev-preflight
	@if [ -f .env.dev ]; then bash scripts/dev-env.sh run docker compose -p rempart-dev --env-file .env.dev -f docker-compose.yml down --remove-orphans; \
	elif [ -z "$$(docker ps -aq --filter label=com.docker.compose.project=rempart-dev)" ]; then echo "dev-down : aucune pile à arrêter."; \
	else echo "dev-down : conteneurs rempart-dev sans .env.dev (voir docs/SETUP.md)." >&2; exit 2; fi

# Garde des trois cibles de bac à sable (scripts/sandbox.sh arrive en M3).
# Prérequis : s'exécute avant toute validation et toute question interactive.
sandbox-guard:
	@test -e scripts/sandbox.sh || { echo "sandbox : scripts/sandbox.sh absent (livré en M3) ; aucune action." >&2; exit 2; }
	@test -x scripts/sandbox.sh || { echo "sandbox : scripts/sandbox.sh non exécutable ; aucune action." >&2; exit 2; }

# Menace T31 : validation, confirmation et appel sur une seule ligne chaînée par &&, si bien
# qu'un échec ignoré par make (option i, préfixe -, cible spéciale de même effet) ne mène
# jamais à l'appel du script.
sandbox-plan: sandbox-guard
	@{ [[ "$${SCENARIO:-}" =~ ^[a-z0-9][a-z0-9-]{0,62}$$ ]] || { echo "SCENARIO requis, au format [a-z0-9-] (ex. SCENARIO=demo)." >&2; exit 2; }; } && ./scripts/sandbox.sh plan "$$SCENARIO"

# Approbation humaine exigée deux fois : permission "ask" de Claude Code ET confirmation
# tapée au terminal (lue sur /dev/tty : un tube sur l'entrée standard ne suffit pas).
sandbox-apply: sandbox-guard
	@{ [[ "$${SCENARIO:-}" =~ ^[a-z0-9][a-z0-9-]{0,62}$$ ]] || { echo "SCENARIO requis, au format [a-z0-9-] (ex. SCENARIO=demo)." >&2; exit 2; }; } && read -r -p "Appliquer $$SCENARIO sur le compte SANDBOX ? Tape 'oui' : " a </dev/tty && [ "$$a" = "oui" ] && ./scripts/sandbox.sh apply "$$SCENARIO"

sandbox-destroy: sandbox-guard
	@{ [[ "$${SCENARIO:-}" =~ ^[a-z0-9][a-z0-9-]{0,62}$$ ]] || { echo "SCENARIO requis, au format [a-z0-9-] (ex. SCENARIO=demo)." >&2; exit 2; }; } && read -r -p "Détruire $$SCENARIO sur le compte SANDBOX ? Tape 'oui' : " a </dev/tty && [ "$$a" = "oui" ] && ./scripts/sandbox.sh destroy "$$SCENARIO"
