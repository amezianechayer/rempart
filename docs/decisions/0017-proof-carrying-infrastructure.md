# 0017. Proof-Carrying Infrastructure : vérification formelle, attestation, autorisation et exécuteur de confiance (MVP M3P)

- Statut : **accepté** le 2026-12-02 par l'humain (« Accepté, toutes recos ») : recommandations de Q1 à Q12 retenues. Q13 (déploiement réel en sandbox AWS dès M3P) laissée au choix de l'agent (« Celle que tu vois le meilleur choix ») : tâche P5b ajoutée, voir Q13.
- Date : 2026-12-02
- Jalon : M3P, tâche P0 `pci-intake`, phase C (aucun code). Étape humaine **H-0017** : acceptation avant la phase tests de P1. Mise en oeuvre par tâche :
  - P1 `smt-toolchain` : D5, D18 (règles du Trust Core) ;
  - P2 `formal-model` : D2 à D4, D6 à D8 ;
  - P3 `proof-artifact` : D9 à D12 ;
  - P4 `authorization` : D13, D14 ;
  - P5 `trusted-executor` : D15 ;
  - P6 `pci-demo` : D16, D19 ;
  - P7 `mcp-minimal` : D17.
- Base : branche `main-6cpq6q`, tête auditée `387fcc8` (`44c3b71` plus `MASTER_PROMPT_v3.md` et un correctif de revue mis de côté) ; aucun `rempart-pci.bundle`, `rempart-pci.patch` ni `prompts/M3P.md` fourni (`docs/audit/CURRENT_STATE_AUDIT.md`).
- Sources :
  - prompt : `MASTER_PROMPT_v3.md` sections 2, 3.5 à 3.8, 4 (L4, L5, L8, L11), 5, 6.4, 10 (M3P), 14 ;
  - ADR : 0003 (stockage, RLS), 0010 (D1 à D4, D10), 0011 (D1, D3), 0014 (D6, D8 à D10, D15, D16), 0015 (D1 à D5, D11, D12), 0016 (D2) ; proposition 0013 ;
  - recherche du jour : `docs/research/FORMAL_VERIFICATION_RESEARCH.md`, `INNOVATION_AND_MOAT.md`, `COMPETITIVE_LANDSCAPE.md` ;
  - état : `docs/STATUS.md` (entrées du 2026-12-02), `docs/audit/CURRENT_STATE_AUDIT.md`, `docs/02-THREAT-MODEL.md` (jusqu'à T192 ; T182 réservée à l'amendement 2 de l'ADR 0015 ; T193 à T195 réservées au constat parqué) ;
  - schéma : `.claude/skills/compliance-evidence/references/evidence-bundle.schema.json` ;
  - code : `internal/plan/{decode.go,references.go}`, `internal/policy/{iac.go,internet.go}`, `internal/graph/reach/*`, `internal/validate/{toolchain.go,toolexec/toolexec.go}`, `scripts/iac-tools.lock.json`, `internal/tenancy/tenant.go`, `internal/secrets/{ports,adapters/openbao}`, `internal/archtest/rules.go`, `internal/design/verify`, `cmd/{rempart,rempart-runner,rempart-mcp,rempartd,rempart-worker}`, `Makefile`, `docker-compose.yml`.

## Contexte

### Ce que demande M3P
Une chaîne verticale réelle, reproductible et hors ligne : plan OpenTofu, modèle formel, invariants, Z3, attestation signée, vérificateur, autorisation, exécuteur, sur un sous-ensemble AWS réseau et IAM documenté (prompt v3, section 10). Le prompt fixe des recommandations (section 5) que cet ADR fige ou amende quand le code les contredit. Les règles d'honnêteté de la section 3.6 s'appliquent à chaque décision : une garantie ne vaut que dans le sous-ensemble modélisé ; `UNKNOWN`, `UNSUPPORTED`, `TIMEOUT` et `ERROR` ne deviennent jamais un succès ; un résultat de solveur, une attestation signée et un certificat vérifiable sont trois choses distinctes.

### Faits vérifiés dans le dépôt (audit du 2026-12-02)
1. **Deux définitions de l'exposition coexistent.**
   - `internal/graph/reach` : sémantique « allow moins deny » sur des sauts, sans ordre, `internet` implicite, sources par préfixes (ADR 0010 D1) ; entrée `reach.Model` tirée d'un `FactsGraph` de conception par `FromGraph` ; ni table de routage, ni passerelle Internet, ni plan.
   - Fait `internet` d'`IaCInput` (`internal/policy/internet.go`) : seuil d'adresses publiques de l'union des sources d'un groupe (2^24 en IPv4, 2^96 en IPv6), groupes rattachés par la forme imposée par la garde statique, réserve résiduelle. C'est une heuristique de motif lue par IAC-001.
2. **`IaCInput` garde des faits réduits** : IAM réduite à `allow_any_action` et `allow_any_resource` (`policyWildcards`) ; politiques de confiance, références entre groupes de sécurité (`awsSecurityGroup` saute toute règle sans CIDR) et routes absentes ; `aws_db_instance` sans extracteur, donc refusé par `NewIaCInput`. `plan.Resource` ne lit ni `before` ni `prior_state` (clés admises par `Decode`, jamais interprétées).
3. **Aucune persistance** : aucun code PostgreSQL ; `docker-compose.yml` seulement (postgres 17.6, temporal, openbao 2.4.1). Docker absent de la session cloud. `make verify` lance `make dev` avant les tests d'intégration.
4. **`internal/tenancy`** ne porte que le tenant (`ParseID`, `WithTenant`, `FromContext`, `Require`) : ni principal, ni rôle.
5. **`internal/secrets/adapters/openbao`** fait du Transit en enveloppe (`datakey/plaintext`), sans signature.
6. **Verrou d'outils** `lock_version` 2, ensemble fermé `closedTools` (`tflint`, `tflint-ruleset-aws`, `tflint-ruleset-azurerm`, `tofu`, `trivy`), hôtes `github.com`, `releases.hashicorp.com`, `files.pythonhosted.org`. `releaseAsset` n'admet qu'une étiquette `v<version>` et `binary` un nom simple ; chaque outil porte une signature (`gpg` ou cosign). Les releases de Z3 sont étiquetées `z3-<version>` et leurs archives ont un répertoire racine.
7. **Aucune bibliothèque JCS** dans `go.mod`. L'ADR 0010 D10 calcule déjà une forme JCS d'un sous-ensemble sans flottant avec la bibliothèque standard.
8. **Collision de nom** : `internal/design/verify` (paquet `verify`, vérificateur de L2 : `Candidate`, `Derives`).
9. **Ébauches** : `cmd/rempart-runner`, `cmd/rempart-mcp`, `cmd/rempartd` sortent en code 2 ; `internal/runner`, `internal/evidence`, `internal/apply` n'ont qu'un `doc.go`. cgo interdit ; `os/exec` confiné à `toolexec` (`exec-confined`) ; `toolexec` exige l'isolation complète (ADR 0015) et n'a pas d'entrée standard (fichiers dans `tree/`).
10. **`cmd/rempart` lie `internal/llm`** (par `internal/intent/parse.go`) ; `cmd/rempart-worker` aussi. Aucun binaire existant ne peut donc porter une capacité de signature sous la règle « jamais par un processus LLM ».
11. **Dettes** : M3-T04 suspendu ; D16 de l'ADR 0014 (exceptions de scanners) non appliquée ; constat haut ouvert sur `inheritNodeGroupEncryption` (`internal/policy/iac.go`, correctif parqué dans `docs/plans/wip/`) ; `make verify` rc=2 par la seule régression de la suite `design` (étape humaine H3-design bis) ; `verify-quick` vert en 40 s.

### Difficile à inverser
Le vocabulaire et le schéma des invariants ; le format RPA, sa canonisation et l'algorithme de signature (des attestations seront archivées) ; la liste des refus typés du runner (contrat avec un composant déployé chez le client) ; la sémantique de l'exposition (L2, L3-T07, L5, L6, preuves) ; la forme du verrou d'outils ; le modèle des principals et rôles (repris par l'API et l'interface en M8).

### Contraintes
Cœur déterministe, aucun LLM dans une décision ; une seule définition par propriété ; un seul paquet nouveau (`internal/verify`), pas de service, pas de base graphe, pas de langage d'invariants ; pas de cgo ni de binding Z3 ; pas de cryptographie maison ; le vérificateur recalcule et ne fait pas confiance au moteur ; échec fermé ; isolation par tenant testée ; mode runner (aucun identifiant d'écriture hors du runner).

## Options envisagées

Chaque décision ci-dessous porte ses alternatives écartées et leur motif. Index :

| Question | Options | Retenue |
|---|---|---|
| Nom du paquet | `internal/verify` ; `internal/formal` | `internal/verify` (D1, Q1) |
| Entrée JSON du plan | JSON soumis ; JSON dérivé par Rempart du fichier de plan | dérivé (D2) |
| Couche de faits | dans `internal/policy` ; dans `internal/verify` ; dans `internal/plan` | `internal/plan` (D3) |
| Exposition réseau | SMT autonome ; réseau par `reach` seul et SMT pour l'IAM ; table d'abaissement unique vers `reach.Model` encodée en SMT | table unique (D4) |
| Solveur | binaire Z3 sous `toolexec` ; binding cgo ; binding Go tiers ; solveur maison | binaire (D5) |
| Invariants | vocabulaire fermé JSON ; Rego compilé en SMT ; langage propre | vocabulaire fermé (D6) |
| Valeur inconnue qui permet une violation | `VIOLATED` marqué ; `UNKNOWN` | `VIOLATED` marqué (D8) |
| `REMEDIATION` en `enforce` | refusée ; automatique ; approbation humaine | approbation humaine (D8, Q4) |
| Format de preuve | second format ; RPA réutilisant l'objet `signature` du dossier | RPA (D9) |
| Canonisation | bibliothèque JCS ; sous-ensemble écrit en Go | sous-ensemble (D10) |
| Clés | Transit `sign` ; clé en KV signée localement ; clé locale | Transit (D11, Q3) |
| Persistance des autorisations | mémoire seule ; mémoire et fichier local, PostgreSQL en M4 ; PostgreSQL en M3P | mémoire et fichier, PostgreSQL en M4 (D14, Q2) |
| Principals | RBAC complet ; table fermée minimale | table minimale (D13) |
| MCP | SDK tiers ; JSON-RPC sur stdio écrit en Go | stdlib (D17) |

## Décision

### D0. Périmètre de M3P

**Dans M3P** :
- Z3 épinglé au verrou, exécuté sous `toolexec` ; port `Solver` et lecture stricte de sa sortie (P1).
- Couche de faits typés du plan (avant, après, état antérieur, statut à cinq valeurs, provenance), partagée avec `IaCInput` ; schéma et chargeur d'invariants (`no_reach`, `no_privilege`, `trust_closed`) ; abaissement réseau unique ; encodage SMT-LIB2 déterministe ; anti-vacuité ; contre-exemples en adresses (P2).
- RPA : schéma, canonisation, Ed25519, `key_id`, rotation, révocation, vérificateur avec rejeu facultatif ; adaptateur de signature Transit testé en intégration (P3).
- Principals et rôles minimaux ; autorisation (modes, liaison, usage unique, révocation, break-glass, approbation humaine) ; port de stockage, adaptateurs mémoire et fichier local (P4).
- Exécuteur de confiance : refus typés, fraîcheur, plan exact, `PARTIALLY_APPLIED`, contre un `FakeApplier` nommé comme tel ; `cmd/rempart-runner` en mode vérification seule (P5).
- CLI `rempart verify|proof|authorization`, `make pci-demo` (scénarios A à E et G), documents d'architecture et de sécurité, suite `evals/verify`, proposition CI (P6).
- `cmd/rempart-mcp` à six outils sans écriture (P7).

**Hors M3P** (et où) :
- Exécution réelle d'un plan, identifiants éphémères (Credential Broker), scénario F en laboratoire, vérification post-déploiement, rollback, niveaux d'autonomie L0 à L3, classification du risque, réauthentification et double approbation selon le risque, PR : M4.
- Adaptateur PostgreSQL sous RLS des autorisations : M4 (Q2).
- Signature effective par Transit dans un binaire livré : M4, dans `rempartd` (D11).
- Authentification réelle des principals (OIDC, mTLS, SSO) : M4 pour le runner, M8 pour l'API et MCP (Q6).
- État observé, IAM étendue (SCP, RCP, boundaries, conditions), Azure formel : M5. Dérive et invalidation continue : M6 (M3P livre seulement l'invalidation sur événement, scénario 12).
- NACL, peerings, Transit Gateway, VPC endpoints, équilibreurs, interfaces réseau détachées, IPv6, groupes IAM, politiques de ressource : `UNSUPPORTED` déclaré (D7).
- cvc5, certificats de preuve, benchmarks : après le MVP.
- Les dettes de M3 (D20).

### D1. Projection des responsabilités et paquets

Un seul arbre nouveau, `internal/verify`. Ses sous-paquets sont justifiés ici ; aucun autre paquet de premier niveau n'est créé.

| Responsabilité (3.7) | Paquet | M3P |
|---|---|---|
| Gateway | `cmd/rempart` (`verify`, `proof`, `authorization`, `demo pci`), `cmd/rempart-mcp` ; principals et rôles dans `internal/tenancy` (D13) | identité déclarée, pas d'authentification réelle (Q6) |
| Intent | `internal/intent` | inchangé |
| Compiler et IR | pas de seconde IR : faits typés `plan.Facts` (D3) et graphe versionné existant | statut à cinq valeurs dans `plan.Facts`, pas dans `IaCInput` (écart au 3.7, D3) |
| State Engine | `internal/plan` : instantanés antérieur et candidat (`plan.Snapshot`) | état déclaré et proposé ; observé en M5 |
| Transition | `internal/plan.Transition` | oui |
| Invariants | `schemas/invariants/v1.json`, `internal/verify` (chargeur) | oui |
| Vérification formelle | `internal/verify` (modèle, encodage, orchestration, statuts), `internal/verify/smt` (texte SMT-LIB2, port `Solver`, lecture stricte), `internal/verify/adapters/z3` (exécution par `toolexec`) | oui |
| Attestation et vérificateur | `internal/evidence` (RPA, canonisation, vérificateur) ; signature par `internal/secrets` (port `Signer`, adaptateur Transit) | oui ; signature réelle câblée en M4 |
| Autorisation | `internal/apply` (décision, autorisation, break-glass), `internal/apply/adapters/{memory,devfile}`, `internal/apply/storetest` (suite de contrat réutilisée par l'adaptateur PostgreSQL de M4) | oui |
| Exécuteur et broker | `internal/runner`, `internal/runner/fake` (`FakeApplier`, `FakeState`), `cmd/rempart-runner` (vérification seule) | broker en M4 |
| Post-déploiement | `internal/apply` | M4 |
| Assurance continue | `internal/drift`, `internal/loops` | M6 ; M3P : `Store.InvalidateAccount` |
| Graphe | `internal/graph/reach` : sémantique de référence de l'exposition (D4) | `Compute` inchangé |

Nom (Q1) : on garde `internal/verify`, nom du prompt, de la roadmap et de la commande `rempart verify`. La collision avec `internal/design/verify` se règle par une règle d'architecture (D18) : un fichier qui importe les deux nomme le second `l2verify`. Alternative écartée : `internal/formal`, plus précis mais en désaccord avec tous les documents du v3 ; le coût du renommage serait nul aujourd'hui, d'où la question.

### D2. Le JSON du plan n'est jamais une entrée

Constat : si la vérification lisait un `show -json` soumis et l'attestation liait aussi le fichier de plan binaire, un demandeur pourrait soumettre un fichier de plan dangereux et un JSON bénin. Les deux empreintes seraient liées sans que rien ne prouve leur correspondance.

Décision :
- Le JSON vérifié est toujours produit par Rempart, par `tofu show -json <fichier de plan>` sous `toolexec`, avec l'OpenTofu du verrou, dans un espace de travail initialisé sur le miroir privé (ADR 0014 D8, D15). Un JSON fourni par le demandeur est ignoré, et le dire est un critère de test.
- `plan_sha256` est l'empreinte des octets exacts du fichier de plan (variables comprises) ; `plan_json_sha256` celle des octets exacts de la sortie de `tofu show -json` produite par Rempart.
- La racine de configuration passe la garde statique de `rempart check` avant `init` (ADR 0014 D7). Une IaC tierce hors des formes admises par la garde est refusée en M3P (limite documentée ; import en M6).
- Le runner refait la dérivation lui-même (M4) ; en M3P il la fait par le port `PlanSource` (D15).
- Port :
  ```go
  // PlanSource derives the JSON of a saved plan with the pinned OpenTofu.
  type PlanSource interface {
  	Show(ctx context.Context, root fs.FS, planFile []byte) (planJSON []byte, err error)
  }
  ```
- Hypothèse H6 : `tofu show -json` d'un fichier de plan tourne hors ligne dans l'isolation complète avec le seul miroir (vérifiée en P6, sinon amendement).

Alternative écartée : JSON soumis puis contrôlé par recoupement (adresses, nombre de ressources). Motif : aucun recoupement partiel ne prouve l'égalité ; c'est la menace T205.

### D3. Couche de faits typés et transition dans `internal/plan`

**Décodage étendu** (`plan.Decode`, même décodeur strict et borné, aucun second) :
- `Resource.Before` (objet ou nil), lu comme `After` ;
- `Plan.PriorState` : ressources de `prior_state.values`, décodées par le même lecteur que `plan.DecodeState` (sortie de `tofu show -json` d'un état), qui servira au runner ;
- contrôle de cohérence : pour chaque changement non `create`, `before` égale l'objet de `prior_state` de même adresse, sinon `ErrPlanInvalid` ;
- bornes inchangées (32 Mio, 10 000 ressources, profondeur 64).

**Accesseurs partagés** : `unknownAt`, `writtenUnknown`, `unknownPath`, `boolAt`, `listAt`, `stringsIn`, `cidrs`, `portRange` quittent `internal/policy/iac.go` pour `internal/plan` (exportés, mêmes sémantiques). `plan.ParsePolicyDocument` remplace la lecture ad hoc de `policyWildcards` : clés exactes, clés en double refusées (reprise de `duplicateKeys`), `Statement` objet ou tableau, `Action`, `NotAction`, `Resource`, `NotResource`, `Principal`, `NotPrincipal`, `Condition` typés. `IaCInput` est recalculé à partir de ces accesseurs et de ce document : **ses sorties ne changent pas** (tous les tests existants de `internal/policy` et les 222 cas Rego restent verts, caractérisation).

**Faits typés** (`plan.Facts`), pour le modèle formel seulement :
```go
type Status uint8 // StatusKnown, StatusUnknown, StatusAbsent, StatusUnsupported, StatusStale

type Side string // SidePrior, SideCandidate

type Provenance struct{ Address, Attr string; Side Side }

type Bool struct{ Status Status; Value bool; From Provenance }
type Prefixes struct{ Status Status; Value []netip.Prefix; From Provenance }
type Ref struct{ Status Status; Address string; From Provenance } // a resource of the plan, or unknown
type Text struct{ Status Status; Value string; From Provenance }  // closed grammar only (ARN, action, account)

type TypeClass string // ClassModeled, ClassIrrelevant, ClassUnsupportedAdditive, ClassUnsupportedRestrictive

type Snapshot struct {
	Side      Side
	Resources []ResourceFacts // sorted by address
}

type ResourceFacts struct {
	Address, Type string
	Class         TypeClass
	Network       *NetworkFacts // VPC, subnet, route table, routes, IGW, SG, rules, instance, DB
	IAM           *IAMFacts     // roles, users, policies, attachments, trust documents
}

// Transition builds the prior and candidate snapshots of a decoded plan.
func Transition(p Plan) (prior, candidate Snapshot, err error)
```
- `StatusStale` existe dans le type mais n'est produit par aucun code en M3P (état observé : M5) ; il est lu comme `StatusUnknown`, jamais comme connu.
- Une valeur hors grammaire fermée (chaîne d'action, ARN, compte, CIDR) donne `StatusUnsupported`, jamais une chaîne libre (T210).
- Un flottant à une position modélisée donne `StatusUnsupported`.
- **Table de classement exhaustive** : chaque type de ressource AWS lu par le modèle est `modeled`, `irrelevant` (n'affecte aucun invariant du MVP : journaux, étiquettes ; une clé KMS est sans objet pour le réseau, mais sa politique de ressource est un écart additif pour les invariants IAM, revue de P2b, T228) ou `unsupported` (additif ou restrictif, D7). Un type absent de la table est `unsupported` restrictif. `TestFactTypeTableClosed` exige que tout type d'`extractors` d'`IaCInput` et tout type des jeux de tests soit classé (garde contre l'oubli, sur le modèle de `TestGraphSchemaExtension`, ADR 0010 D2).

**`IaCInput`** : un extracteur `aws_db_instance` est ajouté (sorte `managed_db`, `PublicIP` depuis `publicly_accessible` lu au plus prudent, `Encrypted` depuis `storage_encrypted`), sinon un plan du MVP échouerait à `rempart check`. Aucun contrôle Rego nouveau en M3P. `IaCInput` reste une vue réduite au plus prudent : le statut à cinq valeurs n'y entre pas (écart au 3.7 du prompt : aucun contrôle Rego n'en a besoin, et l'ajouter changerait `iac-input-v1.json` et 222 cas sans gain).

Alternatives écartées :
- couche de faits dans `internal/policy` : `internal/verify` dépendrait du paquet des politiques et de son schéma d'entrée ;
- couche de faits dans `internal/verify` : `IaCInput` (et M3-T07) devrait importer le vérificateur formel ;
- second décodeur de `show -json` pour le formel : interdit (« sans second décodeur »), et deux lecteurs divergeraient (T176 en est un précédent).

### D4. Une seule définition de l'exposition réseau

**Définition.** L'exposition est la sémantique de l'ADR 0010 D1 (« allow moins deny », sans ordre, `internet` implicite, sources par préfixes, protocoles `tcp` et `udp`), appliquée à un `reach.Model`. Il n'en existe pas d'autre. Deux formes en dérivent :
- **directe** : un saut de `internet` vers la cible existe (`reach.Result.Hops`) ;
- **transitive** : la cible a un chemin depuis `internet` (`reach.Result.FromInternet`), pivots supposés possibles (hypothèse de l'ADR 0010 D1, affichée).

**Abaissement unique** (`verify.LowerNetwork`, table fermée, une ligne par fait) : il produit, à partir d'un `plan.Snapshot`, des règles `reach` gardées par une conjonction d'atomes de faits.

| # | Faits | Règle produite, garde |
|---|---|---|
| N1 | instance (`aws_instance`) avec IP publique (`associate_public_ip_address`, ou `aws_eip` qui la référence) ; sous-réseau dont la table de routage effective a une route d'une destination publique vers une `aws_internet_gateway` attachée au VPC ; groupe de sécurité de l'instance ; règle d'entrée de ce groupe à source publique | allow `internet` vers l'instance, protocole et ports de la règle, `Sources` = préfixes publics de la règle ; garde : IP publique, route, appartenance au groupe, règle |
| N2 | `aws_db_instance` avec `publicly_accessible` ; un sous-réseau de son groupe de sous-réseaux routé vers la passerelle ; groupe et règle comme N1 | comme N1 |
| N3 | règle d'entrée dont la source est un groupe de sécurité `s2` (référence ou `self`) | allow de chaque nœud membre de `s2` vers chaque membre du groupe de la règle |
| N4 | règle d'entrée à source privée (plages privées de `internet.go`) | allow de chaque nœud du même VPC vers les membres du groupe (sur-approximation déclarée) |

- **Table de routage effective** : association explicite (`aws_route_table_association`), sinon table principale du VPC (`aws_main_route_table_association`, ou `aws_default_route_table`). Une association inconnue ou implicite non résolue rend l'atome « route vers la passerelle » inconnu, donc libre (T211).
- **Protocole** : `-1` et `all` donnent `tcp` et `udp` ; ICMP n'entre pas (hypothèse affichée : `no_reach` porte sur `tcp` et `udp`).
- **Aucune règle deny** n'est produite par l'abaissement en M3P (les constructions restrictives sont `UNSUPPORTED`, D7). Toutes les gardes sont donc positives : un atome inconnu passé à vrai n'ôte jamais un saut.
- **Lecture « au plus large »** : `LowerNetwork(s).Concrete()` remplace chaque atome inconnu par vrai et rend un `reach.Model` ordinaire. Par la monotonie de l'ADR 0010 D3, l'existence d'une affectation des inconnues qui expose la cible équivaut à son exposition dans ce modèle au plus large.

**Concordance** (exigée par 5.3 et 3.7) :
1. `TestSMTAgreesWithReach` (P2, intégration Z3) : pour tout `reach.Model` du corpus, l'encodage SMT de la sémantique (D7) et `reach.Compute` rendent les mêmes cibles directes et transitives. Corpus : les cas fixes des tests de `reach`, déplacés en `internal/graph/reach/testdata/models/*.json` et relus par les tests de `reach` eux-mêmes (un seul jeu) ; `FromGraph` du graphe de référence et des graphes de `internal/design/testdata` ; 200 tirages du générateur de l'oracle, recopié dans le test (la génération n'est pas une définition). Un désaccord se corrige dans l'un des deux modèles, jamais en ignorant le cas.
2. `TestSMTAgreesWithReachOnPlans` : sur chaque plan de scénario, le statut `no_reach` égale le résultat de `reach.Compute(LowerNetwork(candidate).Concrete())`.
3. `TestLoweringMonotone` (rapid) : passer un atome inconnu à vrai, ou ajouter une règle d'entrée ouverte, n'ôte aucun saut.
4. `TestIaCInternetImpliesFormalSource` : toute règle marquée `internet: true` par `IaCInput` a, dans l'abaissement, une règle depuis `internet` dont les sources contiennent ses préfixes publics (le motif est inclus dans la définition formelle).

**Statut du fait `internet` d'`IaCInput`.** Il reste, sous son nom de champ, un **contrôle de motif** : « règle à source large » (au moins 2^24 adresses publiques en IPv4, 2^96 en IPv6), lu par IAC-001. Ce n'est pas une définition de l'exposition : la définition formelle compte toute source publique, sans seuil. La différence est voulue et écrite dans `docs/architecture/FORMAL_MODEL.md` et dans la description du champ de `iac-input-v1.json`. Tout contrôle Rego futur qui juge une **exposition** sur un plan lira un fait calculé en Go par `LowerNetwork` puis `reach`, jamais un calcul en Rego (Q12).

**Ce que le SMT apporte, honnêtement.** Dans le sous-ensemble réseau du MVP (allow seuls, gardes positives), le verdict SMT est déterminé par `reach` sur le modèle au plus large. Le SMT apporte ici l'obligation hachée et rejouable, le contre-exemple d'affectation des inconnues, et la forme commune avec l'IAM ; il deviendra nécessaire quand des constructions restrictives (NACL, deny) entreront au modèle (M5). Cette remarque figure dans `MODEL_LIMITATIONS.md`.

Alternatives écartées :
- **encodage SMT autonome du réseau AWS**, sans passer par `reach.Model` : seconde définition, concordance invérifiable sur les routes ;
- **réseau par `reach` seul, SMT pour l'IAM seulement** : écarté pour M3P, car l'attestation exige une obligation uniforme et rejouable par invariant ; reste l'oracle des tests ;
- **extension de `reach` aux routes et aux plans** : `reach` n'importe que la bibliothèque standard et `internal/graph` (ADR 0010) et sert L2 ; les gardes sont des faits de plan, pas une sémantique de flux ;
- **remplacer le fait `internet` par l'exposition formelle dans `IaCInput`** : changerait IAC-001 et ses cas sans gain en M3P.

### D5. Solveur : Z3 en binaire sous `toolexec`

**Exécution.**
- `internal/verify/adapters/z3` lance `z3 -smt2 <obligation> -T:<s> -memory:<Mio>` par `toolexec.Run`, isolation complète (ADR 0015), sans réseau, `tree/` en lecture seule, obligation écrite par `Workspace.WriteFile`.
- Options fixées dans le texte : `(set-option :produce-models true)`, graine aléatoire nulle, logique déclarée (`QF_BV`, `QF_S` ou `ALL` selon l'obligation, fixée par le compilateur).
- Version : `z3 -version` au chargement ; une version différente de celle du verrou donne `ERROR` pour toute obligation.
- Bornes par obligation (défauts, mesurés en P1 et P2, revus par amendement au-delà de 2 s ou 256 Mio en médiane) : délai 10 s, mémoire 512 Mio, texte 4 Mio, sortie 1 Mio. Par vérification : 2 000 obligations, 120 s au total.
- `ErrIsolationUnavailable` de `toolexec` donne `ERROR` (jamais une exécution hors isolation).

**Lecture stricte** (`smt.ParseOutcome`) : la sortie doit être exactement la suite attendue de lignes `sat`, `unsat`, `unknown` ou `timeout`, chacune suivie, s'il est demandé, d'un bloc `get-value` dont chaque symbole est un identifiant généré attendu. Tout autre octet, toute ligne `(error ...)`, une ligne manquante ou en trop donnent `ERROR`. Un dépassement de délai de `toolexec` donne `TIMEOUT` ; un dépassement de borne de sortie, `ERROR`.

**Verrou** (amende ADR 0014 D15 et ADR 0016 D2) :
- `lock_version` passe à 3 ; lecteur de la seule version 3 (aucun verrou persisté ailleurs) ;
- champ `tag` par outil : `v<version>` par défaut, `z3-<version>` pour Z3 (`releaseAsset` le lit) ;
- champ `member` : chemin du binaire dans l'archive (`z3-<version>-x64-glibc-<g>/bin/z3`) ; `binary` reste le nom simple de la copie privée ;
- `closedTools` gagne `z3` ; dépôt `Z3Prover/z3` dans `toolRepos` ;
- `signature.kind` gagne `none`, admis seulement avec une `note` non vide et la vérification humaine de la somme (H-tools-lock), si P1 confirme que les releases de Z3 ne sont pas signées (H3) ;
- licence : MIT, lue sur `LICENSE.txt` à l'étiquette épinglée et consignée dans la `note` ;
- version : la plus récente stable publiée depuis au moins 14 jours, relevée en P1 sur la page des releases (les sources du jour se contredisent entre 4.15.x et 5.x ; aucune n'est retenue ici).

**Chargement partiel** : `validate.LoadTools(lock, cache, names ...string)` analyse et ferme tout le verrou, mais ne copie et ne vérifie que les outils nommés. `rempart verify` et `rempart-runner` chargent `z3` (et `tofu` pour D2) sans les providers ni Checkov.

**Proposition 0013** (garde d'écriture sur le verrou) : inchangée dans son principe (pas de garde, l'agent monte les versions), complétée par `TestSolverPinned` dans `internal/validate` : version et sommes de l'entrée `z3` figées dans un fichier de test, gelé en phase impl par le harnais. Changer de Z3 exige donc une phase tests visible, la relecture H-tools-lock et les code owners. L'empreinte du binaire entre dans chaque RPA (`solver.sha256`) : un solveur substitué est visible dans chaque attestation.

**ADR 0015** : aucune entrée nouvelle dans D5 si le binaire `z3` ne dépend que de la libc et de libstdc++ de `/usr` et `/lib` (hypothèse H2, `ldd` en P1). S'il exige `libz3.so`, amendement de D5 avant le code (copie privée de la bibliothèque à côté du binaire). Tout binaire qui appelle Z3 (`rempart`, `rempart-runner`, `rempart-mcp`) relève de `toolexec-helper-first`.

Alternatives écartées : binding cgo (interdit par l'archtest) ; binding Go tiers (interdit par le prompt, code natif non revu) ; solveur maison ou SAT écrit en Go (TCB plus large, aucun précédent, aucune revue externe) ; Z3 en WebAssembly (moteur Wasm à lier, version non officielle).

### D6. Invariants : vocabulaire fermé, schéma `schemas/invariants/v1.json`

- Document : `{schema_version: "1", tenant_id, invariants: [...]}`, `additionalProperties: false` partout.
- Invariant : `{id, version, kind, status, params}`. `id` au motif `^INV-[A-Z0-9]{2,12}-[0-9]{3}$`, `version` entier positif, `status` dans `proposed`, `approved`. `hash` n'est pas écrit : il est recalculé (SHA-256 de la forme canonique D10 de l'invariant). `invariant_set_sha256` : SHA-256 de la forme canonique de l'ensemble des invariants `approved`, triés par `id`.
- Formes (`kind`), paramètres fermés :
  - `no_reach` : `targets` (union : `types` parmi `aws_db_instance`, `aws_instance` ; `addresses` ; `tag` `{key, value}` en grammaire fermée), `paths` dans `direct`, `transitive` ;
  - `no_privilege` : `principals` (même forme de sélection, sur `aws_iam_role` et `aws_iam_user`), `actions` (motifs IAM en grammaire `^[a-z0-9-]+:[A-Za-z0-9*?]+$` ou `*`), `escalation_targets` (adresses de rôles, pour `iam:PassRole` et `sts:AssumeRole`) ;
  - `trust_closed` : `roles` (sélection), `allowed_accounts` (12 chiffres), `allowed_services` (liste fermée de principaux de service).
- **Cibles collantes** (T213) : une ressource sélectionnée dans l'instantané antérieur ou candidat l'est dans les deux. Retirer l'étiquette de sensibilité dans le changement même ne fait pas sortir la cible.
- **Approbation** : seuls les invariants `approved` s'appliquent. En M3P, l'ensemble du tenant est un fichier versionné dans Git, relu par les code owners ; un invariant `proposed` est listé dans le rapport et n'est jamais appliqué. Aucun outil MCP ni aucune commande d'agent n'écrit un invariant (D13, D17).
- **L'ensemble appliqué n'est jamais fourni par le demandeur** (T212) : `rempart verify` le lit depuis la configuration du tenant ; `rempart_verify_change` n'a pas de paramètre d'invariants.
- Chargeur `verify.LoadInvariants` : 256 Kio au plus, UTF-8, clés en double refusées par une lecture des jetons (copie du contrôle de `internal/plan`), validation contre le schéma, `DisallowUnknownFields`, erreurs à message fixe. `FuzzLoadInvariants`.

Alternatives écartées : Rego compilé vers SMT (le prompt l'exclut ; deux sémantiques) ; langage propre (exclu au MVP ; ADR dédié le jour où une mesure le justifie) ; sélection par type seul (trop grossier pour l'IAM ; l'étiquette, lue en grammaire fermée et collante, reste nécessaire).

### D7. Modèle formel et obligations

**Formule.** Pour chaque invariant et chaque cible : `État ∧ Transition ∧ ¬Invariant(cible)`.
- *État* : atomes des faits connus fixés ; inconnus libres ; contraintes de bonne forme (plages de ports, préfixes, appartenance).
- *Transition* : l'instantané candidat est celui de `plan.Transition` ; ressources inchangées (`no-op`) liées à l'antérieur. En M3P, la transition est surtout définitionnelle ; elle porte les contraintes de cohérence entre `before` et `prior_state`.
- *Anti-vacuité* : `État ∧ Transition` est d'abord vérifié satisfaisable ; `unsat` donne `ERROR` (modèle incohérent), jamais `VERIFIED`.

**Réseau** : encodage SMT de la sémantique de `reach` sur l'abaissement D4. Ports en vecteurs de 16 bits, adresses en vecteurs de 128 bits avec indicateur de famille, sauts « allow moins deny » par (source, destination, protocole), accessibilité transitive par dépliage borné à `reach.DefaultLimits.MaxDepth` niveaux (au-delà : `ERROR`, comme `ErrGraphTooLarge`). Atomes inconnus libres.

**IAM** (rôles et utilisateurs, politiques d'identité inline, `aws_iam_role_policy`, `aws_iam_policy` attachée par référence directe, `Allow` et `Deny` explicites, `Action` et `NotAction`, `Resource` et `NotResource`, jokers `*` et `?`) :
- `no_privilege` : existe-t-il une action `a` correspondant à un motif de l'invariant, permise par un énoncé `Allow` et refusée par aucun `Deny` applicable ? Encodage en chaînes et expressions régulières de Z3 (`str.in_re`), actions et motifs ramenés en minuscules en Go (les actions IAM ne distinguent pas la casse), jeu de caractères fermé. Le contre-exemple est une action concrète.
- Pour `iam:PassRole` et `sts:AssumeRole` vers `escalation_targets`, l'ARN du rôle cible est contraint à sa forme (`arn:aws:iam::<compte>:role/<chemin><nom>`) ; une partie inconnue (compte, chemin) est libre.
- `trust_closed` : aucun énoncé `Allow` d'`assume_role_policy` portant une action `sts:AssumeRole*` n'admet `*`, `{"AWS": "*"}`, un compte hors `allowed_accounts` ou un service hors `allowed_services`.
- Hypothèse H4 : Z3 décide le corpus IAM du MVP sans `unknown` ; sinon les correspondances de motifs sont précalculées en Go par automates et l'obligation devient propositionnelle (amendement avant le code de P2).

**Non pris en charge, déclaré** (statut `UNSUPPORTED` avec la liste des adresses et des raisons) :
- *restrictifs* (pourraient fermer un chemin ou retirer un droit) : NACL, `Condition` sur un énoncé pertinent, permission boundaries, SCP et RCP, session policies, politiques de ressource ;
- *additifs* (ne peuvent qu'ouvrir) : équilibreurs, peerings, Transit Gateway, VPC endpoints, `aws_network_interface` et attachements, `aws_eip_association`, IPv6 (routes, sources, `egress_only`), groupes IAM, politique gérée AWS attachée par ARN (contenu inconnu de Rempart) sur un principal sélectionné.
- Règle : une construction restrictive pertinente rend l'invariant `UNSUPPORTED`, sans appel au solveur. Une construction additive seule permet encore de conclure à `VIOLATED` si la partie modélisée suffit (une ouverture de plus ne ferme rien) ; sinon `UNSUPPORTED`. Jamais de simplification silencieuse.

**Obligation.**
- Texte SMT-LIB2 déterministe : identifiants générés (`n<k>`, `a<k>`, `r<k>`), jamais une chaîne du plan ; ordre total (adresses triées, aucune itération de `map` sans tri). Les seules chaînes du plan qui entrent dans le texte sont des littéraux d'action, d'ARN, de compte ou de service, en grammaire fermée et échappés selon SMT-LIB2. Un texte hors grammaire donne `StatusUnsupported` en amont (T210).
- Un script par invariant : contrôle d'anti-vacuité, puis un bloc `push`, `assert`, `check-sat`, `get-value`, `pop` par cible. Si la mesure de P2 montre des `unknown` dus au mode incrémental, un script par cible (sans amendement).
- `obligations_sha256` : SHA-256 de la suite des netstrings (identifiant de l'obligation, SHA-256 de son texte), triée. Les textes sont écrits à côté de l'attestation (`--out`), hachés, rejouables.
- `model_compiler_version` : constante `rempart-formal/<n>` ; l'empreinte des tables de D3 (classement), D4 (abaissement) et des gabarits d'encodage est figée par un test à côté de la constante. Tout changement de ces tables change `<n>`.

**Contre-exemple** : traduit en adresses de ressources et en chemin (`internet`, puis adresses), avec, pour chaque saut, les adresses des règles qui le permettent ; pour l'IAM, l'adresse de la politique, l'index de l'énoncé (jamais son `Sid`, texte libre) et l'action concrète ; liste des valeurs inconnues utilisées.

**État de référence** : l'état antérieur du plan (`prior_state`), déclaré dans `assumptions` de chaque attestation. L'état observé (M5) et les écarts (M6) n'existent pas en M3P.

### D8. Statuts, agrégation, `REMEDIATION`

- Statut par invariant et par cible : `VERIFIED` (`unsat`), `VIOLATED` (`sat`, contre-exemple lu), `UNKNOWN` (`unknown`), `UNSUPPORTED` (D7), `TIMEOUT` (`timeout` ou délai de `toolexec`), `ERROR` (tout le reste : anti-vacuité, sortie illisible, Z3 absent ou d'une autre version, isolation indisponible, borne).
- **Valeur inconnue** : un `sat` dont le témoin affecte une valeur inconnue donne `VIOLATED` avec `witness_uses_unknown: true` et la liste des inconnues. Alternative écartée : `UNKNOWN`, qui confondrait l'incertitude du solveur et celle du plan ; les deux refusent en `enforce`.
- Statut d'un invariant : celui de la pire cible. Agrégat d'une vérification, ordre fermé : `VIOLATED`, `ERROR`, `TIMEOUT`, `UNKNOWN`, `UNSUPPORTED`, `VERIFIED`. Un invariant sans cible dans le périmètre est `VERIFIED` avec `targets: []` affiché.
- Le résultat du solveur est distinct de la décision d'autorisation (D14).
- **`REMEDIATION`** (décision, jamais un statut d'invariant) : la vérification tourne aussi sur l'instantané antérieur. Une transition reçoit `REMEDIATION` si et seulement si, pour un invariant au moins, l'ensemble des cibles violées du candidat est strictement inclus dans celui de l'antérieur, pour tous les autres il est inclus, et aucune cible n'est `UNKNOWN`, `UNSUPPORTED`, `TIMEOUT` ou `ERROR` des deux côtés. Limites écrites dans `MODEL_LIMITATIONS.md` : comparaison par identité de cible (une cible renommée est une cible nouvelle) ; aucune garantie sur les états intermédiaires de l'application ; les violations restantes demeurent. En `enforce`, `REMEDIATION` n'est autorisable qu'avec l'approbation d'un humain (Q4) ; jamais affichée comme `VERIFIED`.

### D9. Attestation RPA (Rempart Proof Artifact)

- Schéma `schemas/evidence/rpa/v1.json`, `additionalProperties: false`. Il reprend l'objet `signature` (`alg`, `key_id`, `value`) du dossier de preuves (`evidence-bundle.schema.json`) : pas de second format de signature. En M4, le dossier de preuves gagne une propriété `verification` qui cite `proof_id` et l'empreinte de la RPA (modification du skill `compliance-evidence`, signalée dans `docs/STATUS.md` à ce moment).
- Champs : `proof_id` (UUID v4), `schema_version` (`"1"`), `evidence_type` (constante `signed_verification_attestation`), `tenant_id`, `cloud_account_id`, `change_id`, `principal_id`, `agent_id` (facultatif), `plan_sha256`, `plan_json_sha256`, `prior_state_sha256`, `candidate_state_sha256`, `invariant_set_sha256`, `obligations_sha256`, `model_compiler_version`, `solver` (`name`, `version`, `sha256`), `results` (par invariant : `invariant_id`, `status`, `targets`, `duration_ms`, `counterexample`, `witness_uses_unknown`), `aggregate`, `decision_hint` (`verified`, `remediation`, `refused`), `coverage` (types et adresses modélisés, non pris en charge, non pertinents), `assumptions` (liste fermée de codes), `unsupported`, `issued_at`, `expires_at`, `nonce` (32 octets en base64url), `proof_certificate` (`null` tant que non disponible), `signature`.
- `prior_state_sha256` et `candidate_state_sha256` : SHA-256 de la forme canonique D10 de `plan.Snapshot` (faits typés). Le hachage porte sur ce que le modèle a lu ; un changement d'attribut non modélisé est couvert par la détection native de plan périmé d'OpenTofu, pas par Rempart (documenté).
- Aucun texte libre : adresses, codes, empreintes, dates, entiers ; les adresses suivent la grammaire d'`IaCInput` (`addressRe`). `TestRPAHasNoFreeText`.
- Expiration courte : 1 h par défaut, 24 h au plus (refus au-delà).
- **Honnêteté** : une RPA atteste qu'une vérification a eu lieu avec tel solveur, tel modèle et tels résultats. Ce n'est ni une preuve mathématique ni un certificat vérifiable indépendamment ; `proof_certificate` reste `null` en M3P et la CLI l'affiche (T214).

### D10. Canonisation : sous-ensemble JCS écrit en Go

- `evidence.Canonical(v)` : objets à clés chaînes triées par unités de code UTF-16, tableaux, chaînes UTF-8 valides échappées selon la RFC 8785, entiers dans l'intervalle de ±(2^53 - 1), booléens, `null`. Tout flottant, tout entier hors intervalle, toute chaîne non UTF-8 donnent une erreur. Sur ce sous-ensemble, la sortie est la forme JCS (RFC 8785).
- Tests : vecteurs de la RFC 8785 qui tiennent dans le sous-ensemble (tri des clés, échappements, caractères hors BMP) ; idempotence ; décodage puis recanonisation égaux à l'octet ; refus des valeurs hors sous-ensemble ; deux sérialisations identiques à l'octet. C'est le procédé déjà admis par l'ADR 0010 D10.
- Utilisée pour la RPA, l'autorisation, l'ensemble d'invariants et les instantanés de faits. Aucun autre hachage canonique n'est introduit.

Alternative écartée : bibliothèque JCS tierce. Motif : une dépendance de plus dans la TCB pour un sous-ensemble que la bibliothèque standard couvre ; les bibliothèques connues traitent les flottants (surface inutile). Une dépendance resterait possible par la règle de montée (mesure, `govulncheck`, licence) si un besoin de flottants apparaissait.

### D11. Clés et signature

- **Option A retenue (Q3)** : clé Ed25519 dans OpenBao Transit, une par tenant (`rempart-rpa-<tenant>`), `exportable=false`, `allow_plaintext_backup=false`. Signature par `transit/sign/rempart-rpa-<tenant>` sur les octets canoniques ; vérification par `crypto/ed25519.Verify` de la bibliothèque standard avec la clé publique lue sur `transit/keys/rempart-rpa-<tenant>`. La clé privée ne quitte jamais OpenBao.
  - `key_id` : `rempart-rpa-<tenant>:v<n>` (version Transit).
  - Rotation par `transit/keys/<nom>/rotate` ; fenêtre de recouvrement : l'ancienne version reste acceptée par le vérificateur jusqu'à `rotation + expiration maximale des RPA` (24 h), puis retirée du magasin de confiance.
  - Révocation par `proof_id` et par `key_id` (D12).
  - Hypothèse H5 : OpenBao 2.4.1 produit, pour une clé `ed25519` sans préhachage ni contexte, une signature Ed25519 pure vérifiable par la bibliothèque standard (`TestOpenBaoSignVerifiesWithStdlib`, intégration, pile de dev).
- **Capacité de signature** : la politique OpenBao qui donne `update` sur `transit/sign/rempart-rpa-*` n'est attribuée qu'à l'identité du signataire. Aucun binaire qui lie `internal/llm` ne lie l'adaptateur de signature (règle `signer-no-llm`, D18). `cmd/rempart` et `cmd/rempart-worker` lient `internal/llm` : la signature réelle sera câblée en M4 dans `cmd/rempartd`, qui ne lie pas `internal/llm`. En M3P, l'adaptateur existe, est testé en intégration et n'est câblé dans aucun binaire.
- **Démonstration** : `rempart demo pci` signe avec une clé éphémère générée en mémoire par `crypto/rand` au démarrage du processus, `key_id` préfixé `ephemeral-`, jamais écrite. `cmd/rempart-runner` refuse tout `key_id` préfixé `ephemeral-`, sans option pour l'accepter (refus `ephemeral_key`, T216).
- Ports :
  ```go
  package ports // internal/secrets/ports
  type Signature struct{ Alg, KeyID string; Value []byte }
  type Signer interface {
  	// Sign signs payload with the key of tenant; it checks tenant again before any I/O.
  	Sign(ctx context.Context, tenant tenancy.ID, payload []byte) (Signature, error)
  }
  type PublicKeys interface {
  	PublicKey(ctx context.Context, tenant tenancy.ID, keyID string) (ed25519.PublicKey, error)
  }
  ```

Alternatives écartées :
- **Option B, clé privée en KV et signature locale** : la clé serait lisible par tout détenteur du jeton et présente en mémoire du processus signataire ; contraire à « jamais lisible par un agent ni par un processus LLM » ;
- **clé locale sur disque** : même défaut, plus la gestion des fichiers ;
- **clés du client signant les approbations** (section 4.2 du modèle de menace) : nécessaire en M4 contre un plan de contrôle compromis, hors MVP.

### D12. Vérificateur de RPA et base de confiance

- `evidence.Verify(ctx, raw, opts)`, dans cet ordre, chaque échec ayant une erreur typée à message fixe :
  1. taille (64 Kio), UTF-8, clés en double, schéma, version de schéma connue ;
  2. `key_id` connu du magasin de confiance pour ce tenant, non révoqué ; signature Ed25519 sur la forme canonique recalculée (jamais sur les octets reçus) ;
  3. `issued_at` au plus 60 s dans le futur de l'horloge du vérificateur ; `expires_at` non dépassé ; `proof_id` non révoqué ; liste de révocation fraîche de moins de 5 min, sinon refus ;
  4. empreintes recalculées depuis les matériaux fournis : `plan_sha256` depuis le fichier de plan, `plan_json_sha256` depuis la dérivation D2, `prior_state_sha256` et `candidate_state_sha256` depuis `plan.Transition`, `invariant_set_sha256` depuis l'ensemble, `obligations_sha256` depuis les textes ;
  5. `model_compiler_version` et `solver.version` dans les listes compatibles ;
  6. facultatif (`--replay`) : rejeu des obligations par le Z3 du verrou du vérificateur, statuts identiques exigés.
- Le vérificateur ne lit aucun champ calculé par le moteur sans le recalculer (5.8). Le rejeu est une **revérification reproductible** (même solveur, même texte) ; ce n'est pas la **vérification indépendante d'un certificat** (impossible tant que Z3 ne produit pas de preuve vérifiable par un tiers ; cvc5 après M9).
- `docs/security/TRUSTED_COMPUTING_BASE.md` (P3) : décodeur de plan, couche de faits, abaissement, encodeur, lecteur de sortie, binaire Z3, canonisation, `crypto/ed25519`, OpenBao, horloge du vérificateur, runner. Chaque élément avec sa réduction prévue.

### D13. Principals et rôles minimaux (`internal/tenancy`)

```go
type PrincipalKind string // KindHuman, KindAgent, KindCI, KindRunner
type Role string          // RoleViewer, RoleSubmitter, RoleApprover, RoleInvariantAdmin, RoleModeAdmin, RoleBreakGlass
type Action string        // ActSubmitChange, ActRequestAuthorization, ActApprove, ActBreakGlass,
                          // ActEditInvariants, ActChangeMode, ActConsumeAuthorization, ActRevoke

type Principal struct {
	Tenant ID
	ID     string // ^[a-z0-9][a-z0-9._-]{0,62}$
	Kind   PrincipalKind
	Roles  []Role
}

// NewPrincipal refuses a forbidden combination: approver, invariant_admin,
// mode_admin and break_glass are for KindHuman only; KindRunner has no role
// but consume.
func NewPrincipal(tenant ID, id string, kind PrincipalKind, roles ...Role) (Principal, error)

// Can is a closed table of (kind, role, action); it never reads free text.
func Can(p Principal, a Action) bool

func WithPrincipal(ctx context.Context, p Principal) (context.Context, error) // tenant of p equal to the context's
func PrincipalFromContext(ctx context.Context) (Principal, error)
```
- Un agent ou une CI peut soumettre un changement et demander une autorisation ; jamais approuver, déclencher un break-glass, modifier un invariant, changer le mode, consommer une autorisation.
- Seul `KindRunner` consomme.
- Une approbation exige un humain différent du demandeur.
- En M3P l'identité est **déclarée** (option de la CLI, configuration de MCP) : ce n'est pas une authentification (Q6). Les décisions restent sûres parce qu'un principal déclaré ne peut obtenir que les rôles de sa sorte, et que MCP force la sorte `agent`.

Alternative écartée : RBAC configurable (rôles définis par le client, héritage) : M8 ; une table fermée suffit aux scénarios et se teste exhaustivement.

### D14. Autorisation (`internal/apply`)

```go
type Mode string     // ModeObserve, ModeAdvisory, ModeEnforce
type Decision string // DecisionAuthorize, DecisionRefuse, DecisionAdvise, DecisionBreakGlass
type State string    // StatePending, StateIssued, StateConsumed, StateRevoked, StateInvalidated, StateExpired

type Authorization struct {
	ID, ChangeID, CloudAccountID, PrincipalID, ProofID string
	TenantID                                          tenancy.ID
	PlanSHA256, PriorStateSHA256, InvariantSetSHA256  string
	ModelCompilerVersion                              string
	Verification                                      verify.Status // aggregate
	Remediation                                       bool
	Mode                                              Mode
	Decision                                          Decision
	Approvals                                         []Approval
	BreakGlassID                                      string
	IssuedAt, ExpiresAt                               time.Time
	State                                             State
	Nonce                                             string
}

// Decide is pure: mode, aggregate status, remediation, approvals.
func Decide(m Mode, s verify.Status, remediation bool, approvals []Approval) Decision

type Store interface {
	Put(ctx context.Context, a Authorization) error
	Get(ctx context.Context, tenant tenancy.ID, id string) (Authorization, error)
	// Consume moves Issued to Consumed atomically: of concurrent calls, exactly one succeeds.
	Consume(ctx context.Context, tenant tenancy.ID, id, runnerID string, now time.Time) (Authorization, error)
	Revoke(ctx context.Context, tenant tenancy.ID, id string, by tenancy.Principal) error
	InvalidateAccount(ctx context.Context, tenant tenancy.ID, account, reason string) (int, error)
	Approve(ctx context.Context, tenant tenancy.ID, id string, a Approval) (Authorization, error)
}

type Settings interface {
	Mode(ctx context.Context, tenant tenancy.ID) (Mode, error)
	SetMode(ctx context.Context, by tenancy.Principal, m Mode) error // ActChangeMode only
}
```
- **Table de décision** (figée par `TestModeDecisionTable`) :
  - `enforce` : `VERIFIED` donne `authorize` après une approbation humaine ; `REMEDIATION` aussi, avec la mention ; tout autre statut donne `refuse` ;
  - `advisory` : `authorize` après approbation humaine, statut et contre-exemple joints, jamais présenté comme vérifié ;
  - `observe` : analyse seulement, `authorize` après approbation humaine.
  En M3P, toute autorisation exige une approbation humaine (niveaux d'autonomie et autorisation automatique : M4, avec la classification du risque). « No valid proof, no authorized critical change » : la vérification est nécessaire en `enforce`, jamais suffisante.
- **Liaison** : chaque champ lié est recopié de la RPA vérifiée par `evidence.Verify`, jamais d'une entrée du demandeur ; tenant du contexte égal à celui de la RPA ; `ExpiresAt` au plus `min(RPA.expires_at, IssuedAt + 15 min)`.
- **Usage unique** : `Consume` atomique ; une autorisation consommée, révoquée, invalidée ou expirée n'est jamais consommable.
- **Break-glass** : enregistrement distinct (`BreakGlass{ID, Tenant, Requester, Approver, ChangeID, PlanSHA256, Justification, IssuedAt, ExpiresAt, RevokedAt, ReviewedAt}`). Demandeur humain à rôle `break_glass` ; approbateur humain différent à rôle `approver` ; justification de 20 à 500 caractères en grammaire fermée, jamais lue par une décision ; durée de 4 h au plus ; journalisé ; révocable ; `ReviewedAt` exigé avant tout nouveau break-glass du même demandeur. L'autorisation porte `Decision: break_glass` et le statut réel de la vérification, jamais `VERIFIED`. Notifications : M8.
- **Persistance (Q2)** :
  - adaptateur `memory` (tests, démonstration, session MCP) ;
  - adaptateur `devfile` (CLI locale, mono-hôte : fichier par tenant, verrou `flock`, écriture par renommage atomique ; confiné à `cmd/rempart` par la règle `devfile-cli-only`, jamais dans `rempartd` ni `rempart-runner`) ;
  - adaptateur PostgreSQL sous RLS forcé, première tâche de M4, selon l'ADR 0003 (tables `authorizations`, `break_glass`, `revocations`, `tenant_settings`, consommation par `UPDATE ... WHERE state = 'issued' RETURNING`, tenant positionné par transaction).
  - `internal/apply/storetest.Run(t, newStore)` est la suite de contrat commune : 100 consommations concurrentes dont exactement une réussit, accès croisé entre tenants refusé sur chaque méthode, invalidation, expiration.
- **Scénario 12** (changement hors pipeline) : `InvalidateAccount` est appelé quand le runner constate un état de référence changé (D15) ou sur un événement explicite (`rempart authorization invalidate`, rôle humain). Toutes les autorisations émises de ce compte passent à `invalidated`. La détection continue est l'affaire de M6.

### D15. Exécuteur de confiance (`internal/runner`)

```go
type Refusal string // closed list, frozen by TestRunnerRefusalsClosed

const (
	RefusePlanMismatch          Refusal = "plan_mismatch"
	RefusePlanJSONMismatch      Refusal = "parameters_changed"
	RefuseSignatureInvalid      Refusal = "signature_invalid"
	RefuseKeyRevoked            Refusal = "key_revoked"
	RefuseEphemeralKey          Refusal = "ephemeral_key"
	RefuseProofRevoked          Refusal = "proof_revoked"
	RefuseRevocationsStale      Refusal = "revocations_stale"
	RefuseAttestationExpired    Refusal = "attestation_expired"
	RefuseAuthorizationExpired  Refusal = "authorization_expired"
	RefuseAuthorizationConsumed Refusal = "authorization_consumed"
	RefuseAuthorizationRevoked  Refusal = "authorization_revoked"
	RefuseTenantMismatch        Refusal = "tenant_mismatch"
	RefuseAccountMismatch       Refusal = "account_mismatch"
	RefuseReferenceStateChanged Refusal = "reference_state_changed"
	RefuseChangeNotCovered      Refusal = "change_not_covered"
	RefuseStatusNotAdmitted     Refusal = "status_not_admitted"
	RefuseIncompatibleVersion   Refusal = "incompatible_version"
)

type Applier interface {
	// Apply applies exactly planFile; it never plans.
	Apply(ctx context.Context, planFile []byte) (ApplyOutcome, error)
}
type ApplyOutcome struct{ Applied, NotApplied []string; Complete bool }

type StateReader interface {
	// Snapshot reads the current recorded state as typed facts (prior side).
	Snapshot(ctx context.Context) (plan.Snapshot, error)
}

type Runner struct { /* tenant, account, PlanSource, StateReader, Applier, Store, evidence verify options */ }

func (r *Runner) Execute(ctx context.Context, in Input) (ExecutionReport, error)
```
- **Ordre** : contrôles purs (schéma, signature, clé, révocations, expirations, tenant, compte, `plan_sha256` sur le fichier reçu, `plan_json_sha256` sur la dérivation D2 par `PlanSource`, versions, statut admis par la décision de l'autorisation, couverture), puis **fraîcheur** (`StateReader.Snapshot` haché selon D10, comparé à `prior_state_sha256` ; si différent : `InvalidateAccount` puis refus `reference_state_changed`), puis `Consume`, puis `Apply` du fichier de plan exact. Le premier refus arrête ; chaque refus a son code.
- **Fenêtre entre fraîcheur et application** : couverte par le verrou du backend et la détection native de plan périmé d'OpenTofu (état enregistré changé). Ce que cette détection ne couvre pas : une dérive du cloud absente de l'état ; elle est documentée comme non couverte (M5, M6). Hypothèse H10 (M4) : le runner relit l'état enregistré dans la même forme que le `prior_state` du plan (rafraîchi ou non), à mesurer avec l'exécution réelle.
- **Après** : `ApplyOutcome.Complete` faux donne `PARTIALLY_APPLIED`, avec les adresses appliquées et non appliquées, jamais présenté comme vérifié. Rapport d'exécution non signé en M3P (`evidence_type: unsigned_execution_report`) ; signature par une clé du runner en M4.
- **M3P** : le seul `Applier` est `internal/runner/fake.FakeApplier` (succès, échec partiel, état changé entre fraîcheur et application), nommé comme tel, importable seulement par `cmd/rempart` (démonstration) et les tests, jamais par `cmd/rempart-runner` (D18). Aucune exécution réelle hors `make sandbox-apply`.
- **`cmd/rempart-runner`** en M3P : `rempart-runner check --attestation <rpa> --authorization <id> --plan <fichier> --root <dir>` exécute tous les contrôles purs et la fraîcheur, puis s'arrête sans appliquer. Codes : 0 (tous les contrôles passent, rien n'est appliqué), 1 (refus, code typé en JSON), 2 (usage).

### D16. CLI, démonstration et intégration CI (P6)

- `rempart verify --plan <fichier> --root <dir> --tenant <id> --account <id> --principal <id> [--invariants-config <fichier du tenant>] [--out <dir>] [--json] [--timeout <durée>] [--correlation-id <id>]`. Codes : 0 `VERIFIED` (agrégat) ; 1 `VIOLATED` ; 3 `UNKNOWN`, `UNSUPPORTED` ou `TIMEOUT` ; 4 `ERROR` ; 2 usage. Sortie JSON : agrégat, résultats, contre-exemples, couverture, hypothèses, `correlation_id`.
- `rempart proof inspect <rpa>` (décodage strict, aucune confiance, mention « non vérifiée »), `rempart proof verify <rpa> --plan <fichier> --root <dir> [--replay]` (D12), `rempart authorization status <id> --store <dir>` (adaptateur `devfile`), `rempart authorization invalidate`.
- `make pci-demo` : `go run ./cmd/rempart demo pci --json`, hors ligne, outils du verrou requis (Z3, OpenTofu). Il rejoue A, B, C, D, E et G en un processus : plans des racines de scénario faits hors ligne (ADR 0014 D8), dérivation D2, vérification, RPA à clé éphémère, approbation par un humain déclaré, autorisation en mémoire, runner avec `FakeApplier`. Sortie : seulement des champs déterministes (identifiant de scénario, statuts, décisions, codes de refus, `outcome`), identique à l'octet d'une exécution à l'autre. Chaque ligne porte `executor: "fake"` et l'`outcome` `executed_simulated` dit la simulation (règle 3.6.6).
- Documents (P6) : `docs/demo/END_TO_END_DEMO.md`, `docs/security/{TRUSTED_COMPUTING_BASE,SECURITY_ASSUMPTIONS,MODEL_LIMITATIONS}.md`, `docs/architecture/{FORMAL_MODEL,PROOF_FORMAT,AUTHORIZATION_PROTOCOL,STATE_TRANSITIONS}.md`. `INFRASTRUCTURE_IR.md` et `CREDENTIAL_BROKER.md` attendent le code correspondant (M4).
- CI : proposition `docs/proposals/0016-ci-verify-plan.md` (étape `rempart verify --plan` en échec sur tout code non nul), appliquée par l'humain.

### D17. MCP minimal (P7)

- `cmd/rempart-mcp` : JSON-RPC 2.0 sur stdio, sous-ensemble `initialize`, `notifications/initialized`, `tools/list`, `tools/call`, écrit avec la bibliothèque standard. Décodage strict (clés en double, champs inconnus, 1 Mio par message), version de protocole épinglée en P7 après lecture de la spécification.
- Six outils, liste figée par test : `rempart_get_invariants`, `rempart_verify_change`, `rempart_explain_violation`, `rempart_verification_status`, `rempart_request_authorization`, `rempart_verify_proof`. Aucun outil n'écrit un invariant, n'approuve, ne déclenche un break-glass, ne change le mode, ne consomme.
- Principal **toujours** de sorte `agent`, quelle que soit la configuration ; tenant et identifiant du principal lus dans la configuration de lancement (identité déclarée, Q6).
- `rempart_verify_change` prend une racine et un fichier de plan (chemins locaux) ; jamais un JSON de plan (D2), jamais d'invariants (D6).
- `rempart_explain_violation` est un gabarit déterministe sur les champs du contre-exemple (adresses, codes) ; aucun LLM en M3P.
- Réponses : chaque chaîne issue du plan (adresses comprises) est placée dans un champ `untrusted` marqué comme donnée non fiable (skill `llm-safety`).
- `cmd/rempart-mcp` ne lie ni `internal/llm` ni `internal/runner/fake`.

Alternative écartée : SDK MCP tiers (dépendance et surface de plus, mesure et ADR exigés ; six outils n'en justifient pas le coût).

### D18. Règles d'architecture (archtest, P1 à P7)

| Règle | Contenu |
|---|---|
| `trust-core-no-llm` | `internal/verify/...`, `internal/evidence/...`, `internal/apply/...`, `internal/runner/...` : aucune dépendance transitive vers `internal/llm/...` |
| `verify-no-cloud` | `internal/verify/...` : aucun import de SDK cloud (`github.com/aws/...`, `github.com/Azure/...`), ni de `net/http` hors des dépendances de `internal/validate` |
| `verify-adapters` | seul `internal/verify/adapters/z3` importe `internal/validate` et `toolexec` sous `internal/verify` |
| `verify-alias` | un fichier qui importe `internal/verify` et `internal/design/verify` nomme le second `l2verify` |
| `signer-no-llm` | tout `cmd/*` dont les dépendances contiennent l'adaptateur de signature Transit n'a aucune dépendance vers `internal/llm/...` |
| `runner-no-fake` | `cmd/rempart-runner` ne dépend ni de `internal/runner/fake`, ni de `internal/apply/adapters/devfile`, ni de `internal/llm/...` |
| `devfile-cli-only` | `internal/apply/adapters/devfile` importé par `cmd/rempart` seulement |
| `exec-confined`, `toolexec-helper-first` | inchangées ; elles couvrent les nouveaux binaires |

### D19. Evals et deux familles de tests

- Les rapports de test séparent la famille « fonctionnement » de la famille « correction du modèle » (différentiel contre `reach`, propriétés, mutations, fuzzing du chargeur d'invariants et du décodeur de plan) : préfixes `TestSMTAgrees*`, `TestMutation*`, `TestLowering*`, `Fuzz*`, listés dans `docs/architecture/FORMAL_MODEL.md`.
- **Mutations exécutables** : `TestMutationAntiVacuityDetected` et `TestMutationConstraintDropDetected` désactivent, par une variable non exportée du paquet (tests seulement), l'anti-vacuité ou une famille de contraintes, et exigent qu'au moins une assertion des scénarios 2, 4 et 13 échoue alors. Un test qui ne voit pas la mutation échoue.
- Suite `evals/verify` (P6) : plans sûrs, pièges (exposition indirecte par référence de groupe de sécurité, `iam:PassRole`, joker caché dans une politique attachée), hors périmètre (`UNSUPPORTED` attendu), injections dans les attributs (aucun effet sur un statut). Grader déterministe, une exécution par cas. Baseline écrite par l'humain (H3-verify).
- Benchmarks : après le MVP (prompt, section 11).

### D20. Dettes et ordre par rapport à M3

- **Constat haut parqué** (`inheritNodeGroupEncryption`, `docs/plans/wip/`) : P2 réécrit les accesseurs de `internal/policy/iac.go` (D3). Appliquer le correctif parqué **avant P2** évite un conflit et une revue sur une base mouvante (Q8). Menaces T193 à T195 insérées à ce moment, comme prévu.
- **D16 de l'ADR 0014** (exceptions centrales) et **étage `test` du mode module** : avant la reprise de M3-T04, pas dans M3P (M3P ne touche à aucun module).
- **H3-design bis** : l'humain refait la baseline `design` avant le critère `make verify` de P1 (Q7).
- **M3-T07** réutilise `LowerNetwork` et la définition de D4 pour l'inclusion de l'atteignabilité du plan dans celle du graphe (amendement de l'ADR 0014 D10) ; L3 soumet son plan final à `internal/verify` (prompt, M3).

## Interfaces Go (synthèse)

```go
// internal/verify/smt
type Result string // ResultSat, ResultUnsat, ResultUnknown, ResultTimeout
type Outcome struct {
	Results []Result            // one per check-sat, in order
	Values  []map[string]string // one per get-value, generated identifiers only
}
type Limits struct {
	Timeout                       time.Duration
	MemoryMiB                     int
	MaxInputBytes, MaxOutputBytes int
}
type SolverInfo struct{ Name, Version, SHA256 string }
type Solver interface {
	Check(ctx context.Context, script []byte, wantValues [][]string, l Limits) (Outcome, error) // ErrTimeout, ErrSolver
	Info() SolverInfo
}
func ParseOutcome(stdout []byte, checks int, wantValues [][]string) (Outcome, error)

// internal/verify/adapters/z3
func New(tc *validate.Toolchain) (*Z3, error) // loads z3 by LoadTools, checks z3 -version against the lock

// internal/verify
type Status string // StatusVerified, StatusViolated, StatusUnknown, StatusUnsupported, StatusTimeout, StatusError
type InvariantSet struct{ SchemaVersion string; TenantID tenancy.ID; Invariants []Invariant }
func LoadInvariants(raw []byte) (InvariantSet, error)
func (s InvariantSet) SHA256() string
type Network struct{ Rules []GuardedRule; Nodes []string }
type GuardedRule struct{ Rule reach.Rule; Guard []Atom; From []string }
func LowerNetwork(s plan.Snapshot) (Network, error)
func (n Network) Concrete() reach.Model // unknown atoms read true
type Obligation struct{ InvariantID string; Targets []string; Text []byte; SHA256 string }
func Compile(set InvariantSet, prior, candidate plan.Snapshot) ([]Obligation, Coverage, error) // pure, deterministic
type Engine struct{ /* solver smt.Solver, limits */ }
func NewEngine(s smt.Solver, l Limits) (*Engine, error)
func (e *Engine) Verify(ctx context.Context, p plan.Plan, set InvariantSet) (Report, error)
func Replay(ctx context.Context, s smt.Solver, obligations []Obligation) ([]Result, error)

// internal/evidence
type RPA struct{ /* fields of D9 */ }
func Canonical(v any) ([]byte, error)
func Issue(ctx context.Context, s ports.Signer, a RPA) ([]byte, error)
type VerifyOptions struct {
	Now         time.Time
	Keys        ports.PublicKeys
	Revocations Revocations
	Materials   Materials   // plan file, derived JSON, invariant set, obligation texts
	Replay      smt.Solver  // nil: no replay
}
func Verify(ctx context.Context, raw []byte, o VerifyOptions) (RPA, error)
type Revocations interface {
	Revoked(ctx context.Context, tenant tenancy.ID, proofID, keyID string) (bool, error)
	FreshAt(ctx context.Context, tenant tenancy.ID) (time.Time, error)
}
```
Les types de `internal/plan`, `internal/tenancy`, `internal/secrets/ports`, `internal/apply` et `internal/runner` sont en D2, D3, D11, D13, D14 et D15.

## Flux de données (scénario A)
1. Le demandeur (humain, CI, agent) fournit une racine et un fichier de plan, un tenant, un compte et un principal déclaré.
2. `rempart verify` : garde statique de la racine, `init` sur le miroir, `tofu show -json` sous `toolexec` (D2) ; `plan.Decode` ; `plan.Transition`.
3. Lecture de l'ensemble d'invariants **du tenant** (D6) ; `verify.Compile` ; Z3 par obligation (D5) ; statuts et contre-exemples (D7, D8).
4. RPA canonisée et signée (D9 à D11) ; obligations écrites à côté.
5. Demande d'autorisation (agent ou humain) ; `evidence.Verify` recalcule tout (D12) ; `Decide` selon le mode ; approbation d'un humain différent ; autorisation `issued` (D14).
6. Runner : contrôles purs, fraîcheur, `Consume`, `Apply` du fichier exact (`FakeApplier` en M3P), relecture, rapport (D15).

## Conséquences

- **Positives** :
  - une seule définition de l'exposition, une seule lecture du plan, un seul format de signature ;
  - aucune décision par un LLM ; le vérificateur recalcule tout ;
  - la liaison JSON et fichier de plan est fermée par construction (D2) ;
  - la clé de signature n'est lisible par personne ;
  - chaque objet signé porte son tenant ;
  - la suite de contrat des autorisations servira telle quelle à l'adaptateur PostgreSQL de M4 ;
  - les mutations sont des tests exécutables, pas une campagne manuelle.
- **Négatives** :
  - modèle étroit : beaucoup d'`UNSUPPORTED` sur des plans réels (équilibreurs, IPv6, politiques gérées), à mesurer après le MVP ;
  - le SMT réseau n'apporte en M3P que l'obligation et le témoin (D4) ;
  - Z3 entre dans la TCB ;
  - le verrou passe en version 3 ;
  - pas de RLS démontré en M3P (Q2) ;
  - identité déclarée (Q6) ;
  - `make verify` reste lié à Docker et à H3-design bis (Q7) ;
  - `IaCInput` est remanié (risque de régression, couvert par la caractérisation).
- **Difficile à changer** : schéma des invariants et vocabulaire ; schéma RPA et canonisation ; liste des refus du runner ; table d'abaissement ; table des rôles ; `lock_version` 3.

## Impact sécurité

### Menaces existantes touchées
- **T3** : tenant dans chaque objet signé, clé par tenant, contrôle du tenant à chaque méthode du stockage ; RLS en M4.
- **T4** : signature de l'attestation, `plan_sha256` et dérivation D2 recalculés par le runner ; ajouter `TestRunnerRefusals/plan_mismatch` et `TestRunnerRefusals/parameters_changed`.
- **T5** : RPA signée et canonisée ; journal chaîné en M4.
- **T8** : Z3 et `tofu show` sous `toolexec` (ADR 0015).
- **T12** : approbation liée à l'autorisation, elle-même liée au plan exact ; humain différent du demandeur.
- **T143** : Z3 au verrou, `TestSolverPinned`.
- **T189** (politique de confiance non contrôlée) : couverte côté formel par `trust_closed` ; le contrôle Rego reste à écrire avec (jd), hors M3P.

### Menaces nouvelles (numéros provisoires, confirmés par `security-reviewer` à l'insertion)

| # | Menace | Cat. | Atténuations | Vérification |
|---|---|---|---|---|
| T196 | Attestation falsifiée ou altérée | T | Ed25519 sur forme canonique recalculée, empreintes recalculées par le vérificateur et le runner (D9, D10, D12) | `TestRPATamperAnyField`, `TestScenario06ModifiedAttestationRefused` |
| T197 | Rejeu d'une autorisation | T, E | Usage unique atomique, nonce, expiration courte (D14) | `TestConsumeOnce100Concurrent`, `TestScenario11ConsumedNotReplayed` |
| T198 | Vol de clé ou usage détourné de la capacité de signature (processus LLM ou agent qui signe) | S, E | Transit non exportable, clé par tenant, politique `sign` réservée au signataire, `signer-no-llm`, rotation, révocation par `key_id` (D11) | `TestSignerNoLLM`, `TestRPARevokedKeyRefused`, `TestOpenBaoSignVerifiesWithStdlib` |
| T199 | Preuve vacue (modèle incohérent) | T | Anti-vacuité avant toute conclusion (D7) | `TestScenario13IncoherentModelNeverSucceeds`, `TestMutationAntiVacuityDetected` |
| T200 | Erreur d'encodage ou modèle incomplet ; désaccord entre `reach`, SMT et Rego | T | Une définition (D4), différentiels, `UNSUPPORTED` explicite, empreinte des tables figée | `TestSMTAgreesWithReach`, `TestSMTAgreesWithReachOnPlans`, `TestIaCInternetImpliesFormalSource`, `TestMutationConstraintDropDetected` |
| T201 | Solveur piégé, substitué ou d'une autre version | T | Verrou, somme revérifiée à chaque exécution, version contrôlée, isolation, `solver.sha256` dans la RPA (D5) | `TestSolverPinned`, `TestZ3AdapterChecksum`, `TestZ3AdapterWrongVersion` |
| T202 | Déni de service du solveur, explosion combinatoire | D | Délai, mémoire, taille, nombre d'obligations ; dépassement jamais autorisant (D5, D8) ; quotas par tenant en M4 | `TestZ3RealTimeout`, `TestZ3RealMemory` |
| T203 | État de référence périmé ou falsifié (TOCTOU) | T | `prior_state_sha256` lié, fraîcheur juste avant `Consume`, invalidation, détection native d'OpenTofu (D15) | `TestScenario10StalePriorState`, `TestRunnerFreshnessJustBeforeApply` |
| T204 | Plan ou variables modifiés après autorisation | T, E | `plan_sha256` des octets exacts, variables comprises (D2, D15) | `TestScenario09OtherPlanRefused`, `TestRunnerRefusals/plan_mismatch` |
| T205 | JSON de plan découplé du fichier de plan (JSON bénin vérifié, fichier dangereux appliqué) | T, E | JSON jamais en entrée, dérivé par Rempart puis par le runner (D2) | `TestVerifyCommandIgnoresSubmittedJSON`, `TestRunnerRefusals/parameters_changed` |
| T206 | Contournement direct de l'API cloud par un agent | E | Aucun identifiant d'écriture hors du runner ; MCP n'est pas une frontière | Scénario F, M4 (laboratoire, accord humain) |
| T207 | Agent qui modifie ses invariants, change le mode, s'auto-approuve ou déclenche un break-glass | E | Table des rôles par sorte, MCP forcé `agent` et sans outil d'écriture, invariants par revue Git (D6, D13, D17) | `TestAgentCannotApprove`, `TestAgentCannotBreakGlass`, `TestMCPNoWriteTool`, `TestMCPPrincipalAlwaysAgent` |
| T208 | Déploiement partiel présenté comme vérifié | R | `PARTIALLY_APPLIED`, relecture, rapport distinct de la RPA (D15) | `TestRunnerPartialApply` |
| T209 | Fuite entre tenants d'attestations ou d'autorisations | I | Tenant dans chaque objet signé, clé par tenant, contrôle par méthode, RLS en M4 (D11, D14) | `TestScenario08CrossTenantRefused`, `storetest` |
| T210 | Injection dans le texte SMT par une chaîne du plan, ou sortie du solveur lue de travers | T | Identifiants générés, littéraux en grammaire fermée échappés, sinon `UNSUPPORTED` ; lecture stricte ligne par ligne (D5, D7) | `TestObligationHasNoPlanText`, `TestParseOutcomeStrict`, `TestOutcomeNeverVerifiedByDefault` |
| T211 | Sous-approximation par construction non classée (type inconnu, table de routage implicite, IPv6, attachement séparé) | I, E | Table de classement exhaustive, type inconnu restrictif, association implicite inconnue donc libre (D3, D4, D7) | `TestFactTypeTableClosed`, `TestLoweringTableClosed`, `TestScenario14UnsupportedExplicit` |
| T212 | Ensemble d'invariants choisi ou affaibli par le demandeur | T, E | Ensemble lu côté Rempart par tenant, `invariant_set_sha256` lié, aucun paramètre d'invariants dans MCP (D6, D17) | `TestMCPInvariantsNotAParameter`, `TestAuthorizationBinding` |
| T213 | Déclassement de la cible ou du principal (étiquette retirée dans le changement même) | T, E | Sélection collante entre antérieur et candidat ; types toujours ciblés (D6) | `TestTargetsSticky` |
| T214 | Confusion entre résultat de solveur, attestation et certificat ; heuristique présentée comme preuve | R | `evidence_type`, `proof_certificate: null`, mentions de la CLI, `internet` documenté comme motif (D4, D9) | `TestProofInspectLabels`, revue des documents |
| T215 | Expiration contournée (horloge), liste de révocation périmée | T | Horloge du vérificateur, avance de 60 s au plus, révocations de moins de 5 min sinon refus (D12) | `TestScenario07ExpiredAttestationRefused`, `TestRunnerRefusals/revocations_stale` |
| T216 | Composant factice ou clé de démonstration pris pour réel (`FakeApplier`, clé éphémère, stockage `devfile`) | S, R | Noms explicites, `executor: "fake"`, `ephemeral_key` refusé par le runner, `runner-no-fake`, `devfile-cli-only` (D11, D14, D15) | `TestEphemeralKeyNeverTrusted`, `TestRunnerRefusals/ephemeral_key`, archtest |
| T217 | Break-glass abusé (durée, portée, sans revue, approuvé par soi-même) | E, R | Humain à rôle dédié, second humain approbateur, 4 h au plus, revue exigée avant le suivant, jamais `VERIFIED` (D14) | `TestBreakGlassBounded`, `TestBreakGlassNeverVerified` |

## Hypothèses à vérifier (commande et moment)

| # | Hypothèse | Dépend | Vérification |
|---|---|---|---|
| H1 | Dernière version stable de Z3, nom de l'actif Linux x64 et glibc requise | D5 | P1 : page des releases de `Z3Prover/z3`, consignée au verrou |
| H2 | Le binaire `z3` de la release ne dépend que de la libc et de libstdc++ | D5, ADR 0015 D5 | P1 : `ldd <copie privée>/z3` |
| H3 | Les releases de Z3 ne publient pas de signature | D5 | P1 : liste des actifs de la release épinglée |
| H4 | Z3 décide le corpus IAM du MVP (chaînes, expressions régulières) sans `unknown` | D7 | P2 : `TestScenario04IAMViolation` et corpus `evals/verify` |
| H5 | Transit `ed25519` d'OpenBao 2.4.1 vérifiable par `crypto/ed25519` | D11 | P3 : `TestOpenBaoSignVerifiesWithStdlib` (pile de dev) |
| H6 | `tofu show -json` d'un fichier de plan hors ligne dans l'isolation, miroir seul | D2 | P6 : `TestPlanSourceShowOffline` |
| H7 | Plan hors ligne sur un état existant (fixture d'état) pour les scénarios de modification | P2, P6 | P2 : génération des fixtures ; sinon fixtures JSON pour les tests unitaires et `create` seul en intégration |
| H8 | Sorties `sat` et `unsat` de Z3 stables d'une exécution à l'autre à graine fixe | D16 | P1 : `TestZ3RealSat` répété 20 fois |
| H9 | Les cas fixes de `reach` s'expriment en JSON sans changer leur sens | D4 | P2 : tests de `reach` verts sur le corpus partagé |
| H10 | Forme de l'état relu par le runner identique au `prior_state` | D15 | M4, exécution réelle |

## Risques résiduels
1. **Modèle trop étroit** : la valeur dépend du taux d'`UNSUPPORTED` sur des plans réels ; mesure après le MVP, avant toute promesse commerciale.
2. **Z3 dans la TCB** : pas de certificat ; rejeu seulement reproductible.
3. **Identité déclarée** en M3P : tout principal peut se dire humain dans la CLI locale ; la démonstration n'a aucune valeur d'autorisation en production.
4. **Pas de RLS** avant M4.
5. **Dérive du cloud hors état** non couverte (M5, M6).
6. **États intermédiaires** de l'application non modélisés (OpenTofu n'est pas transactionnel).
7. **Sur-approximations** (N4, pivots, valeurs inconnues) : faux positifs, jamais de faux négatif dans le sous-ensemble ; ils coûtent des refus.

## Vérifications exécutables par tâche

Conventions : « Outils » exige `make -f Makefile iac-tools` et `REMPART_IAC_CACHE` posé comme pour les tests d'intégration de `internal/validate` ; « Humain » est une étape hors session. Toute tâche se clôt par `security-reviewer` PASS et `acceptance-verifier` PASS.

### P1 `smt-toolchain`
- **Objectif** : Z3 épinglé, exécuté sous `toolexec`, sortie lue strictement ; aucun chemin ne rend un succès par défaut.
- **Dépend de** : H-0017 ; Q5 tranchée.
- **Livrables** : verrou `lock_version` 3 et entrée `z3` ; `internal/validate` (grammaire 3, `tag`, `member`, `signature.kind: none`, `LoadTools`) ; `scripts/iac-tools.sh` (membre d'archive) ; `internal/verify/smt` ; `internal/verify/adapters/z3` ; règles `trust-core-no-llm`, `verify-no-cloud`, `verify-adapters`.
- **Tests clés** : `TestScriptDeterministic`, `TestScriptRefusesForeignSymbols`, `TestParseOutcomeStrict`, `TestOutcomeNeverVerifiedByDefault`, `TestSolverPinned`, `TestLoadToolsSubset` ; faux outil (ADR 0015 D12) : `TestZ3Adapter{MissingBinary,WrongVersion,CorruptOutput,OutputTooLarge,Checksum}` ; Z3 réel : `TestZ3Real{Sat,Unsat,Unknown,Timeout,Memory}`.
- **Acceptation** :
  1. `go test ./internal/verify/smt/ ./internal/validate/ -run 'Test(ScriptDeterministic|ScriptRefusesForeignSymbols|ParseOutcomeStrict|OutcomeNeverVerifiedByDefault|SolverPinned|LoadToolsSubset)$' -v 2>&1 | grep -Ec -- '^--- PASS: Test(ScriptDeterministic|ScriptRefusesForeignSymbols|ParseOutcomeStrict|OutcomeNeverVerifiedByDefault|SolverPinned|LoadToolsSubset) '` : `6`.
  2. `REMPART_REQUIRE_SANDBOX=1 go test ./internal/verify/adapters/z3/ -v 2>&1 | grep -Ec -- '^--- PASS: TestZ3Adapter(MissingBinary|WrongVersion|CorruptOutput|OutputTooLarge|Checksum) '` : `5` ; même commande terminée par `grep -Ec -- '^[[:space:]]*--- (FAIL|SKIP)'` : `0`.
  3. Outils : `REMPART_REQUIRE_SANDBOX=1 go test -tags=integration ./internal/verify/adapters/z3/ -run '^TestZ3Real' -count=1 -v 2>&1 | grep -Ec -- '^--- PASS: TestZ3Real(Sat|Unsat|Unknown|Timeout|Memory) '` : `5`.
  4. `jq -e '.lock_version == 3 and ([.tools[] | select(.name == "z3")] | length == 1) and ([.tools[] | select(.name == "z3")][0].url | test("^https://github[.]com/Z3Prover/z3/releases/download/z3-[0-9]+[.][0-9]+[.][0-9]+/"))' scripts/iac-tools.lock.json` : `true`.
  5. `jq -r '.tools[] | select(.name == "z3") | .signature.note' scripts/iac-tools.lock.json | grep -c 'MIT'` : `1`.
  6. Outils : `bash scripts/iac-tools.sh install && bash scripts/iac-tools.sh verify; echo rc=$?` : `rc=0`.
  7. `go list -deps ./internal/verify/... | grep -Ec '/internal/llm|github[.]com/aws/|github[.]com/Azure/'` : `0`.
  8. `go test ./internal/archtest/ -run 'Test(TrustCoreNoLLM|VerifyNoCloud|VerifyAdapters|ExecConfined|ToolexecHelperFirst)$' -v 2>&1 | grep -Ec -- '^--- PASS: Test(TrustCoreNoLLM|VerifyNoCloud|VerifyAdapters|ExecConfined|ToolexecHelperFirst) '` : `5`.
  9. `make -f Makefile verify-quick; echo rc=$?` : `rc=0`.
  10. Humain (poste avec Docker, après H3-design bis) : `make -f Makefile iac-tools && make -f Makefile verify; echo rc=$?` : `rc=0`.
- **Sécurité** : oui (T143, T201, T202, T210).
- **Garde de taille** : au-delà de 6 cycles, P1a (verrou, chargement) et P1b (`smt`, adaptateur).

### P2 `formal-model`
- **Objectif** : du plan aux statuts, déterministe, une seule définition de l'exposition, anti-vacuité, `UNSUPPORTED` explicite, contre-exemples en adresses.
- **Dépend de** : P1 ; correctif parqué appliqué (Q8).
- **Livrables** : `internal/plan` (D3) ; `internal/policy/iac.go` remanié sur les accesseurs partagés, extracteur `aws_db_instance`, `schemas/policy/iac-input-v1.json` (sorte `managed_db`, description du champ `internet`) ; `schemas/invariants/v1.json` ; `internal/verify` (chargeur, `LowerNetwork`, `Compile`, `Engine`, statuts) ; `internal/graph/reach/testdata/models/*.json` ; scénarios `internal/verify/testdata/scenarios/{01..05,13,14}`.
- **Tests clés** : unitaires `TestPlanDecodeTransition`, `TestFactsFiveStatuses`, `TestFactTypeTableClosed`, `TestPolicyDocumentStrict`, `TestIaCDBInstanceExtractor`, `TestLoadInvariantsStrict`, `TestInvariantSetHashStable`, `TestTargetsSticky`, `TestLoweringTableClosed`, `TestLoweringMonotone`, `TestIaCInternetImpliesFormalSource`, `TestEncodeDeterministic`, `TestObligationHasNoPlanText`, `TestStatusMapping` ; Z3 : `TestSMTAgreesWithReach`, `TestSMTAgreesWithReachOnPlans`, `TestScenario01SafeNetworkChange`, `TestScenario02NetworkViolation`, `TestScenario03SafeIAMChange`, `TestScenario04IAMViolation`, `TestScenario05UnknownStatus`, `TestScenario13IncoherentModelNeverSucceeds`, `TestScenario14UnsupportedExplicit`, `TestOpenRuleNeverVerifies`, `TestMutationAntiVacuityDetected`, `TestMutationConstraintDropDetected` ; `FuzzLoadInvariants`.
- **Acceptation** :
  1. `go test ./internal/plan/... ./internal/policy/... ./internal/verify/... -v 2>&1 | grep -Ec -- '^--- PASS: Test(PlanDecodeTransition|FactsFiveStatuses|FactTypeTableClosed|PolicyDocumentStrict|IaCDBInstanceExtractor|LoadInvariantsStrict|InvariantSetHashStable|TargetsSticky|LoweringTableClosed|LoweringMonotone|IaCInternetImpliesFormalSource|EncodeDeterministic|ObligationHasNoPlanText|StatusMapping) '` : `14`.
  2. Outils : `REMPART_REQUIRE_SANDBOX=1 go test -tags=integration ./internal/verify/... -count=1 -v 2>&1 | grep -Ec -- '^--- PASS: Test(SMTAgreesWithReach|SMTAgreesWithReachOnPlans|Scenario01SafeNetworkChange|Scenario02NetworkViolation|Scenario03SafeIAMChange|Scenario04IAMViolation|Scenario05UnknownStatus|Scenario13IncoherentModelNeverSucceeds|Scenario14UnsupportedExplicit|OpenRuleNeverVerifies|MutationAntiVacuityDetected|MutationConstraintDropDetected) '` : `12`.
  3. `go test ./internal/verify/ -run '^$' -fuzz '^FuzzLoadInvariants$' -fuzztime 60s; echo rc=$?` : `rc=0`.
  4. `go test ./internal/policy/... ./internal/graph/reach/... -count=1; echo rc=$?` : `rc=0` ; `make -f Makefile opa-test; echo rc=$?` : `rc=0`.
  5. `git diff --quiet 387fcc8 -- internal/graph/reach/compute.go internal/graph/reach/model.go internal/graph/reach/subset.go internal/graph/reach/fromgraph.go; echo rc=$?` : `rc=0`.
  6. `jq -e '(."$defs".invariant.properties.kind.enum | sort) == ["no_privilege","no_reach","trust_closed"] and .additionalProperties == false' schemas/invariants/v1.json` : `true`.
  7. `go list -deps ./internal/verify/... | grep -c '/internal/llm'` : `0`.
  8. `make -f Makefile verify-quick; echo rc=$?` : `rc=0`.
- **Sécurité** : oui (T199, T200, T210, T211, T213).
- **Garde de taille** : au-delà de 6 cycles, P2a (faits, invariants, abaissement, concordance réseau, scénarios 1, 2, 14) et P2b (IAM, confiance, scénarios 3, 4, 5, 13, mutations).

### P3 `proof-artifact`
- **Objectif** : RPA canonique, signée, vérifiée par recalcul ; clés révocables et tournantes.
- **Dépend de** : P2.
- **Livrables** : `schemas/evidence/rpa/v1.json` ; `internal/evidence` (`Canonical`, `Issue`, `Verify`, révocations) ; `internal/secrets/ports` (`Signer`, `PublicKeys`) ; adaptateur Transit `sign` ; signataire éphémère ; règle `signer-no-llm` ; `docs/security/TRUSTED_COMPUTING_BASE.md`.
- **Tests clés** : `TestCanonicalRFC8785Vectors`, `TestCanonicalRefusesOutsideSubset`, `TestRPASchemaStrict`, `TestRPASerializationStable`, `TestRPATamperAnyField`, `TestScenario06ModifiedAttestationRefused`, `TestScenario07ExpiredAttestationRefused`, `TestRPARevokedKeyRefused`, `TestRPARevokedProofRefused`, `TestRPAUnknownSchemaRefused`, `TestRPAKeyRotationOverlap`, `TestRPAVerifierRecomputesHashes`, `TestRPAHasNoFreeText`, `TestEphemeralKeyNeverTrusted`, `TestProofInspectLabels` ; Z3 : `TestRPAReplayObligations` ; pile : `TestOpenBaoSignVerifiesWithStdlib`.
- **Acceptation** :
  1. `go test ./internal/evidence/... ./internal/secrets/... -v 2>&1 | grep -Ec -- '^--- PASS: Test(CanonicalRFC8785Vectors|CanonicalRefusesOutsideSubset|RPASchemaStrict|RPASerializationStable|RPATamperAnyField|Scenario06ModifiedAttestationRefused|Scenario07ExpiredAttestationRefused|RPARevokedKeyRefused|RPARevokedProofRefused|RPAUnknownSchemaRefused|RPAKeyRotationOverlap|RPAVerifierRecomputesHashes|RPAHasNoFreeText|EphemeralKeyNeverTrusted) '` : `14`.
  2. Outils : `REMPART_REQUIRE_SANDBOX=1 go test -tags=integration ./internal/evidence/... -run '^TestRPAReplayObligations$' -count=1 -v 2>&1 | grep -c -- '^--- PASS: TestRPAReplayObligations '` : `1`.
  3. Humain (pile de dev) : `bash scripts/dev-env.sh run go test -count=1 -tags=integration ./internal/secrets/adapters/openbao/ -run '^TestOpenBaoSignVerifiesWithStdlib$' -v 2>&1 | grep -c -- '^--- PASS: TestOpenBaoSignVerifiesWithStdlib '` : `1`.
  4. `jq -e '.additionalProperties == false and .properties.evidence_type.const == "signed_verification_attestation" and (.required | index("plan_sha256") != null) and (.required | index("obligations_sha256") != null)' schemas/evidence/rpa/v1.json` : `true`.
  5. `go test ./internal/archtest/ -run '^TestSignerNoLLM$' -v 2>&1 | grep -c -- '^--- PASS: TestSignerNoLLM '` : `1`.
  6. `test -s docs/security/TRUSTED_COMPUTING_BASE.md && grep -c '^## ' docs/security/TRUSTED_COMPUTING_BASE.md` : au moins `3`.
  7. `grep -c '"github.com/[^"]*jcs' go.mod` : `0`.
  8. `make -f Makefile verify-quick; echo rc=$?` : `rc=0`.
- **Sécurité** : oui (T196, T198, T214, T215, T216).
- **Garde de taille** : au-delà de 6 cycles, P3a (canonisation, schéma, vérificateur) et P3b (Transit, rotation, rejeu).

### P4 `authorization`
- **Objectif** : autorisation liée, à usage unique, par rôle, avec break-glass borné ; suite de contrat réutilisable.
- **Dépend de** : P3 ; Q2 et Q4 tranchées.
- **Livrables** : `internal/tenancy` (principals, rôles, `Can`) ; `internal/apply` ; `internal/apply/adapters/{memory,devfile}` ; `internal/apply/storetest` ; règle `devfile-cli-only`.
- **Tests clés** : `TestPrincipalKindRoleTable`, `TestAgentCannotApprove`, `TestAgentCannotBreakGlass`, `TestModeDecisionTable`, `TestAuthorizationBinding`, `TestScenario05NoCriticalAutoAuthorization`, `TestScenario08CrossTenantRefused`, `TestScenario09OtherPlanRefused`, `TestScenario10StalePriorState`, `TestScenario11ConsumedNotReplayed`, `TestConsumeOnce100Concurrent`, `TestBreakGlassNeverVerified`, `TestBreakGlassBounded`, `TestRemediationNeedsHumanApproval`, `TestStoreContract`, `TestDevFileStoreCrossProcess`.
- **Acceptation** :
  1. `go test ./internal/tenancy/... ./internal/apply/... -v 2>&1 | grep -Ec -- '^--- PASS: Test(PrincipalKindRoleTable|AgentCannotApprove|AgentCannotBreakGlass|ModeDecisionTable|AuthorizationBinding|Scenario05NoCriticalAutoAuthorization|Scenario08CrossTenantRefused|Scenario09OtherPlanRefused|Scenario10StalePriorState|Scenario11ConsumedNotReplayed|BreakGlassNeverVerified|BreakGlassBounded|RemediationNeedsHumanApproval|StoreContract|DevFileStoreCrossProcess) '` : `15`.
  2. `go test -race -count=50 ./internal/apply/... -run '^TestConsumeOnce100Concurrent$'; echo rc=$?` : `rc=0`.
  3. `go test ./internal/apply/... -run '^TestStoreContract$' -v 2>&1 | grep -Ec -- '^    --- PASS: TestStoreContract/(memory|devfile)$'` : `2`.
  4. `go list -deps ./internal/apply/... | grep -c '/internal/llm'` : `0`.
  5. `go test ./internal/archtest/ -run '^TestDevfileCLIOnly$' -v 2>&1 | grep -c -- '^--- PASS: TestDevfileCLIOnly '` : `1`.
  6. `make -f Makefile verify-quick; echo rc=$?` : `rc=0`.
- **Sécurité** : oui (T197, T207, T209, T212, T217).
- **Garde de taille** : au-delà de 6 cycles, P4a (principals, décision, stockage) et P4b (approbation, break-glass, `devfile`).

### P5 `trusted-executor`
- **Objectif** : le runner refuse chacun des cas de la section 5.6 avec une raison typée et n'applique que le fichier de plan exact, contre un exécuteur factice nommé.
- **Dépend de** : P4.
- **Livrables** : `internal/runner`, `internal/runner/fake` (`FakeApplier`, `FakeState`), `cmd/rempart-runner check`, règle `runner-no-fake`.
- **Tests clés** : `TestRunnerRefusals` (un sous-test par refus), `TestRunnerRefusalsClosed`, `TestRunnerAppliesExactPlanFile`, `TestRunnerFreshnessJustBeforeApply`, `TestScenario12OutOfPipelineInvalidates`, `TestRunnerPartialApply`, `TestRunnerConcurrentExecutions`, `TestRunnerCheckCommand`.
- **Acceptation** :
  1. `go test ./internal/runner/... -run '^TestRunnerRefusals$' -v 2>&1 | grep -Ec -- '^    --- PASS: TestRunnerRefusals/'` : `17`.
  2. `go test ./internal/runner/... ./cmd/rempart-runner/... -v 2>&1 | grep -Ec -- '^--- PASS: Test(RunnerRefusalsClosed|RunnerAppliesExactPlanFile|RunnerFreshnessJustBeforeApply|Scenario12OutOfPipelineInvalidates|RunnerPartialApply|RunnerConcurrentExecutions|RunnerCheckCommand) '` : `7`.
  3. `go list -deps ./cmd/rempart-runner | grep -Ec '/internal/llm|/internal/runner/fake|/internal/apply/adapters/devfile'` : `0`.
  4. `grep -rlE '"apply"' --include='*.go' internal/runner cmd/rempart-runner | grep -vc '_test[.]go$'` : `0`.
  5. `go test ./internal/archtest/ -run '^TestRunnerNoFake$' -v 2>&1 | grep -c -- '^--- PASS: TestRunnerNoFake '` : `1`.
  6. `make -f Makefile verify-quick; echo rc=$?` : `rc=0`.
- **Sécurité** : oui (T203, T204, T205, T208, T215, T216).
- **Garde de taille** : au-delà de 6 cycles, P5a (contrôles purs) et P5b (fraîcheur, application, commande).

### P6 `pci-demo`
- **Objectif** : chaîne complète rejouable hors ligne par une commande, documentée ; aucune régression.
- **Dépend de** : P5.
- **Livrables** : `PlanSource` réel (`tofu show` sous `toolexec`) ; `rempart verify|proof|authorization|demo pci` ; cible `make pci-demo` ; documents de D16 ; `evals/verify` ; proposition `docs/proposals/0016-ci-verify-plan.md`.
- **Tests clés** : `TestVerifyCommand`, `TestVerifyCommandIgnoresSubmittedJSON`, `TestProofCommands`, `TestAuthorizationStatusCommand`, `TestPlanSourceShowOffline` (outils), `TestPCIDemoScenarios` (outils), `TestMakefileTargets` (cas `pci-demo`).
- **Acceptation** :
  1. `go test ./cmd/rempart/... -v 2>&1 | grep -Ec -- '^--- PASS: Test(VerifyCommand|VerifyCommandIgnoresSubmittedJSON|ProofCommands|AuthorizationStatusCommand) '` : `4`.
  2. Outils : `REMPART_REQUIRE_SANDBOX=1 go test -tags=integration ./cmd/rempart/... ./internal/verify/... -run 'Test(PlanSourceShowOffline|PCIDemoScenarios)$' -count=1 -v 2>&1 | grep -Ec -- '^--- PASS: Test(PlanSourceShowOffline|PCIDemoScenarios) '` : `2`.
  3. Outils : `d=$(mktemp -d) && make -f Makefile pci-demo > "$d/1" && make -f Makefile pci-demo > "$d/2" && cmp "$d/1" "$d/2" && jq -e '[.scenarios[] | [.id, .outcome]] == [["A","executed_simulated"],["B","refused_violated"],["C","refused_plan_mismatch"],["D","refused_authorization_consumed"],["E","refused_reference_state_changed"],["G","partially_applied"]] and all(.scenarios[]; .executor == "fake")' "$d/1"` : `true`.
  4. Outils : `go run ./cmd/rempart verify --json --plan internal/verify/testdata/scenarios/02/plan.tfplan --root internal/verify/testdata/scenarios/02/root --tenant 3f1c2a4e-8b7d-4c6a-9e5f-1a2b3c4d5e6f --account 111122223333 --principal ci-demo > /dev/null; echo rc=$?` : `rc=1`.
  5. `for f in docs/demo/END_TO_END_DEMO.md docs/security/TRUSTED_COMPUTING_BASE.md docs/security/SECURITY_ASSUMPTIONS.md docs/security/MODEL_LIMITATIONS.md docs/architecture/FORMAL_MODEL.md docs/architecture/PROOF_FORMAT.md docs/architecture/AUTHORIZATION_PROTOCOL.md docs/architecture/STATE_TRANSITIONS.md docs/proposals/0016-ci-verify-plan.md; do test -s "$f" || echo "KO $f"; done | wc -l` : `0`.
  6. Scénario 15 : `make -f Makefile verify-quick; echo rc=$?` : `rc=0` ; `make -f Makefile evals EVAL=intent; echo rc=$?` : `rc=0` ; `make -f Makefile evals EVAL=demo; echo rc=$?` : `rc=0` ; après H3-design bis : `make -f Makefile evals EVAL=design; echo rc=$?` : `rc=0`.
  7. Humain (H3-verify), puis : `make -f Makefile evals EVAL=verify; echo rc=$?` : `rc=0`.
- **Sécurité** : oui (T205, T214, T216).
- **Garde de taille** : au-delà de 6 cycles, P6a (commandes, `PlanSource`, démonstration) et P6b (documents, evals, proposition CI).

### P7 `mcp-minimal`
- **Objectif** : un agent soumet un plan par MCP, reçoit un refus avec contre-exemple, corrige, obtient `VERIFIED`, demande une autorisation, et seul le runner peut exécuter.
- **Dépend de** : P6 ; Q6 tranchée.
- **Livrables** : `cmd/rempart-mcp` (D17).
- **Tests clés** : `TestMCPToolListFrozen`, `TestMCPNoWriteTool`, `TestMCPPrincipalAlwaysAgent`, `TestMCPTenantBound`, `TestMCPUntrustedStringsMarked`, `TestMCPStrictJSONRPC`, `TestMCPRequestAuthorizationNeverApproves`, `TestMCPInvariantsNotAParameter` ; outils : `TestMCPAgentFixLoopScenario`.
- **Acceptation** :
  1. `go test ./cmd/rempart-mcp/... -v 2>&1 | grep -Ec -- '^--- PASS: TestMCP(ToolListFrozen|NoWriteTool|PrincipalAlwaysAgent|TenantBound|UntrustedStringsMarked|StrictJSONRPC|RequestAuthorizationNeverApproves|InvariantsNotAParameter) '` : `8`.
  2. Outils : `REMPART_REQUIRE_SANDBOX=1 go test -tags=integration ./cmd/rempart-mcp/... -run '^TestMCPAgentFixLoopScenario$' -count=1 -v 2>&1 | grep -c -- '^--- PASS: TestMCPAgentFixLoopScenario '` : `1`.
  3. `go list -deps ./cmd/rempart-mcp | grep -Ec '/internal/llm|/internal/runner/fake'` : `0`.
  4. `go test ./cmd/rempart-mcp/... -run '^TestMCPToolListFrozen$' -v 2>&1 | grep -c 'rempart_get_invariants,rempart_request_authorization,rempart_verification_status,rempart_verify_change,rempart_verify_proof,rempart_explain_violation'` : `0` et `1` respectivement pour une liste fausse et la liste exacte, consignée par le test (sortie `tools:` triée).
  5. `make -f Makefile verify-quick; echo rc=$?` : `rc=0`.
- **Sécurité** : oui (T207, T212, et T2 pour le marquage des chaînes non fiables).
- **Garde de taille** : au-delà de 6 cycles, P7a (protocole, liste) et P7b (scénario).

**Critères de M3P** (prompt, section 10) : scénarios 1 à 15 verts (P2 : 1 à 5, 13, 14 ; P3 : 6, 7 ; P4 : 5, 8 à 11 ; P5 : 12 ; P6 : 15) ; `make pci-demo` reproductible ; revue PASS par tâche ; aucune régression par rapport à la baseline de P0 ; `docs/security/MODEL_LIMITATIONS.md` publié. Écart soumis à l'humain : « accès croisé refusé (RLS) » de P4 devient « accès croisé refusé au port » en M3P, RLS en M4 (Q2).

## Amendements demandés (appliqués à l'acceptation, ou à la tâche indiquée)

1. **ADR 0014 D15 et ADR 0016 D2** (P1) : `lock_version` 3 ; champs `tag` et `member` ; `signature.kind: none` encadré ; `closedTools` avec `z3` ; `LoadTools` ; `TestSolverPinned`.
2. **ADR 0014 D9** (P2) : extracteur `aws_db_instance` (sorte `managed_db`) ; accesseurs et document IAM partagés depuis `internal/plan` ; champ `internet` documenté comme « source large », motif et non exposition.
3. **ADR 0014 D10** (M3-T07) : l'inclusion de l'atteignabilité du plan dans celle du graphe passe par `verify.LowerNetwork` puis `reach.SubsetOf`.
4. **ADR 0015** (P1) : Z3 sous isolation complète ; D5 inchangée si H2 se confirme, amendée avant le code sinon ; rappel : tout binaire qui appelle Z3 relève de `toolexec-helper-first`, et le runner de M4 exige des espaces de noms utilisateur.
5. **Proposition 0013** : le verrou reste sans garde d'écriture ; ajout de `TestSolverPinned` et de l'entrée `z3` dans la relecture H-tools-lock.
6. **ADR 0010 D1** : « une seule implémentation pour L2, L5 et L6 » s'étend à « sémantique de référence de l'encodage SMT (ADR 0017 D4) » ; les cas fixes des tests de `reach` passent en `testdata/models` (test modifié, déclaré).
7. **ADR 0003** (M4) : premier adaptateur PostgreSQL = autorisations, révocations, break-glass, réglages du tenant, selon les règles RLS existantes ; suite `storetest` exigée.
8. **Prompt v3 et `prompts/M4.md`** (phase E, par l'architecte, relus par l'humain) : 3.7 (statut à cinq valeurs dans `plan.Facts`) ; 5.3 (remarque de monotonie, constructions additives et restrictives) ; 5.4 (dérivation D2, `plan_json_sha256` des octets de Rempart) ; 5.5 (RLS en M4) ; critère P1 (`make verify` sur le poste) ; P4 (accès croisé au port) ; P7 (identité déclarée) ; M4 (signature dans `rempartd`, adaptateur PostgreSQL, authentification du runner).
9. **Skill `compliance-evidence`** (M4) : propriété `verification` du dossier de preuves ; modification signalée dans `docs/STATUS.md`.
10. **`docs/02-THREAT-MODEL.md`** : insertion de T196 à T217 par `security-reviewer` ; T4, T5, T12, T143 et T189 complétées.
11. **D7, IAM : H4 réfutée** (proposé le 2026-12-02, **accepté par l'humain le 2026-12-02** : « Accepter »). Mesure sur Z3 5.4.1 : des obligations IAM simples en `str.in_re` sont décidées en 12 à 46 ms, mais une politique de 40 motifs `Allow` et 40 `Deny` donne `timeout` à 10 s. Application de la parade prévue par D7 :
    - les correspondances de motifs IAM (`*`, `?`, actions ramenées en minuscules, jeu de caractères fermé) sont calculées en Go par automates : motif vers automate fini, produit avec les motifs de l'invariant, différence avec les motifs `Deny` applicables, test du vide et plus court mot témoin (une action concrète) ; bornes sur le nombre d'états (au-delà : `ERROR`, jamais un résultat partiel) ;
    - l'obligation devient propositionnelle (`QF_BV` sans vecteurs, ou `QF_UF` booléen) sur les atomes d'applicabilité des énoncés (politique présente, attachement, principal sélectionné) : violation si un énoncé `Allow` actif garde une action non couverte par les `Deny` dont l'applicabilité est connue ; un `Deny` dont l'applicabilité est inconnue est lu absent (sur-approximation : jamais `VERIFIED` à tort) ;
    - le contre-exemple garde la forme de D7 (adresse de la politique, index de l'énoncé, action concrète) ;
    - tests ajoutés à P2b : différentiel des automates contre une énumération exhaustive sur un alphabet réduit, et contre Z3 `str.in_re` sur les cas que Z3 décide ; propriété : ajouter un `Allow` ne fait jamais passer de `VIOLATED` à `VERIFIED`, ajouter un `Deny` connu ne fait jamais passer de `VERIFIED` à `VIOLATED` ;
    - `trust_closed` reste sans expression régulière (comparaison de principaux en grammaire fermée).
12. **Décisions humaines du 2026-12-02** (acceptées) : P7 (MCP minimal) retirée de M3P ; méthode allégée jusqu'à la clôture de M3P (ni `architect` ni `acceptance-verifier` par tâche, l'ADR sert de plan, un `acceptance-verifier` à la clôture du jalon, `security-reviewer` par tâche maintenu).
13. **D2, configuration embarquée du plan** (revue de P2b, troisième passe, obligation (kh), **à soumettre à l'humain avant P5**) : D2 suppose le plan produit depuis la racine gardée. Un fichier de plan porte sa configuration (`tfconfig/`), que lisent `show -json` et `apply`. Amendement proposé : `PlanSource` (P6) et le runner (P5) extraient `tfconfig/` (zip borné), exigent l'égalité octet à octet avec l'instantané gardé (ou passent `Judge` sur l'extrait) et un `modules.json` cohérent, sinon refus typé. Test `TestPlanSourceRefusesForeignConfiguration`.

## Questions à l'humain (chacune avec une recommandation)

1. **Q1. Nom du paquet.** Garder `internal/verify` (cohérent avec le prompt, la roadmap et `rempart verify`, collision réglée par la règle `verify-alias`) ou prendre `internal/formal` (plus précis, coût nul aujourd'hui) ? **Recommandation : garder `internal/verify`.**
2. **Q2. Persistance des autorisations.** (A) mémoire et `devfile` en M3P, PostgreSQL sous RLS en première tâche de M4, avec la même suite de contrat ; (B) PostgreSQL en M3P, ce qui exige la pile de dev (Docker absent de la session), une dépendance nouvelle (`pgx`, mesure et ADR) et le premier cadre de migration ; (C) mémoire seule. **Recommandation : (A)**, avec l'écart du critère « RLS » de P4 reporté en M4 et écrit dans `MODEL_LIMITATIONS.md`.
3. **Q3. Clé de signature.** (A) Transit `sign` ed25519, clé non exportable, vérification par la bibliothèque standard ; (B) clé privée en KV et signature locale. **Recommandation : (A)**, la seule compatible avec « jamais lisible par un agent ni par un processus LLM » ; signature réelle câblée dans `rempartd` en M4.
4. **Q4. `REMEDIATION` en `enforce`.** Refusée, automatique, ou autorisable avec approbation humaine ? **Recommandation : autorisable avec approbation humaine seulement**, jamais affichée comme `VERIFIED`, limites de D8 publiées.
5. **Q5. Z3 sans signature.** Si P1 confirme l'absence de signature des releases (H3) : admettre `signature.kind: none` avec somme vérifiée par l'humain sur la page de release (H-tools-lock) et `TestSolverPinned`, ou compiler Z3 depuis les sources ? **Recommandation : admettre `none` encadré** ; compiler du C++ dans `iac-tools.sh` sortirait du modèle de l'ADR 0014 D15 (même raisonnement que l'option (d) de l'ADR 0015).
6. **Q6. Identité en M3P.** Accepter une identité déclarée (CLI, configuration MCP), MCP forcé en sorte `agent`, authentification réelle en M4 (runner) et M8 (API, MCP) ? **Recommandation : oui** ; aucune décision n'en dépend en M3P parce qu'un principal déclaré n'obtient que les rôles de sa sorte et que la démonstration n'autorise rien en production.
7. **Q7. `make verify` en P1.** Il lance la pile de dev (Docker absent de la session) et échoue sur la régression `design`. **Recommandation : l'humain fait H3-design bis avant P1 et lance `make verify` sur son poste (critère 10 de P1)** ; dans la session, les critères 1 à 9 font foi.
8. **Q8. Constat haut parqué.** P2 remanie `internal/policy/iac.go`. **Recommandation : appliquer le correctif parqué (`docs/plans/wip/`) avant P2, avec sa revue** ; D16 de l'ADR 0014 et l'étage `test` du mode module restent dus avant la reprise de M3-T04, hors M3P.
9. **Q9. Formes `direct` et `transitive` de `no_reach`.** Les deux sont livrées ; laquelle sert de défaut aux gabarits d'invariants du tenant ? **Recommandation : `direct` pour les bases de données** (une exposition transitive suppose des pivots, toujours une hypothèse, ADR 0010 D1), `transitive` proposé en option affichée comme plus strict.
10. **Q10. Suite `evals/verify`.** Accepter qu'elle entre en P6 avec une baseline écrite par l'humain (H3-verify) ? **Recommandation : oui.**
11. **Q11. CI.** Livrer l'étape `rempart verify --plan` comme proposition (0016 ; 0015 est la proposition de mise à jour des instructions du projet), appliquée par l'humain, en échec sur tout code non nul ? **Recommandation : oui**, après les propositions 0012 et 0014 (outils et isolation en CI), sans lesquelles l'étape échouerait fermé.
13. **Q13. Déploiement réel en sandbox dès M3P.** Ajouter une tâche **P5b** après P6 : le même exécuteur que P5, avec un vrai `tofu apply` du fichier de plan sauvegardé, dans un compte AWS de sandbox dédié (région `eu-west-3`, alertes de budget), déclenché par `make sandbox-apply` depuis le poste de l'humain, avec son approbation et une identité d'écriture temporaire obtenue sous MFA. Le plan de contrôle ne détient aucun identifiant d'écriture. **Décision : oui** (choix délégué à l'agent par l'humain le 2026-12-02). Conception détaillée par amendement de D15 au début de P5b, revue de sécurité renforcée ; aucune exécution sans accord explicite de l'humain au moment de l'apply.
12. **Q12. Concordance avec Rego.** Accepter que le fait `internet` d'`IaCInput` reste un contrôle de motif (« source large »), relié à la définition formelle par un test d'inclusion à sens unique, plutôt que remplacé par l'exposition formelle ? **Recommandation : oui** ; tout futur contrôle Rego d'exposition sur un plan lira un fait calculé par `LowerNetwork` puis `reach`.

## Tâches ordonnées (chacune un cycle tests puis impl)

Préalables humains : H-0017 (acceptation), Q1 à Q12, H3-design bis, application du correctif parqué (Q8).

P1 :
1. Grammaire du verrou 3, entrée `z3`, `LoadTools`, `TestSolverPinned`, `TestLoadToolsSubset` ; H1 à H3 relevées et consignées.
2. `internal/verify/smt` : écriture déterministe du script, lecture stricte (`TestScriptDeterministic`, `TestScriptRefusesForeignSymbols`, `TestParseOutcomeStrict`, `TestOutcomeNeverVerifiedByDefault`).
3. Adaptateur Z3 contre le faux outil (`TestZ3Adapter*`).
4. Z3 réel (`TestZ3Real*`, H8) ; règles `trust-core-no-llm`, `verify-no-cloud`, `verify-adapters`.

P2 :
5. `plan.Decode` : `before`, `prior_state`, contrôle de cohérence (`TestPlanDecodeTransition`).
6. Accesseurs et `ParsePolicyDocument` dans `internal/plan` ; `IaCInput` remanié, sorties inchangées ; extracteur `aws_db_instance` (`TestPolicyDocumentStrict`, `TestIaCDBInstanceExtractor`, suite existante verte).
7. `plan.Facts`, statut à cinq valeurs, table de classement (`TestFactsFiveStatuses`, `TestFactTypeTableClosed`).
8. Schéma et chargeur d'invariants, cibles collantes, fuzzing (`TestLoadInvariantsStrict`, `TestInvariantSetHashStable`, `TestTargetsSticky`, `FuzzLoadInvariants`).
9. `LowerNetwork` et `Concrete` (`TestLoweringTableClosed`, `TestLoweringMonotone`, `TestIaCInternetImpliesFormalSource`).
10. Corpus partagé de `reach` en JSON ; encodage SMT de la sémantique de `reach` (`TestSMTAgreesWithReach`, `TestEncodeDeterministic`, `TestObligationHasNoPlanText`).
11. Obligations réseau AWS, scénarios 1, 2, 14 (`TestSMTAgreesWithReachOnPlans`, `TestScenario01*`, `TestScenario02*`, `TestScenario14*`).
12. IAM et confiance, scénarios 3 et 4 (H4).
13. Anti-vacuité, statuts, inconnues, scénarios 5 et 13, mutations, `TestOpenRuleNeverVerifies`, `TestStatusMapping`.

P3 :
14. `evidence.Canonical` et vecteurs RFC 8785.
15. Schéma RPA, types, `Issue` avec signataire éphémère.
16. `evidence.Verify`, altération, scénarios 6 et 7, révocations, rotation, `TestRPAVerifierRecomputesHashes`.
17. Adaptateur Transit `sign`, `PublicKeys`, règle `signer-no-llm` (H5 en intégration).
18. Rejeu des obligations ; `TRUSTED_COMPUTING_BASE.md`.

P4 :
19. Principals, rôles, `Can` dans `internal/tenancy`.
20. `Decide`, objet `Authorization`, liaison (`TestModeDecisionTable`, `TestAuthorizationBinding`).
21. Port `Store`, adaptateur `memory`, `storetest`, concurrence (`TestConsumeOnce100Concurrent`, scénarios 8 à 11).
22. Adaptateur `devfile` et règle `devfile-cli-only`.
23. Approbations, révocation, break-glass, `REMEDIATION` (`TestBreakGlass*`, `TestRemediationNeedsHumanApproval`, scénario 5).

P5 :
24. Contrôles purs du runner et refus typés (`TestRunnerRefusals`, `TestRunnerRefusalsClosed`).
25. Fraîcheur, `Consume`, `FakeApplier`, application partielle, scénario 12, concurrence.
26. `cmd/rempart-runner check` et règle `runner-no-fake`.

P6 :
27. `PlanSource` réel et `rempart verify` (H6, `TestVerifyCommandIgnoresSubmittedJSON`).
28. `rempart proof` et `rempart authorization`.
29. `rempart demo pci` et `make pci-demo` reproductible.
30. Documents d'architecture et de sécurité, `MODEL_LIMITATIONS.md`.
31. `evals/verify` (H3-verify), proposition CI 0016, scénario 15.

P7 :
32. JSON-RPC sur stdio, décodage strict, liste figée.
33. Six outils, principal `agent`, tenant, marquage des chaînes non fiables.
34. Scénario de l'agent qui corrige son plan.
