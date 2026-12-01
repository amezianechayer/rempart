# M3-T03b : `internal/plan`, `IaCInput`, pack `policies/iac`, étages `plan` et `policy`

Plan court (mode allégé), sous l'ADR 0014 (D8, D9) et la fiche M3-T03 de `docs/plans/M3-overview.md`. Rédigé le 2026-12-01.

## Fait
- Obligations (is) et (it) (garde statique : archives de charts, `azurerm` sans CLI ni MSI, `helm_release` fermé).
- `plan.Decode` strict et borné (`TestPlanDecodeStrict`).

## Décisions
1. **Références entre ressources** : `plan.Decode` lit aussi `configuration` (module racine et appels de modules, récursivement, préfixe `module.<nom>`), et donne à chaque ressource `References` : nom d'attribut de premier niveau vers les adresses de ressources référencées (triées, uniques, sans le suffixe d'attribut ni d'index), à partir des seules listes `references` d'OpenTofu, jamais d'une valeur libre. C'est ce qui relie un journal de flux à son réseau, une règle à son groupe, un écouteur à son équilibreur.
2. **`policy.IaCInput` v1** (`schemas/policy/iac-input-v1.json`, `additionalProperties: false` partout) :
   - `context` : `exposed_lb_security_groups` (adresses), `api_sources` (CIDR du graphe), `required_tags` (clés) ;
   - `resources[]` : `address`, `type`, `kind` (liste fermée), `cloud` (`aws`, `azure`, `kubernetes`), `refs`, `tag_keys` (clés seulement, jamais les valeurs), et les faits typés de son genre : `ingress[]` (`cidrs`, `from_port`, `to_port`, `protocol`), `public_endpoint`, `public_cidrs`, `audit_log`, `local_accounts_disabled`, `encrypted`, `key_rotation`, `public_ip`, `allow_any_action`, `allow_any_resource`.
   - Chaque chaîne suit une grammaire fermée (adresse, type, CIDR, clé d'étiquette, identifiant) : aucun texte libre (`TestIaCInputHasNoFreeText`).
   - **Valeur inconnue au plan** : le fait prend la valeur la moins sûre (non chiffré, public, joker), échec fermé.
   - **Type sans extracteur** : `ErrIaCInput`, l'étage `policy` échoue (critique). Liste fermée des types : ceux des modules de M3 (réseau, cluster, VPN, VM Azure, IAM, KMS, journaux, `helm_release`).
3. **Contrôles du pack `iac`** (11 ; identifiants du pack `design` repris à intention égale, même sévérité) : `K8S-001` (API publique sans restriction de source), `K8S-002` (journal d'audit), `IAM-001` (action « * »), `IAC-001` (entrée depuis tout Internet hors groupe d'un équilibreur exposé), `IAC-002` (chiffrement au repos des disques et volumes), `IAC-003` (rotation des clés), `IAC-004` (réseau sans journal de flux), `IAC-005` (ressource « * » dans une politique IAM), `IAC-006` (VM avec IP publique), `IAC-007` (comptes locaux AKS), `IAC-008` (étiquettes obligatoires).
4. **Moteur** : `opa.NewIaC()` par le même chemin que `NewDesign`, paramétré par pack (système de fichiers, paquet `rempart.iac`, requête, schéma) ; `Source` `policy:iac`. Rejeu (hp) : chaque cas `ok` et `ko` des tests Rego rejoué par le moteur, et l'entrée recalculée par `NewIaCInput` depuis un plan synthétique donne le même verdict.
5. **Étages** : `plan` (`tofu plan -refresh=false -lock=false -input=false -out` sur `data/`, puis `tofu show -json`, `plan.Decode`), `policy` (`NewIaCInput` puis le pack). Une racine dont un provider ne se planifie pas hors ligne garde `plan`, `policy` et `equivalence` à `not_evaluated` (branche de repli de D8) ; `equivalence` reste `not_evaluated` jusqu'à M3-T07.

## Étapes (chacune un cycle tests puis impl)
1. `References` dans `plan.Decode`.
2. `IaCInput`, schéma, `NewIaCInput`, extracteurs.
3. Moteur généralisé, pack, tests Rego, `Makefile`, `TestIaCPackMetadataComplete`, `TestIaCEveryControlHasOkAndKo`, rejeu (hp).
4. Étages `plan` et `policy` dans la chaîne ; `TestChainOnFixtures` étendu.
5. Revue `security-reviewer` (T8, T30, T108, T109, T142, T145, T160).

## Acceptation
Critères 1 (4 tests de T03b), 5 et 6 de la fiche M3-T03, et `make -f Makefile verify-quick` vert.
