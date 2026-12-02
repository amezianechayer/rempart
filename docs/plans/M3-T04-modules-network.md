# Plan M3-T04 `modules-network`

- Date : 2026-12-02
- Fiche : `docs/plans/M3-overview.md`, section M3-T04 (critères 1 à 5, inchangés).
- Sources : ADR 0014 (D8, D13, D16, D19), ADR 0015, skill `secure-iac-generation` (`references/module-contract.md`), skill `multicloud-networking`.
- Mode allégé : pas d'`architect` (aucun ADR nouveau), revue sécurité groupée avec M3-T05 (Q9), plus une passe ciblée sur la chaîne (étapes 1 et 2).

## Constats préalables

1. **Mode module incomplet par construction.** En mode module, la chaîne marque `plan`, `policy` et `equivalence` à `not_evaluated`. Ce sont des étages requis (obligation (iq), T174) : le rapport n'est donc jamais complet, `ok` vaut toujours `false`, et le critère 3 de la fiche (`rempart check --module … | jq -e .ok`) est irréalisable. Or l'ADR 0014 (D8, amendement 4) prévoit qu'un module soit vérifié par `tofu test` à fournisseurs simulés. Cet étage manque.
2. **D16 (application) non faite en M3-T03.** L'ADR 0014 l'assigne à M3-T03 (`LoadExceptions`, `Options.Today`, `Report.Excepted`). La fiche de T03 ne la listait pas, et l'acceptation ne l'a pas relevée. Elle est reprise ici, avant le fichier `modules/scanner-exceptions.json` qui appartient à T04.
3. **Conséquences des obligations (jd), (jf) et (jj)** : règles de pare-feu en ressources séparées, jamais en `dynamic` ; groupe de règles rattaché par traversée nue (`aws_security_group.<nom>.id`) ; en module, un identifiant reçu par `var.` donne une règle jugée « non résolue ».

## Découpage (garde de taille de la fiche, anticipée)

### M3-T04a : chaîne de module, exceptions, réseaux
1. **D16, application** :
   - `validate.LoadExceptions(data []byte, today time.Time)` : décodage strict, erreur sur entrée mal formée, périmée, au-delà de 180 jours après l'approbation, justification de moins de 20 caractères ou sans approbateur ;
   - `Options.Exceptions` et `Options.Today` ;
   - application aux seuls findings de tflint, Checkov et Trivy dont le fichier est sous `modules/<module>/`, par (outil, check, module, adresse) ;
   - une entrée sans finding correspondant est une erreur (finding critique `EXCEPTION_UNUSED`) ;
   - `Report.Excepted`, hors `OK` et hors empreinte.
2. **Étage `test` en mode module** :
   - `tofu test -no-color` dans la racine du module, sous `toolexec`, après les scanners ;
   - code 0 : `ok` ; code 1 : finding critique `MODULE_TEST_FAILED` à message fixe ; tout autre code : échec d'outil ;
   - en mode module, l'étage requis est `test` (plus `plan`, `policy` ni `equivalence`, qui restent `not_evaluated` hors calcul de complétude) ; en mode bundle, rien ne change.
3. **`make module-test`** : une ligne par module, `go run ./cmd/rempart check --module modules/<nom>` chaînés par `&&`. Les outils passent donc sous l'isolation (ADR 0015), jamais lancés directement. Grammaire figée dans `makefile_test.go`.
4. **Tests de contrat (archtest)** :
   - `TestModulesContract` : fichiers, versions exactes, variable d'étiquettes, aucun `*` IAM, `SECURITY.md` ne cite que des `control_id` existants ;
   - `TestModuleTestsCoverGuarantees` ;
   - `TestScannerExceptionsClosed`.
5. **Modules `aws-network` et `azure-network`** : contrat complet, `examples/basic`, `tests/*.tftest.hcl` (`mock_provider`).
6. **`modules/scanner-exceptions.json`** : `[]` au départ. Toute entrée nécessaire est proposée à l'humain (H-exceptions), jamais écrite d'office.

### M3-T04b : calcul et interconnexion
7. Modules `azure-vm-group` et `vpn-aws-azure`.
8. Critères 1 à 5 de la fiche vérifiés en fin de T04b (`ls -d modules/*/ | wc -l` : `4`).

## Décisions

- **D-a** : l'étage `test` est l'étage requis du mode module. Justification : un module n'a pas de racine planifiable seule (fournisseurs, variables). `tofu test` à fournisseurs simulés est sa vérification prévue (ADR 0014 D8). À reprendre dans l'ADR 0014 à sa prochaine révision.
- **D-b** : `make module-test` appelle `rempart check --module`, jamais `tofu test` directement (ADR 0015 : tout outil sous `toolexec`).
- **D-c** : les tests de module n'utilisent que `mock_provider` et `command = plan` (garde de T171).

## Critères propres à T04a (en plus de ceux de la fiche, vérifiés en T04b)

1. `go test ./internal/validate/ -run 'Test(LoadExceptions|ApplyExceptions|ChainModuleTestStage)' -v` : tous `PASS`.
2. Outils : `go run ./cmd/rempart check --module --json modules/aws-network | jq -e '.ok and .complete'` : `true` (de même pour `azure-network`).
3. `make -f Makefile verify-quick; echo rc=$?` : `rc=0`.
