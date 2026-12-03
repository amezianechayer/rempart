# Base de confiance d'une attestation Rempart

Une RPA signée engage son émetteur sur les résultats d'un calcul, les matériaux et les versions consignés. La garantie dépend du modèle décrit dans `docs/architecture/FORMAL_MODEL.md` et de ses limites. En M3P, `proof_certificate` vaut `null`. Même un rejeu concordant conserve Z3 et le compilateur de modèle dans la base de confiance.

## Du plan à l'obligation

| Élément de confiance | Effet d'une erreur | Réduction prévue ou en place |
| --- | --- | --- |
| Décodeur et transition, `internal/plan` | Un attribut perdu ou une transition incorrecte change l'état soumis au moteur. | Le décodage borné et les scénarios avec état antérieur exercent le même chemin que le moteur. Le lien entre configuration gardée et plan binaire reste à établir avant le runner, obligation (kh). |
| Faits réseau et IAM, `internal/plan/facts.go` et `iam_facts.go` | Une référence inconnue interprétée comme certaine peut masquer un accès. | Le moteur transporte les inconnues et les écarts de couverture. Les tests de références indirectes, de conditions et de politiques hors modèle contraignent cette frontière. |
| Abaissement réseau et IAM, `internal/verify` | Une cible omise ou un ensemble d'actions trop étroit change la proposition. | Concordance avec `internal/graph/reach` pour le réseau. Pour les actions IAM, automates bornés, différentiel sur petit alphabet et tests de monotonie. |
| Encodage et lecteur de réponse, `internal/verify/encode.go` et `internal/verify/smt` | Une assertion omise, ou une réponse mal attribuée à une requête, change le résultat. | Obligations scellées, tests de mutation et lecture stricte par `smt.ParseOutcome`. Le second appel demandant des valeurs doit rendre les mêmes statuts. |

## Du solveur à la signature

| Élément de confiance | Effet d'une erreur | Réduction prévue ou en place |
| --- | --- | --- |
| Z3 et l'exécuteur isolé, `internal/verify/adapters/z3` et `internal/validate/toolexec` | Un solveur défectueux peut rendre un statut incorrect. | Binaire du verrou, exécution isolée, bornes de temps, de mémoire et de sortie. Le rejeu D12 doit comparer les résultats. Un certificat vérifiable indépendamment relève d'un jalon ultérieur. |
| Canonisation et empreintes, `internal/evidence/canonical` et `internal/evidence` | Deux interprétations des matériaux peuvent signer ou accepter des charges différentes. | Sous-ensemble JCS borné de D10, vecteurs de test, rejet des clés en double et recalcul des empreintes. L'identité du tenant dans l'ensemble d'invariants relève de (ka). |
| `crypto/ed25519`, magasin de confiance et révocations | Une mauvaise clé ou une signature acceptée à tort attribue l'attestation au mauvais signataire. | La bibliothèque standard vérifie les octets canoniques. Le vérificateur contrôle le tenant de la RPA, la rotation et les révocations. Son appelant doit lui fournir les clés et révocations du tenant attendu. |
| OpenBao Transit et son identité de service | L'usage indu de la capacité de signature produit une signature authentique sur des résultats indus. | D11 prévoit une clé non exportable par tenant, un droit de signature réservé et un contrôle d'interopérabilité avec Ed25519. La règle `signer-no-llm` vérifie les dépendances des commandes. Le branchement de production relève de M4. |

## Temps et consommation de l'attestation

| Élément de confiance | Effet d'une erreur | Réduction prévue ou en place |
| --- | --- | --- |
| Horloge du vérificateur et source des révocations | Une horloge fausse peut prolonger la confiance après expiration ou révocation. | D12 borne l'avance à l'émission à 60 secondes et la fraîcheur des révocations à cinq minutes. `evidence.VerifyOptions` reçoit le temps et la liste du vérificateur. Leur provenance reste à la charge de l'intégration. |
| Runner et ses matériaux locaux | Même avec une signature valide, appliquer un autre fichier ou réutiliser une autorisation agirait sur un autre changement. | P5 doit lier l'autorisation au plan exact, recontrôler la fraîcheur juste avant exécution et consommer l'autorisation une seule fois. À ce stade, `internal/runner` contient seulement la déclaration du paquet. |

Les contrats de ces frontières figurent dans l'ADR 0017, décisions D2, D7, D10 à D12 et critères de P5.
