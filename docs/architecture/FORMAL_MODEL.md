# Modèle formel de Rempart (M3P, P2 : réseau et IAM)

Référence : ADR 0017 (D3, D4, D6, D7, D8). Ce document décrit ce que le vérificateur formel prouve, comment, et avec quelles hypothèses. L’amendement 11 fixe le traitement de l’IAM. Les limites sont dans `MODEL_LIMITATIONS.md`.

## 1. De la demande au verdict

1. **Plan** : `plan.Decode` lit la sortie de `tofu show -json` produite par Rempart (jamais un JSON fourni par le demandeur, D2). Il lit les changements, leurs objets `before` et l'état antérieur (`prior_state`) par un seul lecteur strict. Le `before` de tout changement autre qu'une création doit égaler l'objet de même adresse de l'état antérieur.
2. **Transition** : `plan.Transition` construit deux instantanés triés par adresse : l'**antérieur** (l'état antérieur) et le **candidat** (les valeurs planifiées ; une ressource détruite en sort, une ressource sans entrée de changement y reste).
3. **Faits typés** : chaque fait (référence, booléen, préfixes, ports, protocole, étiquettes) a un statut parmi `connu`, `inconnu`, `absent`, `non pris en charge`, `périmé` (jamais produit en M3P, lu comme inconnu), et sa provenance (adresse, attribut, côté). Une valeur hors grammaire fermée est « non prise en charge », jamais une chaîne libre. Chaque type de ressource est classé : modélisé, sans objet, additif ou restrictif ; un type hors table est restrictif.
4. **Invariants** : `schemas/invariants/v1.json`, chargés par `verify.LoadInvariants` (strict, borné). Seuls les invariants `approved` s'appliquent ; leur ensemble a une empreinte (`invariant_set_sha256`). Les cibles sont **collantes** : une ressource sélectionnée dans l'antérieur ou dans le candidat l'est dans les deux.
5. **Abaissement** (`verify.LowerNetwork`) : les faits réseau du candidat deviennent des règles du modèle d'atteignabilité de `reach` (ADR 0010), chacune gardée par une conjonction d'**atomes** (faits inconnus) :

   | Ligne | Faits | Règle |
   |---|---|---|
   | N1 | instance à adresse publique, sous-réseau dont la table effective route une destination publique vers une passerelle Internet attachée à son VPC, règle d'entrée à source publique d'un de ses groupes | `internet` vers l'instance, sources = préfixes publics de la règle |
   | N2 | base RDS publiquement accessible, un sous-réseau de son groupe routé comme N1, règle comme N1 | comme N1 |
   | N3 | règle d'entrée dont la source est un groupe (ou `self`) | de chaque membre du groupe source vers chaque membre du groupe |
   | N4 | règle d'entrée à source privée | de chaque nœud du même VPC |

   Un fait connu faux retire la règle, un fait inconnu est un atome libre, une disjonction donne plusieurs règles. Aucune règle `deny` n'est produite : passer un atome à vrai n'ôte jamais un saut (monotonie, `TestLoweringMonotone`).
6. **Encodage SMT** (`QF_BV`) : un saut d'une paire (source, destination) existe s'il y a un paquet (protocole, port, adresse source et sa famille) permis par une règle `allow` dont la garde tient et refusé par aucune règle `deny` ; l'atteignabilité est dépliée sur `reach.DefaultLimits.MaxDepth` niveaux. L'obligation contient, dans l'ordre : l'**anti-vacuité** (le modèle doit être satisfaisable), le contrôle de dépassement de la borne (chemins transitifs), puis une portée par cible demandant son exposition. Elle ne contient aucune chaîne du plan (identifiants `a<k>` pour les atomes, `r<k>` pour le reste). Dans le réseau de P2a, l'anti-vacuité est satisfaisable par construction (égalités de définition, gardes positives, aucun refus abaissé) : elle protège contre une erreur d'encodage et contre les mutations, et détecte aussi les incohérences d’identité IAM décrites plus bas.
7. **Solveur** : Z3 épinglé (verrou, somme revérifiée à chaque exécution, version contrôlée), exécuté sous l'isolation complète, sortie lue strictement ; il ne reçoit qu'une obligation scellée.

## 2. Statuts (D8)

| Résultat | Statut |
|---|---|
| `unsat` (la cible ne peut pas être exposée) | `VERIFIED` |
| `sat`, et `reach` confirme l'exposition sur l'affectation des atomes trouvée | `VIOLATED`, avec contre-exemple |
| `unknown` | `UNKNOWN` |
| délai rapporté par Z3, ou exécution arrêtée au délai | `TIMEOUT` |
| anti-vacuité non satisfaisable, borne dépassée, solveur absent, d'une autre version ou en erreur, sortie illisible, témoin non confirmé | `ERROR` |
| construction restrictive hors modèle (sans appel au solveur), forme d'invariant non modélisée | `UNSUPPORTED` |
| construction additive hors modèle et cible non exposée par la partie modélisée | `UNSUPPORTED` (une violation prouvée reste `VIOLATED`) |

Le statut d'un invariant est celui de sa pire cible, dans l'ordre `VIOLATED`, `ERROR`, `TIMEOUT`, `UNKNOWN`, `UNSUPPORTED`, `VERIFIED` ; sans cible, `VERIFIED` avec une liste vide. Le statut n'est jamais la décision d'autorisation (P4).

## 3. Contre-exemple

Pour une cible `VIOLATED` : le chemin depuis `internet` en adresses de ressources, pour chaque saut les faits qui le permettent (adresse, attribut, côté), et la liste des valeurs inconnues utilisées (`UsesUnknown`). Le témoin est **reconfirmé en Go** par `reach.Compute` sur les règles que l'affectation active ; s'il ne l'est pas, le statut est `ERROR`.

## 4. Hypothèses affichées dans chaque rapport

- État de référence : l'état antérieur du plan (ni l'état observé, M5, ni les écarts, M6).
- Chemins transitifs : chaque nœud intermédiaire est supposé pouvoir pivoter (ADR 0010 D1).
- Associations de tables de routage : celles du plan seulement.
- Références lues par la configuration : elles gardent la valeur de la ressource nommée (un Deny lié ainsi est lu absent).
- Deny IAM du plan : appliqués avec le plan.
- Droits d'une identité IAM : ceux que montre le plan.

La version du compilateur du modèle est `rempart-formal/2` (revue de P2b : fait `ResourcePolicy`, étiquettes effectives, liaisons lues par la configuration).

## 5. Concordance

- `TestSMTAgreesWithReach` : sur 212 modèles (cas fixes de `reach`, graphes de conception, 200 tirages), l'encodage SMT et `reach.Compute` donnent les mêmes cibles directes et transitives et le même dépassement de borne.
- `TestSMTAgreesWithReachOnPlans` : sur les plans de scénario, le statut `no_reach` égale l'exposition de `reach.Compute(LowerNetwork(candidat).Concrete())`.
- `TestIaCInternetImpliesFormalSource` : le fait `internet` d'`IaCInput` (un **contrôle de motif** : source publique d'au moins 2^24 adresses IPv4 ou 2^96 IPv6) est inclus dans la définition formelle, qui compte toute source publique sans seuil.

## 6. Ce que le SMT apporte, honnêtement

Dans le sous-ensemble réseau du MVP (règles `allow` seules, gardes positives), le verdict est déterminé par `reach` sur le modèle au plus large. Le SMT apporte l'obligation hachée et rejouable, le contre-exemple d'affectation des inconnues, et la forme commune avec l'IAM (P2b). Il deviendra nécessaire quand des constructions restrictives (NACL, refus) entreront au modèle (M5).

## 7. Permissions et confiance IAM

Pour chaque identité sélectionnée par `no_privilege`, la transition fournit les documents inline, les politiques individuelles et les politiques du plan dont un attachement désigne l’identité. Le lecteur de documents est commun au pack IaC. Les faits du vérificateur conservent l’adresse, l’attribut, le côté de la transition, l’ordre des énoncés et la présence d’une condition.

`iam.PermissionWitness` cherche un couple action et ressource. L’action doit appartenir à l’invariant et à un Allow. La même ressource doit être admise par ce Allow, et aucun Deny applicable ne doit couvrir le couple. Les automates reconnaissent les unions de motifs ainsi que leurs compléments pour NotAction et NotResource. La recherche en largeur donne une action de longueur minimale pour l’énoncé. La casse est normalisée pour les actions et conservée pour les ressources. Pour PassRole et AssumeRole, une liste de rôles d’escalade restreint les ressources de ces deux actions. Un ARN connu est conservé exactement. Dans un ARN partiellement connu, le compte occupe douze chiffres, le nom et le chemin connus sont conservés.

Le compilateur produit une obligation booléenne par invariant. Un atome représente l’applicabilité de chaque Allow possédant un témoin. Une liaison connue fixe son atome, une liaison possible le laisse libre. Un Deny dont l’attachement est incertain est lu absent. Le témoin en signale la provenance si ce Deny peut couvrir le couple. Le premier contrôle exige un modèle cohérent, en particulier l’accord entre un ARN d’identité connu et ses attributs de nom et de chemin. Chaque portée suivante demande si une cible peut violer l’invariant.

`trust_closed` examine les Allow portant une action de la famille `sts:AssumeRole*`. Les comptes, identités d’un compte, services et principal universel sont comparés en Go. Le témoin d’une violation IAM indique l’adresse de la politique ou du rôle, l’attribut du document, l’index de l’énoncé à partir de zéro, l’action et les faits inconnus utilisés. Pour une politique inline, l’attribut identifie également le document dans la liste du rôle.

Les tests Go comparent le langage des automates à une énumération indépendante, vérifient les monotonies et contrôlent les obligations compilées. Le différentiel avec Z3, les verdicts de bout en bout et les mutations ont des tests d’intégration dédiés. Leur état d’exécution figure dans `docs/STATUS.md`.
