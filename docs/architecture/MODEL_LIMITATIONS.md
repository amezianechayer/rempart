# Limites du modèle formel (M3P)

Ces limites sont voulues et testées. Chacune donne soit une sur-approximation (plus d'expositions possibles, donc des `VIOLATED` ou `UNSUPPORTED` en trop), soit un `UNSUPPORTED` ou un `ERROR` explicite, soit une **hypothèse affichée dans chaque rapport** (`Report.Assumptions`), sous laquelle seule un `VERIFIED` vaut.

## Périmètre

- AWS seulement ; types hors table de classement : construction restrictive, donc `UNSUPPORTED`.
- Les trois formes prises en charge sont `no_reach`, `no_privilege` et `trust_closed`. Leur couverture dépend des types et attributs présents dans le plan.
- État de référence : l'état antérieur du plan, jamais l'état observé (M5) ni les écarts (M6).
- Protocoles `tcp` et `udp` ; ICMP hors hypothèse de `no_reach`.
- IPv6 (sources, routes, `egress_only`), listes de préfixes, équilibreurs, peerings, Transit Gateway, VPC endpoints, interfaces réseau et leurs attachements, `aws_eip_association`, attachement séparé de passerelle : constructions **additives** hors modèle. Une violation prouvée par la partie modélisée reste `VIOLATED` ; sinon la cible est `UNSUPPORTED`.
- NACL et autres constructions **restrictives** : l'invariant réseau est `UNSUPPORTED`, sans appel au solveur.
- Un écart de couverture vaut pour tout le réseau de l'instantané, sans lien avec la cible (affinement en M5).

## Lecture du plan

- Une référence inconnue (valeur calculée à l'application) n'est lue par la configuration que si **toutes** les références de l'attribut sont `R` ou `R.<identifiant>` d'une même ressource `R` (liste d'admission) ; toute variable (racine ou module), tout local, tout autre attribut de `R` ou toute autre référence la laisse libre. Une fonction, une interpolation ou un splat appliqué à `R`, ou une liste mêlant littéraux et références, est refusé par la garde statique dans ces attributs (revue de P2b, T235, T238, T240 ; pour T240 la garde est la seule parade, le plan ne distinguant pas les deux formes) ; le modèle exige en outre que la forme `R.<identifiant>` figure parmi les références. Limite : la garde porte sur la racine gardée, et le lien entre cette racine et le fichier de plan reste à établir hors de la chaîne `internal/validate` (T239, obligation (kh)).
- Un identifiant connu qui ne désigne aucune ressource du plan est inconnu (libre).
- Un groupe de sécurité hors du plan (identifiant non résolu) et le groupe par défaut du VPC (instance ou base sans groupe) portent une règle ouverte (tous protocoles, tous ports, toute source) gardée par un atome : jamais une instance fermée en silence. Un groupe source hors du plan peut contenir tout nœud.
- Une EIP posée par `network_interface` peut viser toute instance (référence libre). Les attributs d'instance hors modèle qui peuvent ouvrir un flux (`network_interface`, `launch_template`) sont des écarts additifs.
- La résolution par nom (`db_subnet_group_name`, `security_groups`) ignore la région et l'alias du fournisseur (obligation (jz)).
- Une sélection par adresse suit `previous_address` (bloc `moved`) ; une adresse sélectionnée absente des deux instantanés rend l'invariant `UNSUPPORTED`. Un remplacement à une autre adresse sans l'étiquette sélectionnée échappe encore à la sélection collante (obligation (kb)).
- Un plan marqué incomplet (`complete: false`) n'est jamais vérifié.
- Adresse publique d'une instance : `associate_public_ip_address`, `map_public_ip_on_launch` du sous-réseau, une EIP du plan qui la désigne, ou un `public_ip` rafraîchi non vide ; un `public_ip` inconnu (calculé à la création) ne dit rien de plus que ces faits.
- **Hypothèse affichée** (`AssumptionAssociations`) : les associations de tables de routage sont celles du plan ; une association gérée par une autre pile pour un sous-réseau existant n'est pas vue (levée par l'état observé, M5, obligation (kd)).
- Une table par défaut (`aws_default_route_table`) n'est la table principale que si `main_route_table_id` du VPC la désigne ; une table principale hors du plan laisse l'atome de route libre.

## Abaissement et encodage

- N4 relie tous les nœuds du même VPC pour une source privée (sur-approximation : les adresses privées des nœuds ne sont pas comparées).
- Port 0 lu comme port 1 ; plage de ports hors bornes ou flottante : non prise en charge.
- Le contrôle de dépassement de la borne d'atteignabilité (`MaxDepth` = 32) peut conclure à `ERROR` à tort si le solveur choisit un paquet qui ferme un saut plus court ; jamais une autorisation à tort.
- Une liste d'entrée inconnue est une règle ouverte (tous protocoles, tous ports, toute source) gardée par un atome : elle ne vérifie jamais (`TestOpenRuleNeverVerifies`).
- Borne : 50 000 règles abaissées ; au-delà, `ERROR`, jamais un modèle partiel.

## Remédiation

- `REMEDIATION` (D8) compare les cibles violées de l'antérieur et du candidat par identité d'adresse : une cible renommée est une cible nouvelle. Aucune garantie sur les états intermédiaires de l'application ; les violations restantes demeurent. Implémentée avec l'autorisation (P4).

## Permissions et confiance IAM

- Les droits sont évalués dans les instantanés du plan. Les motifs d’action portent sur un alphabet fermé. Une action témoin est un mot concret de cette grammaire. Le modèle ne consulte aucun catalogue distant d’opérations AWS.
- Une condition sur un énoncé pertinent, une permission boundary sur l’identité examinée ou un document illisible entraînent un écart restrictif. Les conditions sont conservées comme présence dans le fait formel. Le vérificateur ne leur attribue aucune valeur de vérité. Les principaux fédérés et les variables de politique dans les ARN sortent de la grammaire modélisée.
- Les groupes IAM et les politiques gérées dont le contenu est extérieur à l’instantané sont traités selon D7. En présence d’un écart additif, le verdict reste `UNSUPPORTED` pour une cible dont aucune violation ne ressort de la partie modélisée. Les références et rattachements inconnus figurent dans les faits et, lorsqu’ils servent à une violation, dans le témoin.
- Le calcul d’un couple action et ressource borne les positions des motifs à 8 192, les états explorés à 4 096 et les positions stockées à 1 048 576. Les explorations de ressources partagent le budget de la recherche d’action. Le dépassement donne `ERROR`. Le compilateur borne aussi le travail d’expansion des liaisons pour un invariant.
- Politique de ressource : celle d'une clé KMS du plan (présente ou inconnue) est un écart additif pour tout invariant IAM dont les actions recoupent `kms:*` ; les autres types à politique de ressource sont hors table, donc restrictifs.
- Étiquettes : les étiquettes effectives (`tags_all`) inconnues au plan sont inconnues, jamais remplacées par `tags`.
- **Hypothèse affichée** (`AssumptionConfiguredReferences`) : une valeur inconnue lue par la configuration (`R` ou `R.<identifiant>`) est celle de `R`. Elle est garantie par la garde statique, qui n'admet dans ces attributs qu'un littéral ou une référence nue (`checkConfiguredReferences`), pour un plan produit par Rempart depuis une racine acceptée (D2). Un Deny lié de cette façon, y compris par un élément d'une liste partiellement inconnue, est néanmoins lu absent (le témoin le nomme s'il couvre le couple).
- **Hypothèse affichée** (`AssumptionDenyApplied`) : un Deny du plan est en vigueur avec l'Allow qu'il couvre ; l'application n'est pas atomique (T231, lecture plus stricte soumise à l'humain).
- **Hypothèse affichée** (`AssumptionIdentityRights`) : les droits d'une identité sont ceux que montre le plan ; les politiques, attachements et groupes gérés ailleurs ne sont pas vus (état observé, M5).
- Pour `trust_closed`, la propriété porte sur les principaux qu’admet chaque Allow de confiance selon D7. Un NotPrincipal qui exclut une liste finie laisse possibles d’autres comptes. Les comparaisons de comptes et de services sont exactes.
