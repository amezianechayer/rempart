# Limites du modèle formel (M3P)

Ces limites sont voulues et testées. Aucune ne conclut à `VERIFIED` à tort : chacune donne soit une sur-approximation (plus d'expositions possibles, donc des `VIOLATED` ou `UNSUPPORTED` en trop), soit un `UNSUPPORTED` ou un `ERROR` explicite.

## Périmètre

- AWS seulement ; types hors table de classement : construction restrictive, donc `UNSUPPORTED`.
- Réseau seulement en P2a (`no_reach`) ; `no_privilege` et `trust_closed` sont `UNSUPPORTED` jusqu'à P2b.
- État de référence : l'état antérieur du plan, jamais l'état observé (M5) ni les écarts (M6).
- Protocoles `tcp` et `udp` ; ICMP hors hypothèse de `no_reach`.
- IPv6 (sources, routes, `egress_only`), listes de préfixes, équilibreurs, peerings, Transit Gateway, VPC endpoints, interfaces réseau et leurs attachements, `aws_eip_association`, attachement séparé de passerelle : constructions **additives** hors modèle. Une violation prouvée par la partie modélisée reste `VIOLATED` ; sinon la cible est `UNSUPPORTED`.
- NACL et autres constructions **restrictives** : l'invariant réseau est `UNSUPPORTED`, sans appel au solveur.
- Un écart de couverture vaut pour tout le réseau de l'instantané, sans lien avec la cible (affinement en M5).

## Lecture du plan

- Une référence inconnue (valeur calculée à l'application) est lue par les références de la configuration seulement si elles nomment exactement les ressources attendues et si l'expression de l'attribut ne passe par aucun `local.`, `module.`, `each.` ni `data.` ; sinon elle est libre. Hypothèse restante : une expression conditionnelle sur une variable liste les ressources de ses deux branches (une référence unique est donc la valeur).
- Un identifiant connu qui ne désigne aucune ressource du plan est inconnu (libre).
- Un groupe de sécurité hors du plan (identifiant non résolu) et le groupe par défaut du VPC (instance ou base sans groupe) portent une règle ouverte (tous protocoles, tous ports, toute source) gardée par un atome : jamais une instance fermée en silence. Un groupe source hors du plan peut contenir tout nœud.
- Une EIP posée par `network_interface` peut viser toute instance (référence libre). Les attributs d'instance hors modèle qui peuvent ouvrir un flux (`network_interface`, `launch_template`) sont des écarts additifs.
- La résolution par nom (`db_subnet_group_name`, `security_groups`) ignore la région et l'alias du fournisseur (obligation (jz)).
- Une sélection par adresse suit `previous_address` (bloc `moved`) ; une adresse sélectionnée absente des deux instantanés rend l'invariant `UNSUPPORTED`. Un remplacement à une autre adresse sans l'étiquette sélectionnée échappe encore à la sélection collante (obligation (kb)).
- Un plan marqué incomplet (`complete: false`) n'est jamais vérifié.

## Abaissement et encodage

- N4 relie tous les nœuds du même VPC pour une source privée (sur-approximation : les adresses privées des nœuds ne sont pas comparées).
- Port 0 lu comme port 1 ; plage de ports hors bornes ou flottante : non prise en charge.
- Le contrôle de dépassement de la borne d'atteignabilité (`MaxDepth` = 32) peut conclure à `ERROR` à tort si le solveur choisit un paquet qui ferme un saut plus court ; jamais une autorisation à tort.
- Une liste d'entrée inconnue est une règle ouverte (tous protocoles, tous ports, toute source) gardée par un atome : elle ne vérifie jamais (`TestOpenRuleNeverVerifies`).
- Borne : 50 000 règles abaissées ; au-delà, `ERROR`, jamais un modèle partiel.

## Remédiation

- `REMEDIATION` (D8) compare les cibles violées de l'antérieur et du candidat par identité d'adresse : une cible renommée est une cible nouvelle. Aucune garantie sur les états intermédiaires de l'application ; les violations restantes demeurent. Implémentée avec l'autorisation (P4).
