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

- Une référence inconnue (valeur calculée à l'application) est lue par les références de la configuration, seulement si elles nomment exactement les ressources attendues ; sinon elle est libre. Hypothèse : une référence unique de configuration d'un attribut entièrement inconnu est sa valeur (une expression conditionnelle sur une variable n'apparaît pas dans les références de la configuration).
- Un identifiant connu qui ne désigne aucune ressource du plan est inconnu (libre).
- Le groupe de sécurité par défaut d'un VPC n'est pas modélisé (`aws_default_security_group` hors table, donc restrictif) ; une instance sans groupe n'a aucune règle d'entrée.

## Abaissement et encodage

- N4 relie tous les nœuds du même VPC pour une source privée (sur-approximation : les adresses privées des nœuds ne sont pas comparées).
- Port 0 lu comme port 1 ; plage de ports hors bornes ou flottante : non prise en charge.
- Le contrôle de dépassement de la borne d'atteignabilité (`MaxDepth` = 32) peut conclure à `ERROR` à tort si le solveur choisit un paquet qui ferme un saut plus court ; jamais une autorisation à tort.
- Une liste d'entrée inconnue est une règle ouverte (tous protocoles, tous ports, toute source) gardée par un atome : elle ne vérifie jamais (`TestOpenRuleNeverVerifies`).
- Borne : 50 000 règles abaissées ; au-delà, `ERROR`, jamais un modèle partiel.

## Remédiation

- `REMEDIATION` (D8) compare les cibles violées de l'antérieur et du candidat par identité d'adresse : une cible renommée est une cible nouvelle. Aucune garantie sur les états intermédiaires de l'application ; les violations restantes demeurent. Implémentée avec l'autorisation (P4).
