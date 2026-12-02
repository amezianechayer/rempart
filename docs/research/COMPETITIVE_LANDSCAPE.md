# Paysage concurrentiel (M3P P0, recherche bornée)

- Date : 2026-12-02. Recherche bornée, faite à partir de résultats de recherche web. Les pages officielles des produits n'ont pas toutes été relues en entier.
- Règle : une affirmation d'éditeur reste une affirmation d'éditeur, et l'absence d'un concurrent dans cette liste ne prouve pas l'originalité (règle d'honnêteté 7).

## 1. Raisonnement automatisé chez les fournisseurs cloud (AWS)

| Élément | Ce qui existe (vérifié) | Lié à un fournisseur | Limite pour Rempart | Source |
|---|---|---|---|---|
| Zelkova | Traduction des politiques d'accès AWS en formules SMT. L'article la présente comme un mécanisme sûr de détection des erreurs de configuration, appelé des millions de fois par jour. Elle alimente AWS Config, IAM Access Analyzer et Macie | AWS seulement, non distribuée | Ne lie pas une vérification à l'exécution d'un plan précis | Backes et al., FMCAD 2018 ([PDF auteur](https://cs.utexas.edu/~hunt/FMCAD/FMCAD18/papers/paper3.pdf)) |
| IAM Access Analyzer, contrôles personnalisés | `CheckNoNewAccess` (politique modifiée comparée à une référence) et `CheckNoPublicAccess`, bâtis sur Zelkova, appelables avant d'attacher une politique, facturés à l'appel. Limite documentée : les clés de condition `aws:PrincipalOrgId` et `aws:PrincipalAccount` ne sont pas comparées | AWS, appel réseau payant | Brique de comparaison (M5), pas un contrôle d'exécution | [Guide IAM](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-custom-policy-checks.html), [API CheckNoNewAccess](https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_CheckNoNewAccess.html) |
| Tiros, VPC Reachability Analyzer | Atteignabilité statique des réseaux VPC (sans paquet envoyé), moteurs Soufflé (Datalog), MonoSAT et Vampire. Tient à l'échelle de centaines de milliers d'instances et de règles | AWS | Analyse un réseau déployé ou un instantané, pas une transition de plan | Backes et al., CAV 2019 ([Amazon Science](https://cdn.amazon.science/3c/1d/f40c8400440ab085e8bd77b61e45/reachability-analysis-for-aws-based-networks.pdf)) |
| Network Access Analyzer | « Scopes » de conditions d'inclusion et d'exclusion sur les chemins réseau, raisonnement automatisé. Le lien direct avec Tiros est une **inférence**, non confirmée | AWS | Sur l'état déployé | [Documentation AWS](https://docs.aws.amazon.com/vpc/latest/network-access-analyzer/how-network-access-analyzer-works.html) |
| Cedar | Langage d'autorisation développé avec vérification (modèles Lean, preuves mécanisées, test différentiel contre Rust). Code ouvert | Ouvert (Apache-2.0, à vérifier dépôt par dépôt) | Autorisation applicative, pas infrastructure | Disselkoen et al., FSE Companion 2024 ([arXiv 2407.01688](https://arxiv.org/abs/2407.01688)) |

**Conséquence** : le raisonnement SMT sur l'IAM et le réseau est industriel et ancien chez AWS. Il n'est pas un avantage de Rempart (thèse 3.3 du prompt v3, confirmée).

## 2. Agents de provisionnement et plateformes IaC

| Acteur | Ce qui existe (affirmations d'éditeur) | Garde-fous annoncés | Source |
|---|---|---|---|
| Pulumi Neo | Agent d'ingénierie de plateforme, préversion publique en septembre 2025. Ajouts annoncés en 2026 : CLI, comptes d'agents éphémères pour Claude Code et Codex, commentaires de PR, prise en charge de Terraform et HCL, chemins d'attaque | Politiques Pulumi (CrossGuard), gouvernance annoncée | [Pulumi](https://www.pulumi.com/blog/pulumi-neo/), [InfoQ](https://www.infoq.com/news/2025/09/pulumi-neo/) |
| Spacelift Intent | Provisionnement en langage naturel par MCP, sans code. Garde-fous OPA déterministes. Positionné sur l'infrastructure non critique | Politiques OPA, journal, permissions | [Documentation Spacelift](https://docs.spacelift.io/concepts/intelligence/intent) |
| HCP Terraform (HashiCorp) | Se présente comme « plan de contrôle de l'infrastructure pilotée par l'IA » : plan d'abord, puis politiques (Sentinel, OPA) avant l'application. Le contrôle est placé dans la plateforme | Sentinel, OPA | [Blog HashiCorp](https://www.hashicorp.com/en/blog/hcp-terraform-is-the-control-plane-for-ai-driven-infrastructure) |
| Quali Torque, Turbot Guardrails, Terracotta AI (YC) | Évaluation de politiques sur les plans proposés par des agents, refus avec motif ; revue de PR par un agent | Politiques | [Quali](https://www.quali.com/blog/governing-agentic-ai-iac-policy-as-code/), [Turbot](https://turbot.com/solutions/ai), [YC](https://www.ycombinator.com/launches/NlW-terracotta-ai-ai-agents-for-infrastructure-as-code-workflows) |

**Lecture** : le marché converge vers « plan, puis politiques, puis application ». Les politiques sont des motifs (Sentinel, OPA). Aucun résultat trouvé n'annonce des **invariants relationnels vérifiés sur la transition et liés par attestation au plan exact exécuté**. C'est un constat de recherche, pas une preuve d'absence.

## 3. Plateformes de sécurité cloud

| Acteur | Ce qui existe (affirmations d'éditeur) | Source |
|---|---|---|
| Wiz | Green Agent (remédiation par IA, préversion publique) ; Red Agent (exploitabilité) ; transmission à un agent de code (Claude Code) pour ouvrir une PR ; serveur MCP et WizCLI | [Wiz, Green Agent](https://wiz.io/blog/introducing-wiz-green-agent), [Wiz, agentic coding](https://wiz.io/blog/securing-software-age-of-agentic-coding) |

**Lecture** : détection et remédiation déléguées, sans contrôle d'exécution lié au plan. C'est cohérent avec la section 3.3 du prompt v3.

## 4. Identités non humaines et agents

| Acteur | État (sources secondaires, à vérifier) | Source |
|---|---|---|
| Astrix | Rachat par Cisco annoncé, environ 400 M$ selon la presse, fin des ventes autonomes au 30 juin 2026 : **non vérifié sur source primaire** | [CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-cisco-astrix-ai-agent-identity-market-cons/) |
| Aembit | Indépendant, « Okta des charges de travail » | [Hackread](https://hackread.com/astrix-aembit-alternatives-ai-agent-identity-security/) |
| Oasis Security | Gouvernance des accès agentiques. Sources **contradictoires** sur un rachat par Cyera | idem |

**Lecture** : ce segment gouverne les identités et leurs secrets, pas le contenu des changements d'infrastructure. Il est complémentaire (E14, centre de sécurité des agents, M8 et M9).

## 5. Différenciation retenue, à confronter en découverte (section 12)

1. **La liaison** entre état de référence, plan exact (hash du fichier de plan), invariants, attestation, autorisation à usage unique et exécuteur côté client. Aucun acteur trouvé ne la décrit de bout en bout.
2. **L'indépendance de l'agent et, à terme, du fournisseur**, alors que Zelkova et Tiros sont propres à AWS.
3. **Le mode runner** : le plan de contrôle ne détient aucun identifiant d'écriture.

**Risques de duplication** : les politiques sur plan (Sentinel, OPA dans HCP Terraform et Spacelift) couvrent déjà les motifs de configuration. Rempart ne doit pas se vendre sur ce point. Le pack `policies/iac` reste un outil interne de la chaîne L3.

## 6. Recherches restantes (non faites, à faire avant toute communication externe)

- Lire en entier les pages produit de Spacelift Intent, Pulumi Neo et HCP Terraform pour y chercher une liaison du type « approbation liée au hash du plan » (HCP Terraform applique un plan enregistré : en vérifier les garanties exactes).
- Kyverno, Checkov et Sentinel : rien de nouveau à apprendre pour la thèse, non recherchés.
- StackGen et les outils CIEM (Ermetic, devenu Tenable) : non recherchés.
- Acteurs européens (souveraineté, DORA) dans la vérification de changements : non recherchés.
