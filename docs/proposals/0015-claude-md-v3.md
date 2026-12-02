# Proposition 0015 : `CLAUDE.md` pour la vision v3 (Proof-Carrying Infrastructure)

- Date : 2026-12-02
- Statut : proposé, **à appliquer par l'humain** (`CLAUDE.md` est protégé). Étape H-0017, avec l'acceptation de l'ADR 0017 et de la roadmap v3.
- Patch : `docs/proposals/0015-claude-md-v3.patch`. Vérifié par l'agent : `git apply --check` passe sur la tête de `main-6cpq6q`.
- Origine : `MASTER_PROMPT_v3.md` (sections 3.5, 3.6, 5 et 13), ADR 0017 (proposé).

## Ce qui change

1. **En-tête.**
   - `MASTER_PROMPT_v3.md` devient la spécification courante ; `MASTER_PROMPT.md` reste l'instantané v2.
   - Les boucles passent de L1-L10 à L1-L11 (L11 : changement externe).
   - Les jalons vont jusqu'à M9 (le fichier actuel s'arrête à M8, alors que `prompts/M9.md` existe), plus M3P.
2. **Invariants produit** : quatre lignes ajoutées.
   - Pas d'autorisation sans vérification valide liée au plan exact.
   - Les statuts non concluants ne deviennent jamais un succès, et une attestation n'est pas un certificat.
   - Les agents n'ont aucun pouvoir d'écriture, de signature ni d'approbation.
   - Une seule définition de chaque propriété de sécurité.
3. **Commandes make** : `iac-tools` (Z3 à partir de P1) et `pci-demo` (à partir de P6).
4. **Reprise par un autre agent** : section ajoutée (demande de l'humain du 2026-12-02). `AGENTS.md`, `HANDOFF.md`, `ROADMAP.md` et `PROGRESS.md` sont mis à jour à chaque fin de tâche avec `docs/STATUS.md`, qui fait foi ; commit et push à chaque point cohérent.

5. **Méthode allégée** (décision humaine du 2026-12-02, après la rédaction du correctif) : jusqu'à la clôture de M3P, pas de plan d'`architect` par tâche (l'ADR 0017 sert de plan) et pas d'`acceptance-verifier` par tâche (critères exécutés et consignés par l'agent, un seul `acceptance-verifier` à la clôture de M3P) ; la revue `security-reviewer` par tâche reste. À ajouter à la ligne « Subagents » au moment d'appliquer le correctif : « En M3P (décision du 2026-12-02) : `architect` et `acceptance-verifier` par tâche remplacés par l'ADR 0017 et par les critères exécutés par l'agent ; `acceptance-verifier` à la clôture du jalon. »

## Ce qui ne change pas

Le harnais, les phases TDD, la revue sécurité par tâche, le protocole `/milestone`, le style, le trailer des commits.

## Appliquer

```bash
git apply docs/proposals/0015-claude-md-v3.patch
git add CLAUDE.md
git commit -m "docs: CLAUDE.md for the v3 vision (proof-carrying infrastructure)"
git push
```
