# Phantom Range en 2 minutes

1. **Le problème.** Les règles de détection sont écrites une fois. Les attaquants changent de technique et passent à côté.

2. **Le projet.** Un lab où une IA attaque et une IA défend, en boucle, sur mon PC. Tout est local, sur ma carte graphique, sans cloud.

3. **Comment ça marche.**
   - **Attaque** : l'IA rouge joue de vraies techniques MITRE (Atomic Red Team) dans un conteneur cible. Si elle est vue, elle essaie une autre variante.
   - **Détection** : Falco surveille ce qui se passe dans le conteneur (eBPF). Un 2e Falco surveille l'API Kubernetes (qui fait quoi).
   - **Défense** : si une attaque passe, l'IA bleue propose une règle. Validation automatique : elle doit attraper l'attaque **et** rester muette sur l'activité normale. Sinon : rejetée.
   - **Manche 2** : l'attaquant rejoue contre les nouvelles règles et doit s'adapter.

4. **Le résultat.** Des angles morts comblés automatiquement. Une évasion invisible dans le conteneur (`sh -c` sans terminal) est attrapée par l'audit Kubernetes, avec un modèle de jeton volé.

5. **Ce qui me distingue.** Je mesure honnêtement : audit indépendant du code pour vérifier l'absence de triche, bug d'horloge trouvé (alertes attribuées à la mauvaise attaque) et corrigé, runs ratés gardés comme preuves dans `runs/`.

**Stack** : k3s, vLLM (Qwen2.5-7B AWQ), Falco modern eBPF + k8saudit, Python, RTX 5070 12 Go.
