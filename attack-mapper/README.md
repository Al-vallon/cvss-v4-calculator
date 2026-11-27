# ATT&CK Mapper

**ATT&CK Mapper** est un outil web de recherche et de cartographie des techniques du framework MITRE ATT&CK.

Il permet, à partir de données embarquées localement (aucune API, aucune clé) :

- une **recherche locale floue** acceptant plusieurs requêtes, une par ligne ;
- la prise en charge des **mots-clés français et anglais** via les synonymes ;
- un **score de pertinence** pondéré :
  - nom : **100**
  - outils / malwares / groupes : **82**
  - description : **58**
  - tactiques : **42**
  - plateformes : **24**
- l'affichage des **cinq meilleurs résultats** par requête : ID, nom, tactiques, score, extrait de description, lien vers [attack.mitre.org](https://attack.mitre.org/) ;
- des **filtres** par tactique et par plateforme ;
- un **panier** de techniques sélectionnées ;
- des **exports** : tableau Markdown, JSON, et couche **ATT&CK Navigator version 4.5** — avec **bouton copier** pour chaque export.

## Utilisation

- Ouvrir `attack-mapper/index.html` (page web statique) ou servir le dossier via un serveur HTTP local, par exemple :

  ```bash
  python3 -m http.server 8080
  # puis ouvrir http://localhost:8080/attack-mapper/
  ```

- Saisir une ou plusieurs requêtes dans le champ de recherche (une requête par ligne).
- Les résultats s'affichent en direct (top 5 par requête), avec possibilité de filtrer par tactique / plateforme.
- Sélectionner les techniques souhaitées dans le panier, puis exporter.

## Mise à jour des données

Les données MITRE ATT&CK sont **embarquées** dans `attack-mapper/data/techniques.json` et `attack-mapper/data/synonyms.json` :

- `scripts/build_attack_data.py` télécharge le bundle STIX `enterprise-attack.json` depuis MITRE ;
- ne conserve que les `attack-pattern` actifs (non revoqués, non dépréciés) ;
- extrait `external_id`, nom, description, tactiques, plateformes, URL MITRE et outils/malwares/groupes liés par relation `uses` ;
- écrit le fichier compact `attack-mapper/data/techniques.json`.

Pour reconstruire les données embarquées :

```bash
python3 scripts/build_attack_data.py
```

## Workflow automatisé

Le workflow GitHub Actions `.github/workflows/update-attack.yml` :

- s'exécute **mensuellement** (cron) et via `workflow_dispatch` ;
- lance `python scripts/build_attack_data.py` ;
- committe uniquement si `attack-mapper/data/techniques.json` change.

## CLI

```bash
python3 scripts/attack_search.py --queries "fodhelper" "chiffrement de données" "pass the hash" --top 5 --format markdown
python3 scripts/attack_search.py --queries "pass the hash" --top 5 --format json
```

Options :

- `--queries` : une ou plusieurs requêtes ;
- `--top N` : nombre de résultats par requête (défaut : 5) ;
- `--format markdown|json` : format de sortie.

## Attribution

Les techniques et données MITRE ATT&CK sont la propriété de l'**MITRE Corporation** et sont utilisées ici sans modification pour un usage de recherche et éducation. Voir la [documentation ATT&CK](https://attack.mitre.org/).

## Licence

Ce projet est distribué sous la licence BSD-2-Clause — voir le fichier [LICENSE](../../LICENSE).
