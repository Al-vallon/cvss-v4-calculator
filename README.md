# Cyber Portal — Calculateur CVSS v4.0 & ATT&CK Mapper

Ce dépôt est un portail cybersécurité regroupant deux outils, sans duplication du moteur CVSS :

## Structure

```
/
├── index.html                  # Page d'accueil du portail
├── styles.css                   # Styles de la page d'accueil
├── cvss/                        # Calculateur CVSS v4.0
│   ├── index.html
│   ├── app.js
│   ├── cvss40.js
│   ├── metrics.json
│   ├── styles.css
│   └── mitre.css
├── attack-mapper/               # ATT&CK Mapper
│   ├── index.html
│   ├── app.js
│   ├── styles.css
│   ├── README.md
│   └── data/
│       ├── techniques.json     # Données MITRE ATT&CK embarquées (générées)
│       └── synonyms.json       # Synonymes FR/EN
├── scripts/
│   ├── build_attack_data.py    # Build des données ATT&CK (STIX)
│   ├── attack_search.py         # CLI de recherche locale
│   └── tests/
│       └── test_attack_search.py
└── .github/
    └── workflows/
        ├── static.yml           # Déploiement GitHub Pages
        └── update-attack.yml   # Mise à jour mensuelle des données ATT&CK
```

## Outils

### Calculateur CVSS v4.0 (`/cvss/`)

Application web basée sur le [Common Vulnerability Scoring System (CVSS) v4.0](https://www.first.org/cvss/v4.0/specification-document) de FIRST.

- Le moteur (`cvss40.js`) et l'interface (`app.js`) sont ceux d'origine (interface française : fork de RedHatProductSecurity).
- Les métriques (`metrics.json`) et le style (`styles.css`) sont conservés.

### ATT&CK Mapper (`/attack-mapper/`)

- Recherche locale (floue, FR/EN) sur les techniques MITRE ATT&CK embarquées.
- Pondération : nom 100, outils/malwares/groupes 82, description 58, tactiques 42, plateformes 24.
- Exports : Markdown, JSON, couche ATT&CK Navigator v4.5.
- CLI : `python3 scripts/attack_search.py --queries "..." --top 5 --format markdown|json`.

## Déploiement

Le workflow `.github/workflows/static.yml` déploie le site sur GitHub Pages (branche `main`).

## License

Ce projet est licencié sous la licence BSD-2-Clause — voir le fichier [LICENSE](./LICENSE).
