#!/usr/bin/env python3
"""Recherche locale (fuzzy) dans les techniques MITRE ATT&CK embarquees.

Supporte plusieurs requêtes (une par ligne), --top N et --format markdown|json.

Usage :
    python scripts/attack_search.py --queries "fodhelper" "chiffrement de données" "pass the hash" --top 5 --format markdown
    python scripts/attack_search.py --queries "fodhelper" --top 5 --format json
"""

import argparse
import json
import re
import unicodedata
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TECHNIQUES_PATH = REPO_ROOT / "attack-mapper" / "data" / "techniques.json"
SYNONYMS_PATH = REPO_ROOT / "attack-mapper" / "data" / "synonyms.json"

TOP_DEFAULT = 5

WEIGHTS = [
    ("name", 100),
    ("tools", 82),
    ("description", 58),
    ("tactics", 42),
    ("platforms", 24),
]

STOPWORDS = {
    "de", "la", "le", "les", "des", "du", "d", "l", "le", "et", "une", "un",
    "pour", "dans", "avec", "aux", "ce", "cette", "ces", "son", "sa", "ses",
    "sur", "par", "plus", "moins", "ou", "dont", "ni", "mais", "donc", "or",
}


def normalize(text: str) -> str:
    """Lowercase, strip accents, collapse separators to single spaces."""
    value = unicodedata.normalize("NFKD", text or "")
    value = "".join(ch for ch in value if not unicodedata.combining(ch))
    value = value.lower()
    return re.sub(r"[^a-z0-9]+", " ", value).strip()


def normkey(text: str) -> str:
    """Lowercase alphanumeric key (used for synonym lookups)."""
    return re.sub(r"[^a-z0-9]", "", normalize(text))


def tokens(text: str) -> list:
    parts = [p for p in normalize(text).split(" ") if p]
    return [p for p in parts if len(p) > 1 and p not in STOPWORDS]


def is_subsequence(haystack: str, needle: str) -> bool:
    it = iter(haystack)
    return all(char in it for char in needle)


def match_value(field: str, token: str) -> float:
    field_nospace = normalize(field).replace(" ", "")
    token_nospace = normalize(token).replace(" ", "")
    if not token_nospace:
        return 0.0
    if field_nospace == token_nospace or token_nospace in field_nospace:
        return 1.0
    if is_subsequence(field_nospace, token_nospace):
        return 0.8
    return 0.0


def score_technique(technique: dict, query_tokens: list) -> float:
    fields = []
    fields.append((technique.get("name") or "", WEIGHTS[0][1]))
    fields.append((" ".join(technique.get("tools") or []), WEIGHTS[1][1]))
    fields.append((technique.get("description") or "", WEIGHTS[2][1]))
    fields.append((" ".join(technique.get("tactics") or []), WEIGHTS[3][1]))
    fields.append((" ".join(technique.get("platforms") or []), WEIGHTS[4][1]))

    score = 0.0
    for token in query_tokens:
        token_score = 0.0
        for field, weight in fields:
            token_score += weight * match_value(field, token)
        score += token_score
    return score


def load_synonyms() -> dict:
    data = json.loads(SYNONYMS_PATH.read_text(encoding="utf-8")) if SYNONYMS_PATH.exists() else {}
    mapping = {}
    for key, values in (data or {}).items():
        mapping.setdefault(normkey(key), [normkey(v) for v in (values or [])])
    return mapping


def effective_tokens(query: str, synonyms: dict) -> list:
    result = list(tokens(query))
    for term in synonyms.get(normkey(query), []) or []:
        result.extend(tokens(term))
    unique = []
    seen = set()
    for token in result:
        if token and token not in seen:
            seen.add(token)
            unique.append(token)
    return unique


def search(techniques: list, synonyms: dict, query: str, top: int = TOP_DEFAULT, tactic: str = None, platform: str = None) -> list:
    query_tokens = effective_tokens(query, synonyms)
    scored = []
    for technique in techniques:
        if tactic and tactic not in (technique.get("tactics") or []):
            continue
        if platform and platform not in (technique.get("platforms") or []):
            continue
        score = score_technique(technique, query_tokens)
        if score > 0:
            scored.append((score, technique))
    scored.sort(key=lambda item: (-item[0], item[1].get("id") or ""))
    results = []
    for score, technique in scored[: max(1, top)]:
        results.append(
            {
                "id": technique.get("id") or "",
                "name": technique.get("name") or "",
                "tactics": list(technique.get("tactics") or []),
                "score": round(score, 1),
                "description": (technique.get("description") or "")[:200].replace("\n", " ").strip(),
                "url": technique.get("url") or "",
                "tools": list(technique.get("tools") or []),
            }
        )
    return results


def search_all(techniques: list, synonyms: dict, queries: list, top: int = TOP_DEFAULT, tactic: str = None, platform: str = None) -> list:
    return [
        {"query": query, "results": search(techniques, synonyms, query, top=top, tactic=tactic, platform=platform)}
        for query in queries
    ]


def render_markdown(groups: list) -> str:
    lines = ["# ATT&CK Mapper — Résultats de recherche", ""]
    for group in groups:
        lines.append(f"## Requête : {group['query']}")
        lines.append("")
        if not group["results"]:
            lines.append("_Aucun résultat._")
            lines.append("")
            continue
        lines.append("| ID | Nom | Tactiques | Score | Description |")
        lines.append("|---|---|---|---|---|")
        for result in group["results"]:
            lines.append(
                f"| [{result['id']}]({result['url']}) | {result['name']} | {', '.join(result['tactics'])} | {result['score']} | {result['description']} |"
            )
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_json(groups: list) -> str:
    return json.dumps(groups, ensure_ascii=False, indent=2) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Recherche locale MITRE ATT&CK (ATT&CK Mapper)")
    parser.add_argument("--queries", nargs="+", required=True, help="Une ou plusieurs requêtes (une par ligne ou plusieurs)")
    parser.add_argument("--top", type=int, default=TOP_DEFAULT, help=f"Nombre de résultats par requête (défaut: {TOP_DEFAULT})")
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown", help="Format de sortie (défaut: markdown)")
    args = parser.parse_args()

    techniques = json.loads(TECHNIQUES_PATH.read_text(encoding="utf-8")) if TECHNIQUES_PATH.exists() else []
    synonyms = load_synonyms()
    queries = [q.strip() for q in args.queries if q and q.strip()]
    groups = search_all(techniques, synonyms, queries, top=args.top)

    if args.format == "json":
        print(render_json(groups))
    else:
        print(render_markdown(groups))


if __name__ == "__main__":
    main()
