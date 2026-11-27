#!/usr/bin/env python3
"""Construit les techniques MITRE ATT&CK embarquees pour l'ATT&CK Mapper.

Télécharge le bundle STIX ATT&CK (enterprise-attack), ne conserve que les
attack-patterns non revokes / non deprecies, extrait les champs utiles et écrit
le resultat sous forme compacte dans attack-mapper/data/techniques.json.

Usage :
    python scripts/build_attack_data.py
"""

import json
import urllib.request
from pathlib import Path

URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"

REPO_ROOT = Path(__file__).resolve().parent.parent
OUTPUT_PATH = REPO_ROOT / "attack-mapper" / "data" / "techniques.json"

SOFTWARE_TYPES = {"malware", "tool", "intrusion-set"}


def download_json(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=120) as response:
        return json.load(response)


def _external_id(obj: dict):
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def _technique_url(obj: dict, technique_id: str) -> str:
    url = None
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "mitre-attack" and ref.get("url"):
            url = ref["url"]
            break
    if not url:
        url = f"https://attack.mitre.org/techniques/{technique_id}/"
    return url if url.endswith("/") else url + "/"


def _is_active(obj: dict) -> bool:
    if obj.get("revoked"):
        return False
    if obj.get("x_mitre_deprecated") or obj.get("deprecated"):
        return False
    return True


def build_techniques(bundle: dict) -> list:
    objects = bundle.get("objects") or []
    by_id = {obj.get("id"): obj for obj in objects}

    tactics_by_slug = {}
    tactic_names_by_id = {}
    for obj in objects:
        if obj.get("type") == "x-mitre-tactic":
            tactic_id = (obj.get("external_references") or [{}])[0].get("external_id")
            if tactic_id:
                tactic_names_by_id[tactic_id] = obj.get("name") or obj.get("id", "")
                shortname = obj.get("x_mitre_shortname") or tactic_id.lower()
                tactics_by_slug[shortname] = obj.get("name") or obj.get("id", "")

    # Index rapide : technique id -> nom externe -> objet
    techniques = []
    for obj in objects:
        if obj.get("type") != "attack-pattern":
            continue
        if not _is_active(obj):
            continue
        technique_id = _external_id(obj)
        if not technique_id or not str(technique_id).startswith("T"):
            continue

        tactics = []
        for phase in obj.get("kill_chain_phases") or []:
            slug = phase.get("phase_name") or ""
            tactics.append(tactics_by_slug.get(slug, slug))
        tactics = list(dict.fromkeys(tactics))
        tools = []
        for rel in objects:
            if rel.get("type") != "relationship":
                continue
            if rel.get("relationship_type") != "uses":
                continue
            if rel.get("target_ref") != obj.get("id"):
                continue
            source = by_id.get(rel.get("source_ref"))
            if not source or source.get("type") not in SOFTWARE_TYPES:
                continue
            name = source.get("name")
            if name and name not in tools:
                tools.append(name)

        techniques.append(
            {
                "id": technique_id,
                "name": obj.get("name") or "",
                "description": obj.get("description") or "",
                "tactics": tactics,
                "platforms": list(obj.get("x_mitre_platforms") or []),
                "url": _technique_url(obj, technique_id),
                "tools": tools,
            }
        )

    techniques.sort(key=lambda t: t["id"])
    return techniques


def main() -> None:
    print(f"Téléchargement de {URL}")
    bundle = download_json(URL)
    techniques = build_techniques(bundle)
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH.write_text(
        json.dumps(techniques, ensure_ascii=False, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    print(f"{len(techniques)} techniques écrites dans {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
