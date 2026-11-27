"""Tests de la recherche locale ATT&CK (ATT&CK Mapper).

- fodhelper -> T1548.002
- chiffrement de données -> T1486
- pass the hash -> T1550.002
"""

import json
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys_path = str(REPO_ROOT / "scripts")
import sys

if sys_path not in sys.path:
    sys.path.insert(0, sys_path)

import attack_search


class AttackSearchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.techniques = json.loads(
            (REPO_ROOT / "attack-mapper" / "data" / "techniques.json").read_text(encoding="utf-8")
        )
        cls.synonyms = attack_search.load_synonyms()

    def test_fodhelper_maps_to_t1548_002(self):
        results = attack_search.search(self.techniques, self.synonyms, "fodhelper", top=5)
        self.assertTrue(results, "Aucun résultat attendu pour la requête 'fodhelper'")
        self.assertEqual(results[0]["id"], "T1548.002")
        self.assertIn("Bypass User Account Control", results[0]["name"])

    def test_data_encryption_maps_to_t1486(self):
        results = attack_search.search(self.techniques, self.synonyms, "chiffrement de données", top=5)
        self.assertTrue(results, "Aucun résultat attendu pour la requête 'chiffrement de données'")
        self.assertEqual(results[0]["id"], "T1486")
        self.assertIn("Data Encrypted", results[0]["name"])

    def test_pass_the_hash_maps_to_t1550_002(self):
        results = attack_search.search(self.techniques, self.synonyms, "pass the hash", top=5)
        self.assertTrue(results, "Aucun résultat attendu pour la requête 'pass the hash'")
        self.assertEqual(results[0]["id"], "T1550.002")
        self.assertIn("Pass the Hash", results[0]["name"])

    def test_top_n_is_respected(self):
        results = attack_search.search(self.techniques, self.synonyms, "fodhelper", top=2)
        self.assertLessEqual(len(results), 2)


if __name__ == "__main__":
    unittest.main()
