// Copyright FIRST, Red Hat, and contributors - BSD-2-Clause
// Interface française : ATT&CK Mapper — portail cybersécurité.
// Recherche locale (floue, FR/EN) sur les techniques MITRE ATT&CK embarquees.

const STOPWORDS = new Set([
  "de", "la", "le", "les", "des", "du", "d", "l", "et", "une", "un", "pour", "dans",
  "avec", "aux", "ce", "cette", "ces", "son", "sa", "ses", "sur", "par", "plus",
  "moins", "ou", "dont", "ni", "mais", "donc", "or"
]);

function normalize(s) {
  return (s || "").normalize("NFKD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
}

function normkey(s) {
  return normalize(s).replace(/[^a-z0-9]/g, "");
}

function tokens(s) {
  const parts = normalize(s).split(" ");
  return parts.filter((t) => t && t.length > 1 && !STOPWORDS.has(t));
}

function isSubsequence(haystack, needle) {
  let i = 0;
  for (const ch of haystack) {
    if (i < needle.length && ch === needle[i]) i += 1;
  }
  return i >= needle.length;
}

function matchValue(field, token) {
  const f = normalize(field).replace(/ /g, "");
  const t = normalize(token).replace(/ /g, "");
  if (!t) return 0;
  if (f === t || f.indexOf(t) !== -1) return 1;
  if (isSubsequence(f, t)) return 0.8;
  return 0;
}

const WEIGHTS = [
  ["name", 100],
  ["tools", 82],
  ["description", 58],
  ["tactics", 42],
  ["platforms", 24]
];

function scoreTechnique(tech, queryTokens) {
  const fields = [
    [tech.name || "", WEIGHTS[0][1]],
    [(tech.tools || []).join(" "), WEIGHTS[1][1]],
    [tech.description || "", WEIGHTS[2][1]],
    [(tech.tactics || []).join(" "), WEIGHTS[3][1]],
    [(tech.platforms || []).join(" "), WEIGHTS[4][1]]
  ];
  let score = 0;
  for (const token of queryTokens) {
    let tokenScore = 0;
    for (const [text, weight] of fields) tokenScore += weight * matchValue(text, token);
    score += tokenScore;
  }
  return score;
}

function buildSynonymMap(synonyms) {
  const map = {};
  for (const key of Object.keys(synonyms || {})) {
    map[normkey(key)] = (synonyms[key] || []).map((v) => normkey(v));
  }
  return map;
}

function effectiveTokens(query, synonymMap) {
  const result = tokens(query);
  const terms = synonymMap[normkey(query)] || [];
  for (const term of terms) result.push(...tokens(term));
  const unique = [];
  const seen = new Set();
  for (const token of result) {
    if (token && !seen.has(token)) { seen.add(token); unique.push(token); }
  }
  return unique;
}

function tacticSlug(name) {
  return (name || "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
}

const app = Vue.createApp({
  data() {
    return {
      techniques: [],
      synonymMap: {},
      queryText: "",
      top: 5,
      tactic: "",
      platform: "",
      selected: [],
      dark: false,
      toast: "",
      toastTimer: null,
      loaded: false,
      error: ""
    };
  },
  computed: {
    tactics() {
      const set = new Set();
      for (const t of this.techniques) for (const tac of t.tactics || []) set.add(tac);
      return Array.from(set).sort();
    },
    platforms() {
      const set = new Set();
      for (const t of this.techniques) for (const p of t.platforms || []) set.add(p);
      return Array.from(set).sort();
    },
    suggestions() {
      const set = new Set();
      const queries = ["fodhelper", "chiffrement de données", "pass the hash", "exfiltration", "ransomware"];
      for (const q of queries) {
        const toks = effectiveTokens(q, this.synonymMap);
        const tech = this.techniques.find((t) => scoreTechnique(t, toks) > 0);
        if (tech) set.add(tech.name);
      }
      return Array.from(set);
    },
    results() {
      const queries = (this.queryText || "").split(/\r?\n/).map((s) => s.trim()).filter((s) => s.length > 0);
      const groups = [];
      for (const q of queries) {
        const queryTokens = effectiveTokens(q, this.synonymMap);
        const scored = [];
        for (const t of this.techniques) {
          if (this.tactic && !(t.tactics || []).includes(this.tactic)) continue;
          if (this.platform && !(t.platforms || []).includes(this.platform)) continue;
          const s = scoreTechnique(t, queryTokens);
          if (s > 0) scored.push([s, t]);
        }
        scored.sort((a, b) => (b[0] - a[0]) || (a[1].id < b[1].id ? -1 : 1));
        const results = [];
        for (const [s, t] of scored.slice(0, this.top)) {
          results.push({
            id: t.id,
            name: t.name,
            tactics: t.tactics || [],
            score: Math.round(s * 10) / 10,
            description: (t.description || "").replace(/\s+/g, " ").trim().slice(0, 200),
            url: t.url || "",
            tools: t.tools || []
          });
        }
        groups.push({ query: q, results });
      }
      return groups;
    },
    canExport() {
      return this.selected.length > 0;
    }
  },
  methods: {
    async loadData() {
      try {
        const [techRes, synRes] = await Promise.all([
          fetch("./data/techniques.json"),
          fetch("./data/synonyms.json")
        ]);
        this.techniques = await techRes.json();
        this.synonymMap = buildSynonymMap(await synRes.json());
        this.loaded = true;
      } catch (e) {
        this.error = "Chargement des données ATT&CK impossible : " + (e && e.message ? e.message : e);
        console.error("ATT&CK Mapper : chargement impossible :", e);
      }
    },
    onQueryInput() { this.runSearch(); },
    setQuery(q) { this.queryText = q; this.runSearch(); },
    runSearch() {},
    toggleSelect(r) {
      const i = this.selected.findIndex((x) => x.id === r.id);
      if (i >= 0) this.selected.splice(i, 1);
      else this.selected.push(r);
    },
    isSelected(r) { return this.selected.some((x) => x.id === r.id); },
    removeSelected(id) { this.selected = this.selected.filter((x) => x.id !== id); },
    clearFilters() { this.tactic = ""; this.platform = ""; },
    getMarkdown() {
      const lines = ["# ATT&CK Mapper — Export", "", "| ID | Nom | Tactiques | Score | URL |", "|---|---|---|---|---|"];
      for (const r of this.selected) {
        lines.push(`| [${r.id}](${r.url}) | ${r.name} | ${(r.tactics || []).join(", ")} | ${r.score} | ${r.url} |`);
      }
      return lines.join("\n") + "\n\nExport généré par l'ATT&CK Mapper.";
    },
    getJSON() {
      return JSON.stringify(this.selected.map((r) => ({
        id: r.id, name: r.name, tactics: r.tactics, score: r.score, url: r.url, description: r.description
      })), null, 2) + "\n";
    },
    getNavigatorLayer() {
      const techniques = this.selected.map((r, i) => ({
        techniqueID: r.id,
        tactic: tacticSlug((r.tactics || [])[0] || ""),
        score: Math.min(100, Math.round(r.score || 50)),
        comment: r.name || "",
        enabled: true
      }));
      return {
        name: "ATT&CK Mapper Layer",
        versions: { navigator: "4.9.0", layer: "4.5" },
        domain: "enterprise-attack",
        description: "Techniques sélectionnées via l'ATT&CK Mapper",
        hideDisabled: false,
        sorting: 0,
        techniques: techniques,
        gradient: { colors: ["#ff6666", "#ffe766", "#8ec843"], minValue: 0, maxValue: 100 }
      };
    },
    async copyText(text) {
      try { await navigator.clipboard.writeText(text); return true; }
      catch (e) {
        const ta = document.createElement("textarea");
        ta.value = text;
        document.body.appendChild(ta);
        ta.select();
        let ok = false;
        try { ok = document.execCommand("copy"); } catch (e2) { ok = false; }
        document.body.removeChild(ta);
        return ok;
      }
    },
    async copyMarkdown() { const ok = await this.copyText(this.getMarkdown()); this.notify(ok ? "Export Markdown copié" : "Copie impossible"); },
    async copyJSON() { const ok = await this.copyText(this.getJSON()); this.notify(ok ? "Export JSON copié" : "Copie impossible"); },
    async copyNavigator() { const ok = await this.copyText(JSON.stringify(this.getNavigatorLayer(), null, 2)); this.notify(ok ? "Couche ATT&CK Navigator v4.5 copiée" : "Copie impossible"); },
    toggleTheme() {
      this.dark = !this.dark;
      document.documentElement.dataset.theme = this.dark ? "dark" : "light";
      try { localStorage.setItem("attack-theme", this.dark ? "dark" : "light"); } catch (e) {}
    },
    notify(msg) {
      this.toast = msg;
      clearTimeout(this.toastTimer);
      this.toastTimer = setTimeout(() => (this.toast = ""), 2000);
    }
  },
  async beforeMount() {
    let t = null;
    try { t = localStorage.getItem("attack-theme"); } catch (e) {}
    this.dark = t ? t === "dark" : window.matchMedia("(prefers-color-scheme: dark)").matches;
    document.documentElement.dataset.theme = this.dark ? "dark" : "light";
    await this.loadData();
  }
});

app.mount("#app");
