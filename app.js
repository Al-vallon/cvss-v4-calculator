// Copyright FIRST, Red Hat, and contributors
// SPDX-License-Identifier: BSD-2-Clause
// Interface française : seule la couche UI change, le moteur (cvss40.js) est celui d'origine.

const SEVERITES = {
  None:     { label: "Aucune",   cls: "s-none" },
  Low:      { label: "Faible",   cls: "s-low" },
  Medium:   { label: "Moyenne",  cls: "s-med" },
  High:     { label: "Élevée",   cls: "s-high" },
  Critical: { label: "Critique", cls: "s-crit" }
};
const LIBELLES = {
  "Exploitability": "Exploitabilité", "Complexity": "Complexité",
  "Vulnerable system": "Système vulnérable", "Subsequent system": "Systèmes subséquents",
  "Exploitation": "Exploitation (menace)", "Security requirements": "Exigences de sécurité"
};
const NIVEAUX = { High: "Élevé", Medium: "Moyen", Low: "Faible" };

const app = Vue.createApp({
  data() {
    return {
      cvssConfigData: null,
      macroVector: null,
      vectorInstance: new Vector(),
      cvssInstance: null,
      importText: "", importError: "", toast: "", toastTimer: null,
      dark: false
    };
  },
  computed: {
    vector() { return this.vectorInstance.raw; },
    score() { return this.cvssInstance ? this.cvssInstance.score : 0; },
    sev() { return SEVERITES[this.cvssInstance ? this.cvssInstance.severity : "None"] || SEVERITES.None; }
  },
  methods: {
    async loadConfigData() {
      try {
        this.cvssConfigData = await (await fetch("./metrics.json")).json();
      } catch (e) { console.error("Chargement de metrics.json impossible :", e); }
      this.refresh();
    },
    refresh() {
      this.cvssInstance = new CVSS40(this.vectorInstance);
      this.macroVector = this.vectorInstance.equivalentClasses;
    },
    trLabel(k) { return LIBELLES[k] || k; },
    trLevel(v) { return NIVEAUX[v] || v; },
    notify(msg) {
      this.toast = msg; clearTimeout(this.toastTimer);
      this.toastTimer = setTimeout(() => (this.toast = ""), 2000);
    },
    async copyVector() {
      try { await navigator.clipboard.writeText(this.vector); this.notify("Vecteur copié"); }
      catch { this.notify("Copie impossible : sélectionnez le vecteur à la main"); }
      window.location.hash = this.vector;
    },
    onButton(metric, value) {
      this.vectorInstance.updateMetric(metric, value);
      window.location.hash = this.vector;
      this.refresh();
    },
    setToVector(vector) {
      try {
        this.vectorInstance.updateMetricsFromVectorString(vector);
        this.refresh();
        return true;
      } catch (e) { return false; }
    },
    importVector() {
      const v = this.importText.trim();
      if (!v) return;
      if (this.setToVector(v)) { window.location.hash = this.vector; this.importText = ""; this.notify("Vecteur importé"); }
      else this.importError = "Vecteur invalide. Format attendu : CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
    },
    onReset() {
      window.location.hash = "";
      this.vectorInstance = new Vector();
      this.refresh();
    },
    toggleTheme() {
      this.dark = !this.dark;
      document.documentElement.dataset.theme = this.dark ? "dark" : "light";
      try { localStorage.setItem("cvss-theme", this.dark ? "dark" : "light"); } catch {}
    }
  },
  async beforeMount() {
    let t = null;
    try { t = localStorage.getItem("cvss-theme"); } catch {}
    this.dark = t ? t === "dark" : window.matchMedia("(prefers-color-scheme: dark)").matches;
    document.documentElement.dataset.theme = this.dark ? "dark" : "light";
    await this.loadConfigData();
    this.setToVector(window.location.hash.slice(1));
  },
  mounted() {
    window.addEventListener("hashchange", () => this.setToVector(window.location.hash.slice(1)));
  }
});
app.mount("#app");
