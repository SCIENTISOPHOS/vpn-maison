"use strict";
/* Interface de VPN Maison : filtrage, famille et appareils de la maison.
   Ce fichier ne contient que des fonctions, qui s'appuient sur les outils de app.js. */

const ANSWER = { blocked: "Bloquée", cached: "Déjà en mémoire", forwarded: "Résolue", other: "Autre" };
const percent = (a, b) => num(b ? (100 * a) / b : 0, 1) + "\u00a0%";
const hour = (t) => new Date(t * 1000).getHours() + "\u00a0h";
const panel = (title, ...content) => h("section", { class: "panel stack" }, h("h2", {}, title), ...content);
const deviceLink = (d, text) => h("a", { href: "#appareils/" + encodeURIComponent(d) }, text);
const nextOverview = (o) => (o.timer ? Math.min(15, Math.ceil(o.timer) + 1) : 15);

/* ---------- Blocage : montré sur l'accueil et sur la page Filtrage ---------- */
function blockPanel(o, load) {
  const pause = (minutes, text) => act(text, async () => { await api("dns_blocking", { on: false, minutes }); toast("Blocage en pause"); await load(); }, "", `Mettre le blocage en pause ${text}`);
  if (!o.health.dns.ok) {
    return h("section", { class: "panel stack" }, h("h2", {}, "Le DNS ne répond plus"),
      h("p", { class: "notice bad" }, "Les appareils de la maison peuvent perdre Internet. Sur le Pi : sudo vpn doctor"));
  }
  if (!o.blocking) {
    return h("section", { class: "panel stack" }, h("h2", {}, "Blocage en pause"),
      h("div", { class: "head" }, h("p", {}, o.timer ? `Il reprend tout seul à ${clock(Date.now() / 1000 + o.timer)}.` : "Il ne reprendra pas tout seul."),
        act("Reprendre maintenant", async () => { await api("dns_blocking", { on: true }); toast("Blocage actif"); await load(); }, "main")));
  }
  return h("section", { class: "panel stack" }, h("h2", {}, "Publicités et traqueurs bloqués"),
    h("p", {}, h("strong", {}, plural(o.blocked, "requête") + (o.blocked > 1 ? " bloquées" : " bloquée")), ` sur ${num(o.total)} en 24 heures, soit ${percent(o.blocked, o.total)}.`),
    h("div", { class: "head" },
      h("div", { class: "actions pause" }, h("span", { class: "soft" }, "Mettre en pause"), pause(5, "5 min"), pause(30, "30 min"), pause(60, "1 heure")),
      h("a", { href: "#filtrage/requetes" }, "Un site ne marche plus ?")));
}

/* ---------- Filtrage ---------- */
const TABS = { "": ["Vue d'ensemble", filterHome], requetes: ["Requêtes", filterQueries], domaines: ["Domaines et listes", filterLists], rapport: ["Rapport", filterReport] };
function filtering(tab) {
  const now = Object.hasOwn(TABS, tab) ? tab : "";
  return [h("h1", {}, "Filtrage"),
    h("nav", { class: "tabs", "aria-label": "Filtrage" }, Object.entries(TABS).map(([k, [text]]) =>
      h("a", { class: "button", href: "#filtrage" + (k && "/" + k), "aria-current": k === now ? "true" : null }, text))),
    TABS[now][1]()];
}
function filterHome() {
  return zone("dns_overview", {}, (o, load) => {
    const other = Math.max(0, o.total - o.blocked - o.cached), u = o.health.unbound, dot = o.health.dot;
    return [
      blockPanel(o, load),
      h("section", { class: "panel" }, h("div", { class: "head" }, h("h2", {}, "Requêtes par heure"), legend()), columns(o.history)),
      panel("Où chaque requête trouve sa réponse", split([["blocked", "Bloquées", o.blocked], ["", state.server.unbound ? "Résolues par Unbound" : "Résolues par un DNS public", other], ["cached", "Déjà en mémoire", o.cached]])),
      h("div", { class: "two" }, panel("Domaines les plus bloqués", bars(o.top_blocked.map((d) => [d.domain, d.count]), "blocked")),
        panel("Appareils les plus actifs", bars(o.top_devices.map((d) => [deviceLink(d.id, d.name), d.total])))),
      panel("Le résolveur", h("dl", { class: "facts" },
        fact("Domaines dans les listes de blocage", num(o.list_domains)),
        u && [fact("Temps médian d'Unbound", `${num(u.median_ms)}\u00a0ms`), fact("Réponses dont la signature est vérifiée (DNSSEC)", num(u.secure)), fact("Réponses falsifiées, rejetées", num(u.bogus))],
        dot && fact("Appareils en DNS chiffré", dot.ok ? num(dot.clients.length) : "À l'arrêt"))),
    ];
  }, nextOverview);
}
const legend = () => h("div", { class: "legend" }, h("span", {}, "Autorisées"), h("span", { class: "up" }, "Bloquées"));

/* Une colonne par heure : autorisées en bas, bloquées au-dessus. */
function columns(hours) {
  const W = chartWidth(), H = 188, L = 46, B = 24, T = 8, step = (W - L) / Math.max(hours.length, 1), bar = Math.max(3, Math.min(step - 3, 24));
  const top = nice(Math.max(4, ...hours.map((x) => x.allowed + x.blocked)));
  const y = (v) => T + (H - T - B) * (1 - v / top), every = W < 520 ? 6 : 3;
  const mark = h("rect", { class: "mark", y: T, width: step, height: H - T - B, visibility: "hidden" }), readout = h("p", { class: "readout" });
  const show = (i) => {
    const x = hours[i];
    mark.setAttribute("visibility", x ? "visible" : "hidden");
    if (x) mark.setAttribute("x", L + i * step);
    readout.textContent = x ? `De ${hour(x.t)} à ${hour(x.t + 3600)} : ${num(x.allowed)} autorisées, ${num(x.blocked)} bloquées` : "Survole ou touche une colonne pour lire une valeur.";
  };
  const move = (e) => { const box = svg.getBoundingClientRect(); show(Math.floor((((e.clientX - box.left) * W) / box.width - L) / step)); };
  const svg = h("svg", { class: "chart low", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Requêtes par heure, détail dans le tableau", onpointermove: move, onpointerdown: move, onpointerleave: () => show(-1) },
    [0, top / 2, top].map((v) => [h("line", { class: "grid", x1: L, x2: W, y1: y(v), y2: y(v) }), h("text", { x: L - 8, y: y(v) + 4, "text-anchor": "end" }, num(v))]), mark,
    hours.map((x, i) => {
      const left = L + i * step + (step - bar) / 2, split = y(x.allowed);
      return [x.allowed > 0 && h("rect", { class: "b-allowed", x: left, y: split, width: bar, height: y(0) - split }),
        x.blocked > 0 && h("rect", { class: "b-blocked", x: left, y: y(x.allowed + x.blocked), width: bar, height: Math.max(split - y(x.allowed + x.blocked) - 1, 1) }),
        i % every === 0 && h("text", { x: left + bar / 2, y: H - 6, "text-anchor": "middle" }, hour(x.t))];
    }));
  show(-1);
  return [svg, readout, h("details", {}, h("summary", {}, "Voir en tableau"), h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, ["Heure", "Autorisées", "Bloquées"].map((t) => h("th", { scope: "col" }, t)))),
    h("tbody", {}, hours.map((x) => h("tr", {}, h("td", {}, hour(x.t)), h("td", {}, num(x.allowed)), h("td", {}, num(x.blocked))))))))];
}
function split(parts) {
  const sum = parts.reduce((s, p) => s + p[2], 0);
  if (!sum) return h("p", { class: "soft" }, "Rien pour l'instant.");
  return [h("div", { class: "split", "aria-hidden": "true" }, parts.filter((p) => p[2]).map(([cls, , n]) => { const i = h("i", { class: cls }); i.style.flexGrow = n / sum; return i; })),
    h("dl", { class: "parts" }, parts.map(([cls, text, n]) => h("div", { class: cls }, h("dt", {}, text), h("dd", {}, percent(n, sum)))))];
}
function bars(rows, cls) {
  if (!rows.length) return h("p", { class: "soft" }, "Rien pour l'instant.");
  const top = Math.max(1, ...rows.map((r) => r[1]));
  return h("ul", { class: "bars" }, rows.map(([name, n]) => {
    const bar = h("i", { class: cls, "aria-hidden": "true" });
    bar.style.width = (100 * n) / top + "%";
    return h("li", {}, h("span", {}, name), h("span", { class: "soft" }, num(n)), bar);
  }));
}

/* ---------- Requêtes ---------- */
function filterQueries() {
  const search = h("input", { type: "search", maxlength: 100, placeholder: "exemple.com", "aria-label": "Chercher un domaine" });
  const who = h("select", { "aria-label": "Appareil" }, h("option", { value: "" }, "Tous les appareils"));
  const live = h("input", { type: "checkbox", checked: true });
  const list = zone("dns_queries", () => ({ domain: search.value.trim(), device: who.value }), (data) => queryRows(data.queries), () => (live.checked ? 4 : 0));
  let wait = 0;
  search.addEventListener("input", () => { clearTimeout(wait); wait = setTimeout(list.load, 300); });
  for (const input of [who, live]) input.addEventListener("change", () => list.load());
  api("dns_devices", { auto: true }).then((data) => who.append(...data.devices.map((d) => h("option", { value: d.id }, d.name)))).catch(() => {});
  return h("section", { class: "panel stack" },
    h("p", { class: "soft" }, "Chaque site ou appli ouvert commence par une requête. Un site ne marche plus ? Ouvre-le, puis cherche ici ce qui vient d'être bloqué."),
    h("div", { class: "row" }, search, who, h("label", { class: "choice" }, live, h("span", {}, "En direct"))), list);
}
function queryRows(rows, withDevice = true) {
  if (!rows.length) return h("p", { class: "soft" }, "Aucune requête trouvée.");
  return h("ul", { class: "queries" }, rows.map((q) => {
    const blocked = q.category === "blocked", verb = blocked ? "Autoriser" : "Bloquer";
    return h("li", {}, h("span", { class: "domain" }, q.domain),
      h("span", { class: "meta" }, h("time", {}, new Date(q.time * 1000).toLocaleTimeString("fr-FR")), withDevice && deviceLink(q.device_id, q.device),
        h("span", { class: "answer " + q.category }, ANSWER[q.category])),
      button(verb, () => decide(q.domain, blocked ? "allow" : "deny"), "slim"));
  }));
}
function decide(domain, type) {
  const allow = type === "allow";
  openDialog(allow ? "Autoriser ce domaine ?" : "Bloquer ce domaine ?", h("p", { class: "mono" }, domain),
    h("p", {}, allow ? "Il passera pour tous les appareils, même s'il est dans une liste de blocage." : "Il sera bloqué pour tous les appareils."),
    form(allow ? "Autoriser" : "Bloquer", async (data) => {
      await api("dns_domain", { type, domain, subdomains: data.has("all") });
      closeDialog();
      toast(allow ? "Domaine autorisé : recharge le site dans une minute" : "Domaine bloqué");
    }, choice("checkbox", "all", "1", true, "Aussi tous ses sous-domaines"), cancel()));
}

/* ---------- Domaines et listes ---------- */
function filterLists() {
  const mine = zone("dns_filters", {}, (data, load) => {
    const go = (action, args, done) => async () => { await api(action, args); toast(done); await load(); };
    const u = data.update;
    return [
      panel("Mes domaines", h("p", { class: "soft" }, "Tes choix passent toujours avant les listes."),
        form("Ajouter", async (f) => {
          await api("dns_domain", { type: f.get("type"), domain: f.get("domain"), subdomains: true });
          toast("Domaine ajouté");
          await load();
        }, h("div", { class: "row" }, field("Domaine", { name: "domain", required: true, maxlength: 253, placeholder: "exemple.com" }), field("Action", { tag: "select", name: "type", options: [["deny", "Bloquer"], ["allow", "Autoriser"]] }))),
        data.domains.length > 0 && h("ul", { class: "items" }, data.domains.map((d) => h("li", {},
          h("span", { class: "grow" }, h("b", {}, d.label), h("span", { class: "soft small" }, d.subdomains ? " et ses sous-domaines" : "")),
          h("span", { class: "state " + (d.type === "allow" ? "on" : "off") }, d.type === "allow" ? "Autorisé" : "Bloqué"),
          act("Retirer", go("dns_domain_delete", { type: d.type, kind: d.kind, value: d.value }, "Domaine retiré"), "slim", `Retirer ${d.label}`))))),
      h("section", { class: "panel stack" }, h("div", { class: "head" }, h("h2", {}, "Listes de blocage"),
        u.running ? h("p", { class: "soft" }, "Mise à jour en cours…") : act("Mettre à jour", go("dns_lists_update", {}, "Mise à jour lancée"))),
      u.error && h("p", { class: "notice bad" }, u.error),
      h("ul", { class: "items" }, data.lists.map((l) => h("li", {},
        h("span", { class: "grow" }, h("b", {}, l.managed ? "Contrôle parental" : l.comment || "Liste"), h("small", { class: "mono" }, l.address),
          h("small", {}, l.number ? `${plural(l.number, "domaine")}, mise à jour ${ago(l.date_updated)}` : "Pas encore téléchargée", !l.enabled && ", désactivée")),
        l.managed ? h("a", { href: "#famille" }, "Gérée par tes règles") : [
          act(l.enabled ? "Désactiver" : "Activer", go("dns_list_toggle", { address: l.address, enabled: !l.enabled }, l.enabled ? "Liste désactivée" : "Liste activée"), "slim", `${l.enabled ? "Désactiver" : "Activer"} ${l.comment || l.address}`),
          h("button", { type: "button", class: "slim danger", "aria-label": `Supprimer ${l.comment || l.address}`, onclick: () => confirmStep("Supprimer cette liste ?", "Les domaines qu'elle bloque ne le seront plus.", "Supprimer",
            async () => { await api("dns_list_delete", { address: l.address }); closeDialog(); toast("Liste supprimée"); await load(); }) }, "Supprimer")]))),
      h("details", {}, h("summary", {}, "Ajouter une liste"), form("Ajouter la liste", async (f) => {
        await api("dns_list_add", { address: f.get("address"), name: f.get("name") });
        toast("Liste ajoutée, téléchargement lancé");
        await load();
      }, field("Adresse", { type: "url", name: "address", required: true, maxlength: 500, placeholder: "https://…" }, "N'ajoute que des listes connues. Trop de listes bloquent aussi des sites utiles."),
      field("Nom", { name: "name", maxlength: 80, placeholder: "Facultatif" })))),
    ];
  }, (data) => (data.update.running ? 3 : 0));
  return [mine, zone("dns_settings", {}, points)];
}
function points(data, load) {
  return h("section", { class: "panel stack" }, h("div", { class: "head" }, h("h2", {}, "Revenir en arrière"),
    act("Créer un point de retour", async () => { await api("dns_point_create"); toast("Point de retour créé"); await load(); })),
  h("p", { class: "soft" }, "Une copie des filtres, des règles et des noms, gardée sur le Pi. Une par semaine est créée toute seule, les 8 dernières sont gardées. Pour une copie ailleurs que sur le Pi, ",
    h("a", { href: "#securite" }, "télécharge une sauvegarde"), "."),
  data.points.length > 0 && h("ul", { class: "items" }, data.points.map((p) => h("li", {},
    h("span", { class: "grow" }, h("b", {}, when(p.time)), h("small", {}, bytes(p.size))),
    h("button", { type: "button", class: "slim", "aria-label": `Restaurer ${when(p.time)}`, onclick: () => openDialog("Revenir à ce point ?", h("p", {}, "Tes filtres, tes règles et tes noms actuels seront remplacés. Une copie de l'état actuel est faite avant. Le VPN n'est pas touché."),
      form("Revenir en arrière", async (f) => { await api("dns_point_restore", { name: p.name, password: f.get("password") }); closeDialog(); toast("Filtrage restauré"); route(); }, passwordField(), cancel())) }, "Restaurer"),
    h("button", { type: "button", class: "slim danger", "aria-label": `Supprimer ${when(p.time)}`, onclick: () => confirmStep("Supprimer ce point de retour ?", when(p.time), "Supprimer",
      async () => { await api("dns_point_delete", { name: p.name }); closeDialog(); await load(); }) }, "Supprimer")))));
}

/* ---------- Rapport de la semaine ---------- */
function filterReport() {
  return zone("dns_settings", {}, (data, load) => {
    const r = data.reports[0];
    const make = act("Créer maintenant", async () => { await api("dns_report_build"); toast("Rapport créé"); await load(); });
    if (!r) return h("section", { class: "panel stack" }, h("div", { class: "head" }, h("h2", {}, "Rapport de la semaine"), make), h("p", { class: "soft" }, "Le premier arrive dimanche à 18 h."));
    const change = r.previous_total ? (100 * (r.total - r.previous_total)) / r.previous_total : null;
    return [h("section", { class: "panel stack" }, h("div", { class: "head" }, h("h2", {}, "Rapport de la semaine"), make),
      h("dl", { class: "facts" }, fact("Créé le", fullDate(r.time)),
        fact("Requêtes", num(r.total) + (change === null ? "" : `, ${num(Math.abs(change), 1)}\u00a0% de ${change >= 0 ? "plus" : "moins"} que la semaine d'avant`)),
        fact("Bloquées", `${num(r.blocked)}, soit ${percent(r.blocked, r.total)}`), fact("Alertes", num(r.alerts)),
        fact("Nouveaux appareils", r.new_devices.length ? r.new_devices.join(", ") : "Aucun"))),
    h("div", { class: "two" }, panel("Domaines les plus bloqués", bars(r.top_blocked.map((d) => [d.domain, d.count]), "blocked")),
      panel("Appareils les plus actifs", bars(r.top_devices.map((d) => [d.name, d.count]))))];
  });
}

/* ---------- Appareils de la maison ---------- */
function homeDevices(data) {
  const rows = data.devices.filter((d) => !d.vpn);
  if (!rows.length) return h("p", { class: "soft" }, "Aucun pour l'instant. Règle ta box pour qu'elle donne l'adresse du Pi comme DNS : ", h("a", { href: "#aide/filtrer-toute-la-maison" }, "voir comment faire"), ".");
  return h("ul", { class: "devices" }, rows.map((d) => h("li", {}, h("a", { class: "device", href: "#appareils/" + encodeURIComponent(d.id), "data-key": d.id },
    h("span", {}, h("b", {}, d.name), h("br"), h("span", { class: "small soft" }, [d.vendor, d.ips[0]].filter(Boolean).join(", "))),
    h("span", { class: "access" }, plural(d.total, "requête") + " en 24 heures"),
    h("span", { class: "right small soft" }, `${percent(d.blocked, d.total)} bloquées`)))));
}
function activity(id) {
  return zone("dns_device", { id }, (data, load) => {
    const d = data.device;
    return [
      h("h1", {}, d.name),
      h("section", { class: "panel stack" }, h("dl", { class: "facts" }, d.vendor && fact("Marque", d.vendor), fact(d.ips.length > 1 ? "Adresses" : "Adresse", h("span", { class: "mono" }, d.ips.join(", "))),
        d.mac && fact("Adresse matérielle (MAC)", h("span", { class: "mono" }, d.mac)), d.first_seen > 0 && fact("Vu pour la première fois", fullDate(d.first_seen)),
        fact("Règles de la famille", data.rules.length ? h("a", { href: "#famille" }, data.rules.join(", ")) : "Aucune")),
      d.vpn ? h("div", { class: "actions" }, button("Voir sa fiche VPN", () => showDevice(id.slice(4))))
        : form("Renommer", async (f) => { await api("dns_device_name", { id: d.id, name: f.get("name") }); toast("Nom enregistré"); await load(); },
          field("Nom affiché", { name: "name", maxlength: 40, value: d.alias, placeholder: d.auto_name }, "Vide : le nom donné par l'appareil."))),
      h("section", { class: "panel" }, h("div", { class: "head" }, h("h2", {}, "Requêtes des dernières 24 heures"), legend()), columns(data.hours),
        data.sample >= 2000 && h("p", { class: "small soft" }, "Calculé sur ses requêtes les plus récentes.")),
      h("div", { class: "two" }, panel("Domaines les plus demandés", bars(data.allowed.map((x) => [x.domain, x.count]))), panel("Domaines bloqués", bars(data.blocked.map((x) => [x.domain, x.count]), "blocked"))),
      panel("Dernières requêtes", queryRows(data.queries, false)),
    ];
  });
}

/* ---------- Famille ---------- */
const DAYS = ["Lun", "Mar", "Mer", "Jeu", "Ven", "Sam", "Dim"];
function planText(s) {
  if (!s) return "Tout le temps";
  const days = s.days.length === 7 ? "Tous les jours" : s.days.map((d) => DAYS[d]).join(", ");
  return `${days}, de ${s.start} à ${s.end}`;
}
function family() {
  return zone("dns_family", {}, (data, load) => {
    const names = Object.fromEntries(data.devices.map((d) => [d.id, d.name])), labels = Object.fromEntries(data.categories.map((c) => [c.id, c.label]));
    const pause = (r, minutes, done) => async () => { await api("dns_rule_pause", { id: r.id, minutes }); toast(done); await load(); };
    return [
      h("div", { class: "head" }, h("h1", {}, "Famille"), button("Nouvelle règle", () => editRule(data, null, load), "main")),
      data.error && h("p", { class: "notice bad" }, `Les règles ne sont pas à jour : ${data.error}`),
      data.rules.length ? h("section", { class: "panel" }, h("ul", { class: "items" }, data.rules.map((r) => {
        const paused = r.paused_until * 1000 > Date.now();
        const [cls, text] = !r.enabled ? ["", "Désactivée"] : paused ? ["off", `En pause jusqu'à ${clock(r.paused_until)}`] : r.active ? ["on", "Active maintenant"] : ["", "En dehors des horaires"];
        return h("li", {}, h("div", { class: "grow" }, h("b", {}, r.name), h("small", {}, h("span", { class: "state " + cls }, text)),
          h("small", {}, "Pour ", r.devices.map((d) => names[d] || "un appareil absent").join(", ")),
          h("small", {}, "Bloque ", [...r.categories.map((c) => labels[c][0].toLowerCase() + labels[c].slice(1)), ...r.domains].join(", ")), h("small", {}, planText(r.schedule))),
        r.enabled && (paused ? act("Reprendre", pause(r, 0, "Règle de nouveau active"), "slim", `Reprendre ${r.name}`) : r.active && act("Pause 30 min", pause(r, 30, "Règle en pause pour 30 minutes"), "slim", `Mettre ${r.name} en pause 30 minutes`)),
        h("button", { type: "button", class: "slim", "aria-label": `Modifier ${r.name}`, onclick: () => editRule(data, r, load) }, "Modifier"),
        h("button", { type: "button", class: "slim danger", "aria-label": `Supprimer ${r.name}`, onclick: () => confirmStep(`Supprimer « ${r.name} » ?`, "Ces sites seront de nouveau accessibles.", "Supprimer",
          async () => { await api("dns_rule_delete", { id: r.id }); closeDialog(); toast("Règle supprimée"); await load(); }) }, "Supprimer"));
      }))) : h("section", { class: "panel stack" }, h("h2", {}, "Aucune règle pour l'instant"),
        h("p", {}, "Une règle bloque des catégories de sites pour certains appareils, tout le temps ou à certaines heures. Par exemple : pas de réseaux sociaux sur la tablette après 21 h.")),
      h("p", { class: "soft small" }, "À savoir : la 4G, un autre VPN ou le « DNS sécurisé » d'un navigateur contournent ces règles. Un site déjà ouvert peut encore marcher quelques minutes. ",
        h("a", { href: "#aide/controle-parental" }, "En savoir plus")),
    ];
  }, 30);
}
function editRule(data, rule, load) {
  const r = rule || { name: "", devices: [], categories: [], domains: [], schedule: null, enabled: true };
  const s = r.schedule || { days: [0, 1, 2, 3, 4, 5, 6], start: "21:00", end: "07:00" };
  const known = new Set(data.devices.map((d) => d.id));
  const list = [...data.devices, ...r.devices.filter((d) => !known.has(d)).map((d) => ({ id: d, name: "Appareil absent", ips: [d] }))];
  const plan = h("div", { class: "sub stack" }, h("div", { class: "days", role: "group", "aria-label": "Jours" }, DAYS.map((d, i) => h("label", {}, h("input", { type: "checkbox", name: "day", value: i, checked: s.days.includes(i) }), h("span", {}, d)))),
    h("div", { class: "row" }, field("De", { type: "time", name: "start", value: s.start }), field("À", { type: "time", name: "end", value: s.end })),
    h("p", { class: "small soft" }, "De 21:00 à 07:00, la nuit compte pour le jour où elle commence."));
  plan.hidden = !r.schedule;
  openDialog(rule ? `Modifier « ${r.name} »` : "Nouvelle règle", form("Enregistrer", async (f) => {
    await api("dns_rule_save", { id: rule ? r.id : undefined, name: f.get("name"), devices: f.getAll("device"), categories: f.getAll("category"), domains: lines(f.get("domains")), enabled: f.has("enabled"),
      schedule: f.get("when") === "hours" ? { days: f.getAll("day").map(Number), start: f.get("start"), end: f.get("end") } : null });
    closeDialog();
    toast("Règle enregistrée");
    await load();
  }, field("Nom", { name: "name", required: true, maxlength: 40, value: r.name, placeholder: "Coucher de Lou" }),
  h("fieldset", { class: "many" }, h("legend", {}, "Appareils"), list.map((d) => choice("checkbox", "device", d.id, r.devices.includes(d.id), d.name, d.vpn ? "À distance" : d.ips[0]))),
  h("fieldset", {}, h("legend", {}, "À bloquer"), data.categories.map((c) => choice("checkbox", "category", c.id, r.categories.includes(c.id), c.label, c.help))),
  field("Autres domaines, un par ligne", { tag: "textarea", name: "domains", rows: 2, placeholder: "exemple.com", value: r.domains.join("\n") }, "Leurs sous-domaines sont bloqués aussi."),
  h("fieldset", { onchange: (e) => { if (e.target.name === "when") plan.hidden = e.target.value !== "hours"; } }, h("legend", {}, "Quand"),
    choice("radio", "when", "always", !r.schedule, "Tout le temps"), choice("radio", "when", "hours", !!r.schedule, "À certaines heures"), plan),
  choice("checkbox", "enabled", "1", r.enabled, "Règle activée"), cancel()));
}

/* ---------- DNS chiffré, dans les réglages ---------- */
function encrypted() {
  const text = "Sur le Wi-Fi de la maison, les requêtes d'un téléphone peuvent voyager chiffrées jusqu'au Pi. À distance, le VPN les chiffre déjà.";
  return panel("DNS chiffré à la maison", h("p", { class: "soft" }, text), zone("dns_settings", {}, (d) => {
    if (!d.dot) return h("p", { class: "notice" }, "Le DNS chiffré n'est pas activé.");
    if (!d.dot.ok) return h("p", { class: "notice bad" }, `Le DNS chiffré est arrêté : ${d.dot.error}`);
    const wifi = field("Nom de ton Wi-Fi", { name: "wifi", required: true, maxlength: 32 }, "Le profil ne s'active que sur ce réseau.");
    return [h("dl", { class: "facts" }, fact("Serveur", h("span", { class: "mono" }, `${d.hostname}, port ${d.dot.port}`)), fact("Appareils qui l'utilisent", num(d.dot.clients.length))),
      d.profile && h("form", { onsubmit: (e) => { e.preventDefault(); location.href = "/profil.mobileconfig?wifi=" + encodeURIComponent(new FormData(e.target).get("wifi").trim()); } },
        h("h3", {}, "iPhone, iPad et Mac"), wifi, h("div", { class: "actions" }, h("button", {}, "Télécharger le profil"))),
      h("p", { class: "small soft" }, "Android et Windows ne savent pas utiliser un serveur DNS chiffré installé chez soi : ils continuent en DNS classique, qui ne sort pas de la maison. ", h("a", { href: "#aide/dns-chiffre-a-la-maison" }, "Pourquoi ?"))];
  }));
}
