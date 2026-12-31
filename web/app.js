"use strict";
/* Interface de VPN Maison : outils communs, accueil, appareils, sécurité, réglages
   et aide. Le filtrage et la famille sont dans filtrage.js.
   Aucun HTML n'est fabriqué à partir de texte : tout passe par textContent, un nom
   d'appareil piégé ne peut donc rien exécuter. */

const $ = (id) => document.getElementById(id);
const SVG = "http://www.w3.org/2000/svg";
let csrf = "", state = null, timer = 0, toastTimer = 0, hover = null, offline = false;
const kept = new Map();   // zones gardées telles quelles quand la page se redessine

function h(tag, props, ...kids) {
  const svg = ["svg", "path", "line", "text", "use", "g", "rect"].includes(tag);
  const el = svg ? document.createElementNS(SVG, tag) : document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (["value", "checked", "disabled"].includes(k)) el[k] = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  // Espaces insécables du français : « : » ne se retrouve jamais seul en début de ligne
  const text = (x) => (typeof x === "string" && tag !== "code" ? x.replace(/ ([:;?!»])/g, "\u00a0$1").replace(/« /g, "«\u00a0") : x);
  el.append(...kids.flat(9).filter((x) => x !== null && x !== undefined && x !== false).map(text));
  return el;
}

/* ---------- Dialogue avec le Pi ---------- */
async function api(action, args) {
  let res;
  try {
    const r = await fetch("/api/" + action, {
      method: "POST", cache: "no-store",
      headers: { "Content-Type": "application/json", "X-CSRF": csrf },
      body: JSON.stringify(args || {}),
    });
    res = await r.json();
  } catch {
    const e = new Error("Le Pi ne répond pas. Vérifie que tu es chez toi ou connecté au VPN.");
    e.network = true;
    throw e;
  }
  if (!res.ok) {
    if (res.login) { showLogin(csrf ? res.error : ""); }
    const e = new Error(res.error);
    e.login = res.login;
    throw e;
  }
  return res;
}

/* ---------- Textes ---------- */
const num = (n, d = 0) => n.toLocaleString("fr-FR", { maximumFractionDigits: d });
function bytes(n) {
  const units = ["o", "Ko", "Mo", "Go", "To"];
  let i = 0;
  while (n >= 1000 && i < 4) { n /= 1000; i++; }
  return num(n, n < 10 && i ? 1 : 0) + "\u00a0" + units[i];
}
const plural = (n, one, many) => `${num(n)}\u00a0${n > 1 ? many || one + "s" : one}`;
function span(s) {
  if (s < 90) return "1\u00a0min";
  if (s < 5400) return plural(Math.round(s / 60), "min", "min");
  if (s < 36 * 3600) return plural(Math.round(s / 3600), "heure");
  return plural(Math.round(s / 86400), "jour");
}
const ago = (t) => (t ? "il y a " + span(state.now - t) : "jamais");
const clock = (t) => new Date(t * 1000).toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" });
function when(t) {
  const d = new Date(t * 1000);
  return d.toDateString() === new Date(state.now * 1000).toDateString()
    ? clock(t) : d.toLocaleDateString("fr-FR", { day: "numeric", month: "short" }) + " " + clock(t);
}
const fullDate = (t) => new Date(t * 1000).toLocaleString("fr-FR", { dateStyle: "long", timeStyle: "short" });
function access(r) {
  const home = { all: "toute la maison", some: plural(r.targets.length, "machine") + " de la maison", none: "" }[r.lan];
  const parts = [r.internet && "Internet", home, r.peers && "les autres appareils"].filter(Boolean);
  const text = parts.length > 1 ? parts.slice(0, -1).join(", ") + " et " + parts.at(-1) : parts[0] || "Interface du VPN";
  return text[0].toUpperCase() + text.slice(1);
}
function status(d) {
  if (d.paused) return ["off", "En pause"];
  if (!d.active) return ["bad", "Accès expiré"];
  if (d.online) return ["on", "Connecté"];
  return ["", d.last_seen ? "Vu " + ago(d.last_seen) : "Jamais connecté"];
}

/* ---------- Petites briques ---------- */
function toast(text) {
  $("toast").textContent = text;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { $("toast").textContent = ""; }, 4000);
}
function openDialog(title, ...content) {
  const d = $("dialog");
  d.replaceChildren(h("h2", { id: "dialog-title" }, title), ...content.flat().filter(Boolean));
  if (!d.open) d.showModal();
  d.scrollTop = 0;
}
const closeDialog = () => { $("dialog").close(); $("dialog").replaceChildren(); };
/* Mini-graphe d'un appareil : 30 minutes, chacun à sa propre échelle. */
function spark(d) {
  if (!d.spark.length) return null;
  const top = Math.max(1, ...d.spark), x = (i) => ((i + 60 - d.spark.length) * 96) / 59, y = (v) => 22 - (20 * v) / top;
  return h("svg", { class: "spark", viewBox: "0 0 96 24", role: "img", "aria-label": `Trafic sur 30 minutes, maximum ${bytes(top)} par seconde` },
    h("path", { d: d.spark.map((v, i) => `${i ? "L" : "M"}${x(i).toFixed(1)} ${y(v).toFixed(1)}`).join("") }));
}
const button = (text, onclick, cls) => h("button", { type: "button", class: cls, onclick }, text);
/* Bouton qui agit tout de suite : un seul envoi à la fois, erreur affichée. */
const act = (text, work, cls, label) => h("button", { type: "button", class: cls, "aria-label": label, "data-key": label || text, onclick: async (e) => {
  const b = e.currentTarget;
  b.disabled = true;
  try { await work(); } catch (err) { if (!err.login) toast(err.message); }
  b.disabled = false;
} }, text);
const cancel = (text) => button(text || "Annuler", closeDialog);

function field(label, props, help) {
  const { tag, options, ...rest } = props;
  const input = h(tag || "input", tag ? rest : { type: "text", autocomplete: "off", ...rest },
    ...(options || []).map(([v, t]) => h("option", { value: v }, t)));
  if (props.value !== undefined) input.value = props.value;
  return h("label", { class: "field" }, label, input, help && h("small", {}, help));
}
const choice = (type, name, value, checked, label, help) =>
  h("label", { class: "choice" }, h("input", { type, name, value, checked }), h("span", {}, label, help && h("small", {}, help)));

/* Remplace le contenu d'une zone sans perdre la position du clavier. */
function swap(box, ...nodes) {
  const key = box.contains(document.activeElement) && document.activeElement.dataset.key;
  box.replaceChildren(...nodes.flat(9).filter(Boolean));
  const el = key && box.querySelector(`[data-key="${CSS.escape(key)}"]`);
  if (el) el.focus({ preventScroll: true });
}
/* On ne redessine pas sous les doigts de quelqu'un : saisie, lecture d'un graphe, texte sélectionné. */
const busy = (box) => document.hidden || $("dialog").open || getSelection().type === "Range"
  || (box.contains(document.activeElement) && document.activeElement.matches("input, select, textarea")) || box.querySelector(".chart:hover, .queries:hover");
/* Zone remplie avec des données du Pi, puis tenue à jour tant qu'elle est affichée. */
function zone(action, args, draw, seconds) {
  const box = h("div", { class: "zone" }, h("p", { class: "soft" }, "Chargement…"));
  let turn = 0, wait = 0;
  const load = async (auto) => {
    clearTimeout(wait);
    const mine = ++turn;
    let next = 15;
    try {
      const data = await api(action, { ...(typeof args === "function" ? args() : args), auto: auto === true });
      if (mine !== turn) return;
      next = typeof seconds === "function" ? seconds(data) : seconds;
      swap(box, draw(data, load));
    } catch (e) {
      if (e.login || mine !== turn) return;
      if (auto !== true || !e.network) swap(box, h("p", { class: "notice bad" }, e.message));
    }
    if (next) wait = setTimeout(tick, next * 1000);
  };
  const tick = () => { if (box.isConnected) { if (busy(box)) wait = setTimeout(tick, 1000); else load(true); } };
  box.load = load;
  load();
  return box;
}
function keep(key, make) {
  if (!kept.has(key)) kept.set(key, make());
  return kept.get(key);
}

/* Formulaire : affiche l'erreur sur place, garde la saisie, empêche le double envoi. */
function form(submitText, onsubmit, ...content) {
  const error = h("p", { class: "error", role: "alert" });
  const go = h("button", { class: "main" }, submitText);
  const extra = content.filter((c) => c instanceof HTMLButtonElement);
  return h("form", {
    onsubmit: async (e) => {
      e.preventDefault();
      if (go.disabled) return;
      go.disabled = true;
      error.textContent = "";
      try { await onsubmit(new FormData(e.target), e.target); }
      catch (err) { error.textContent = err.message; }
      go.disabled = false;
    },
  }, content.filter((c) => !extra.includes(c)), error, h("div", { class: "actions" }, go, extra));
}

function qrCode(rows, label) {
  if (!rows) return h("p", { class: "notice" }, "QR code indisponible. Utilise le fichier à la place.");
  const n = rows.length;
  let d = "";
  rows.forEach((row, y) => [...row].forEach((c, x) => { if (c === "1") d += `M${x + 4} ${y + 4}h1v1h-1z`; }));
  return h("svg", { class: "qr", viewBox: `0 0 ${n + 8} ${n + 8}`, role: "img", "aria-label": label, "shape-rendering": "crispEdges" },
    h("path", { d, fill: "#000" }));
}
function download(name, data, type) {
  const url = URL.createObjectURL(new Blob([data], { type }));
  h("a", { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

/* ---------- Connexion ---------- */
function showLogin(message) {
  clearTimeout(timer);
  csrf = ""; state = null;
  if ($("dialog").open) closeDialog();
  document.title = "Connexion, VPN Maison";
  const code = field("Code à 6 chiffres", { name: "code", inputmode: "numeric", autocomplete: "one-time-code" },
    "Dans ton application d'authentification. Téléphone perdu ? Tape un code de secours.");
  code.hidden = true;
  const f = form("Se connecter", async (data) => {
    const res = await api("login", { password: data.get("password"), code: data.get("code") });
    if (res.need_code) {
      code.hidden = false;
      code.querySelector("input").focus();
      return;
    }
    csrf = res.csrf;
    await refresh();
    route();
  }, field("Mot de passe", { type: "password", name: "password", autocomplete: "current-password", required: true }), code);
  $("app").replaceChildren(h("main", { class: "login", id: "page" }, h("div", { class: "login-in" },
    h("div", { class: "plaque" }, "VPN Maison"),
    message && h("p", { class: "notice" }, message), f,
    h("p", { class: "small soft" }, "Avertissement de sécurité du navigateur ? ",
      h("a", { href: "/ca.crt" }, "Télécharge le certificat du Pi"), ", puis suis le chapitre 4 du ",
      h("a", { href: "/guide.md" }, "guide"), "."))));
  f.querySelector("input").focus();
}

/* ---------- Accueil ---------- */
const TODO = {
  apply: ["Les derniers droits n'ont pas pu être appliqués. Sur le Pi : sudo vpn doctor", null],
  endpoint: ["L'adresse publique du VPN n'est pas réglée : aucun appareil ne pourra se connecter.", "Voir le guide", "#aide"],
  device: ["Ajoute ton premier appareil pour te connecter de l'extérieur.", "Ajouter", "#appareils"],
  box: ["Aucun appareil de la maison n'utilise encore le filtrage : il reste un réglage à faire sur ta box.", "Voir le guide", "#aide/filtrer-toute-la-maison"],
  totp: ["Active le code à 6 chiffres pour protéger cette interface.", "Activer", "#securite"],
  backup: ["Aucune sauvegarde depuis un mois. Si la carte SD lâche, tout sera à refaire.", "Sauvegarder", "#securite"],
  alerts: ["Reçois une alerte sur ton téléphone en cas de problème.", "Régler", "#reglages"],
};
const SERVICES = { wireguard: "WireGuard", web: "Interface", https: "HTTPS (Caddy)", filter: "Filtrage", pihole: "Pi-hole", unbound: "Unbound" };

function home() {
  const on = state.devices.filter((d) => d.online).length;
  const stopped = Object.entries(state.services).filter(([, ok]) => !ok).map(([k]) => SERVICES[k]);
  const [, rx, tx] = state.history.at(-1) || [0, 0, 0];
  const he = state.health;
  const pct = (a, b) => (b ? num((100 * a) / b) + "\u00a0%" : "inconnu");
  return [
    h("section", { class: "hero" },
      h("div", { class: "plaque", "aria-hidden": "true" }, String(on)),
      h("div", {},
        h("h1", {}, on ? `${plural(on, "appareil")} connecté${on > 1 ? "s" : ""} à distance` : "Aucun appareil connecté à distance"),
        h("p", {}, stopped.length ? `À l'arrêt : ${stopped.join(", ")}.` : `Le VPN${state.filter ? " et le filtrage fonctionnent" : " fonctionne"} normalement.`,
          on ? ` En ce moment, ${bytes(tx)}/s vers les appareils et ${bytes(rx)}/s depuis eux.` : ""))),
    state.age === null || state.age > 30
      ? h("p", { class: "notice bad" }, "Les mesures sont figées. Sur le Pi : sudo systemctl restart vpn-service") : null,
    state.todo.length ? h("section", { class: "panel stack" }, h("h2", {}, "À faire"),
      h("ul", { class: "todo" }, state.todo.map((k) => h("li", {}, TODO[k][0], TODO[k][1] && h("a", { class: "button", href: TODO[k][2] }, TODO[k][1]))))) : null,
    state.filter && keep("blocage", () => zone("dns_overview", {}, (o, load) => blockPanel(o, load), nextOverview)),
    h("section", { class: "panel" },
      h("div", { class: "head" }, h("h2", {}, "Trafic du VPN, 30 dernières minutes"),
        h("div", { class: "legend" }, h("span", {}, "Vers les appareils"), h("span", { class: "up" }, "Depuis les appareils"))),
      chart()),
    h("div", { class: "two" },
      h("section", { class: "panel stack" }, h("h2", {}, "État du Raspberry Pi"),
        h("dl", { class: "facts" },
          fact("Température", he.temp === null || he.temp === undefined ? "inconnue" : num(he.temp) + "\u00a0°C" + (he.temp >= 80 ? ", trop chaud" : "")),
          fact("Processeur occupé", pct(Math.min(he.load, he.cores), he.cores)),
          fact("Mémoire utilisée", pct(he.mem_used, he.mem_total)), fact("Stockage utilisé", pct(he.disk_used, he.disk_total)),
          fact("Allumé depuis", span(he.uptime || 0)), he.cert_days !== null && he.cert_days !== undefined && fact("Certificat valable encore", plural(he.cert_days, "jour")),
          Object.entries(state.services).map(([k, ok]) => fact(SERVICES[k], h("span", { class: "state " + (ok ? "on" : "bad") }, ok ? "En marche" : "À l'arrêt")))),
        dayTemp()),
      h("section", { class: "panel stack" }, h("h2", {}, "Derniers événements"), journal(state.events.slice(0, 8)))),
  ];
}
const fact = (k, v) => h("div", {}, h("dt", {}, k), h("dd", {}, v));
const journal = (events) => (events.length
  ? h("ol", { class: "log" }, events.map((e) => h("li", {}, h("time", {}, when(e.t)),
    h("span", {}, h("span", { class: e.kind === "alert" ? "alert" : "" }, e.text), e.device && state.filter && [" ", h("a", { href: "#appareils/" + encodeURIComponent(e.device) }, "Voir l'appareil")]))))
  : h("p", { class: "soft" }, "Rien pour l'instant."));
/* Température des dernières 24 heures : un trait, le minimum et le maximum. */
function dayTemp() {
  const points = (state.day || []).filter((p) => p[1] !== null);
  if (points.length < 12) return null;
  const temps = points.map((p) => p[1]), low = Math.min(...temps), high = Math.max(...temps), start = points[0][0], len = points.at(-1)[0] - start || 1;
  const d = points.map(([t, v], i) => `${i ? "L" : "M"}${((t - start) * 300 / len).toFixed(1)} ${(38 - (34 * (v - low)) / Math.max(high - low, 5)).toFixed(1)}`).join("");
  const text = `Entre ${num(low)} et ${num(high)}\u00a0°C ces dernières ${span(Math.max(len, 5400))}`;
  return h("div", {}, h("svg", { class: "day", viewBox: "0 0 300 42", preserveAspectRatio: "none", role: "img", "aria-label": text }, h("path", { d })), h("p", { class: "small soft" }, text + "."));
}
/* Première graduation ronde au-dessus de la valeur. */
function nice(v) {
  const unit = 10 ** Math.floor(Math.log10(v));
  return [1, 2, 4, 6, 8, 10].map((m) => m * unit).find((x) => x >= v);
}
const chartWidth = () => Math.max(280, Math.min(1010, document.documentElement.clientWidth - 80));

function chart() {
  const data = state.history, W = chartWidth(), H = 208, L = 66, B = 24, T = 10;
  if (data.length < 2) return h("p", { class: "soft" }, "Les premières mesures arrivent dans quelques secondes.");
  const peak = Math.max(10000, ...data.map((p) => Math.max(p[1], p[2])));
  const top = nice(peak);
  const x = (i) => L + ((W - L - 6) * (i + 360 - data.length)) / 359;
  const y = (v) => T + (H - T - B) * (1 - v / top);
  const line = (k) => data.map((p, i) => `${i ? "L" : "M"}${x(i).toFixed(1)} ${y(p[k]).toFixed(1)}`).join("");
  const cursor = h("line", { class: "cursor", y1: T, y2: H - B, visibility: "hidden" });
  const readout = h("p", { class: "readout" });
  const show = () => {
    const p = hover !== null && data[hover];
    cursor.setAttribute("visibility", p ? "visible" : "hidden");
    readout.textContent = p ? `${clock(p[0])} : ${bytes(p[2])}/s vers les appareils, ${bytes(p[1])}/s depuis eux` : "Survole ou touche le graphe pour lire une valeur.";
    if (p) { cursor.setAttribute("x1", x(hover)); cursor.setAttribute("x2", x(hover)); }
  };
  const move = (e) => {
    const box = svg.getBoundingClientRect();
    const i = Math.round((((e.clientX - box.left) * W) / box.width - L) / ((W - L - 6) / 359)) - (360 - data.length);
    hover = i >= 0 && i < data.length ? i : null;
    show();
  };
  const svg = h("svg", { class: "chart", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `Trafic du VPN, maximum ${bytes(peak)} par seconde`,
    onpointermove: move, onpointerdown: move, onpointerleave: () => { hover = null; show(); } },
    [0, top / 2, top].map((v) => [h("line", { class: "grid", x1: L, x2: W - 6, y1: y(v), y2: y(v) }), h("text", { x: L - 8, y: y(v) + 4, "text-anchor": "end" }, bytes(v) + "/s")]),
    h("path", { class: "a-down", d: `${line(2)}L${x(data.length - 1)} ${y(0)}L${x(0)} ${y(0)}Z` }),
    h("path", { class: "l-down", d: line(2) }), h("path", { class: "l-up", d: line(1) }), cursor,
    h("text", { x: L, y: H - 6 }, "il y a 30 min"), h("text", { x: W - 6, y: H - 6, "text-anchor": "end" }, "maintenant"));
  show();
  return [svg, readout];
}

/* ---------- Appareils ---------- */
function devices(id) {
  if (id && state.filter) return [h("p", {}, h("a", { href: "#appareils" }, "Tous les appareils")), keep("appareil", () => activity(id))];
  const list = [...state.devices].sort((a, b) => b.online - a.online || b.active - a.active || a.name.localeCompare(b.name, "fr"));
  return [
    h("div", { class: "head" }, h("h1", {}, "Appareils"), button("Ajouter un appareil", addDevice, "main")),
    list.length ? h("section", { class: "panel stack" }, h("div", {}, h("h2", {}, "À distance"), h("p", { class: "soft" }, "Ils rejoignent la maison par le VPN.")), h("ul", { class: "devices" }, list.map((d) => {
      const [cls, text] = status(d);
      return h("li", {}, h("button", { type: "button", class: "device", "data-key": d.id, onclick: () => showDevice(d.id) },
        h("span", {}, h("b", {}, d.name), h("br"), h("span", { class: "state " + cls }, text)),
        h("span", { class: "access" }, access(d.rights), d.rights.admin && h("span", { class: "soft" }, ", administrateur"),
          d.stale && [h("br"), h("span", { class: "tag" }, "QR code à refaire")]),
        h("span", { class: "right small soft" }, spark(d), d.online && h("span", {}, bytes(d.rate_tx + d.rate_rx) + "/s"),
          d.expires && d.active && h("span", {}, "Expire dans " + span(d.expires - state.now)))));
    }))) : h("section", { class: "panel stack" }, h("h2", {}, "Aucun appareil à distance pour l'instant"),
      h("p", {}, "Installe d'abord l'application WireGuard sur ton téléphone, puis ajoute-le ici : il suffira de scanner un QR code.")),
    state.filter && h("section", { class: "panel stack" }, h("div", {}, h("h2", {}, "À la maison"), h("p", { class: "soft" }, "Ils passent par le Pi pour trouver l'adresse des sites. Pas besoin de les ajouter.")),
      keep("maison", () => zone("dns_devices", {}, homeDevices, 30)))];
}

const HOURS = [["", "Toujours"], ["24", "1 jour"], ["72", "3 jours"], ["168", "1 semaine"], ["720", "1 mois"]];
function rightsFields(r, temporary) {
  const targets = field("Adresses autorisées, une par ligne", { tag: "textarea", name: "targets", rows: 3, placeholder: "192.168.1.30\n192.168.1.40:8096", value: r.targets.join("\n") },
    "Ajoute « :port » pour n'ouvrir qu'un seul service.");
  const sub = h("div", { class: "sub" }, targets);
  sub.hidden = r.lan !== "some";
  return [
    h("fieldset", { onchange: (e) => { if (e.target.name === "lan") sub.hidden = e.target.value !== "some"; } },
      h("legend", {}, "Accès à la maison"),
      choice("radio", "lan", "all", r.lan === "all", "Toute la maison", "Fichiers, imprimante, caméras, box…"),
      choice("radio", "lan", "some", r.lan === "some", "Certaines machines seulement"), sub,
      choice("radio", "lan", "none", r.lan === "none", "Rien", "Conseillé pour un invité.")),
    h("fieldset", {}, h("legend", {}, "Internet"),
      choice("checkbox", "internet", "1", r.internet, "Passer par la maison pour aller sur Internet", "Protège l'appareil sur un Wi-Fi public.")),
    h("details", {}, h("summary", {}, "Droits avancés"),
      choice("checkbox", "peers", "1", r.peers, "Joindre les autres appareils du VPN"),
      !temporary && choice("checkbox", "admin", "1", r.admin, "Administrer le VPN", "Peut ouvrir cette interface à distance et se connecter au Pi en SSH. À réserver à tes propres appareils.")),
  ];
}
const readRights = (data) => ({
  internet: data.has("internet"), lan: data.get("lan"), peers: data.has("peers"), admin: data.has("admin"),
  targets: lines(data.get("targets")),
});

function addDevice() {
  const first = !state.devices.length;
  openDialog("Ajouter un appareil", form("Créer le QR code", async (data) => {
    const res = await api("device_add", { name: data.get("name"), hours: Number(data.get("hours")) || null, rights: readRights(data) });
    handout(res);
    refresh();
  }, field("Nom", { name: "name", required: true, maxlength: 32, placeholder: "Téléphone de Camille" }),
  field("Durée de l'accès", { tag: "select", name: "hours", options: HOURS }, "Pour un invité, choisis une durée : l'accès se coupe tout seul."),
  rightsFields({ internet: true, lan: "all", targets: [], peers: false, admin: first }), cancel()));
}

/* Montré une seule fois : le Pi ne garde pas la clé privée de l'appareil. */
function handout(res) {
  openDialog(`Connecter « ${res.name} »`,
    h("ol", { class: "steps" }, h("li", {}, "Ouvre l'application WireGuard sur l'appareil."), h("li", {}, "Touche +, puis « Scanner un QR code »."), h("li", {}, "Active le tunnel, en 4G pour vérifier.")),
    qrCode(res.qr, "QR code de configuration WireGuard"),
    h("p", { class: "notice" }, "Ce QR code vaut une clé de la maison. Il ne sera plus jamais affiché : ne le photographie pas et ne l'envoie à personne."),
    h("div", { class: "actions" }, button("Terminé", closeDialog, "main"),
      button("Télécharger le fichier (ordinateur)", () => download(res.file, res.config, "application/octet-stream"))));
}

function showDevice(id) {
  const d = state.devices.find((x) => x.id === id);
  if (!d) return;
  const [cls, text] = status(d);
  const act = (action, args, done) => async (e) => {
    const b = e.currentTarget;
    b.disabled = true;
    try { await api(action, { id, ...args }); await refresh(); closeDialog(); paint(); toast(done); }
    catch (err) { b.disabled = false; toast(err.message); }
  };
  openDialog(d.name,
    h("p", {}, h("span", { class: "state " + cls }, text)),
    d.stale && h("p", { class: "notice" }, "La configuration de cet appareil n'est plus à jour. Ses droits, eux, sont déjà appliqués. Donne-lui un nouveau QR code pour qu'il en profite pleinement."),
    h("dl", { class: "facts" }, fact("Accès", access(d.rights)), d.rights.lan === "some" && fact("Machines", d.rights.targets.join(", ")),
      d.expires && fact("Fin de l'accès", fullDate(d.expires)),
      d.last_seen > 0 && fact("Dernier échange", ago(d.last_seen)),
      d.last_seen > 0 && state.filter && fact("Sites demandés", h("a", { href: "#appareils/vpn-" + d.id, onclick: closeDialog }, "Voir son activité")),
      d.from && fact("Se connecte depuis", h("span", { class: "mono" }, d.from)), fact("Adresse dans le VPN", h("span", { class: "mono" }, `${d.ip}, ${d.ip6}`)),
      fact("Reçu / envoyé par l'appareil", `${bytes(d.tx)} / ${bytes(d.rx)}`)),
    h("div", { class: "actions" },
      d.active || d.paused ? button(d.paused ? "Réactiver" : "Mettre en pause", act("device_pause", { paused: !d.paused }, d.paused ? "Réactivé : il se reconnecte en moins d'une minute" : "Appareil coupé"), "main") : null,
      button("Modifier", () => editDevice(d), !d.active && !d.paused ? "main" : ""),
      button("Nouveau QR code", () => confirmStep("Donner un nouveau QR code ?", `L'ancienne configuration de « ${d.name} » cessera aussitôt de fonctionner.`, "Créer le QR code",
        async () => { handout(await api("device_rekey", { id })); refresh(); })),
      button("Supprimer", () => confirmStep(`Supprimer « ${d.name} » ?`, "Il ne pourra plus se connecter. C'est définitif : pour revenir en arrière, il faudra le rajouter.", "Supprimer",
        async () => { await api("device_remove", { id }); await refresh(); closeDialog(); paint(); toast("Appareil supprimé"); }), "danger"),
      cancel("Fermer")));
}
function confirmStep(title, text, label, run) {
  openDialog(title, h("p", {}, text), form(label, run, cancel()));
}
function editDevice(d) {
  const keep = d.expires && d.active ? [["keep", "Ne pas changer"]] : [];
  openDialog(`Modifier « ${d.name} »`, form("Enregistrer", async (data) => {
    const args = { id: d.id, name: data.get("name"), rights: readRights(data) };
    if (data.get("hours") !== "keep") args.hours = Number(data.get("hours")) || null;
    await api("device_update", args);
    await refresh();
    closeDialog(); paint();
    toast("Droits appliqués");
  }, field("Nom", { name: "name", required: true, maxlength: 32, value: d.name }),
  field(d.expires ? "Prolonger l'accès, à partir de maintenant" : "Durée de l'accès", { tag: "select", name: "hours", options: [...keep, ...HOURS] }),
  rightsFields(d.rights), cancel()));
}

/* ---------- Sécurité ---------- */
function security() {
  const s = state.security;
  const sessions = h("div", {}, h("p", { class: "soft" }, "Chargement…"));
  loadSessions(sessions);
  return [
    h("h1", {}, "Sécurité"),
    h("div", { class: "two" },
      h("section", { class: "panel stack" }, h("h2", {}, "Code à 6 chiffres"),
        h("p", {}, s.totp ? `Actif. Il reste ${plural(s.recovery, "code")} de secours.` : "En plus du mot de passe, un code qui change toutes les 30 secondes sur ton téléphone. Un mot de passe volé ne suffit alors plus."),
        h("div", { class: "actions" }, s.totp ? button("Désactiver", totpOff, "danger") : button("Activer", totpOn, "main"))),
      h("section", { class: "panel stack" }, h("h2", {}, "Sauvegarde"),
        h("p", {}, s.last_backup ? `Dernière sauvegarde ${ago(s.last_backup)}.` : "Aucune sauvegarde pour l'instant.",
          ` Un seul fichier chiffré contient tes appareils${state.filter ? ", tes règles et tes filtres" : " et tes réglages"} : garde-le ailleurs que sur le Pi.`),
        h("div", { class: "actions" }, button("Télécharger une sauvegarde", saveBackup, "main")))),
    h("section", { class: "panel stack" }, h("h2", {}, "Mot de passe"),
      form("Changer le mot de passe", async (data, f) => {
        if (data.get("new") !== data.get("again")) throw new Error("Les deux nouveaux mots de passe sont différents.");
        await api("password", { password: data.get("password"), new: data.get("new") });
        f.reset();
        toast("Mot de passe changé");
      }, field("Mot de passe actuel", { type: "password", name: "password", autocomplete: "current-password", required: true }),
      field("Nouveau mot de passe", { type: "password", name: "new", autocomplete: "new-password", minlength: 10, required: true }, "10 caractères au moins. Quatre mots au hasard font un très bon mot de passe."),
      field("Nouveau mot de passe, encore une fois", { type: "password", name: "again", autocomplete: "new-password", required: true }))),
    h("section", { class: "panel stack" }, h("div", { class: "head" }, h("h2", {}, "Navigateurs connectés"),
      act("Déconnecter les autres", async () => { await api("session_close", { all: true }); loadSessions(sessions); toast("Les autres navigateurs sont déconnectés"); })), sessions),
    h("section", { class: "panel stack" }, h("h2", {}, "Journal"), journal(state.events)),
  ];
}
async function loadSessions(box) {
  try {
    const { sessions } = await api("sessions");
    box.replaceChildren(h("dl", { class: "facts" }, sessions.map((s) => fact(browser(s.agent) + (s.me ? " (celui-ci)" : ""), `${s.ip}, actif ${ago(s.seen)}`))));
  } catch (e) { box.replaceChildren(h("p", { class: "error" }, e.message)); }
}
function browser(ua) {
  const name = /Firefox/.test(ua) ? "Firefox" : /Edg/.test(ua) ? "Edge" : /Chrome|CriOS/.test(ua) ? "Chrome" : /Safari/.test(ua) ? "Safari" : "Navigateur";
  const os = /iPhone|iPad/.test(ua) ? "iPhone ou iPad" : /Android/.test(ua) ? "Android" : /Windows/.test(ua) ? "Windows" : /Mac/.test(ua) ? "Mac" : /Linux/.test(ua) ? "Linux" : "";
  return name + (os && " sur " + os);
}
const passwordField = () => field("Ton mot de passe actuel", { type: "password", name: "password", autocomplete: "current-password", required: true });
function totpOn() {
  openDialog("Activer le code à 6 chiffres", h("p", {}, "Il te faut une application d'authentification sur ton téléphone : Aegis, 2FAS, Google Authenticator…"),
    form("Continuer", async (data) => {
      const res = await api("totp_start", { password: data.get("password") });
      openDialog("Scanne avec ton application", qrCode(res.qr, "QR code de double authentification"),
        h("p", { class: "small" }, "Impossible de scanner ? Tape cette clé : ", h("span", { class: "mono" }, res.secret.replace(/(.{4})/g, "$1 ").trim())),
        form("Activer", async (d2) => {
          const { codes } = await api("totp_confirm", { code: d2.get("code") });
          await refresh();
          openDialog("Garde ces codes de secours", h("p", {}, "Chacun sert une fois, si tu perds ton téléphone. Note-les sur papier : ils ne seront plus affichés."),
            h("ul", { class: "codes" }, codes.map((c) => h("li", {}, c))), h("div", { class: "actions" }, button("C'est noté", () => { closeDialog(); route(); }, "main")));
        }, field("Code affiché par l'application", { name: "code", inputmode: "numeric", autocomplete: "one-time-code", required: true }), cancel()));
    }, passwordField(), cancel()));
}
function totpOff() {
  openDialog("Désactiver le code à 6 chiffres ?", h("p", {}, "Le mot de passe seul suffira pour ouvrir cette interface."),
    form("Désactiver", async (data) => { await api("totp_off", { password: data.get("password") }); await refresh(); closeDialog(); route(); toast("Code à 6 chiffres désactivé"); }, passwordField(), cancel()));
}
function saveBackup() {
  openDialog("Sauvegarde chiffrée", h("p", {}, "Choisis une phrase secrète pour ce fichier. Sans elle, la sauvegarde est définitivement illisible."),
    form("Télécharger", async (data) => {
      if (data.get("phrase") !== data.get("again")) throw new Error("Les deux phrases sont différentes.");
      const res = await api("backup", { password: data.get("password"), passphrase: data.get("phrase") });
      download(res.file, Uint8Array.from(atob(res.data), (c) => c.charCodeAt(0)), "application/octet-stream");
      await refresh(); route();
      if (res.warning) openDialog("Sauvegarde incomplète", h("p", { class: "notice" }, res.warning), h("div", { class: "actions" }, button("J'ai compris", closeDialog, "main")));
      else { closeDialog(); toast("Sauvegarde téléchargée"); }
    }, field("Phrase secrète de la sauvegarde", { type: "password", name: "phrase", autocomplete: "new-password", minlength: 12, required: true }, "12 caractères au moins."),
    field("Phrase secrète, encore une fois", { type: "password", name: "again", autocomplete: "new-password", required: true }), passwordField(), cancel()));
}

/* ---------- Réglages ---------- */
const FILTER_KINDS = ["home", "watch", "blocks", "report"];
const lines = (text) => String(text || "").split(/[\s,;]+/).filter(Boolean);
function settings() {
  const a = state.alerts, s = state.server;
  const invent = (e) => {      // affiché en clair : il faut le recopier dans l'application
    const input = e.target.closest("form").elements.topic;
    input.type = "text";
    input.value = "maison-" + [...crypto.getRandomValues(new Uint8Array(12))].map((b) => b.toString(16).padStart(2, "0")).join("");
  };
  const ntfy = h("div", { class: "stack" },
    field("Sujet ntfy", { type: "password", name: "topic", autocomplete: "off", placeholder: a.has_topic ? "Enregistré : laisse vide pour le garder" : "" }, "Il sert de mot de passe : garde-le secret, et abonne-toi au même sujet dans l'application ntfy."),
    h("div", { class: "actions" }, button("Inventer un sujet", invent)),
    field("Serveur", { type: "url", name: "server", value: a.server }));
  const telegram = h("div", { class: "stack" },
    field("Jeton du bot", { type: "password", name: "token", autocomplete: "off", placeholder: a.has_token ? "Enregistré : laisse vide pour le garder" : "" }, "Donné par @BotFather dans Telegram."),
    field("Identifiant de la discussion", { name: "chat", inputmode: "numeric", value: a.chat }));
  const group = (title, rows, ...more) => h("fieldset", {}, h("legend", {}, title), rows.map(([k, t, p]) => choice("checkbox", k, "1", a.kinds[k], t, p)), ...more);
  const number = (label, name, min, max) => field(label, { type: "number", name, min, max, required: true, value: a[name] });
  const kinds = h("div", { class: "stack" },
    choice("checkbox", "discreet", "1", a.discreet, "Mode discret", "Le message ne cite ni appareil ni site : le détail reste ici, sur le Pi."),
    group("M'avertir pour le Pi et le VPN", [
      ["security", "Connexions à cette interface", "Réussies, ou bloquées après plusieurs échecs."], ["device", "Changements d'appareils", "Ajout, droits, suppression, accès expiré."],
      ["service", "Service à l'arrêt"], ["health", "Pi trop chaud ou stockage plein"], ["presence", "Chaque appareil qui se connecte à distance", "Peut envoyer beaucoup de messages."]]),
    state.filter && group("M'avertir pour la maison", [["home", "Nouvel appareil dans la maison"], ["blocks", "Appareil avec beaucoup de blocages", "Souvent une appli trop bavarde, parfois un virus."],
      ["watch", "Domaine surveillé demandé"], ["report", "Rapport de la semaine", "Le dimanche à 18 h."]]));
  // Le journal garde ces alertes même sans service de messages : ces réglages restent donc toujours visibles.
  const limits = state.filter && h("details", {}, h("summary", {}, "Seuils et domaines surveillés"), h("div", { class: "stack" },
    h("div", { class: "row" }, number("Blocages avant l'alerte (0 pour jamais)", "threshold", 0, 10000), number("En combien de minutes", "window", 1, 120), number("Minutes avant de la répéter", "cooldown", 1, 1440)),
    field("Domaines surveillés, un par ligne", { tag: "textarea", name: "watched", rows: 3, placeholder: "exemple.com", value: a.watch.join("\n") }, "Tu es averti quand un appareil les demande, sous-domaines compris.")));
  const pick = (v) => { ntfy.hidden = v !== "ntfy"; telegram.hidden = v !== "telegram"; kinds.hidden = !v; };
  const channel = field("Service", { tag: "select", name: "channel", value: a.channel, onchange: (e) => pick(e.target.value), options: [["", "Aucune alerte"], ["ntfy", "ntfy (gratuit, sans compte)"], ["telegram", "Telegram"]] });
  pick(a.channel);
  const theme = field("Apparence", { tag: "select", value: localStorage.getItem("theme") || "", options: [["", "Comme l'appareil"], ["light", "Claire"], ["dark", "Sombre"]],
    onchange: (e) => { localStorage.setItem("theme", e.target.value); applyTheme(); } });
  return [
    h("h1", {}, "Réglages"),
    h("section", { class: "panel stack" }, h("h2", {}, "Alertes sur téléphone"),
      h("p", { class: "soft" }, "Les messages passent par un service extérieur. Ils ne contiennent jamais de clé ni de mot de passe."),
      form("Enregistrer", async (data) => {
        const filter = state.filter ? { threshold: Number(data.get("threshold")), window: Number(data.get("window")), cooldown: Number(data.get("cooldown")), watch: lines(data.get("watched")) }
          : { threshold: a.threshold, window: a.window, cooldown: a.cooldown, watch: a.watch };
        await api("alerts_save", { ...Object.fromEntries(["channel", "topic", "server", "token", "chat"].map((k) => [k, data.get(k)])), ...filter,
          discreet: data.has("discreet"), kinds: Object.fromEntries(Object.keys(a.kinds).map((k) => [k, state.filter || !FILTER_KINDS.includes(k) ? data.has(k) : a.kinds[k]])) });
        await refresh(); route(); toast("Réglages enregistrés");
      }, channel, ntfy, telegram, kinds, limits,
      ...(a.channel ? [act("Envoyer un test", async () => { await api("alerts_test"); toast("Message envoyé : regarde ton téléphone"); })] : []))),
    state.filter && encrypted(),
    h("section", { class: "panel stack" }, h("h2", {}, "Affichage"), theme),
    h("section", { class: "panel stack" }, h("h2", {}, "Le serveur"),
      h("dl", { class: "facts" }, fact("Adresse publique", h("span", { class: "mono" }, s.endpoint || "non réglée")), fact("Port à ouvrir sur la box", `UDP ${s.port} vers ${s.lan_ip || "le Pi"}`),
        fact("Réseau de la maison", h("span", { class: "mono" }, s.lan || "inconnu")), fact("Adresse du Pi dans le VPN", h("span", { class: "mono" }, `${s.ip}, ${s.ip6}`)),
        fact("DNS", s.pihole ? "Pi-hole" + (s.unbound ? ", puis Unbound" : "") : s.dns.join(", ")), fact("IPv6 vers Internet", s.ipv6 ? "Oui" : "Non, bloqué pour éviter les fuites"),
        fact("Clé publique", h("span", { class: "mono" }, s.pub)), fact("Version", state.version)),
      h("p", { class: "small soft" }, "Ces valeurs se changent dans config.env sur le Pi, puis avec sudo ./install.sh.")),
  ];
}

/* ---------- Aide : affiche GUIDE.md et COMPRENDRE.md ---------- */
const DOCS = { guide: "Guide d'utilisation", comprendre: "Comprendre le projet" };
function help(target) {
  const box = h("article", { class: "panel guide" });
  // Les titres du guide sont numérotés : « 6. Filtrer… » répond à « filtrer… »
  const show = () => { const t = target && [...box.querySelectorAll("[id]")].find((e) => e.id.endsWith("-" + target)); if (t) t.scrollIntoView(); };
  const tabs = Object.entries(DOCS).map(([k, t]) => h("button", { type: "button", "aria-pressed": "false", onclick: () => load(k) }, t));
  const load = (name) => {
    tabs.forEach((b, i) => b.setAttribute("aria-pressed", String(Object.keys(DOCS)[i] === name)));
    box.replaceChildren(h("p", { class: "soft" }, "Chargement…"));
    fetch(`/${name}.md`).then((r) => { if (!r.ok) throw 0; return r.text(); })
      .then((t) => { box.replaceChildren(...markdown(t)); show(); })
      .catch(() => box.replaceChildren(h("p", {}, "Ce document n'a pas pu être chargé.")));
  };
  load("guide");
  return [h("div", { class: "actions tabs" }, tabs), box];
}
const anchor = (t) => t.toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
function inline(text) {
  const out = [], re = /`([^`]+)`|\*\*(.+?)\*\*|\[([^\]]+)\]\(([^)\s]+)\)|\*([^*\s][^*]*)\*/g;
  let last = 0, m;
  while ((m = re.exec(text))) {
    out.push(text.slice(last, m.index));
    if (m[1]) out.push(h("code", {}, m[1]));
    else if (m[2]) out.push(h("strong", {}, inline(m[2])));
    else if (m[5]) out.push(h("em", {}, m[5]));
    else if (m[4].startsWith("#")) {     // sommaire : les liens gardent les accents, pour marcher aussi dans un éditeur
      const same = (t) => anchor(t).replaceAll("-", ""), id = same(m[4]);
      out.push(h("a", { href: "#aide", onclick: (e) => { e.preventDefault(); const t = [...document.querySelectorAll(".guide [id]")].find((x) => same(x.id.slice(2)) === id); if (t) t.scrollIntoView(); } }, m[3]));
    }
    else if (m[4].startsWith("https://")) out.push(h("a", { href: m[4], target: "_blank", rel: "noopener noreferrer" }, m[3]));
    else out.push(m[3]);
    last = re.lastIndex;
  }
  out.push(text.slice(last));
  return out;
}
function markdown(src) {
  const lines = src.replace(/\r/g, "").split("\n"), out = [];
  for (let i = 0; i < lines.length;) {
    const l = lines[i];
    let m;
    if (!l.trim()) { i++; continue; }
    if (l.startsWith("```")) {
      const code = [];
      for (i++; i < lines.length && !lines[i].startsWith("```"); i++) code.push(lines[i]);
      i++;
      out.push(h("pre", { tabindex: "0" }, h("code", {}, code.join("\n"))));
    } else if ((m = l.match(/^(#{1,3}) (.+)/))) {
      out.push(h("h" + m[1].length, { id: "g-" + anchor(m[2]) }, inline(m[2])));
      i++;
    } else if (l.startsWith("|")) {
      const rows = [];
      for (; i < lines.length && lines[i].startsWith("|"); i++) rows.push(lines[i].slice(1, -1).split("|").map((c) => c.trim()));
      out.push(h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, rows[0].map((c) => h("th", {}, inline(c))))),
        h("tbody", {}, rows.slice(2).map((r) => h("tr", {}, r.map((c) => h("td", {}, inline(c)))))))));
    } else if ((m = l.match(/^(-|\d+\.) /))) {
      const ordered = m[1] !== "-", items = [];
      const start = parseInt(m[1], 10);
      for (; i < lines.length && (/^(-|\d+\.) /.test(lines[i]) || /^ {2,}\S/.test(lines[i])); i++) {
        if (/^ /.test(lines[i])) items[items.length - 1] += " " + lines[i].trim();
        else items.push(lines[i].replace(/^(-|\d+\.) /, ""));
      }
      out.push(h(ordered ? "ol" : "ul", { start: ordered && start > 1 ? start : null }, items.map((t) => h("li", {}, inline(t)))));
    } else {
      const p = [];
      const note = l.startsWith("> ");
      for (; i < lines.length && lines[i].trim() && !/^(#|\||```|- |\d+\. )/.test(lines[i]) && lines[i].startsWith("> ") === note; i++) p.push(note ? lines[i].slice(2) : lines[i]);
      out.push(h("p", { class: note ? "notice" : null }, inline(p.join(" "))));
    }
  }
  return out;
}

/* ---------- Navigation ---------- */
const PAGES = {   // titre, icône, contenu, en direct ?
  accueil: ["Accueil", "i-home", home, true], appareils: ["Appareils", "i-devices", devices, true],
  filtrage: ["Filtrage", "i-filter", filtering], famille: ["Famille", "i-family", family],
  securite: ["Sécurité", "i-lock", security], reglages: ["Réglages", "i-gear", settings], aide: ["Aide", "i-help", help], plus: ["Plus", "i-more", more],
};
const REST = ["securite", "reglages", "aide"];         // rangées sous « Plus » sur un téléphone
const place = () => {                                  // #page/détail
  const [page, ...rest] = location.hash.slice(1).split("/");
  const known = Object.hasOwn(PAGES, page) && (state.filter || !["filtrage", "famille", "plus"].includes(page));
  let detail = "";
  try { detail = decodeURIComponent(rest.join("/")); } catch { /* adresse abîmée */ }
  return known ? [page, detail] : ["accueil", ""];
};
function more() {
  return [h("h1", {}, "Plus"), h("section", { class: "panel" }, h("ul", { class: "links" }, REST.map((k) => h("li", {}, h("a", { href: "#" + k }, icon(PAGES[k][1]), PAGES[k][0])))))];
}
const icon = (name) => h("svg", { class: "icon", "aria-hidden": "true" }, h("use", { href: "#" + name }));

function route() {
  if (!state) return;
  const [page, detail] = place(), rest = REST.includes(page) || page === "plus";
  const names = Object.keys(PAGES).filter((k) => state.filter || !["filtrage", "famille", "plus"].includes(k));
  kept.clear();
  document.title = `${PAGES[page][0]}, VPN Maison`;
  $("app").replaceChildren(
    h("header", { class: "top" }, h("div", { class: "top-in" },
      h("div", { class: "brand" }, h("img", { src: "/icon.svg", alt: "" }), "VPN Maison"),
      h("nav", { "aria-label": "Pages" }, names.map((k) => h("a", { href: "#" + k, class: !state.filter ? "" : k === "plus" ? "more" : REST.includes(k) ? "rest" : "",
        "aria-current": k === page || (k === "plus" && rest) ? "page" : null }, icon(PAGES[k][1]), PAGES[k][0]))),
      button("Déconnexion", async () => { try { await api("logout"); } catch { /* session déjà fermée */ } showLogin(); }, "plain"))),
    h("main", { id: "page", tabindex: "-1" }, h("p", { id: "offline", class: "notice bad", hidden: !offline }, "Le Pi ne répond plus. Nouvel essai automatique…"), PAGES[page][2](detail)));
}
/* Remet à jour les pages « en direct » sans perdre la position du clavier. */
function paint() {
  if (!state || !$("offline")) return;
  const [page, detail] = place(), y = scrollY;
  if (!PAGES[page][3]) return;
  swap($("page"), $("offline"), PAGES[page][2](detail));
  scrollTo(0, y);
}
async function refresh() {
  clearTimeout(timer);
  try { state = await api("status"); offline = false; }
  catch (e) { if (e.login) return; offline = true; if (!e.network) toast(e.message); }
  if ($("offline")) $("offline").hidden = !offline;
  timer = setTimeout(async () => { if (!document.hidden) { await refresh(); if ($("page") && hover === null && !busy($("page"))) paint(); } else timer = setTimeout(refresh, 5000); }, 5000);
}
function applyTheme() {
  const t = localStorage.getItem("theme") || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  document.documentElement.dataset.theme = t;
}
applyTheme();
matchMedia("(prefers-color-scheme: dark)").addEventListener("change", applyTheme);
addEventListener("hashchange", () => { hover = null; route(); scrollTo(0, 0); if ($("page")) $("page").focus({ preventScroll: true }); });
addEventListener("resize", paint);
document.addEventListener("visibilitychange", () => { if (!document.hidden && state) refresh().then(paint); });

(async () => {
  try { csrf = (await api("session")).csrf; await refresh(); route(); }
  catch (e) { if (!e.login) $("app").replaceChildren(h("p", { class: "loading" }, e.message)); }
})();
