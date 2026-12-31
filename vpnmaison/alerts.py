"""
Alertes sur téléphone, par ntfy ou Telegram.

Les messages passent par un service extérieur : ils ne contiennent donc ni
clé, ni adresse IP, ni mot de passe.
"""

import collections
import json
import queue
import re
import threading
import time
import urllib.request

from .core import VpnError
from .dns.checks import domains, integer

KINDS = {   # nom interne -> activé par défaut
    "security": True,     # échecs de connexion, connexion à l'interface
    "device": True,       # appareil ajouté, supprimé, invité expiré
    "service": True,      # service arrêté ou reparti
    "health": True,       # surchauffe, carte SD pleine
    "presence": False,    # un appareil se connecte (bavard)
    "home": True,         # nouvel appareil dans la maison
    "watch": True,        # un domaine surveillé a été demandé
    "blocks": True,       # beaucoup de requêtes bloquées d'un coup
    "report": True,       # rapport de la semaine
}
# Mode discret : le message envoyé ne dit ni quel appareil, ni quel site.
SHORT = {
    "device": "Un appareil du VPN a été ajouté ou modifié.",
    "presence": "Un appareil s'est connecté au VPN.",
    "home": "Un nouvel appareil utilise le réseau de la maison.",
    "watch": "Un domaine surveillé a été demandé.",
    "blocks": "Un appareil a beaucoup de requêtes bloquées.",
    "report": "Le rapport de la semaine est prêt.",
}
FILTER = {"threshold": 50, "window": 10, "cooldown": 60, "watch": []}     # réglages lus par le filtrage
REPEAT_AFTER = 600   # même alerte : une fois toutes les 10 min au plus
PER_HOUR = 20        # au plus, hors sécurité, services et santé du Pi


def clean_settings(raw, old):
    """Les secrets ne sont jamais renvoyés au navigateur : champ vide = on garde l'ancien."""
    channel = raw.get("channel", "")
    if channel not in ("", "ntfy", "telegram"):
        raise VpnError("Service d'alerte inconnu.")

    def keep(name):
        return str(raw.get(name) or old.get(name) or "").strip()

    kinds = raw.get("kinds") if isinstance(raw.get("kinds"), dict) else {}
    out = {"channel": channel,
           "server": str(raw.get("server") or "https://ntfy.sh").strip().rstrip("/"),
           "topic": keep("topic"), "token": keep("token"), "chat": str(raw.get("chat") or "").strip(),
           "kinds": {k: bool(kinds.get(k, d)) for k, d in KINDS.items()},
           "discreet": raw.get("discreet", True) is True,
           "threshold": integer(raw.get("threshold", FILTER["threshold"]), "Nombre de blocages", 0, 10000),
           "window": integer(raw.get("window", FILTER["window"]), "Durée", 1, 120),
           "cooldown": integer(raw.get("cooldown", FILTER["cooldown"]), "Délai entre deux alertes", 1, 1440),
           "watch": domains(raw.get("watch", []), "Domaines surveillés", 200)}
    if channel == "ntfy":
        if not re.fullmatch(r"https://[A-Za-z0-9.-]+(:\d{1,5})?", out["server"]):
            raise VpnError("Le serveur ntfy doit ressembler à https://ntfy.sh")
        if not re.fullmatch(r"[A-Za-z0-9_-]{12,64}", out["topic"]):
            raise VpnError("Sujet ntfy : 12 à 64 lettres, chiffres ou tirets. Choisis-le difficile à deviner.")
    if channel == "telegram":
        if not re.fullmatch(r"\d{5,15}:[A-Za-z0-9_-]{30,60}", out["token"]):
            raise VpnError("Jeton Telegram invalide (format 123456:ABC…).")
        if not re.fullmatch(r"-?\d{3,20}", out["chat"]):
            raise VpnError("Identifiant de discussion Telegram invalide (un nombre).")
    return out


def public_settings(s):
    base = clean_settings({}, {})
    s = {**base, **s}
    return {"channel": s["channel"], "server": s["server"], "chat": s["chat"], "discreet": s["discreet"],
            "has_topic": bool(s["topic"]), "has_token": bool(s["token"]), "kinds": {**base["kinds"], **s["kinds"]},
            **{k: s[k] for k in FILTER}}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def deliver(s, title, text):
    if s["channel"] == "ntfy":
        url, body = s["server"], {"topic": s["topic"], "title": title, "message": text}
    elif s["channel"] == "telegram":
        url = f"https://api.telegram.org/bot{s['token']}/sendMessage"
        body = {"chat_id": s["chat"], "text": f"{title}\n{text}"}
    else:
        return
    req = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json"})
    try:
        with urllib.request.build_opener(_NoRedirect).open(req, timeout=10):
            pass
    except (OSError, ValueError) as e:
        # Jamais le message brut : l'URL Telegram contient le jeton
        code = getattr(e, "code", None)
        raise VpnError("Envoi refusé par le service" + (f" (erreur {code})." if code else " : pas de réponse.")) from None


class Alerts:
    def __init__(self, get_settings, send=deliver, log=print):
        self.get, self.send, self.log = get_settings, send, log
        self.last, self.recent = {}, collections.deque()
        self.queue = queue.Queue(maxsize=50)
        threading.Thread(target=self._run, daemon=True).start()

    def push(self, kind, title, text):
        s = self.get()
        now = time.monotonic()
        if not s.get("channel") or not s["kinds"].get(kind, KINDS.get(kind)):
            return
        if s.get("discreet", True):
            text = SHORT.get(kind, text)
        if now - self.last.get((title, text), -REPEAT_AFTER) < REPEAT_AFTER:
            return
        if kind not in ("security", "service", "health"):     # jamais noyées sous les autres
            while self.recent and now - self.recent[0] > 3600:
                self.recent.popleft()
            if len(self.recent) >= PER_HOUR:
                return
            self.recent.append(now)
        if len(self.last) > 200:
            self.last.clear()
        self.last[(title, text)] = now
        try:
            self.queue.put_nowait((s, title, text))
        except queue.Full:
            pass

    def _run(self):
        while True:
            s, title, text = self.queue.get()
            for pause in (0, 30, 120):   # Internet coupé un instant : on réessaie
                time.sleep(pause)
                try:
                    self.send(s, title, text)
                    break
                except VpnError as e:
                    self.log(f"Alerte non envoyée : {e}")
