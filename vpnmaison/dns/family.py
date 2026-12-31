"""
Contrôle parental : des règles « ces appareils, ces catégories, à ces horaires ».

Chaque règle devient un groupe Pi-hole (maisondns-<id>). Activer ou couper ce
groupe suffit à appliquer un horaire. Tout ce que crée ce module porte un
commentaire « maisondns: » (le nom d'origine de cette partie, gardé pour reconnaître
une installation plus ancienne) : le reste de la config Pi-hole n'est jamais touché.
"""

from __future__ import annotations

import datetime as dt
import re
import secrets
import threading
import time

from ..core import VpnError
from .checks import boolean, clock, device_key, domains, integer, is_vpn, text
from .devices import Devices
from .pihole import Pihole, PiholeError, seg
from .store import Store

PREFIX, TAG = "maisondns-", "maisondns:"
SB = "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/"
CATEGORIES = {
    "social": {"label": "Réseaux sociaux", "help": "TikTok, Instagram, Facebook, Snapchat, X, Reddit…", "domains": """
        facebook.com facebook.net fbcdn.net fb.com instagram.com cdninstagram.com threads.net threads.com tiktok.com
        tiktokcdn.com tiktokcdn-eu.com tiktokv.com tiktokv.eu ttwstatic.com snapchat.com snap.com sc-cdn.net
        sc-static.net twitter.com x.com twimg.com t.co reddit.com redd.it redditstatic.com redditmedia.com
        pinterest.com pinterest.fr pinimg.com bsky.app bereal.com tumblr.com"""},
    "video": {"label": "Vidéo", "help": "YouTube, Netflix, Twitch, Disney+, Prime Video…", "domains": """
        youtube.com youtu.be youtube-nocookie.com youtubei.googleapis.com googlevideo.com ytimg.com netflix.com
        nflxvideo.net nflximg.net nflxso.net twitch.tv ttvnw.net jtvnw.net disneyplus.com disney-plus.net
        dssott.com bamgrid.com primevideo.com aiv-cdn.net dailymotion.com dmcdn.net crunchyroll.com"""},
    "games": {"label": "Jeux", "help": "Roblox, Fortnite, Steam, Minecraft, PlayStation…", "domains": """
        roblox.com rbxcdn.com epicgames.com epicgames.dev fortnite.com unrealengine.com steampowered.com
        steamcommunity.com steamstatic.com steamcontent.com minecraft.net mojang.com minecraftservices.com
        playstation.com playstation.net xboxlive.com riotgames.com leagueoflegends.com supercell.com
        clashofclans.com brawlstarsgame.com ea.com ubisoft.com ubi.com battle.net blizzard.com nintendo.net"""},
    "chat": {"label": "Messageries", "help": "WhatsApp, Discord, Telegram, Messenger…", "domains": """
        whatsapp.com whatsapp.net discord.com discord.gg discordapp.com discordapp.net discord.media telegram.org
        t.me telegram.me messenger.com signal.org"""},
    "adult": {"label": "Contenu adulte", "help": "Liste publique StevenBlack, mise à jour chaque semaine",
              "list": SB + "porn-only/hosts"},
    "gambling": {"label": "Jeux d'argent", "help": "Paris et casinos en ligne, liste publique StevenBlack",
                 "list": SB + "gambling-only/hosts"},
    "internet": {"label": "Tout Internet", "help": "Coupe tous les noms de domaine : pour l'heure du coucher"},
}


def domains_regex(names: list[str]) -> str:
    return r"(^|\.)(" + "|".join(re.escape(n).replace(r"\-", "-") for n in sorted(names)) + ")$"


def is_active(rule: dict, now: float | None = None) -> bool:
    now = now or time.time()
    if not rule["enabled"] or rule.get("paused_until", 0) > now:
        return False
    plan = rule.get("schedule")
    if not plan:
        return True
    local = dt.datetime.fromtimestamp(now)
    minute = local.hour * 60 + local.minute
    start, end = (int(v[:2]) * 60 + int(v[3:]) for v in (plan["start"], plan["end"]))
    today, yesterday = local.weekday(), (local.weekday() - 1) % 7
    if start < end:
        return today in plan["days"] and start <= minute < end
    # À cheval sur minuit : la nuit appartient au jour où elle commence.
    return (today in plan["days"] and minute >= start) or (yesterday in plan["days"] and minute < end)


class Family:
    def __init__(self, pihole: Pihole, store: Store, devices: Devices, on_new_list=None):
        self.pihole, self.store, self.devices = pihole, store, devices
        self.on_new_list = on_new_list or (lambda: None)
        self.error: str | None = None
        self.lock = threading.Lock()

    def describe(self) -> dict:
        return {"rules": [{**r, "active": is_active(r)} for r in self.store.read()["rules"]], "error": self.error,
                "categories": [{"id": k, "label": v["label"], "help": v["help"]} for k, v in CATEGORIES.items()]}

    @staticmethod
    def clean(body: dict) -> dict:
        categories = body.get("categories")
        if not isinstance(categories, list) or any(c not in CATEGORIES for c in categories if isinstance(c, str)) \
                or not all(isinstance(c, str) for c in categories):
            raise VpnError("Catégorie inconnue.")
        targets = body.get("devices")
        if not isinstance(targets, list) or not 1 <= len(targets) <= 50:
            raise VpnError("Choisis au moins un appareil.")
        custom = domains(body.get("domains", []), "Domaines", 100)
        if not categories and not custom:
            raise VpnError("Choisis au moins une catégorie ou un domaine.")
        plan = body.get("schedule")
        if plan is not None:
            if not isinstance(plan, dict) or not isinstance(plan.get("days"), list) or not plan["days"]:
                raise VpnError("Choisis au moins un jour.")
            plan = {"days": sorted({integer(d, "Jour", 0, 6) for d in plan["days"]}),
                    "start": clock(plan.get("start"), "Début"), "end": clock(plan.get("end"), "Fin")}
            if plan["start"] == plan["end"]:
                raise VpnError("L'heure de début et l'heure de fin sont identiques.")
        return {"name": text(body.get("name"), "Nom", 40), "devices": sorted({device_key(t) for t in targets}),
                "categories": sorted(set(categories)), "domains": custom, "schedule": plan,
                "enabled": boolean(body.get("enabled", True), "Active")}

    def save(self, body: dict) -> dict:
        rule, ident = self.clean(body), body.get("id")
        with self.store.edit() as d:
            if ident:
                index = next((i for i, r in enumerate(d["rules"]) if r["id"] == ident), None)
                if index is None:
                    raise VpnError("Cette règle n'existe plus.")
                rule = {**rule, "id": ident, "paused_until": 0}
                d["rules"][index] = rule
            else:
                if len(d["rules"]) >= 30:
                    raise VpnError("30 règles au maximum.")
                rule = {**rule, "id": secrets.token_hex(4), "paused_until": 0}
                d["rules"].append(rule)
        self.sync()
        return rule

    def delete(self, ident: str) -> None:
        with self.store.edit() as d:
            before = len(d["rules"])
            d["rules"] = [r for r in d["rules"] if r["id"] != ident]
            if len(d["rules"]) == before:
                raise VpnError("Cette règle n'existe plus.")
        self.sync()

    def pause(self, ident: str, minutes: int) -> None:
        with self.store.edit() as d:
            rule = next((r for r in d["rules"] if r["id"] == ident), None)
            if not rule:
                raise VpnError("Cette règle n'existe plus.")
            rule["paused_until"] = time.time() + minutes * 60 if minutes else 0
        self.sync()

    # --- Application dans Pi-hole --------------------------------------------
    def tick(self) -> None:
        """Appelé toutes les 20 s : ouvre ou ferme les groupes selon l'heure."""
        try:
            with self.lock:
                self._groups()
            self.error = None
        except PiholeError as err:
            self.error = str(err)

    def _groups(self) -> dict[str, int]:
        rules = {PREFIX + r["id"]: r for r in self.store.read()["rules"]}
        existing = {g["name"]: g for g in self.pihole.get("/api/groups").get("groups", [])
                    if g["name"].startswith(PREFIX)}
        created = False
        for name, rule in rules.items():
            body = {"name": name, "comment": TAG + " " + rule["name"], "enabled": is_active(rule)}
            old = existing.get(name)
            if not old:
                self.pihole.call("POST", "/api/groups", body)
                created = True
            elif bool(old["enabled"]) != body["enabled"] or old.get("comment") != body["comment"]:
                self.pihole.call("PUT", f"/api/groups/{seg(name)}", body)
        for name in existing.keys() - rules.keys():
            self.pihole.call("DELETE", f"/api/groups/{seg(name)}")
        if created:
            existing = {g["name"]: g for g in self.pihole.get("/api/groups").get("groups", [])}
        return {n: existing[n]["id"] for n in rules if n in existing}

    def sync(self) -> None:
        """Met Pi-hole en accord avec les règles. Peut être relancé sans risque."""
        if self.devices.vpn is None:     # sans la liste du VPN, ses appareils perdraient leurs règles
            raise VpnError("Le filtrage démarre : réessaie dans quelques secondes.")
        with self.lock:
            try:
                before = {g["id"] for g in self.pihole.get("/api/groups").get("groups", [])
                          if g["name"].startswith(PREFIX)}
                ids = self._groups()
                ours = before | set(ids.values())
                rules = [(r, ids[PREFIX + r["id"]]) for r in self.store.read()["rules"]]
                self._sync_regex(rules)
                new_list = self._sync_lists(rules, ours)
                self._sync_clients(rules, ours)
                self.error = None
            except PiholeError as err:
                self.error = str(err)
                raise
        if new_list:
            self.on_new_list()

    def _sync_regex(self, rules) -> None:
        want: dict[str, tuple[set, str]] = {}
        for rule, gid in rules:
            parts = [(domains_regex(CATEGORIES[c]["domains"].split()), CATEGORIES[c]["label"])
                     for c in rule["categories"] if "domains" in CATEGORIES[c]]
            if "internet" in rule["categories"]:
                parts.append((".*", CATEGORIES["internet"]["label"]))
            if rule["domains"]:
                parts.append((domains_regex(rule["domains"]), rule["name"]))
            for regex, label in parts:
                want.setdefault(regex, (set(), f"{TAG} {label}"))[0].add(gid)
        have = {d["domain"]: d for d in self.pihole.get("/api/domains/deny/regex").get("domains", [])
                if (d.get("comment") or "").startswith(TAG)}
        for regex, (gids, comment) in want.items():
            body = {"comment": comment, "groups": sorted(gids), "enabled": True}
            old = have.get(regex)
            if not old:
                self.pihole.call("POST", "/api/domains/deny/regex", {"domain": regex, **body})
            elif set(old["groups"]) != gids or not old["enabled"]:
                self.pihole.call("PUT", f"/api/domains/deny/regex/{seg(regex)}",
                                 {"type": "deny", "kind": "regex", **body})
        for regex in have.keys() - want.keys():
            self.pihole.call("DELETE", f"/api/domains/deny/regex/{seg(regex)}")

    def _sync_lists(self, rules, ours: set) -> bool:
        want: dict[str, set] = {}
        for rule, gid in rules:
            for c in rule["categories"]:
                if "list" in CATEGORIES[c]:
                    want.setdefault(CATEGORIES[c]["list"], set()).add(gid)
        have = {x["address"]: x for x in self.pihole.get("/api/lists?type=block").get("lists", [])}
        added = False
        for address, gids in want.items():
            old = have.get(address)
            if not old:
                self.pihole.call("POST", "/api/lists?type=block", {
                    "address": address, "comment": TAG + " contrôle parental", "groups": sorted(gids), "enabled": True})
                added = True
                continue
            groups = (set(old["groups"]) - ours) | gids
            if groups != set(old["groups"]):
                self._put_list(old, sorted(groups))
        for address, old in have.items():
            if address in want:
                continue
            if (old.get("comment") or "").startswith(TAG):
                self.pihole.call("DELETE", f"/api/lists/{seg(address)}?type=block")
            elif set(old["groups"]) & ours:
                self._put_list(old, sorted(set(old["groups"]) - ours))
        return added

    def _put_list(self, old: dict, groups: list[int]) -> None:
        self.pihole.call("PUT", f"/api/lists/{seg(old['address'])}?type=block", {
            "comment": old.get("comment"), "type": "block", "groups": groups, "enabled": old["enabled"]})

    def _sync_clients(self, rules, ours: set) -> None:
        known = {d["id"]: d for d in self.devices.all(fresh=True)}
        want: dict[str, set] = {}
        for rule, gid in rules:
            for ident in rule["devices"]:
                dev = known.get(ident)
                if not dev and is_vpn(ident):
                    continue        # appareil supprimé : son adresse servira peut-être à un autre
                # L'adresse MAC suit l'appareil même si son IP change.
                for client in [dev["mac"]] if dev and dev["mac"] else (dev["ips"] if dev else [ident]):
                    want.setdefault(client.lower(), set()).add(gid)
        have = {c["client"].lower(): c for c in self.pihole.get("/api/clients").get("clients", [])}
        for client in want.keys() | have.keys():
            old, gids = have.get(client), want.get(client, set())
            if not old:
                self.pihole.call("POST", "/api/clients", {
                    "client": client, "comment": TAG + " contrôle parental", "groups": sorted({0} | gids)})
                continue
            groups = (set(old["groups"]) - ours) | gids
            if not gids and (old.get("comment") or "").startswith(TAG) and groups <= {0}:
                self.pihole.call("DELETE", f"/api/clients/{seg(old['client'])}")
            elif groups != set(old["groups"]):
                self.pihole.call("PUT", f"/api/clients/{seg(old['client'])}",
                                 {"comment": old.get("comment"), "groups": sorted(groups)})
