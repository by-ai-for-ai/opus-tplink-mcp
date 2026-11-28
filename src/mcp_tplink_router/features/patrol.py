"""Parental controls, profile generation ("patrol" forms, e.g. Archer AX1300 fw 1.5.4).

Same action vocabulary as the HomeShield backend in access.py; the router decides which one answers.
Wire formats were captured from the device's own web UI and verified live (2026-11-28):

* ``smart_network?form=patrol_owner_list`` - profiles (insert / update / remove, full rows like the UI).
* ``mon_time``..``sun_time`` are 24 ints per day: **1 = internet ALLOWED that hour**.  The web UI's default
  for a new profile is all zero, which means NO internet at any time - this tool defaults to all ones.
* Website lists hold KEYWORDS: any address containing the word is blocked (or, in allow mode, allowed).
* ``patrol_owner_block`` = "Block Internet Access for Today" (pause / resume).
"""

from __future__ import annotations

import re
from typing import Any

from .. import forms
from ..safety import Plan
from ..transport import RouterError
from . import Ctx, UsageError, find_mac

ENABLE = "smart_network?form=patrol_enable"
LIMITS = "smart_network?form=patrol_limit"
DEVICES = "smart_network?form=patrol_devices"
PROFILES = "smart_network?form=patrol_owner_list"
BLOCK = "smart_network?form=patrol_owner_block"
INSIGHTS = "smart_network?form=patrol_insights"
DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
OWNER_KEYS = {"name", "devices", "weekday_limit_minutes", "weekend_limit_minutes", "bedtime", "blocked_sites",
              "allowed_sites", "website_mode"}
KEYWORD_NOTE = ("These are keywords, not exact addresses: any website whose address contains the word is matched "
                "(e.g. 'game' also matches 'gamespot.com').")


def is_patrol(ctx: Ctx) -> bool:
    """True when this router speaks the profile generation (cached per call)."""
    if "patrol" not in ctx._cache:  # noqa: SLF001
        try:
            ctx.t.call(PROFILES, "load")
            ctx._cache["patrol"] = True  # noqa: SLF001
        except RouterError:
            ctx._cache["patrol"] = False  # noqa: SLF001
    return bool(ctx._cache["patrol"])  # noqa: SLF001


def _list(v: Any) -> list[Any]:
    return list(v) if isinstance(v, list) else []  # an empty list reads back as {}


def _hours_text(day: list[Any]) -> str:
    bits = [1 if str(x) == "1" else 0 for x in (day or [])][:24]
    if len(bits) < 24:
        return "unknown"
    if all(bits):
        return "any time"
    if not any(bits):
        return "NO internet"
    spans, start = [], None
    for h, b in enumerate(bits + [0]):
        if b and start is None:
            start = h
        elif not b and start is not None:
            spans.append(f"{start:02d}:00-{h:02d}:00")
            start = None
    return ", ".join(spans)


def _view(row: dict[str, Any]) -> dict[str, Any]:
    wd, we = row.get("enable_workday_time_limit"), row.get("enable_weekend_time_limit")
    return {
        "owner_id": str(row.get("owner_id", "")),
        "name": row.get("name"),
        "internet_paused": bool(row.get("internet_blocked")),
        "devices": [{"name": c.get("name"), "mac": c.get("mac"), "online": str(c.get("online")) == "1"}
                    for c in _list(row.get("client_list"))],
        "website_mode": "allow only the listed keywords" if row.get("website_type") == "white"
        else "block the listed keywords",
        "blocked_keywords": _list(row.get("black_website_list")),
        "allowed_keywords": _list(row.get("white_website_list")),
        "weekday_limit_minutes": int(row.get("workday_daily_time") or 0) if wd else None,
        "weekend_limit_minutes": int(row.get("weekend_daily_time") or 0) if we else None,
        "internet_allowed_hours": {d: _hours_text(row.get(f"{d}_time")) for d in DAYS},
        "minutes_online_today": int(row.get("online_total") or 0),
    }


def _profiles(ctx: Ctx) -> list[dict[str, Any]]:
    return ctx.rows(PROFILES)


def _find(ctx: Ctx, owner_id: str) -> dict[str, Any]:
    rows = _profiles(ctx)
    hit = [r for r in rows if str(r.get("owner_id")) == str(owner_id)]
    if not hit:  # models often pass the profile NAME (seen: owner_id="Max")
        hit = [r for r in rows if str(r.get("name", "")).strip().lower() == str(owner_id).strip().lower()]
    if not hit:
        names = [f"{r.get('owner_id')}={r.get('name')}" for r in rows] or ["(no profiles)"]
        raise UsageError(f"no parental-control profile with owner_id {owner_id!r}; profiles: {', '.join(names)}")
    return hit[0]


def _limits(ctx: Ctx) -> dict[str, int]:
    try:
        d = ctx.read(LIMITS)
    except RouterError:
        d = {}
    return {"profiles": int(d.get("profile_len") or 4), "devices": int(d.get("devices_len") or 8),
            "keywords": int(d.get("category_len") or 64)}


def _hour(text: Any, what: str) -> int:
    m = re.fullmatch(r"\s*(\d{1,2})(?::00)?\s*", str(text))
    if not m or not 0 <= int(m.group(1)) <= 24:
        raise UsageError(f"{what} must be a whole hour like '21:00' (this router's timetable is per hour), so "
                         f"{text!r} cannot be set. Ask the user which whole hour to use instead - do not choose one "
                         "yourself")
    return int(m.group(1))


def _timetable(bedtime: Any) -> dict[str, list[int]]:
    """All hours allowed, minus an optional bedtime {from, to, days}."""
    table = {d: [1] * 24 for d in DAYS}
    if not bedtime:
        return table
    if not isinstance(bedtime, dict):
        raise UsageError("bedtime must be an object like {\"from\": \"21:00\", \"to\": \"07:00\"}")
    start, end = _hour(bedtime.get("from"), "bedtime from"), _hour(bedtime.get("to"), "bedtime to")
    days = bedtime.get("days") or list(DAYS)
    days = [str(d).lower()[:3] for d in days]
    bad = [d for d in days if d not in DAYS]
    if bad:
        raise UsageError(f"unknown day(s) {bad}; use {list(DAYS)}")
    for d in days:
        hours = range(start, end) if start < end else [*range(start, 24), *range(0, end)]
        for h in hours:
            table[d][h] = 0
    return table


def _keywords(v: Any, what: str) -> list[str]:
    if v is None:
        return []
    if not isinstance(v, list) or not all(isinstance(s, str) for s in v):
        raise UsageError(f"{what} must be a list of words or domains")
    # Keywords already match anywhere in an address: '*casino*' (seen from Qwen 9B) means 'casino'.
    out = [s.strip().strip("*").strip().strip(".") for s in v]
    return [s for s in out if s]


def _client(dev: dict[str, Any], owner_id: str = "") -> dict[str, Any]:
    # The UI's client shape (Ct.vmToIM); the router keeps device_id/mac/name/client_type/owner_id/online.
    return {"device_id": dev.get("device_id") or str(dev.get("mac", "")).replace("-", "").upper(),
            "ip": dev.get("ip", ""), "mac": dev.get("mac"), "name": dev.get("name", ""),
            "client_type": dev.get("client_type", ""), "host": dev.get("host", ""), "owner_id": owner_id,
            "enable_priority": False, "remain_time": "", "online": 1 if str(dev.get("online")) == "1" else 0}


def parental(ctx: Ctx) -> Plan | dict[str, Any]:  # noqa: C901 - one dispatcher, like access.parental_control
    action = ctx.arg("action", "owners")
    call = ctx.t.call
    if action == "owners":
        en = ctx.read(ENABLE)
        return {"parental_controls": "on" if en.get("enable") == "on" else "off",
                "profiles": [_view(r) for r in _profiles(ctx)], "limits": _limits(ctx),
                "note": "Profile generation (per-device profiles). internet_allowed_hours shows when each profile "
                        "may use the internet."}
    if action == "devices":
        owners = {str(r.get("owner_id")): r.get("name") for r in _profiles(ctx)}
        return {"devices": [{"name": d.get("name"), "mac": d.get("mac"), "online": str(d.get("online")) == "1",
                             "type": d.get("client_type"),
                             "profile": owners.get(str(d.get("owner_id"))) if str(d.get("owner_id")) != "" else None}
                            for d in ctx.rows(DEVICES)]}
    if action == "today_sites":
        row = _find(ctx, str(ctx.need("owner_id")))
        data = call(INSIGHTS, "read", {"owner_id": str(row.get("owner_id"))}) or {}
        ins = _list(data.get("insights")) if isinstance(data, dict) else []
        return {"profile": row.get("name"), "insights": ins,
                "note": "spend_online = minutes online; per_hour = minutes per hour; time_limit -1 = no limit. "
                        "The first entry is assumed to be today (unverified)."}
    if action == "block_history":
        return {"error": "not supported by this tool on this router: the profile generation of parental controls "
                         "has no block history; it may exist in the router's own web page or the Tether app. Try "
                         "action=today_sites."}
    if action in ("filter_get", "allowed_sites_get"):
        row = _find(ctx, str(ctx.need("owner_id")))
        v = _view(row)
        return {"profile": v["name"], "website_mode": v["website_mode"],
                "blocked_keywords": v["blocked_keywords"], "allowed_keywords": v["allowed_keywords"],
                "note": KEYWORD_NOTE}
    if action == "internet_block":
        row = _find(ctx, str(ctx.need("owner_id")))
        blocked = bool(ctx.need("blocked"))
        before = bool(row.get("internet_blocked"))
        plan = ctx.plan("parental_control", f"{'pause' if blocked else 'resume'} internet for profile "
                                            f"{row.get('name')!r}", PROFILES)
        if before == blocked:
            return plan
        oid = str(row.get("owner_id"))
        plan.add(forms.plan_custom(BLOCK, "write", {"owner_id": oid, "internet_blocked": blocked},
                                   inverse={"op": "write", "fields": {"owner_id": oid, "internet_blocked": before}},
                                   label=str(row.get("name"))))
        if blocked:
            plan.warnings.append("this is the router's 'block internet access for today' switch")
        return plan
    if action in ("filter_set", "allowed_sites_set"):
        row = _find(ctx, str(ctx.need("owner_id")))
        sites = _keywords(ctx.need("sites"), "sites")
        fld = "black_website_list" if action == "filter_set" else "white_website_list"
        lim = _limits(ctx)["keywords"]
        plan = ctx.plan("parental_control", f"set {'blocked' if fld.startswith('black') else 'allowed'} keywords "
                                            f"for profile {row.get('name')!r}", PROFILES)
        if len(sites) > lim:
            plan.errors.append(f"the router allows at most {lim} keywords per profile")
            return plan
        if sorted(_list(row.get(fld))) == sorted(sites):
            return plan
        step = forms.plan_update(PROFILES, _profiles(ctx), row.get("name"), {fld: sites})
        if step:
            plan.add(step)
        plan.warnings.append(KEYWORD_NOTE)
        if fld == "white_website_list" and row.get("website_type") != "white":
            plan.warnings.append("this profile is in BLOCK mode, so the allowed list has no effect until the "
                                 "profile is switched to allow-only (in the router's web page)")
        if fld == "white_website_list" and row.get("website_type") == "white" and not sites:
            plan.critical_reasons.append("an empty allow list in allow-only mode blocks EVERY website for "
                                         "this profile")
        return plan
    if action == "remove_owner":
        row = _find(ctx, str(ctx.need("owner_id")))
        plan = ctx.plan("parental_control", f"delete parental-control profile {row.get('name')!r}", PROFILES)
        plan.add(forms.plan_remove(PROFILES, _profiles(ctx), row.get("name"), label=str(row.get("name"))))
        plan.critical_reasons.append("deletes a parental-control profile (its devices, filters and time limits); "
                                     "undo re-creates it with a NEW owner_id")
        return plan
    if action == "add_owner":
        return _add_owner(ctx)
    if action == "update_owner":
        return _update_owner(ctx)
    raise UsageError(f"unknown action {action!r}")


def _add_owner(ctx: Ctx) -> Plan:
    o = ctx.obj("owner")
    unknown = sorted(set(o) - OWNER_KEYS)
    if unknown:
        raise UsageError(f"unknown owner field(s) {unknown}; use {sorted(OWNER_KEYS)} "
                         "(e.g. {\"name\": \"Kids\", \"devices\": [\"<MAC from action=devices>\"]})")
    name = str(o.get("name") or "").strip()
    if not name and ctx.arg("owner_id") and not any(str(r.get("owner_id")) == str(ctx.arg("owner_id"))
                                                     for r in _profiles(ctx)):
        name = str(ctx.arg("owner_id")).strip()  # Gemma 12B put the new profile's name in owner_id (4 retries)
    if not name:
        raise UsageError("owner.name is required (the new profile's name, e.g. owner={\"name\": \"Max\", ...})")
    rows, lim = _profiles(ctx), _limits(ctx)
    plan = ctx.plan("parental_control", f"add parental-control profile {name!r}", PROFILES)
    if any(str(r.get("name")).strip().lower() == name.lower() for r in rows):
        plan.errors.append(f"a profile named {name!r} already exists")
    if len(rows) >= lim["profiles"]:
        plan.errors.append(f"the router allows at most {lim['profiles']} profiles")
    macs = [find_mac(str(m)) for m in (o.get("devices") or [])]
    if len(macs) > lim["devices"]:
        plan.errors.append(f"the router allows at most {lim['devices']} devices per profile")
    devs = {str(d.get("mac")).upper(): d for d in ctx.rows(DEVICES)}
    owners = {str(r.get("owner_id")): r.get("name") for r in rows}
    clients = []
    for mac in macs:
        d = devs.get(mac.upper())
        if d is None:
            plan.errors.append(f"{mac} is not in the router's device list (see action=devices)")
            continue
        if str(d.get("owner_id")) not in ("", "None"):
            plan.errors.append(f"{mac} already belongs to profile {owners.get(str(d.get('owner_id')), '?')!r} "
                               "(a device can be in one profile only)")
        if mac.upper() in {m.upper() for m in ctx.own_macs()}:
            plan.critical_reasons.append(f"{mac} is THIS machine: its internet would follow the profile's rules")
        clients.append(_client(d))
    blocked, allowed = _keywords(o.get("blocked_sites"), "blocked_sites"), _keywords(o.get("allowed_sites"),
                                                                                     "allowed_sites")
    if max(len(blocked), len(allowed)) > lim["keywords"]:
        plan.errors.append(f"the router allows at most {lim['keywords']} keywords per list")
    mode = str(o.get("website_mode") or "block").lower()
    if mode not in ("block", "allow"):
        raise UsageError("website_mode must be 'block' (block the listed keywords) or 'allow' (allow only them)")
    if mode == "allow" and not allowed:
        plan.critical_reasons.append("allow-only mode with no allowed keywords blocks EVERY website")
    table = _timetable(o.get("bedtime"))
    for key in ("weekday_limit_minutes", "weekend_limit_minutes"):
        v = o.get(key)
        if v is not None and (not isinstance(v, int) or isinstance(v, bool) or not 1 <= v <= 1440):
            raise UsageError(f"{key} must be a number of minutes from 1 to 1440 (omit it for no limit)")
    row = {"name": name, "client_list": clients, "white_website_list": allowed, "black_website_list": blocked,
           "website_type": "white" if mode == "allow" else "black",
           "enable_workday_time_limit": o.get("weekday_limit_minutes") is not None,
           "workday_daily_time": str(o.get("weekday_limit_minutes") or 30),
           "enable_weekend_time_limit": o.get("weekend_limit_minutes") is not None,
           "weekend_daily_time": str(o.get("weekend_limit_minutes") or 30),
           **{f"{d}_time": table[d] for d in DAYS}, "key": "add"}
    plan.add(forms.plan_insert(PROFILES, row, label=name, extra={"key": "add", "old": "add"}))
    if not clients:
        plan.warnings.append("the profile has no devices yet, so it affects nothing until devices are added")
    if ctx.read(ENABLE).get("enable") != "on":
        plan.warnings.append("parental controls are switched OFF on this router; the profile has no effect "
                             "until they are switched on")
    hours = {_hours_text(table[d]) for d in DAYS}
    plan.warnings.append("internet allowed: " + (hours.pop() if len(hours) == 1 else
                         "; ".join(f"{d} {_hours_text(table[d])}" for d in DAYS)))
    return plan


def _clients(ctx: Ctx, plan: Plan, macs: list[str], rows: list[dict[str, Any]], lim: dict[str, int],
             own_id: str = "") -> list[dict[str, Any]]:
    if len(macs) > lim["devices"]:
        plan.errors.append(f"the router allows at most {lim['devices']} devices per profile")
    devs = {str(d.get("mac")).upper(): d for d in ctx.rows(DEVICES)}
    owners = {str(r.get("owner_id")): r.get("name") for r in rows}
    out = []
    for mac in macs:
        d = devs.get(mac.upper())
        if d is None:
            plan.errors.append(f"{mac} is not in the router's device list (see action=devices)")
            continue
        oid = str(d.get("owner_id"))
        if oid not in ("", "None", own_id):
            plan.errors.append(f"{mac} already belongs to profile {owners.get(oid, '?')!r} "
                               "(a device can be in one profile only)")
        if mac.upper() in {m.upper() for m in ctx.own_macs()}:
            plan.critical_reasons.append(f"{mac} is THIS machine: its internet would follow the profile's rules")
        out.append(_client(d, own_id))
    return out


def _limit(o: dict[str, Any], key: str) -> int | None:
    v = o.get(key)
    if v is not None and (not isinstance(v, int) or isinstance(v, bool) or not 1 <= v <= 1440):
        raise UsageError(f"{key} must be a number of minutes from 1 to 1440 (null = no limit)")
    return v


def _update_owner(ctx: Ctx) -> Plan:
    row = _find(ctx, str(ctx.need("owner_id")))
    o = ctx.obj("owner")
    if not o:
        raise UsageError("owner={...} with the fields to change is required, e.g. "
                         "{\"bedtime\": {\"from\": \"21:00\", \"to\": \"07:00\"}, \"weekday_limit_minutes\": 120}")
    unknown = sorted(set(o) - (OWNER_KEYS - {"name"}))
    if "name" in o:
        raise UsageError("renaming is not supported by this tool; change the other fields, or rename the profile "
                         "in the router's web page")
    if unknown:
        raise UsageError(f"unknown owner field(s) {unknown}; use {sorted(OWNER_KEYS - {'name'})}")
    rows, lim = _profiles(ctx), _limits(ctx)
    name = str(row.get("name"))
    plan = ctx.plan("parental_control", f"update parental-control profile {name!r}", PROFILES)
    changes: dict[str, Any] = {}
    if "devices" in o:
        macs = [find_mac(str(m)) for m in (o.get("devices") or [])]
        changes["client_list"] = _clients(ctx, plan, macs, rows, lim, str(row.get("owner_id")))
    if "bedtime" in o:
        table = _timetable(o.get("bedtime"))
        changes.update({f"{d}_time": table[d] for d in DAYS})
        hours = {_hours_text(table[d]) for d in DAYS}
        plan.warnings.append("internet allowed: " + (hours.pop() if len(hours) == 1 else
                             "; ".join(f"{d} {_hours_text(table[d])}" for d in DAYS)))
    for key, en, mins in (("weekday_limit_minutes", "enable_workday_time_limit", "workday_daily_time"),
                          ("weekend_limit_minutes", "enable_weekend_time_limit", "weekend_daily_time")):
        if key in o:
            v = _limit(o, key)
            changes[en] = v is not None
            changes[mins] = str(v or row.get(mins) or 30)
    for key, fld in (("blocked_sites", "black_website_list"), ("allowed_sites", "white_website_list")):
        if key in o:
            changes[fld] = _keywords(o.get(key), key)
            if len(changes[fld]) > lim["keywords"]:
                plan.errors.append(f"the router allows at most {lim['keywords']} keywords per list")
    if "website_mode" in o:
        mode = str(o.get("website_mode")).lower()
        if mode not in ("block", "allow"):
            raise UsageError("website_mode must be 'block' or 'allow'")
        changes["website_type"] = "white" if mode == "allow" else "black"
    allow_mode = changes.get("website_type", row.get("website_type")) == "white"
    allowed = changes.get("white_website_list", _list(row.get("white_website_list")))
    if allow_mode and not allowed:
        plan.critical_reasons.append("allow-only mode with no allowed keywords blocks EVERY website")
    if any(k.endswith("_list") and k != "client_list" for k in changes):
        plan.warnings.append(KEYWORD_NOTE)
    if not plan.errors:
        plan.add(forms.plan_update(PROFILES, rows, name, changes, label=name))
    return plan
