"""Wi-Fi bands, guest network, smart connect and the Wi-Fi schedule.

Main bands follow the UI: read with ``read_spf`` on ``wireless?form=wireless_<band>`` and
write with ``write_spf`` to the multi-form URL using ``wireless_<band>_<field>`` keys.  The
machine running this server is wired, so Wi-Fi changes cannot cut it off - but they do
disconnect every wireless client.
"""

from __future__ import annotations

import json
import re
from typing import Any

from .. import catalog, forms
from ..safety import Plan
from . import OFF, ON, Ctx, UsageError, is_on, note_refused, onoff, substitute_check

FRIENDLY = {"password": "psk_key", "name": "ssid"}
BOOLISH = {"enable", "hidden", "mu_mimo", "psc", "disabled_all", "redirect"}


def _band_path(band: str) -> str:
    if band in catalog.WIFI_BANDS:
        return f"wireless?form=wireless_{band}"
    raise UsageError(f"band must be one of {list(catalog.WIFI_BANDS)}, guest or guest_access")


def _normalise(settings: dict[str, Any]) -> dict[str, Any]:
    out = {}
    for k, v in settings.items():
        k = FRIENDLY.get(k, k)
        out[k] = onoff(v) if k in BOOLISH else (v if isinstance(v, str) else str(v))
    return out


def wifi_set(ctx: Ctx) -> Plan | dict[str, Any]:
    action = ctx.arg("action", "get")
    band = str(ctx.arg("band", "")) or None
    if action == "get":
        if band in (None, "all"):
            from .core import wifi_view

            return wifi_view(ctx)
        if band == "guest":
            return {"guest": ctx.read(catalog.GUEST_PATH), "access": ctx.read("wireless?form=guest")}
        if band == "guest_access":
            return {"access": ctx.read("wireless?form=guest")}
        return {band: ctx.read(_band_path(band))}
    if action == "smart_connect":
        path = "wireless?form=smart_connect"
        plan = ctx.plan("wifi_set", "change smart connect (one SSID across bands)", path)
        plan.add(forms.plan_write(path, ctx.read(path), {"smart_enable": onoff(ctx.need("enable"))}))
        plan.warnings.append("wireless clients reconnect when smart connect changes")
        return plan
    if action != "set":
        raise UsageError(f"unknown action {action!r}")
    if not band:
        raise UsageError("band is required")
    settings = _normalise(ctx.obj("settings"))
    if ctx.args.get("enable") is not None and band not in ("guest_access",):
        # enable at the top level of action=set means the band on/off (a small model sent exactly this, got
        # "settings required" with an ssid/password example, and filled in ssid/password "dummy").
        settings.setdefault("enable", onoff(ctx.args["enable"]))
    if any("led" in str(k).lower() for k in settings):
        raise UsageError("LEDs are not a Wi-Fi setting: use the tool system action=led (enable=true/false)")
    if not settings:
        raise UsageError("say what to change: enable=false (or settings={\"enable\": \"off\"}) turns the band off; "
                         "settings={\"ssid\": ...} or {\"password\": ...} change ONLY when the user asked for that - "
                         "never fill in a name or password yourself")
    if band == "guest_access":
        path = "wireless?form=guest"
        plan = ctx.plan("wifi_set", "change guest network access/isolation", path)
        plan.add(forms.plan_write(path, ctx.read(path), settings))
        return plan
    if band == "guest":
        sub = str(ctx.arg("guest_band", "all"))
        bands = catalog.GUEST_BANDS if sub == "all" else (sub,)
        if any(b not in catalog.GUEST_BANDS for b in bands):
            raise UsageError(f"guest_band must be one of {list(catalog.GUEST_BANDS)} or all")
        cur = ctx.read(catalog.GUEST_PATH)
        unknown = [k for k in settings if k not in catalog.GUEST_FIELDS
                   and not any(f"guest_{b}_{k}" in cur for b in bands)]
        if unknown:  # never drop a setting silently: the model then reports a change that never happened
            raise UsageError(f"guest Wi-Fi has no setting(s) {unknown}; valid: {sorted(catalog.GUEST_FIELDS)}"
                             + _elsewhere(unknown))
        changes = {f"guest_{b}_{k}": v for b in bands for k, v in settings.items()
                   if f"guest_{b}_{k}" in cur or k in catalog.GUEST_FIELDS}
        plan = ctx.plan("wifi_set", f"change guest Wi-Fi ({sub})", catalog.GUEST_PATH)
        plan.secret_fields = forms.endpoint(catalog.GUEST_PATH).secret_fields
        _check_psk(plan, settings)
        plan.add(forms.plan_write(catalog.GUEST_PATH, cur, changes, label="guest Wi-Fi"))
        return plan
    path = _band_path(band)
    cur = ctx.read(path)
    if "enable" in settings:
        settings["disabled_all"] = OFF if settings["enable"] == ON else ON  # the UI keeps these paired
    smart = is_on(ctx.read("wireless?form=smart_connect").get("smart_enable"))
    plan = ctx.plan("wifi_set", f"change {band} Wi-Fi", path)
    plan.secret_fields = forms.endpoint(path).secret_fields
    _check_psk(plan, settings)
    if settings.get("enable") == OFF and is_on(cur.get("enable")):
        plan.critical_reasons.append(f"turns the {band} radio OFF: every device on it disconnects")
    if {"ssid", "psk_key", "encryption"} & set(settings):
        plan.warnings.append("every device on this band must reconnect (new name/password/security)")
    if smart and band != "2g":
        plan.warnings.append("smart connect is ON: the router may apply 2.4 GHz settings to all bands")
    plan.add(forms.plan_write(path, cur, settings, label=f"{band} Wi-Fi"))
    return plan


def _elsewhere(keys: list[str]) -> str:
    from .hints import guess_tool

    if {"isolate", "access", "isolation"} & set(keys):
        # LM Studio (Bonsai 27B): tried band=guest settings={"isolate": false} twice, then access_control, the
        # journal and system info before finding band=guest_access.
        return ('. Guest isolation is band=guest_access: {"action": "set", "band": "guest_access", '
                '"settings": {"isolate": "off"}} (or "on")')

    tool = next((guess_tool(k) for k in keys if guess_tool(k) and not guess_tool(k).startswith("wifi_set")), None)
    return f". For that, use the tool: {tool}" if tool else ""


def _check_psk(plan: Plan, settings: dict[str, Any]) -> None:
    psk = settings.get("psk_key")
    if psk is not None and not 8 <= len(str(psk)) <= 63:
        plan.errors.append("Wi-Fi password must be 8-63 characters")


# --------------------------------------------------------------------------- schedule
SCHED = "wireless_schedule_v2?form=settings"
DAYS = ("sun", "mon", "tue", "wed", "thu", "fri", "sat")


RULE_KEYS = {"start", "end", "days", "bands", "enable"}


def _schedule_row(r: dict[str, Any], base: dict[str, Any] | None = None) -> dict[str, Any]:
    # Never invent a schedule: Gemma 12B sent a nested/garbled rule and got the built-in default 23:00-07:00 on every
    # day, "DONE AND VERIFIED"; another call left out days and got every day.  Unknown fields are refused, and a NEW
    # rule must say start, end and days.
    unknown = sorted(str(k) for k in r if k not in RULE_KEYS)
    if unknown:
        raise UsageError(f"unknown rule field(s) {unknown}; a rule is {{start 'HH:MM', end 'HH:MM', days [sun..sat]}} "
                         "(plus optional bands, enable)")
    r = {k: (f"{v:02d}:00" if k in ("start", "end") and isinstance(v, int) and not isinstance(v, bool) else v)
         for k, v in r.items()}
    missing = [k for k in ("start", "end", "days") if k not in r] if base is None else []
    row = dict(base or {"key": "", "enable": True, "repeat_days": ",".join(DAYS), "time_start": "23:00",
                        "time_end": "07:00", "band_list": ",".join(catalog.WIFI_BANDS), "next_time": "off"})
    if "days" in r:
        days = r["days"] if isinstance(r["days"], list) else str(r["days"]).split(",")
        if any(not isinstance(d, str) for d in days):  # Gemma 12B sent [1, 2, 3, 4, 5]: 0 or 1 = Sunday? never guess
            raise UsageError(f"days must be day names like ['sun','mon','tue','wed','thu'], not numbers ({days})")
        days = [d.strip().lower()[:3] for d in days if d.strip()]
        bad = [d for d in days if d not in DAYS]
        if bad or not days:
            raise UsageError(f"days must be from {DAYS}")
        row["repeat_days"] = ",".join(d for d in DAYS if d in days)
    for src, dst in (("start", "time_start"), ("end", "time_end")):
        if src in r:
            v = str(r[src])
            hh, _, mm = v.partition(":")
            if not (hh.isdigit() and mm.isdigit() and int(hh) < 24 and int(mm) < 60):
                raise UsageError(f"{src} must be HH:MM (24h)")
            row[dst] = f"{int(hh):02d}:{int(mm):02d}"
    if "bands" in r:
        bands = r["bands"] if isinstance(r["bands"], list) else str(r["bands"]).split(",")
        if {str(b).lower() for b in bands} & {"all", "both"}:  # models write "all" (seen live, Qwen 9B)
            bands = list(catalog.WIFI_BANDS)
        if any(b not in catalog.WIFI_BANDS for b in bands):
            raise UsageError(f"bands must be from {catalog.WIFI_BANDS}")
        row["band_list"] = ",".join(bands)
    if "enable" in r:
        row["enable"] = bool(r["enable"])
    if missing:  # after the format checks, so a malformed value is reported as such
        raise UsageError(f"a new rule needs {missing}: e.g. start '23:00', end '06:00', days ['sun','mon','tue',"
                         "'wed','thu']. If the user did not say which days, ask them (all days = sun..sat)")
    return row


SCHED_V1 = "wireless?form=wireless_schedule"


def _v1_rules(st: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for i, entry in enumerate(st.get("list") if isinstance(st.get("list"), list) else []):
        days, _, span = str(entry).partition(":")
        try:
            start, end = json.loads(span)
        except (ValueError, TypeError):
            start = end = None
        out.append({"key": str(i), "repeat_days": days,
                    "time_start": f"{int(start):02d}:00" if start is not None else None,
                    "time_end": f"{int(end):02d}:00" if end is not None else None, "raw": entry})
    return out


def _v1_entry(rule: dict[str, Any], base: dict[str, Any] | None = None, ctx: Ctx | None = None) -> str:
    # Whole hours first: a band complaint must never hide it (Qwen 9B then picked 23:00 for "10:30" silently).
    for k in ("start", "end"):
        if k in rule and not isinstance(rule[k], int) and not re.fullmatch(r"\s*\d{1,2}(:00)?\s*", str(rule[k])):
            if ctx is not None:
                note_refused(ctx, "wifi_schedule", f"Wi-Fi off from {rule.get('start')} to {rule.get('end')}")
            raise UsageError(f"this router's Wi-Fi schedule works in whole hours only, so {rule[k]!r} cannot be set. "
                             "Ask the user which whole hour to use instead (e.g. the hour before or after) - do not "
                             "choose one yourself")
    bands = rule.get("bands")
    if bands is not None:
        bl = {str(b).lower() for b in (bands if isinstance(bands, list) else str(bands).split(","))}
        if not ({"all", "both"} & bl or {"2g", "5g"} <= bl):  # all of this router's bands = the only choice
            raise UsageError("not supported by this tool on this router: its Wi-Fi schedule turns off ALL bands "
                             "together, so one band alone cannot be scheduled. Leave 'bands' out for all bands")
    # rule.enable means nothing on this form (rules are active while the schedule is on).  Gemma E4B sent
    # enable=false meaning "Wi-Fi OFF", got a refusal, gave up and claimed success: ignore it instead (noted below).
    rule = {k: (f"{int(str(v).split(':')[0]):02d}:00" if k in ("start", "end") and str(v).split(':')[0].strip().isdigit()
                else v) for k, v in rule.items()}
    row = _schedule_row({k: v for k, v in rule.items() if k not in ("enable", "bands")},
                        base={"repeat_days": base["repeat_days"], "time_start": base["time_start"],
                              "time_end": base["time_end"]} if base else None)
    hours = []
    for k in ("time_start", "time_end"):
        hh, _, mm = row[k].partition(":")
        if mm != "00":
            raise UsageError("this router's Wi-Fi schedule works in whole hours only (e.g. '23:00'). Ask the user "
                             "which whole hour to use instead - do not choose one yourself")
        hours.append(int(hh))
    return f"{row['repeat_days']}:[{hours[0]},{hours[1]}]"


def _wifi_schedule_v1(ctx: Ctx) -> Plan | dict[str, Any]:
    """Older schedule form (AX1300 fw 1.5.4): one list of 'days:[from,to]' Wi-Fi OFF periods + enable."""
    action = ctx.arg("action", "get")
    st = dict(ctx.read(SCHED_V1))
    st["list"] = st.get("list") if isinstance(st.get("list"), list) else []  # {} when empty
    rules = _v1_rules(st)
    if action == "get":
        return {"enabled": st.get("enable"), "rules": rules,
                "meaning": "each rule is a period when Wi-Fi is OFF (time_start -> time_end on repeat_days), all "
                           "bands; whole hours only"}
    def said(entry: str) -> str:
        days, _, span = entry.partition(":")
        a, b = json.loads(span)
        return f"Wi-Fi off {int(a):02d}:00-{int(b):02d}:00 on {days}"

    plan = ctx.plan("wifi_schedule", f"{action} the Wi-Fi off-schedule", SCHED_V1)
    if action in ("enable", "disable"):
        plan.add(forms.plan_write(SCHED_V1, st, {"enable": action == "enable"}))
        return plan
    entries = list(st["list"])
    if action == "add":
        entries.append(_v1_entry(ctx.obj("rule"), ctx=ctx))
        plan.summary = f"add schedule rule: {said(entries[-1])}"
    else:
        key = str(ctx.need("key"))
        if not key.isdigit() or int(key) >= len(entries):
            raise UsageError(f"no schedule rule with key {key!r} (see action=get)")
        if action == "update":
            entries[int(key)] = _v1_entry(ctx.obj("rule"), base=rules[int(key)], ctx=ctx)
            plan.summary = f"change schedule rule {key} to: {said(entries[int(key)])}"
        elif action == "remove":
            plan.summary = f"remove schedule rule {key} ({rules[int(key)]['raw']})"
            entries.pop(int(key))
        else:
            raise UsageError(f"unknown action {action!r}")
    plan.add(forms.plan_write(SCHED_V1, st, {"list": entries}))
    if action in ("add", "update"):
        substitute_check(ctx, "wifi_schedule", plan, said(entries[-1] if action == "add" else entries[int(key)]))
    if action in ("add", "update") and "enable" in ctx.obj("rule"):
        plan.warnings.append("'enable' inside the rule is ignored on this router: every rule is active while the "
                             "schedule is on (each rule is a time when Wi-Fi is OFF)")
    if action == "add" and st.get("enable") != "on":
        # A rule on a switched-off schedule does nothing; Gemma E4B told the user "scheduled" twice.  Turn it on in
        # the same change (the web UI saves the list and the switch separately - so does this, as two requests).
        plan.add(forms.plan_write(SCHED_V1, {**st, "list": entries}, {"enable": True}))
        plan.summary += " and switch the schedule on"
    return plan


def wifi_schedule(ctx: Ctx) -> Plan | dict[str, Any]:
    from ..transport import RouterError, is_absent

    try:
        ctx.read(SCHED)
    except RouterError as exc:
        if not is_absent(exc):
            raise
        try:
            ctx.read(SCHED_V1)
        except RouterError:
            raise exc from None
        return _wifi_schedule_v1(ctx)
    return _wifi_schedule_v2(ctx)


def _wifi_schedule_v2(ctx: Ctx) -> Plan | dict[str, Any]:
    action = ctx.arg("action", "get")
    st = ctx.read(SCHED)
    if action == "get":
        return {"enabled": st.get("enable"), "max_rules": st.get("max_rules"), "rules": ctx.rows(SCHED),
                "meaning": "each rule is a period when Wi-Fi is OFF (time_start -> time_end on repeat_days)"}
    if action in ("enable", "disable"):
        plan = ctx.plan("wifi_schedule", f"{action} the Wi-Fi off-schedule", SCHED)
        plan.add(forms.plan_write(SCHED, st, {"enable": action == "enable"}))
        return plan
    rows = ctx.rows(SCHED)
    if action == "add":
        row = _schedule_row(ctx.obj("rule"))
        plan = ctx.plan("wifi_schedule", f"Wi-Fi off {row['time_start']}-{row['time_end']} on {row['repeat_days']}", SCHED)
        if st.get("max_rules") and len(rows) >= int(st["max_rules"]):
            plan.errors.append(f"the router allows at most {st['max_rules']} schedule rules")
        else:
            plan.add(forms.plan_insert(SCHED, row))
        return plan
    key = ctx.need("key")
    if action == "update":
        hits = [r for r in rows if str(r.get("key")) == str(key)]
        if not hits:
            raise UsageError(f"no schedule rule with key {key!r}")
        new = _schedule_row(ctx.obj("rule"), base=hits[0])
        plan = ctx.plan("wifi_schedule", f"update schedule rule {key}", SCHED)
        plan.add(forms.plan_update(SCHED, rows, key, {k: v for k, v in new.items() if k != "key"}))
        return plan
    if action == "remove":
        plan = ctx.plan("wifi_schedule", f"remove schedule rule {key}", SCHED)
        plan.add(forms.plan_remove(SCHED, rows, key))
        return plan
    raise UsageError(f"unknown action {action!r}")
