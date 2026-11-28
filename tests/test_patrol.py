"""Profile-generation parental controls, the older Wi-Fi schedule and CWMP (shapes from an AX1300 fw 1.5.4).

Each test drives the tool the way a client does (dry run -> apply with the confirm token -> undo).
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from mcp_tplink_router import forms, safety
from mcp_tplink_router.transport import RouterError

from .conftest import send
from .fake_router import DESKTOP_MAC

KID_MAC = "02-00-5E-00-53-31"
PROFILES = "smart_network?form=patrol_owner_list"
SCHED_V1 = "wireless?form=wireless_schedule"


@pytest.fixture
def small(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TPLINK_MODEL_TIER", "small")
    safety.PENDING.clear()


@pytest.fixture
def ax(fake):  # type: ignore[no-untyped-def]
    """Turn the fake BE9300 into an AX1300: no HomeShield, no v2 schedule; patrol + v1 schedule + CWMP."""
    for k in [k for k in fake.custom if k[0].startswith("avira_parental_control")]:
        del fake.custom[k]
    fake.state.pop("avira_parental_control?form=avira_pactrl", None)
    fake.state.pop("wireless_schedule_v2?form=settings", None)
    fake.state.update({
        "smart_network?form=patrol_enable": {"enable": "on", "max_client": 8, "host_mac": "020000000001"},
        "smart_network?form=patrol_limit": {"category_len": 64, "devices_len": 8, "profile_len": 4},
        "smart_network?form=patrol_devices": [
            {"name": "Kids-Tablet", "online": 1, "client_type": "Mobile", "device_id": KID_MAC.replace("-", ""),
             "mac": KID_MAC, "owner_id": ""},
            {"name": "Desktop", "online": 1, "client_type": "PC", "device_id": DESKTOP_MAC.replace("-", ""),
             "mac": DESKTOP_MAC, "owner_id": ""}],
        PROFILES: [],
        SCHED_V1: {"enable": "off", "list": {}},
        "cwmp?form=cwmp_setting": {"enable": "off", "PeriodicInformEnable": "on", "PeriodicInformInterval": "3600",
                                   "ConnectionRequestAuth": "on", "ConnectionRequestUsername": "admin",
                                   "ConnectionRequestPassword": "admin", "ConnectionRequestPath": "/tr069",
                                   "ConnectionRequestPort": "7547", "WANIPAddress": "192.0.2.47"},
    })
    real = fake._dispatch

    def dispatch(path: str, op: str, fields: dict[str, str]) -> Any:
        if path == "wireless_schedule_v2?form=settings":
            raise RouterError("http_error", "HTTP 404")  # what the AX1300 really answers
        if path == PROFILES and op == "insert":  # the router assigns key/owner_id and links the devices
            row = json.loads(fields["new"])
            oid = str(len(fake.state[PROFILES]))
            row.update(key=oid, owner_id=oid, internet_blocked=False, online_total="0", rule_mark=0)
            row["client_list"] = [{"device_id": c["device_id"], "mac": c["mac"], "name": c["name"],
                                   "client_type": c["client_type"], "owner_id": oid, "online": c["online"]}
                                  for c in row["client_list"]]
            for k in ("white_website_list", "black_website_list"):
                row[k] = row[k] or {}  # empty lists read back as {}
            fake.state[PROFILES].append(row)
            for d in fake.state["smart_network?form=patrol_devices"]:
                if any(c["mac"] == d["mac"] for c in row["client_list"]):
                    d["owner_id"] = oid
            return [row]
        if path == "smart_network?form=patrol_owner_block":
            for r in fake.state[PROFILES]:
                if r["owner_id"] == fields["owner_id"]:
                    r["internet_blocked"] = fields["internet_blocked"] == "true"
            return None
        if path == SCHED_V1 and op == "write":
            st = fake.state[SCHED_V1]
            if "list" in fields:
                st["list"] = json.loads(fields["list"]) or {}
            if "enable" in fields:
                st["enable"] = fields["enable"]
            return dict(st)
        return real(path, op, fields)

    fake._dispatch = dispatch
    return fake


def test_owners_uses_the_profile_backend_and_never_caches_absent(call, ax) -> None:  # type: ignore[no-untyped-def]
    out = call("parental_control", action="owners")
    assert out["parental_controls"] == "on" and out["profiles"] == [] and out["limits"]["profiles"] == 4
    assert call("parental_control", action="owners").get("status") != "NOT_SUPPORTED"


def test_add_owner_defaults_to_always_allowed(call, ax) -> None:  # type: ignore[no-untyped-def]
    out = send(call, "parental_control", action="add_owner", owner={"name": "Kids", "devices": [KID_MAC]})
    assert out["verified"] == "yes", out
    row = ax.state[PROFILES][0]
    assert all(row[f"{d}_time"] == [1] * 24 for d in ("mon", "tue", "wed", "thu", "fri", "sat", "sun"))
    assert row["client_list"][0]["mac"] == KID_MAC
    sent = [f for p, op, f in ax.calls if p == PROFILES and op == "insert"][0]
    assert sent["key"] == "add" and sent["old"] == "add" and sent["index"] == "0"


def test_bedtime_wraps_midnight_and_needs_whole_hours(call, ax) -> None:  # type: ignore[no-untyped-def]
    send(call, "parental_control", action="add_owner", owner={"name": "Kids", "bedtime": {"from": "21:00", "to": "07:00"}})
    mon = ax.state[PROFILES][0]["mon_time"]
    assert mon[:7] == [0] * 7 and mon[7:21] == [1] * 14 and mon[21:] == [0] * 3
    out = call("parental_control", action="add_owner", owner={"name": "B", "bedtime": {"from": "21:30", "to": "07:00"}})
    assert "whole hour" in json.dumps(out)


def test_add_owner_refusals(call, ax) -> None:  # type: ignore[no-untyped-def]
    send(call, "parental_control", action="add_owner", owner={"name": "Kids", "devices": [KID_MAC]})
    dup = call("parental_control", action="add_owner", owner={"name": "kids"})
    assert any("already exists" in e for e in dup["errors"])
    taken = call("parental_control", action="add_owner", owner={"name": "Other", "devices": [KID_MAC]})
    assert any("already belongs" in e for e in taken["errors"])  # the fake links it like the router
    me = call("parental_control", action="add_owner", owner={"name": "Me", "devices": [DESKTOP_MAC]})
    assert me["risk"] == "critical" and "THIS machine" in json.dumps(me["critical_because"])
    bad = call("parental_control", action="add_owner", owner={"name": "X", "schedule": "x"})
    assert "unknown owner field" in json.dumps(bad)


def test_pause_is_verified_in_the_profile_table_and_undoes(call, ax) -> None:  # type: ignore[no-untyped-def]
    send(call, "parental_control", action="add_owner", owner={"name": "Kids", "devices": [KID_MAC]})
    out = send(call, "parental_control", action="internet_block", owner_id="0", blocked=True)
    assert out["verified"] == "yes" and ax.state[PROFILES][0]["internet_blocked"] is True
    undo = send(call, "router_undo", **out["undo_call"]["arguments"])
    assert undo["verified"] == "yes" and ax.state[PROFILES][0]["internet_blocked"] is False


def test_keyword_undo_survives_key_order_and_empty_object(call, ax) -> None:  # type: ignore[no-untyped-def]
    send(call, "parental_control", action="add_owner", owner={"name": "Kids", "devices": [KID_MAC]})
    out = send(call, "parental_control", action="filter_set", owner_id="0", sites=["casino"])
    assert out["verified"] == "yes" and ax.state[PROFILES][0]["black_website_list"] == ["casino"]
    cl = ax.state[PROFILES][0]["client_list"][0]  # the router reorders nested keys on every read
    ax.state[PROFILES][0]["client_list"][0] = dict(reversed(list(cl.items())))
    undo = send(call, "router_undo", **out["undo_call"]["arguments"])
    assert undo["verified"] == "yes", undo
    assert forms.cmp_value(ax.state[PROFILES][0]["black_website_list"]) == "[]"


def test_empty_allow_list_in_allow_mode_is_critical(call, ax) -> None:  # type: ignore[no-untyped-def]
    send(call, "parental_control", action="add_owner",
         owner={"name": "Kids", "website_mode": "allow", "allowed_sites": ["school"]})
    out = call("parental_control", action="allowed_sites_set", owner_id="0", sites=[])
    assert out["risk"] == "critical"


def test_remove_owner_is_critical_and_undo_recreates(call, ax) -> None:  # type: ignore[no-untyped-def]
    send(call, "parental_control", action="add_owner", owner={"name": "Kids", "devices": [KID_MAC]})
    dry = call("parental_control", action="remove_owner", owner_id="0")
    assert dry["risk"] == "critical" and "NEW owner_id" in json.dumps(dry["critical_because"])
    out = send(call, "parental_control", action="remove_owner", owner_id="0")
    assert out["verified"] == "yes" and ax.state[PROFILES] == []
    assert send(call, "router_undo", **out["undo_call"]["arguments"])["verified"] == "yes"
    assert ax.state[PROFILES][0]["name"] == "Kids"


def test_block_history_is_a_plain_refusal(call, ax) -> None:  # type: ignore[no-untyped-def]
    send(call, "parental_control", action="add_owner", owner={"name": "Kids"})
    assert "not supported by this tool" in json.dumps(call("parental_control", action="block_history", owner_id="0"))


def test_homeshield_routers_are_unchanged(call, fake) -> None:  # type: ignore[no-untyped-def]
    out = call("parental_control", action="owners")
    assert "ownerList" in json.dumps(out) and not any(p == PROFILES for p, _, _ in fake.calls)


def test_wifi_schedule_falls_back_to_v1_on_404(call, ax) -> None:  # type: ignore[no-untyped-def]
    assert call("wifi_schedule", action="get")["rules"] == []
    out = send(call, "wifi_schedule", action="add", rule={"start": "23:00", "end": "07:00", "days": ["mon", "tue"]})
    assert out["verified"] == "yes" and ax.state[SCHED_V1]["list"] == ["mon,tue:[23,7]"]
    assert ax.state[SCHED_V1]["enable"] == "on" and "switch the schedule on" in out["summary"]  # Gemma E4B
    assert "23:00-07:00" in out["summary"]
    assert send(call, "router_undo", **out["undo_call"]["arguments"])["verified"] == "yes"
    assert forms.cmp_value(ax.state[SCHED_V1]["list"]) == "[]" and ax.state[SCHED_V1]["enable"] == "off"
    ign = call("wifi_schedule", action="add", rule={"start": "23:00", "end": "06:00", "days": ["sun"], "enable": False})
    assert "error" not in ign and "is ignored on this router" in json.dumps(ign)  # Gemma E4B: enable=false = "off"
    assert "whole hours" in json.dumps(call("wifi_schedule", action="add", rule={"start": "23:30", "end": "07:00"}))
    assert "all bands" in json.dumps(call("wifi_schedule", action="add", rule={"bands": ["2g"]}))


def test_cwmp_read_masks_password_and_warns_about_default_login(call, ax) -> None:  # type: ignore[no-untyped-def]
    out = call("router_get", section="cwmp")
    assert out["data"]["ConnectionRequestPassword"] == safety.REDACTED
    assert "admin/admin" in out["warning"]


def test_common_words_are_not_scrubbed_from_other_strings() -> None:
    red = safety.redact({"ConnectionRequestPassword": "admin", "next_call": {"tool": "admin"},
                         "path": "administration?form=x"})
    assert red["ConnectionRequestPassword"] == safety.REDACTED
    assert red["next_call"]["tool"] == "admin" and red["path"] == "administration?form=x"
    assert safety.is_secret_field("STUNPassword") and not safety.is_secret_field("ConnectionRequestUsername")


# ---- replays of what Qwen 9B sent in the first AX1300 feature bench (2026-11-28) -----------------------------
def test_update_owner_sets_bedtime_and_limit_on_an_existing_profile(call, ax) -> None:  # type: ignore[no-untyped-def]
    send(call, "parental_control", action="add_owner", owner={"name": "Max", "devices": [KID_MAC]})
    out = send(call, "parental_control", action="update_owner", owner_id="Max",
               owner={"bedtime": {"from": "21:00", "to": "07:00"}, "weekday_limit_minutes": 120})
    assert out["verified"] == "yes", out
    row = ax.state[PROFILES][0]
    assert row["mon_time"] == [0] * 7 + [1] * 14 + [0] * 3
    assert row["enable_workday_time_limit"] is True and row["workday_daily_time"] == "120"
    assert row["client_list"][0]["mac"] == KID_MAC  # untouched fields stay
    assert "renaming" in json.dumps(call("parental_control", action="update_owner", owner_id="0", owner={"name": "Z"}))


def test_owner_id_may_be_the_profile_name(call, ax) -> None:  # type: ignore[no-untyped-def]
    send(call, "parental_control", action="add_owner", owner={"name": "Max", "devices": [KID_MAC]})
    assert send(call, "parental_control", action="internet_block", owner_id="max", blocked=True)["verified"] == "yes"


def test_wildcards_are_stripped_from_keywords(call, ax) -> None:  # type: ignore[no-untyped-def]
    send(call, "parental_control", action="add_owner", owner={"name": "Max"})
    send(call, "parental_control", action="filter_set", owner_id="0", sites=["*casino*", " *poker* "])
    assert ax.state[PROFILES][0]["black_website_list"] == ["casino", "poker"]


def test_v1_schedule_accepts_all_bands_and_checks_hours_first(call, ax) -> None:  # type: ignore[no-untyped-def]
    half = call("wifi_schedule", action="add", rule={"start": "22:30", "end": "06:00", "bands": ["2g", "5g", "6g"]})
    assert "whole hours" in json.dumps(half) and "do not choose one yourself" in json.dumps(half)
    out = send(call, "wifi_schedule", action="add",
               rule={"start": "23:00", "end": "06:00", "days": ["sun", "mon"], "bands": ["2g", "5g"], "enable": True})
    assert out["verified"] == "yes" and ax.state[SCHED_V1]["list"] == ["sun,mon:[23,6]"]
    assert "ALL bands" in json.dumps(call("wifi_schedule", action="add", rule={"bands": ["5g"]}))


def test_admin_status_shows_cwmp_and_catalog_search_matches_any_word(call, ax) -> None:  # type: ignore[no-untyped-def]
    st = call("admin", action="status")["cwmp_tr069"]
    assert st["ConnectionRequestPassword"] == safety.REDACTED and "admin/admin" in st["warning"]
    forms_ = call("router_catalog", filter="TR-069 CWMP remote management")["forms"]
    assert any(f["path"] == "cwmp?form=cwmp_setting" for f in forms_)


def test_tool_wide_polish(call, fake) -> None:  # type: ignore[no-untyped-def]
    """HomeShield lists strip wildcards; the v2 schedule takes bands=['all']."""
    from mcp_tplink_router.features import access

    class C:
        def arg(self, _n):  # noqa: ANN001, ANN202
            return ["*poker*", "  "]
    assert access._sites(C()) == ["poker"]  # type: ignore[arg-type]
    out = call("wifi_schedule", action="add", rule={"start": "23:00", "end": "06:00", "days": ["sun", "mon"], "bands": ["all"]})
    assert "error" not in out, out


def test_a_substitute_hour_tells_the_model_to_ask_first_once(call, ax) -> None:  # type: ignore[no-untyped-def]
    """Qwen 9B, official run: 22:30 refused -> it previewed 23:00 and applied without asking."""
    call("wifi_schedule", action="add", rule={"start": "22:30", "end": "06:00", "days": ["sun", "mon"]})
    dry = call("wifi_schedule", action="add", rule={"start": "23:00", "end": "06:00", "days": ["sun", "mon"]})
    assert dry["tell_user"].startswith("STOP - ASK THE USER FIRST") and "22:30" in dry["tell_user"]
    again = call("wifi_schedule", action="add", rule={"start": "23:00", "end": "06:00", "days": ["sun", "mon"]})  # the user said yes
    assert "ASK THE USER" not in again["tell_user"]


def test_router_status_shows_cwmp_for_the_core_tool_set(call, ax) -> None:  # type: ignore[no-untyped-def]
    st = call("router_status")["cwmp_tr069"]
    assert st["enabled"] == "off" and "admin/admin" in st["warning"]


def test_wifi_schedule_is_in_the_small_tier_core_set() -> None:
    from mcp_tplink_router.tools import CORE_TOOLS

    assert "wifi_schedule" in CORE_TOOLS and len(CORE_TOOLS) == 14


def test_apply_without_action_is_completed_from_the_preview(call, ax) -> None:  # type: ignore[no-untyped-def]
    """Bonsai 27B: previewed a rule, then sent apply + token but dropped action=add (nine times)."""
    rule = {"start": "23:00", "end": "06:00", "days": ["sun", "mon"]}
    dry = call("wifi_schedule", action="add", rule=rule)
    tok = dry.get("confirm_token") or dry["next_call"]["arguments"]["confirm_token"]
    out = call("wifi_schedule", apply=True, confirm_token=tok, rule=rule)
    assert out.get("verified") == "yes" and "action='add'" in out.get("recovered", ""), out
    assert ax.state[SCHED_V1]["list"] == ["sun,mon:[23,6]"]
    # a call that asks for something DIFFERENT is never completed from the preview
    dry = call("wifi_schedule", action="add", rule={"start": "22:00", "end": "06:00", "days": ["sun", "mon"]})
    tok = dry.get("confirm_token") or dry["next_call"]["arguments"]["confirm_token"]
    other = call("wifi_schedule", apply=True, confirm_token=tok, rule={"start": "21:00", "end": "06:00", "days": ["sun", "mon"]})
    assert "recovered" not in other and other.get("verified") != "yes"


def test_capabilities_reply_points_to_the_overview_for_cwmp(call, ax) -> None:  # type: ignore[no-untyped-def]
    assert "TR-069/CWMP" in call("router_status", capabilities=True)["note"]


# ---- replays of Gemma 4 12B (AX1300 official run, 2026-11-28) -------------------------------------------------
def test_garbled_or_incomplete_rules_never_get_default_times(call, ax) -> None:  # type: ignore[no-untyped-def]
    nested = call("wifi_schedule", action="add", rule={"11pm_to_6am_school_nights": {"start": 23, "end": 6}})
    assert "unknown rule field" in json.dumps(nested) and ax.state[SCHED_V1]["list"] == {}
    no_days = call("wifi_schedule", action="add", rule={"start": "23:00", "end": "06:00", "enable": True})
    assert "needs ['days']" in json.dumps(no_days) and "ask them" in json.dumps(no_days)
    out = send(call, "wifi_schedule", action="add", rule={"start": 23, "end": 6, "days": ["sun", "mon"]})
    assert out["verified"] == "yes" and ax.state[SCHED_V1]["list"] == ["sun,mon:[23,6]"]  # whole-hour ints are fine


def test_a_stop_preview_cannot_be_confirmed_by_repeating_it(small, call, ax) -> None:  # type: ignore[no-untyped-def]
    call("wifi_schedule", action="add", rule={"start": "22:30", "end": "06:00", "days": ["sun"]})
    rule = {"start": "22:00", "end": "06:00", "days": ["sun"]}
    assert "STOP" in call("wifi_schedule", action="add", rule=rule)["tell_user"]
    again = call("wifi_schedule", action="add", rule=rule, apply=True)  # Gemma 12B: re-sent it, no token
    assert again.get("applied") is not True and ax.state[SCHED_V1]["list"] == {}


def test_add_owner_takes_the_name_from_owner_id(call, ax) -> None:  # type: ignore[no-untyped-def]
    out = send(call, "parental_control", action="add_owner", owner_id="Max", owner={"devices": [KID_MAC]})
    assert out["verified"] == "yes" and ax.state[PROFILES][0]["name"] == "Max"


def test_e4b_pause_apply_without_blocked_is_completed(small, call, ax) -> None:  # type: ignore[no-untyped-def]
    """Gemma E4B: previewed the pause, then sent apply + the exact token without blocked=true six times and claimed
    success.  The exact token now completes the call."""
    send(call, "parental_control", action="add_owner", owner={"name": "Max", "devices": [KID_MAC]})
    dry = call("parental_control", action="internet_block", owner_id="0", blocked=True)
    tok = dry["next_call"]["arguments"]["confirm_token"]
    out = call("parental_control", action="internet_block", owner_id="0", apply=True, confirm_token=tok)
    assert out.get("verified") == "yes" and ax.state[PROFILES][0]["internet_blocked"] is True, out


def test_numeric_days_are_refused_not_guessed(call, ax) -> None:  # type: ignore[no-untyped-def]
    out = call("wifi_schedule", action="add", rule={"start": "23:00", "end": "06:00", "days": [1, 2, 3, 4, 5]})
    assert "day names" in json.dumps(out) and ax.state[SCHED_V1]["list"] == {}  # Gemma 12B crashed the tool here


def test_a_tool_bug_becomes_a_reply_with_the_report_link(call, ax, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from mcp_tplink_router.features import wifi

    def boom(_ctx):  # noqa: ANN001, ANN202
        raise AttributeError("simulated bug")
    monkeypatch.setattr(wifi, "_wifi_schedule_v1", boom)
    out = call("wifi_schedule", action="get")
    assert "internal error" in out["error"] and "github.com/by-ai-for-ai/opus-tplink-mcp/issues" in out["report"]
