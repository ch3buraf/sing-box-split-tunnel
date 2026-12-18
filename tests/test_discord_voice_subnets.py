#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tests/test_discord_voice_subnets.py — расщепление CF-срезов голоса Discord (10.12).

Основание: .work/routing-analysis.md — anycast-блоки Cloudflare (162.159.128.0/20,
188.114.96.0/20, 104.29.128.0/19) в blocked-subnets матчат ВЕСЬ трафик по IP,
из-за чего тысячи чужих CF-сайтов (2ip.io = 188.114.97.1) уезжают в тоннель.
Fix (вариант A): срезы вынесены в отдельный ruleset discord-voice-subnets,
который матчится только с network=udp; GitHub-подсети остаются в blocked-subnets.

Тест падает, если:
  * в build-rulesets.py CF-срезы не вынесены из GITHUB_TUNNEL/EXTRA-подсетей;
  * discord-voice-subnets.json отсутствует или содержит не ровно 3 CF-среза;
  * blocked-subnets.json содержит CF-срезы (регресс расщепления);
  * конфиг FINAL: правило udp-restricted не стоит ПЕРЕД blocked-subnets;
  * route.rule_set не декларирует discord-voice-subnets (binary, как blocked-subnets);
  * split-mode.py генерирует правило network=udp (модульная проверка без сети).

Полностью офлайн: ни SSH, ни сети. Работает по локальным файлам out/FINAL/.
"""
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
RS = ROOT / "out" / "FINAL" / "rulesets"
CFG = ROOT / "out" / "FINAL" / "ax3000-config.json"

CF_VOICE = {"162.159.128.0/20", "188.114.96.0/20", "104.29.128.0/19"}
DISCORD_EXTRA = {"34.0.0.0/16"}  # 13.12: Google Cloud — голос Discord (PTR bc.googleusercontent.com)
DISCORD_ALL = CF_VOICE | DISCORD_EXTRA
GITHUB = {"140.82.112.0/20", "143.55.64.0/20", "185.199.108.0/22", "192.30.252.0/22"}


def _load_generated_cfg():
    if not CFG.exists():
        pytest.skip("нет out/FINAL/ax3000-config.json — сначала build-rulesets/add-subscription")
    cfg = json.loads(CFG.read_text(encoding="utf-8"))
    if not (cfg.get("route") or {}).get("rule_set"):
        pytest.skip("конфиг-шаблон без route.rule_set (не собранный FINAL)")
    return cfg


def load_module(name, path):
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def ip_cidrs(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    out = set()
    for r in data.get("rules", []):
        out.update(r.get("ip_cidr", []))
    return out, data


# ─────────────────────────────────── 1. константы сборщика

def test_builder_constants_split():
    """build-rulesets.py: CF-срезы — в DISCORD_VOICE, GitHub — в GITHUB_TUNNEL, без пересечений."""
    brs = load_module("brs_dv", ROOT / "build-rulesets.py")
    assert set(brs.DISCORD_VOICE) == DISCORD_ALL, (
        f"DISCORD_VOICE должен быть ровно {sorted(DISCORD_ALL)}, а не {sorted(brs.DISCORD_VOICE)}"
    )
    assert set(brs.GITHUB_TUNNEL) == GITHUB, (
        f"GITHUB_TUNNEL должен быть {sorted(GITHUB)}, а не {sorted(brs.GITHUB_TUNNEL)}"
    )
    assert not (set(brs.DISCORD_VOICE) & set(brs.GITHUB_TUNNEL)), "срезы не должны пересекаться"
    # CF-срезы больше не добавляются в blocked-subnets через EXTRA_SUBNETS
    assert not (set(brs.EXTRA_SUBNETS) & DISCORD_ALL), (
        "CF-срезы голоса остались в EXTRA_SUBNETS — они попадут в blocked-subnets"
    )


# ─────────────────────────────────── 2. файлы ruleset'ов

def test_discord_voice_ruleset_file():
    """discord-voice-subnets.json существует и содержит CF-срезы + Google-срез голоса."""
    p = RS / "discord-voice-subnets.json"
    if not p.exists():
        pytest.skip("нет сгенерированного discord-voice-subnets.json (python build-rulesets.py)")
    cidrs, data = ip_cidrs(p)
    assert data.get("version") == 3
    assert cidrs == DISCORD_ALL, (
        f"discord-voice-subnets должен содержать {sorted(DISCORD_ALL)}, а содержит {sorted(cidrs)}"
    )


def test_blocked_subnets_no_cf_slices():
    """blocked-subnets.json: GitHub есть, срезов голоса Discord нет."""
    p = RS / "blocked-subnets.json"
    if not p.exists():
        pytest.skip("нет сгенерированного blocked-subnets.json (python build-rulesets.py)")
    cidrs, _ = ip_cidrs(p)
    leaked = cidrs & DISCORD_ALL
    assert not leaked, (
        f"срезы голоса Discord остались в blocked-subnets: {sorted(leaked)} "
        "(2ip.io снова уедет в тоннель)"
    )
    missing_gh = GITHUB - cidrs
    assert not missing_gh, (
        f"GitHub-подсети пропали из blocked-subnets (решение владельца «гит через тоннель»): "
        f"{sorted(missing_gh)}"
    )


# ─────────────────────────────────── 3. конфиг FINAL: порядок правил

def route_rules_with_subnets(cfg):
    """Индексы route-правил, где упоминаются discord-voice-subnets / blocked-subnets."""
    rules = cfg["route"]["rules"]
    dv = [i for i, r in enumerate(rules) if "discord-voice-subnets" in r.get("rule_set", [])]
    bs = [i for i, r in enumerate(rules) if "blocked-subnets" in r.get("rule_set", [])]
    return rules, dv, bs


def test_config_declares_discord_voice_ruleset():
    cfg = _load_generated_cfg()
    tags = {rs["tag"]: rs for rs in cfg["route"]["rule_set"]}
    assert "discord-voice-subnets" in tags, (
        "route.rule_set не декларирует discord-voice-subnets — sing-box не примет правило"
    )
    dv = tags["discord-voice-subnets"]
    assert dv["type"] == "local"
    assert dv["format"] == "binary" and dv["path"].endswith("discord-voice-subnets.srs"), (
        "discord-voice-subnets должен собираться как binary .srs (как blocked-subnets)"
    )


def test_config_udp_rule_before_blocked_subnets():
    """Правило discord-voice (network=udp) стоит ПЕРЕД blocked-subnets."""
    cfg = _load_generated_cfg()
    rules, dv, bs = route_rules_with_subnets(cfg)
    assert dv, "нет route-правила с rule_set discord-voice-subnets"
    assert bs, "нет route-правила с rule_set blocked-subnets"
    dv_rule = rules[dv[0]]
    assert dv_rule.get("network") == "udp", (
        f"правило discord-voice-subnets без network=udp: {dv_rule} — TCP на CF снова уедет в тоннель"
    )
    assert dv_rule.get("outbound") == "proxy"
    assert min(dv) < min(bs), (
        "правило discord-voice-subnets должно стоять ПЕРЕД blocked-subnets "
        "(голос по UDP приоритетнее общей IP-блокировки)"
    )


def test_config_blocked_subnets_rule_all_traffic():
    """blocked-subnets по-прежнему матчит весь трафик (без network-ограничения)."""
    cfg = _load_generated_cfg()
    _rules, _dv, bs = route_rules_with_subnets(cfg)
    r = cfg["route"]["rules"][bs[0]]
    assert "network" not in r, f"у blocked-subnets появилось network-ограничение: {r}"


# ─────────────────────────────────── 4. split-mode: генерация (без сети/файлов)

def test_split_mode_generates_udp_rule():
    """turn_on() генерирует правило {discord-voice, network=udp} перед blocked-subnets."""
    if not (RS / "blocked-subnets.json").exists() and not (RS / "blocked-subnets.srs").exists():
        pytest.skip("нет rule-set'ов — сначала python build-rulesets.py")
    sm = load_module("sm_dv", ROOT / "split-mode.py")
    cfg = {"dns": {"servers": [], "rules": []}, "route": {"rules": []}, "inbounds": []}
    sm.turn_on(cfg)
    rules = cfg["route"]["rules"]
    dv = [i for i, r in enumerate(rules)
          if r.get("rule_set") == sm.DISCORD_VOICE_SETS or "discord-voice-subnets" in r.get("rule_set", [])]
    bs = [i for i, r in enumerate(rules) if "blocked-subnets" in r.get("rule_set", [])]
    assert dv, "turn_on не добавил правило discord-voice-subnets"
    assert rules[dv[0]].get("network") == "udp", (
        f"правило discord-voice без network=udp: {rules[dv[0]]}"
    )
    assert bs and min(dv) < min(bs)
    tags = [rs["tag"] for rs in cfg["route"]["rule_set"]]
    assert "discord-voice-subnets" in tags, "turn_on не декларирует rule_set discord-voice-subnets"
    dv_rs = next(rs for rs in cfg["route"]["rule_set"] if rs["tag"] == "discord-voice-subnets")
    assert dv_rs["format"] == "binary"
    # доменные списки не должны включать ip_cidr-набор
    domain_rule = next(r for r in rules if "ru-blocked" in r.get("rule_set", []))
    assert "discord-voice-subnets" not in domain_rule["rule_set"], (
        "discord-voice-subnets попал в доменное DNS-правило (ip_cidr там запрещён)"
    )
