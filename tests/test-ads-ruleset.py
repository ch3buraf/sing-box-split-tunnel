import importlib.util
import json
import os
import pathlib
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
RS = ROOT / 'out' / 'FINAL' / 'rulesets'
CFG = ROOT / 'out' / 'FINAL' / 'ax3000-config.json'
SB_LOCAL = ROOT / 'out' / 'sing-box-1.14.4-windows' / 'sing-box.exe'

MAX_DOMAINS = 20000          # лимит задания (п.1)
MAX_SRS_BYTES = 250 * 1024   # лимит размера .srs (п.1)

spec = importlib.util.spec_from_file_location('brs', ROOT / 'build-rulesets.py')
brs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(brs)


def load_json(path):
    return json.loads(pathlib.Path(path).read_text(encoding='utf-8'))


def rule_entries(data):
    """Все значения правил rule-set'а: [(ключ, [значения...]), ...]."""
    out = []
    for r in data.get('rules', []):
        for k, v in r.items():
            out.append((k, v))
    return out


def owner_domains():
    """Зоны из ручных списков владельца (user-direct.json / user-tunnel.json)."""
    doms = set()
    for name in ('user-direct.json', 'user-tunnel.json'):
        for _k, vals in rule_entries(load_json(RS / name)):
            doms.update(str(v).lower().lstrip('.') for v in vals)
    return doms


def forbidden_domains():
    """Домены, которых не должно быть в списке блокировки (задание п.5)."""
    return set(brs.ADS_PROTECTED) | owner_domains()


def ads_violations(domains):
    """Список нарушений списка блокировки. Пустой список — всё в порядке."""
    bad = []
    forbidden = forbidden_domains()
    allowed = set(brs.ADS_ALLOWED_UNDER_PROTECTED)
    for d in domains:
        if d in forbidden:
            bad.append(f'в списке запрещённый домен: {d}')
        if d not in allowed:
            for z in forbidden:
                if d.endswith('.' + z):
                    bad.append(f'поддомен защищённой зоны {z}: {d}')
        for z in forbidden:
            if z.endswith('.' + d):
                bad.append(f'запись {d} накрывает защищённый домен {z}')
    if len(domains) > MAX_DOMAINS:
        bad.append(f'доменов {len(domains)} > лимита {MAX_DOMAINS}')
    return bad


def rule_key_violations(data):
    """Нарушения по типам правил: в списке блокировки допустимы только домены."""
    bad = []
    for k, _v in rule_entries(data):
        if k not in ('domain', 'domain_suffix'):
            bad.append(f'не доменное правило: {k}')
    return bad


def ads_domains():
    data = load_json(RS / 'ads.json')
    doms = []
    for _k, vals in rule_entries(data):
        doms.extend(str(v).lower() for v in vals)
    return data, doms


def test_ads_ruleset_exists_and_only_domains():
    data, doms = ads_domains()
    assert data.get('version') == 3
    keys = {k for k, _v in rule_entries(data)}
    assert keys, 'ads.json без правил'
    assert rule_key_violations(data) == []
    assert keys <= {'domain', 'domain_suffix'}, f'не только домены: {keys}'
    assert 'ip_cidr' not in keys and 'ip_cidr' not in json.dumps(data)


def test_ads_domain_count_within_limit():
    _data, doms = ads_domains()
    assert 0 < len(doms) <= MAX_DOMAINS
    assert len(doms) == len(set(doms))


def test_ads_has_no_forbidden_domains():
    _data, doms = ads_domains()
    assert ads_violations(doms) == []


def test_ads_meta_present_and_complete():
    meta = load_json(RS / 'ads.meta.json')
    for key in ('sources', 'date', 'domains', 'bytes'):
        assert key in meta, f'в ads.meta.json нет {key}'
    assert meta['sources'], 'источники не указаны'
    for s in meta['sources']:
        assert s.get('url', '').startswith('http')
    _data, doms = ads_domains()
    assert meta['domains'] == len(doms)
    assert meta['bytes'] == (RS / 'ads.json').stat().st_size


def test_ads_compiled_srs_within_size_limit():
    if not SB_LOCAL.exists():
        pytest.skip('нет локального ядра sing-box для компиляции')
    out = RS / 'ads.json'
    target = pathlib.Path(str(out) + '.test.srs')
    try:
        r = subprocess.run([str(SB_LOCAL), 'rule-set', 'compile', '--output', str(target), str(out)],
                           capture_output=True, text=True)
        assert r.returncode == 0, r.stdout + r.stderr
        assert target.stat().st_size <= MAX_SRS_BYTES, f'.srs {target.stat().st_size} Б > лимита'
    finally:
        if target.exists():
            target.unlink()


def test_detector_catches_violations():
    """Проверка самого детектора: он обязан ловить нарушения (иначе тест выше — пустой)."""
    assert ads_violations(['yandex.ru'])
    assert ads_violations(['ads.mail.ru'])
    assert ads_violations(['ru'])                 # слишком широкая запись
    assert ads_violations([f'd{i}.ads.example' for i in range(MAX_DOMAINS + 1)])  # превышение лимита
    assert ads_violations([]) == []
    assert rule_key_violations({'rules': [{'ip_cidr': ['10.0.0.0/8']}]})
    assert rule_key_violations({'rules': [{'domain_suffix': ['a.com']}]}) == []


def test_config_wires_ads_rules_before_block():
    cfg = load_json(CFG)
    tags = {rs['tag']: rs for rs in cfg['route']['rule_set']}
    assert 'ads' in tags and 'ads-allow' in tags
    assert tags['ads']['path'].endswith('ads.srs')
    assert tags['ads-allow']['path'].endswith('ads-allow.json')
    rules = cfg['dns']['rules']
    idx_allow = next(i for i, r in enumerate(rules) if 'ads-allow' in r.get('rule_set', []))
    idx_ads = next(i for i, r in enumerate(rules) if 'ads' in r.get('rule_set', []))
    assert idx_allow < idx_ads, 'исключение должно стоять ПЕРЕД блокировкой'
    assert rules[idx_ads].get('action') == 'reject'
    assert rules[idx_allow].get('server'), 'у правила-исключения должен быть server'


def test_ads_allow_is_manual_and_small():
    data = load_json(RS / 'ads-allow.json')
    assert data.get('version') == 3
    doms = [str(v) for _k, vals in rule_entries(data) for v in vals]
    assert doms, 'список исключений пуст'
    assert len(doms) <= 500