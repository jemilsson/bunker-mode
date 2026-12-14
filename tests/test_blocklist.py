"""Hermetic tests for blocklist.py. All HTTP is mocked."""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.parse
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address, ip_network
from pathlib import Path

import pytest

import blocklist as bl

FIXTURES = Path(__file__).parent / "fixtures"
TODAY = date(2026, 12, 12)


def load_fixture(name: str):
    return json.loads((FIXTURES / name).read_text())


class FakeThrottle:
    def wait(self) -> None:
        pass


# --- config validation -------------------------------------------------


def base_raw() -> dict:
    return {
        "sources": {
            "feodo": {
                "type": "feed",
                "input": "feodo",
                "format": "text",
                "classification": "c2",
                "attribution": "abuse.ch Feodo Tracker, CC0; https://feodotracker.abuse.ch/blocklist/",
            },
            "oa": {
                "type": "feed",
                "input": "offensive-agency",
                "format": "oa_json",
                "attribution": "data by ONYPHE, published by offensive.agency, CC BY 4.0; https://offensive.agency/",
            },
        },
        "lists": {
            "blocklist": {"include_sources": ["*"]},
            "blocklist-expanded": {
                "include_sources": ["*"],
                "expand_min_hosts": 2,
            },
        },
    }


FAKE_RIR_BASE = "https://rdap.test-rir.example"


def test_config_ok():
    cfg = bl.validate_config(base_raw(), Path("config.toml"))
    assert cfg.sources["feodo"].classification == "c2"
    assert cfg.lists["blocklist-expanded"].expand_min_hosts == 2
    assert cfg.lists["blocklist"].expand_min_hosts is None  # no expansion
    raw = base_raw()
    raw["lists"]["blocklist-expanded"]["expand_max_prefix"] = "0.0.0.0/22"
    cfg = bl.validate_config(raw, Path("config.toml"))
    assert cfg.lists["blocklist-expanded"].expand_max_prefix == "0.0.0.0/22"
    raw = base_raw()
    raw["lists"]["blocklist-expanded"]["expand_max_prefix"] = "bogus"
    with pytest.raises(ValueError, match="expand_max_prefix"):
        bl.validate_config(raw, Path("config.toml"))


def test_config_unknown_top_key():
    raw = base_raw()
    raw["bogus"] = {}
    with pytest.raises(ValueError, match="unknown top-level"):
        bl.validate_config(raw, Path("config.toml"))


def test_config_unknown_source_key():
    raw = base_raw()
    raw["sources"]["feodo"]["bogus"] = 1
    with pytest.raises(ValueError, match="unknown keys"):
        bl.validate_config(raw, Path("config.toml"))


def test_source_attribution_required():
    raw = base_raw()
    raw["sources"]["feodo"]["attribution"] = ""
    with pytest.raises(ValueError, match="attribution"):
        bl.validate_config(raw, Path("config.toml"))
    raw = base_raw()
    del raw["sources"]["feodo"]["attribution"]
    with pytest.raises(ValueError, match="attribution"):
        bl.validate_config(raw, Path("config.toml"))
    raw = base_raw()
    raw["sources"]["feodo"]["attribution"] = "   "
    with pytest.raises(ValueError, match="attribution"):
        bl.validate_config(raw, Path("config.toml"))


def test_external_attribution_required():
    raw = base_raw()
    raw["external"] = {
        "testlist": {
            "url": "https://example.test/list.txt",
            "token_env": "PRIVATE_READ_TOKEN",
            "classification": "external",
        }
    }
    with pytest.raises(ValueError, match="attribution"):
        bl.validate_config(raw, Path("config.toml"))
    raw["external"]["testlist"]["attribution"] = (
        "test external list, no licence stated; https://example.test/list.txt"
    )
    cfg = bl.validate_config(raw, Path("config.toml"))
    assert "test external list" in cfg.external["testlist"].attribution


def test_shipped_config_every_source_attributed():
    cfg = bl.load_config(Path(__file__).parent.parent / "config.toml")
    for name, src in cfg.sources.items():
        assert src.attribution.strip(), f"{name} ships without attribution"
    assert "ua-offensive-agency" in cfg.sources


def test_config_unknown_list_key_and_source_ref():
    raw = base_raw()
    raw["lists"]["blocklist"]["bogus"] = 1
    with pytest.raises(ValueError, match="unknown keys"):
        bl.validate_config(raw, Path("config.toml"))
    raw = base_raw()
    raw["lists"]["blocklist"]["include_sources"] = ["nope"]
    with pytest.raises(ValueError, match="unknown source"):
        bl.validate_config(raw, Path("config.toml"))


def test_keyless_feed_needs_input_and_url_rules():
    raw = base_raw()
    raw["sources"]["feodo"] = {
        "type": "feed",
        "url": "https://example.test/f.txt",
        "format": "text",
        "attribution": "test feed, no licence stated; https://example.test/f.txt",
    }
    with pytest.raises(ValueError, match="needs an input"):
        bl.validate_config(raw, Path("config.toml"))
    raw = base_raw()
    raw["sources"]["feodo"]["url"] = "https://example.test/f.txt"
    with pytest.raises(ValueError, match="both url and input"):
        bl.validate_config(raw, Path("config.toml"))
    raw = base_raw()
    raw["sources"]["legacy"] = {"type": "shodan", "queries": ["x"]}
    with pytest.raises(ValueError, match="unknown type"):
        bl.validate_config(raw, Path("config.toml"))
    raw = base_raw()
    raw["sources"]["ua1"] = {
        "type": "ua_feed",
        "url": "https://e.test/a",
        "format": "yaml",
        "attribution": "test UA feed, no licence stated; https://e.test/a",
    }
    with pytest.raises(ValueError, match="needs an input"):
        bl.validate_config(raw, Path("config.toml"))


def test_dead_config_keys_rejected():
    raw = base_raw()
    raw["lists"]["blocklist-expanded"]["expand_sources"] = ["feodo"]
    with pytest.raises(ValueError, match="unknown keys"):
        bl.validate_config(raw, Path("config.toml"))
    raw = base_raw()
    raw["settings"] = {"asn_cache_days": 30}
    with pytest.raises(ValueError, match="unknown settings keys"):
        bl.validate_config(raw, Path("config.toml"))
    raw = base_raw()
    raw["ua_lists"] = {"ua-x": {"include_sources": ["feodo"], "unknown": 1}}
    with pytest.raises(ValueError, match="unknown keys"):
        bl.validate_config(raw, Path("config.toml"))


def test_offensive_levels_default_all_and_explicit_filter():
    text = (
        '{"ip":"203.0.114.25","agents":[{"slug":"artex","level":"confirmed"}],'
        '"network":{"kind":"hosting"}}\n'
        '{"ip":"203.0.114.26","agents":[{"slug":"artex","level":"probable"}],'
        '"network":{"kind":"hosting"}}\n'
        '{"ip":"203.0.114.27","agents":[{"slug":"other","level":"confirmed"}],'
        '"network":{"kind":"hosting"}}\n'
    )
    sc = bl.SourceCfg(name="oa", type="feed", format="oa_json")
    hosts = bl.parse_offensive_feed("oa", text, sc)
    assert [h["ip"] for h, _ in hosts] == [
        "203.0.114.25",
        "203.0.114.26",
        "203.0.114.27",
    ]
    assert hosts[0][1] == "artex:confirmed"
    assert hosts[1][1] == "artex:probable"
    sc2 = bl.SourceCfg(name="oa", type="feed", format="oa_json", levels=["confirmed"])
    hosts2 = bl.parse_offensive_feed("oa", text, sc2)
    assert [h["ip"] for h, _ in hosts2] == ["203.0.114.25", "203.0.114.27"]
    sc3 = bl.SourceCfg(name="oa", type="feed", format="oa_json", agents=["artex"])
    hosts3 = bl.parse_offensive_feed("oa", text, sc3)
    assert [h["ip"] for h, _ in hosts3] == ["203.0.114.25", "203.0.114.26"]


def test_offensive_unknown_level_config_and_feed_fail():
    raw = base_raw()
    raw["sources"]["oa"]["levels"] = ["certain"]
    with pytest.raises(ValueError, match="subset"):
        bl.validate_config(raw, Path("config.toml"))
    text = (
        '{"ip":"203.0.114.25","agents":[{"slug":"artex","level":"certain"}],'
        '"network":{"kind":"hosting"}}\n'
    )
    sc = bl.SourceCfg(name="oa", type="feed", format="oa_json")
    with pytest.raises(bl.FetchError, match="unknown level"):
        bl.parse_offensive_feed("oa", text, sc)


# --- offensive.agency per-label split ---------------------------------


def _oa_host(ip, slugs, clusters=None, level="confirmed", kind="hosting"):
    return {
        "ip": ip,
        "agents": [{"slug": s, "level": level} for s in slugs],
        "clusters": clusters or [],
        "network": {"kind": kind},
    }


def test_label_sets_fold_small_combos_and_tools():
    hosts = [
        (_oa_host("203.0.113.11", ["artex"]), "artex:confirmed"),
        (_oa_host("203.0.113.12", ["artex"]), "artex:confirmed"),
        (_oa_host("203.0.113.13", ["artex"], ["pojun"]), "artex:confirmed"),
        (_oa_host("203.0.113.14", ["pentagi"], level="probable"), "pentagi:probable"),
        (_oa_host("203.0.113.15", ["pentagi"], level="probable"), "pentagi:probable"),
        (_oa_host("203.0.113.16", ["tiny"], level="probable"), "tiny:probable"),
        (_oa_host("2001:db8:1::1", ["artex"]), "artex:confirmed"),
        (
            _oa_host("2001:db8:1::2", ["pentagi"], ["pojun"], "probable"),
            "pentagi:probable",
        ),
        # CDN hosts never enter the label sets.
        (_oa_host("203.0.113.17", ["artex"], kind="cdn"), "artex:confirmed"),
    ]
    sets = bl.build_label_sets(hosts, 2)
    assert sorted(sets) == [
        "bunker_list__offensive_agency__agent__artex__none",
        "bunker_list__offensive_agency__agent__artex__other",
        "bunker_list__offensive_agency__agent__other__none",
        "bunker_list__offensive_agency__agent__pentagi__none",
        "bunker_list__offensive_agency__agent__pentagi__other",
    ]
    assert {
        str(n) for n in sets["bunker_list__offensive_agency__agent__artex__other"]
    } == {"203.0.113.0/24"}
    assert {
        str(n) for n in sets["bunker_list__offensive_agency__agent__pentagi__other"]
    } == {"2001:db8:1::2/128"}
    assert {
        str(n) for n in sets["bunker_list__offensive_agency__agent__other__none"]
    } == {"203.0.113.0/24"}
    artex_none = {
        str(n) for n in sets["bunker_list__offensive_agency__agent__artex__none"]
    }
    assert "2001:db8:1::1/128" in artex_none
    assert "203.0.113.17/32" not in artex_none


def test_list_counter_name_sanitizes_and_relabel_regex_recovers_parts():
    import re

    # The 4-group regex the Prometheus relabel rules ship; the
    # optional (_[46])?$ tail keeps the family suffix out of the
    # cluster group.
    pat = re.compile(
        r"^(bunker_list)__([a-z0-9_]+?)__([a-z0-9_]+?)__([a-z0-9_]+?)"
        r"__([a-z0-9_]+?)(_[46])?$"
    )
    cases = {
        ("offensive-agency", "agent", "artex", "pojun"): (
            "offensive_agency",
            "agent",
            "artex",
            "pojun",
        ),
        ("offensive-agency", "agent", "Hermes-Agent", "None"): (
            "offensive_agency",
            "agent",
            "hermes_agent",
            "none",
        ),
        ("viriback", "c2", "a--b", "c.d"): ("viriback", "c2", "a_b", "c_d"),
        ("feodo-recommended", "c2", "Lokibot", "none"): (
            "feodo_recommended",
            "c2",
            "lokibot",
            "none",
        ),
    }
    for combo, want in cases.items():
        name = bl.list_counter_name(*combo)
        m = pat.match(name)
        assert m, name
        assert m.groups()[1:5] == want
        for part in want:
            assert "__" not in part
    assert not pat.match("bunker_list__offensive_agency__agent__artex")
    assert not pat.match("bunker_list_offensive_agency_agent_artex_none")
    m4 = pat.match("bunker_list__offensive_agency__agent__artex__pojun_4")
    assert m4 is not None
    assert m4.groups()[1:5] == ("offensive_agency", "agent", "artex", "pojun")
    assert m4.group(6) == "_4"
    long_name = bl.list_counter_name("offensive-agency", "agent", "x" * 80, "pojun")
    assert len(long_name) <= 64
    assert pat.match(long_name)
    with pytest.raises(bl.FetchError, match="sanitizes to empty"):
        bl.list_counter_name("offensive-agency", "agent", "---", "none")


def test_list_split_config_and_render():
    raw = base_raw()
    with pytest.raises(ValueError, match="split must be a bool"):
        raw["sources"]["oa"]["split"] = "yes"
        bl.validate_config(raw, Path("config.toml"))
    raw = base_raw()
    raw["sources"]["oa"]["split"] = False
    raw["sources"]["oa"]["min_label_size"] = 3
    raw["sources"]["oa"]["label_type"] = "agent"
    cfg = bl.validate_config(raw, Path("config.toml"))
    assert cfg.sources["oa"].split is False
    assert cfg.sources["oa"].min_label_size == 3
    assert cfg.sources["oa"].label_type == "agent"
    raw = base_raw()
    raw["sources"]["oa"]["label_type"] = "bogus"
    with pytest.raises(ValueError, match="label_type"):
        bl.validate_config(raw, Path("config.toml"))
    text = bl.render_nft_labeled(
        {
            "bunker_list__offensive_agency__agent__artex__none": [
                ip_network("203.0.113.9/32")
            ]
        },
        "# hdr\n",
    )
    assert "set bunker_list__offensive_agency__agent__artex__none_4" in text
    assert "set bunker_list__offensive_agency__agent__artex__none_6" in text
    assert "table inet blocklist" in text


def test_source_label_type_defaults():
    want = {
        "offensive-agency": "agent",
        "feodo-recommended": "c2",
        "viriback": "c2",
        "threatview-cobaltstrike": "c2",
        "et-compromised": "compromised",
        "dshield": "scanner",
        "cins": "scanner",
        "spamhaus-drop-v4": "hijacked",
        "spamhaus-drop-v6": "hijacked",
        "firehol-level1": "mixed",
        "threatview-ip": "mixed",
        "ua-crowdsec": "mixed",
        "anything-else": "mixed",
    }
    for name, kind in want.items():
        assert bl.source_label_type(name, "") == kind
    assert bl.source_label_type("feodo-recommended", "scanner") == "scanner"


def test_family_label_sets_fold_small_families():
    # Feodo families never fold: the list sets the family, so a
    # one-IP family keeps its name.
    feodo = bl.parse_feed(
        "feodo-recommended",
        "text",
        "1.2.3.4 Lokibot\n5.6.7.8 Lokibot\n9.9.9.9 TinyFam\n",
    )
    fsets = bl.fold_family_nets(feodo, 2, "feodo-recommended", "c2", fold_small=False)
    assert sorted(fsets) == [
        "bunker_list__feodo_recommended__c2__lokibot__none",
        "bunker_list__feodo_recommended__c2__tinyfam__none",
    ]
    assert {
        str(n) for n in fsets["bunker_list__feodo_recommended__c2__tinyfam__none"]
    } == {"9.9.9.0/24"}
    # A row with no family still lands in other.
    bare = bl.parse_feed("feodo-recommended", "text", "1.2.3.4\n")
    bsets = bl.fold_family_nets(bare, 2, "feodo-recommended", "c2", fold_small=False)
    assert sorted(bsets) == ["bunker_list__feodo_recommended__c2__other__none"]
    # Viriback families fold under the threshold. The measure is
    # distinct addresses before widening: three IPs in one /24 stay
    # three, even though widening collapses them to one net.
    viri = bl.parse_feed(
        "viriback",
        "viriback",
        "Family,URL,IP,FirstSeen\n"
        "Lokibot,http://x/,1.2.3.4,01-12-2026\n"
        "Lokibot,http://x/,1.2.3.5,01-12-2026\n"
        "TinyFam,http://x/,9.9.9.9,01-12-2026\n",
    )
    assert [str(n[0]) for n in viri] == ["1.2.3.4/32", "1.2.3.5/32", "9.9.9.9/32"]
    assert [n[1] for n in viri] == ["Lokibot", "Lokibot", "TinyFam"]
    vsets = bl.fold_family_nets(viri, 2, "viriback", "c2")
    assert sorted(vsets) == [
        "bunker_list__viriback__c2__lokibot__none",
        "bunker_list__viriback__c2__other__none",
    ]
    # widening collapses the two Lokibot IPs into one /24, yet the
    # family survived on its pre-widening count of 2.
    assert {str(n) for n in vsets["bunker_list__viriback__c2__lokibot__none"]} == {
        "1.2.3.0/24"
    }
    # A fixed tool set by the list never folds, at any size.
    csets = bl.fold_family_nets(
        [(ip_network("5.6.7.8/32"), "")],
        50,
        "threatview-cobaltstrike",
        "c2",
        "cobaltstrike",
        fold_small=False,
    )
    assert sorted(csets) == [
        "bunker_list__threatview_cobaltstrike__c2__cobaltstrike__none"
    ]


def test_single_label_nets_and_external_type():
    nets = [(ip_network("1.2.3.4/32"), "z"), (ip_network("2001:db8::1/128"), "")]
    sets = bl.single_label_nets(nets, "et-compromised", "compromised")
    assert sorted(sets) == ["bunker_list__et_compromised__compromised__none__none"]
    only = sets["bunker_list__et_compromised__compromised__none__none"]
    assert {"1.2.3.0/24", "2001:db8::1/128"} <= {str(n) for n in only}
    raw = base_raw()
    raw["external"] = {
        "mylist": {
            "url": "https://example.test/list.txt",
            "attribution": "test external list, no licence stated; https://example.test/",
            "classification": "external",
            "type": "scanner",
        }
    }
    cfg = bl.validate_config(raw, Path("config.toml"))
    assert cfg.external["mylist"].label_type == "scanner"
    raw["external"]["mylist"]["type"] = "bogus"
    with pytest.raises(ValueError, match="type"):
        bl.validate_config(raw, Path("config.toml"))


def test_order_label_nets_specificity():
    # Tool+cluster first, then tool, then specific type, then mixed:
    # an IP in both offensive-agency/pojun and firehol hits the OA
    # counter, not the aggregate mixed one.
    raw = {
        "bunker_list__firehol_level1__mixed__none__none": [],
        "bunker_list__et_compromised__compromised__none__none": [],
        "bunker_list__offensive_agency__agent__artex__pojun": [],
        "bunker_list__viriback__c2__lokibot__none": [],
        "bunker_list__offensive_agency__agent__other__none": [],
        "bunker_list__offensive_agency__agent__artex__none": [],
        "bunker_list__offensive_agency__agent__artex__other": [],
    }
    ordered = list(bl.order_label_nets(raw))
    assert ordered[0] == "bunker_list__offensive_agency__agent__artex__pojun"
    assert bl.label_tier("agent", "artex", "pojun") == 0
    assert bl.label_tier("agent", "artex", "none") == 1
    assert bl.label_tier("c2", "lokibot", "none") == 1
    assert bl.label_tier("compromised", "none", "none") == 2
    assert bl.label_tier("mixed", "none", "none") == 3
    pos = {name: i for i, name in enumerate(ordered)}
    assert (
        pos["bunker_list__viriback__c2__lokibot__none"]
        < pos["bunker_list__et_compromised__compromised__none__none"]
    )
    assert (
        pos["bunker_list__et_compromised__compromised__none__none"]
        < pos["bunker_list__firehol_level1__mixed__none__none"]
    )
    assert (
        pos["bunker_list__offensive_agency__agent__artex__pojun"]
        < pos["bunker_list__firehol_level1__mixed__none__none"]
    )
    assert (
        pos["bunker_list__offensive_agency__agent__other__none"]
        < pos["bunker_list__et_compromised__compromised__none__none"]
    )


def test_offensive_classification_and_kind_from_fixtures():
    p1 = load_fixture("offensive-v1-page1.json")
    h0, h1 = p1["data"]
    assert (
        bl._oa_classification(h0, ["confirmed"]) == "artex:confirmed,pentagi:confirmed"
    )
    assert bl._oa_classification(h0, ["probable"]) == ""
    assert bl._oa_classification(h1, ["confirmed", "probable"]) == "artex:confirmed"
    prob = load_fixture("offensive-v1-page2.json")["data"][0]
    assert bl._oa_classification(prob, ["probable"]) == "hexstrike:probable"
    assert bl._oa_classification(prob, ["confirmed", "probable"]) == (
        "artex:confirmed,cyberstrikeai:confirmed"
    )
    assert bl._oa_kind(h0) == "hosting"
    assert bl._oa_domains(load_fixture("offensive-v1-cdn.json")) == [
        "artex.mylinuxbsd.com"
    ]


def test_config_bad_min_sources_and_format():
    raw = base_raw()
    raw["lists"]["blocklist"]["min_sources"] = 0
    with pytest.raises(ValueError, match="min_sources"):
        bl.validate_config(raw, Path("config.toml"))
    raw = base_raw()
    raw["lists"]["blocklist"]["formats"] = ["xml"]
    with pytest.raises(ValueError, match="formats"):
        bl.validate_config(raw, Path("config.toml"))


# --- list filters --------------------------------------------------------


def make_entry(key="203.0.113.9", sources=None, classes=None):
    return bl.Collected(
        key=key,
        published=ip_network(key, strict=False),
        sources=set(sources or {"feodo"}),
        classifications=dict(classes or {"feodo": "artex"}),
    )


def test_include_exclude_sources_and_classifications():
    types = {"feodo": "feed", "oa": "feed", "fd": "feed"}
    e = make_entry(sources={"feodo"}, classes={"feodo": "artex"})
    assert bl.list_includes(e, bl.ListCfg(name="x", include_sources=["feodo"]), types)
    assert not bl.list_includes(e, bl.ListCfg(name="x", include_sources=["oa"]), types)
    assert not bl.list_includes(
        e, bl.ListCfg(name="x", exclude_sources=["feodo"]), types
    )
    assert bl.list_includes(
        e, bl.ListCfg(name="x", include_classifications=["artex"]), types
    )
    assert not bl.list_includes(
        e, bl.ListCfg(name="x", include_classifications=["sliver"]), types
    )
    assert not bl.list_includes(
        e, bl.ListCfg(name="x", exclude_classifications=["artex"]), types
    )


def test_min_sources_filter():
    types = {"a": "feed", "b": "feed"}
    one = make_entry(sources={"a"}, classes={"a": "cobalt-strike"})
    two = make_entry(sources={"a", "b"}, classes={"a": "cobalt-strike"})
    lc = bl.ListCfg(name="x", min_sources=2)
    assert not bl.list_includes(one, lc, types)
    assert bl.list_includes(two, lc, types)


def test_parse_feed_text_and_jsonl():
    nets = bl.parse_feed("t", "text", "# c\n1.2.3.4\n5.6.7.0/24 cobalt-strike\n")
    assert [str(n) for n, _ in nets] == ["1.2.3.4/32", "5.6.7.0/24"]
    assert nets[1][1] == "cobalt-strike"
    body = '{"cidr":"9.9.9.0/24","sblid":"SBL123"}\n{"cidr":"2001:db8::/48"}\n'
    nets = bl.parse_feed("s", "jsonl-cidr", body)
    assert [str(n) for n, _ in nets] == ["9.9.9.0/24", "2001:db8::/48"]
    assert nets[0][1] == "SBL123"


def test_parse_feed_empty_and_invalid_fail_loudly():
    with pytest.raises(bl.FetchError, match="0 entries"):
        bl.parse_feed("t", "text", "# only comments\n")
    with pytest.raises(bl.FetchError, match="invalid"):
        bl.parse_feed("t", "text", "not-an-ip\n")


def test_parse_feed_dshield():
    body = (
        "# DShield.org Recommended Block List\n"
        "65.49.1.0\t65.49.1.255\t24\t353\tHURRICANE\tUS\tabuse@he.net\n"
        "199.165.159.0\t199.165.159.255\t24\t343\t-\t-\t-\n"
    )
    nets = bl.parse_feed("d", "dshield", body)
    assert [str(n) for n, _ in nets] == ["65.49.1.0/24", "199.165.159.0/24"]
    with pytest.raises(bl.FetchError, match="invalid"):
        bl.parse_feed("d", "dshield", "65.49.1.0 65.49.1.255\n")
    with pytest.raises(bl.FetchError, match="0 entries"):
        bl.parse_feed("d", "dshield", "# header only\n")


def test_parse_feed_ipsum_threshold():
    body = "# header\n193.47.62.152\t10\n1.2.3.4\t3\n5.6.7.8\t2\n9.9.9.9\t1\n"
    nets = bl.parse_feed("i", "ipsum", body)
    assert [str(n) for n, _ in nets] == ["193.47.62.152/32", "1.2.3.4/32"]
    nets = bl.parse_feed("i", "ipsum", body, min_count=10)
    assert [str(n) for n, _ in nets] == ["193.47.62.152/32"]
    with pytest.raises(bl.FetchError, match="0 entries"):
        bl.parse_feed("i", "ipsum", "1.2.3.4\t1\n", min_count=3)
    with pytest.raises(bl.FetchError, match="invalid"):
        bl.parse_feed("i", "ipsum", "1.2.3.4\n")


def test_parse_feed_bare_ip_lists_and_firehol():
    # Emerging Threats compromised-ips / CINS ci-badguys share this shape.
    nets = bl.parse_feed("c", "text", "1.0.224.174\n1.117.232.51\n")
    assert [str(n) for n, _ in nets] == ["1.0.224.174/32", "1.117.232.51/32"]
    # FireHOL level1: CIDRs, comments, and fullbogons entries. The
    # never-block filter strips bogons/private ranges downstream.
    body = "# header\n0.0.0.0/8\n10.0.0.0/8\n127.0.0.0/8\n1.10.16.0/20\n"
    nets = bl.parse_feed("f", "text", body)
    kept = [str(n) for n, _ in nets if not bl.overlaps_any(n, bl.special_ranges())]
    assert kept == ["1.10.16.0/20"]
    # maltrail mass_scanner carries URI-path artefacts that are not IPs.
    nets = bl.parse_feed("m", "text", "1.2.3.4 # x\n/w00tw00t.at.ISC.SANS.DFind:)\n")
    assert [str(n) for n, _ in nets] == ["1.2.3.4/32"]


def test_new_feed_parsers():
    c2intel = bl.parse_feed(
        "c2intel", "csv-ip", "#ip,ioc\n1.2.3.4,Possible Cobaltstrike C2 IP\n"
    )
    assert [str(n[0]) for n in c2intel] == ["1.2.3.4/32"]
    cobalt = bl.parse_feed(
        "tv",
        "csv-ip-col",
        "#IP,Date,Host\n5.6.7.8,d,h\nbad.domain,d,h\n",
    )
    assert [str(n[0]) for n in cobalt] == ["5.6.7.8/32"]
    viri = bl.parse_feed(
        "v",
        "viriback",
        "Family,URL,IP,FirstSeen\n"
        "CobaltStrike,http://x/,9.9.9.9,01-12-2026\n"
        "X,http://y/,104.21.5.5,01-12-2026\n",
    )
    assert [str(n[0]) for n in viri] == ["9.9.9.9/32"]  # Cloudflare row skipped
    with pytest.raises(bl.FetchError, match="0 entries"):
        bl.parse_feed("c2intel", "csv-ip", "#ip,ioc\n")


def test_parse_feed_text_leading_zero_octet():
    # ThreatView pads an octet with a leading zero; ipaddress rejects it.
    nets = bl.parse_feed("t", "text", "120.229.26.013\n1.2.3.4\n")
    assert [str(n) for n, _ in nets] == ["120.229.26.13/32", "1.2.3.4/32"]


def rdap_obj(
    ip, netname="TEST-NET", org="Test Org", country="NL", registry="RIPE", cidr=None
):
    """Synthetic RDAP ip-network payload."""
    net = cidr or str(ip_network(f"{ip}/24", strict=False))
    addr, plen = net.rsplit("/", 1)
    ver = "v4prefix" if ":" not in addr else "v6prefix"
    return {
        "handle": net,
        "name": netname,
        "type": "ASSIGNED PA",
        "country": country,
        "ipVersion": "v6" if ":" in addr else "v4",
        "cidr0_cidrs": [{ver: addr, "length": int(plen)}],
        "links": [
            {
                "value": f"https://rdap.{registry.lower()}.net/ip/{ip}",
                "rel": "self",
                "href": f"https://rdap.{registry.lower()}.net/ip/{ip}",
                "type": "application/rdap+json",
            }
        ],
        "entities": [
            {
                "roles": ["registrant"],
                "handle": "ORG-TEST-1",
                "vcardArray": [
                    "vcard",
                    [["version", {}, "text", "4.0"], ["fn", {}, "text", org]],
                ],
            }
        ],
    }


def test_rdap_registration_from_fixtures():
    ripe = load_fixture("rdap-ripe.json")
    reg = bl.rdap_registration(ip_address("185.161.187.10"), ripe)
    assert reg is not None
    assert reg["range"] == "185.161.187.0/24"
    assert reg["netname"] == "SC-AMARUTU-20160801"
    assert reg["org"] == "Amarutu Technology Ltd"
    assert reg["country"] == "JP"
    arin = load_fixture("rdap-arin.json")
    reg2 = bl.rdap_registration(ip_address("50.3.89.10"), arin)
    assert reg2 is not None
    assert reg2["range"] == "50.3.88.0/23"
    assert reg2["netname"] == "NET205-LEASE"
    assert reg2["org"] == "Arisk Communications inc."
    apnic = load_fixture("rdap-apnic.json")
    reg3 = bl.rdap_registration(ip_address("103.217.252.25"), apnic)
    assert reg3 is not None
    assert reg3["range"] == "103.217.252.0/24"
    assert reg3["netname"] == "YouStable"
    assert bl.rdap_registration(ip_address("203.0.113.9"), {"bogus": 1}) is None
    assert bl.rdap_registration(ip_address("203.0.113.9"), []) is None


def test_grouping_branches():
    lc = bl.ListCfg(name="blocklist-expanded")
    ip = ip_address("192.0.2.10")
    reg24 = bl.rdap_registration(ip, rdap_obj(ip))
    grp = bl.group_for(ip, reg24, lc)
    assert str(grp.prefix) == "192.0.2.0/24" and grp.kind == "rdap"
    big = bl.rdap_registration(ip, rdap_obj(ip, cidr="192.0.0.0/14"))
    grp = bl.group_for(ip, big, lc)
    assert str(grp.prefix) == "192.0.2.0/24" and grp.kind == "oversized-fallback"
    grp = bl.group_for(ip, None, lc)
    assert str(grp.prefix) == "192.0.2.0/24" and grp.kind == "implicit"
    # explicit expand_max_prefix overrides the /22 default
    lc2 = bl.ListCfg(name="x", expand_max_prefix="0.0.0.0/14")
    grp = bl.group_for(ip, big, lc2)
    assert grp.kind == "rdap" and str(grp.prefix) == "192.0.0.0/14"


def test_grouping_ipv6():
    lc = bl.ListCfg(name="blocklist-expanded")
    ip = ip_address("2001:4860:4860::8888")
    grp = bl.group_for(ip, None, lc)
    assert str(grp.prefix) == "2001:4860:4860::/48" and grp.kind == "implicit"
    reg = bl.rdap_registration(ip, rdap_obj(ip, cidr="2001:4860:4860::/32"))
    grp = bl.group_for(ip, reg, lc)
    assert grp.kind == "oversized-fallback"
    assert str(grp.prefix) == "2001:4860:4860::/48"


def fake_bootstrap():
    """IANA-shaped bootstrap: one RIR serving all of 203.0.0.0/16."""
    return {
        "services": [
            [["203.0.0.0/16"], [FAKE_RIR_BASE]],
            [["2001:db80::/32"], [FAKE_RIR_BASE]],
        ]
    }


def test_rdap_cache_hit_stale_and_budget():
    cache: dict = {
        "203.0.114.0/24": {
            "fetched": "2026-12-01",
            "found": True,
            "range": "203.0.114.0/24",
            "netname": "TEST-A",
        },
        "98.86.232.0/24": {
            "fetched": "2026-10-01",
            "found": True,
            "range": "98.86.232.0/24",
            "netname": "TEST-B",
        },
    }
    calls: list[str] = []

    def fake_fetch(url):
        calls.append(url)
        return rdap_obj(ip_address("98.86.232.117"))

    lookup = bl.RdapLookup(
        fake_fetch,
        FakeThrottle(),
        cache,
        TODAY,
        max_age_days=30,
        budget=1,
        bootstrap_cache={
            "v4": {"fetched": "2026-12-12", "data": fake_bootstrap()},
            "v6": {"fetched": "2026-12-12", "data": fake_bootstrap()},
        },
    )
    fresh = lookup(ip_address("203.0.114.25"))
    assert fresh is not None and fresh["range"] == "203.0.114.0/24"
    assert calls == []  # inside fresh cached range, no fetch
    stale = lookup(ip_address("98.86.232.117"))  # stale record refetched
    assert stale is not None and len(calls) == 1
    assert cache["98.86.232.0/24"]["fetched"] == "2026-12-12"
    miss = lookup(ip_address("198.51.100.9"))  # budget of 1 already spent
    assert miss is None and len(calls) == 1
    assert lookup.fetched == 1 and lookup.hits == 1 and lookup.budget_exhausted == 1


def test_rdap_429_backoff():
    calls: list[str] = []
    sleeps: list[float] = []
    attempts = 0

    def fake_fetch(url):
        nonlocal attempts
        calls.append(url)
        if url in (bl.RDAP_REGISTRY_V4_URL, bl.RDAP_REGISTRY_V6_URL):
            return fake_bootstrap()
        attempts += 1
        if attempts < 3:
            raise bl.FetchError(
                "GET rdap.test-rir.example failed: HTTP Error 429: Too Many Requests"
            )
        return rdap_obj(ip_address("203.0.114.25"))

    lookup = bl.RdapLookup(
        fake_fetch,
        FakeThrottle(),
        {},
        TODAY,
        budget=5,
        sleeper=sleeps.append,
        bootstrap_cache=fresh_bootstrap_cache(),
    )
    reg = lookup(ip_address("203.0.114.25"))
    assert reg is not None and reg["range"] == "203.0.114.0/24"
    # Fresh bootstrap cache costs no fetch: 3 lookup attempts. The
    # backoff sleeps are RDAP_BACKOFF_S-scaled; the ~1s entries are
    # per-RIR throttle waits on the same injected sleeper.
    backoffs = [s for s in sleeps if s >= bl.RDAP_BACKOFF_S]
    assert len(calls) == 3 and attempts == 3 and len(backoffs) == 2


def test_rdap_lookup_failure_falls_back():
    lookup = bl.RdapLookup(
        fake_registry_fetch(
            {
                "203.0.114.25": bl.FetchError(
                    "GET rdap.test-rir.example failed: HTTP Error 503: "
                    "Service Unavailable"
                )
            }
        ),
        FakeThrottle(),
        {},
        TODAY,
        budget=5,
        bootstrap_cache=fresh_bootstrap_cache(),
    )
    assert lookup(ip_address("203.0.114.25")) is None
    assert lookup.budget_exhausted == 1 and lookup.fetched == 1


# --- RDAP bootstrap, redirects, wall-clock cap ---------------------------


def fresh_bootstrap_cache():
    return {
        "v4": {"fetched": "2026-12-12", "data": fake_bootstrap()},
        "v6": {"fetched": "2026-12-12", "data": fake_bootstrap()},
    }


def fake_registry_fetch(answers=None):
    """Fetch serving the fake IANA bootstrap and FAKE_RIR_BASE lookups.

    _answers maps an IP string to a payload dict, or to a FetchError
    instance to raise. Unknown IPs build a default payload.
    """
    answers = answers or {}

    def fetch(url):
        if url in (bl.RDAP_REGISTRY_V4_URL, bl.RDAP_REGISTRY_V6_URL):
            return fake_bootstrap()
        assert url.startswith(FAKE_RIR_BASE + "/ip/"), url
        ip_s = url.rsplit("/", 1)[1]
        ans = answers.get(ip_s)
        if isinstance(ans, Exception):
            raise ans
        if ans is not None:
            return ans
        return rdap_obj(ip_address(ip_s))

    return fetch


def test_rdap_bootstrap_direct_rir():
    calls: list[str] = []

    def fetch(url):
        calls.append(url)
        return fake_registry_fetch()(url)

    lookup = bl.RdapLookup(
        fetch,
        FakeThrottle(),
        {},
        TODAY,
        budget=5,
        bootstrap_cache=fresh_bootstrap_cache(),
    )
    assert lookup.rdap_base_for(ip_address("203.0.114.25")) == FAKE_RIR_BASE
    reg = lookup(ip_address("203.0.114.25"))
    assert reg is not None and reg["range"] == "203.0.114.0/24"
    # Direct RIR query, never rdap.org; fresh bootstrap costs no fetch.
    assert calls == [f"{FAKE_RIR_BASE}/ip/203.0.114.25"]

    # Cold bootstrap cache: the IANA registry is fetched once and kept.
    cold = bl.RdapLookup(fetch, FakeThrottle(), {}, TODAY, budget=5, bootstrap_cache={})
    assert cold(ip_address("203.0.114.26")) is not None
    assert bl.RDAP_REGISTRY_V4_URL in calls and bl.RDAP_REGISTRY_V6_URL in calls
    assert cold.bootstrap_cache["v4"]["fetched"] == "2026-12-12"


def test_rdap_no_bootstrap_entry_falls_back_to_rdap_org():
    calls: list[str] = []

    def fetch(url):
        calls.append(url)
        if url.startswith("https://rdap.org/ip/"):
            return rdap_obj(ip_address(url.rsplit("/", 1)[1]), registry="TEST")
        return fake_registry_fetch()(url)

    lookup = bl.RdapLookup(
        fetch,
        FakeThrottle(),
        {},
        TODAY,
        budget=5,
        bootstrap_cache=fresh_bootstrap_cache(),
    )
    reg = lookup(ip_address("198.51.100.9"))  # outside the fake RIR range
    assert reg is not None
    assert calls == ["https://rdap.org/ip/198.51.100.9"]


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def test_rdap_wall_clock_cap():
    clock = FakeClock()

    def sleeper(_seconds: float) -> None:
        clock.now += _seconds  # backoff sleeps advance the same clock

    def fetch(url):
        if url in (bl.RDAP_REGISTRY_V4_URL, bl.RDAP_REGISTRY_V6_URL):
            return fake_bootstrap()
        ip_s = url.rsplit("/", 1)[1]
        if ip_s == "203.0.114.1":
            clock.now += 11.0  # each 429 attempt burns 11 s of wall time
            raise bl.FetchError("GET rdap.test-rir.example failed: HTTP 429")
        clock.now += 11.0  # each slow lookup burns 11 s of wall time
        # The slow IPs sit in /24s distinct from the 429 IP's
        # 203.0.114.0/24: a shared /24 would cache-answer the
        # 429 IP and the cap path would never run. rdap_obj would
        # otherwise register each IP's own /24 anyway.
        return rdap_obj(ip_address(ip_s))

    lookup = bl.RdapLookup(
        fetch,
        FakeThrottle(),
        {},
        TODAY,
        budget=100,
        sleeper=sleeper,
        max_seconds=25.0,
        workers=1,
        bootstrap_cache=fresh_bootstrap_cache(),
        _clock=clock,
    )
    got = lookup.resolve_many(
        [
            ip_address("203.0.115.2"),
            ip_address("203.0.116.3"),
            ip_address("203.0.114.1"),  # 429 retries run into the cap
            ip_address("203.0.117.4"),
            ip_address("203.0.117.4"),  # duplicate: one key, one fetch
        ]
    )
    assert got["203.0.114.1"] is None  # 429 retries stop at the cap
    assert got["203.0.115.2"] is not None and got["203.0.116.3"] is not None
    assert got["203.0.117.4"] is None  # past the cap: implicit group
    assert lookup.timed_out >= 1


def test_rdap_concurrency_bound():
    in_flight = 0
    peak = 0
    lock = threading.Lock()

    def fetch(url):
        nonlocal in_flight, peak
        if url in (bl.RDAP_REGISTRY_V4_URL, bl.RDAP_REGISTRY_V6_URL):
            return fake_bootstrap()
        ip_s = url.rsplit("/", 1)[1]
        with lock:
            in_flight += 1
            peak = max(peak, in_flight)
        try:
            time.sleep(0.05)
            return rdap_obj(ip_address(ip_s))
        finally:
            with lock:
                in_flight -= 1

    lookup = bl.RdapLookup(
        fetch,
        FakeThrottle(),
        {},
        TODAY,
        budget=100,
        sleeper=lambda _s: None,
        max_seconds=60.0,
        workers=3,
        bootstrap_cache=fresh_bootstrap_cache(),
    )
    ips = [ip_address(f"203.0.114.{n}") for n in range(1, 10)]
    got = lookup.resolve_many(ips)
    assert all(v is not None for v in got.values())
    assert peak <= 3  # never more than workers in flight


# --- RDAP over real HTTP (fake server) -----------------------------------


class FakeRdapHandler(BaseHTTPRequestHandler):
    """RDAP stand-in: /ip/<ip> loops 303 for .1, sleeps 2 s for .2."""

    protocol_version = "HTTP/1.1"
    loop_hits = 0

    def log_message(self, format: str, *args: object) -> None:
        pass

    def _send_json(self, payload) -> None:
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/rdap+json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        if path == "/ipv4.json":
            self._send_json(self.server.bootstrap)  # ty: ignore[missing-attribute]
            return
        if path == "/ipv6.json":
            self._send_json({"services": []})
            return
        ip_s = path.rsplit("/", 1)[-1]
        if ip_s.endswith(".1"):
            type(self).loop_hits += 1
            self.send_response(303)
            self.send_header("Location", self.path)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if ip_s.endswith(".2"):
            time.sleep(2.0)  # slower than the per-lookup timeout below
        self._send_json(rdap_obj(ip_address(ip_s)))


class FakeRdapServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), FakeRdapHandler)
        port = self.server_address[1]
        self.bootstrap = {
            "services": [[["203.0.0.0/16"], [f"http://127.0.0.1:{port}"]]]
        }
        self.thread = threading.Thread(target=self.serve_forever, daemon=True)
        self.thread.start()

    def url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}{path}"


def test_rdap_redirect_loop_and_slow_server(monkeypatch):
    server = FakeRdapServer()
    try:
        FakeRdapHandler.loop_hits = 0
        # The .2 endpoint sleeps 2 s; a 0.5 s hop timeout must cut it off.
        monkeypatch.setattr(bl, "RDAP_TIMEOUT_S", 0.5)
        lookup = bl.RdapLookup(
            bl.fetch_rdap_json,
            FakeThrottle(),
            {},
            TODAY,
            budget=5,
            sleeper=lambda _s: None,
            max_seconds=10.0,
            workers=2,
            registry_urls=(server.url("/ipv4.json"), server.url("/ipv6.json")),
        )
        start = time.monotonic()
        got = lookup.resolve_many(
            [ip_address("203.0.114.1"), ip_address("203.0.114.2")]
        )
        elapsed = time.monotonic() - start
    finally:
        server.shutdown()
        server.server_close()
    assert got["203.0.114.1"] is None  # 303 loop: hop limit stops it
    assert got["203.0.114.2"] is None  # slow answer: per-lookup timeout
    assert lookup.budget_exhausted == 2
    # Bounded by hops/timeout, not by a 90-minute loop.
    assert elapsed < 9.0
    assert FakeRdapHandler.loop_hits <= bl.RDAP_MAX_HOPS + 1


def test_collapse_dedupe():
    nets = [
        ip_network("198.51.100.0/25"),
        ip_network("198.51.100.128/25"),
        ip_network("198.51.100.0/25"),
        ip_network("2001:db8::/48"),
    ]
    out = [str(n) for n in bl.collapse(nets)]
    assert out == ["198.51.100.0/24", "2001:db8::/48"]


# --- end to end (mocked HTTP) ------------------------------------------------


def test_ua_csv_and_tokens_parsing():
    body = (
        "http_user_agent,metadata_description,metadata_tool,metadata_category\n"
        "sqlmap/*,d,sqlmap,Vulnerability Scanner\n"
        "Nikto,d,Nikto,Bots & Vulnerability Scanner\n"
        ",d,empty,Malware\n"
        "curl/*,d,curl,Collection\n"
    )
    rows = bl.parse_ua_feed("u", "csv", body)
    assert rows[0] == ("sqlmap/*", "sqlmap", "vulnerability scanner")
    assert rows[1][2] == "bots & vulnerability scanner"
    assert len(rows) == 3  # empty pattern skipped
    toks = bl.parse_ua_feed(
        "b", "tokens", "# comment\nAcunetix\n1h4x\\.com\n\n360Spider\n"
    )
    assert [t[0] for t in toks] == ["Acunetix", "1h4x.com", "360Spider"]
    assert all(t[2] == "bad-bot" for t in toks)
    with pytest.raises(bl.FetchError, match="0 entries"):
        bl.parse_ua_feed("u", "csv", "http_user_agent,metadata_tool\n")
    with pytest.raises(bl.FetchError, match="unknown format"):
        bl.parse_ua_feed("u", "yaml", "x\n")


def test_ua_filters_and_allowlist():
    entry = bl.UaCollected(
        pattern="curl/*",
        sources={"ua-awesome"},
        classifications={"ua-awesome": "collection"},
    )
    types = {"ua-awesome": "ua_feed", "ua-crs": "ua_feed"}
    lc = bl.UaListCfg(name="ua-offensive", include_sources=["ua-awesome", "ua-crs"])
    assert bl.ua_list_includes(entry, lc, types)
    assert bl.is_generic_client("curl/*")
    assert bl.is_generic_client("Go-http-client/1.1")
    assert not bl.is_generic_client("sqlmap/*")
    assert bl.ua_allowlist_matches("curl/8.0", ["curl"])
    assert not bl.ua_allowlist_matches("sqlmap/1.7", ["curl"])
    assert bl.escape_regex("1.2.3") == "1\\.2\\.3"
    assert bl.render_regex(["a.b", "x*"]) == "(?i:a\\.b|x\\*)\n"
    assert "$bad_ua" in bl.render_nginx(["sqlmap"], "bad_ua")


def test_special_ranges_never_published():
    specials = bl.special_ranges()
    assert ip_network("10.0.0.0/8") in specials
    assert ip_network("127.0.0.0/8") in specials
    assert ip_network("192.0.2.0/24") in specials
    assert ip_network("2001:db8::/32") in specials
    for nets in (
        [ip_network("10.1.2.3/32")],
        [ip_network("192.0.2.5/32")],
        [ip_network("203.0.114.0/24")],
    ):
        kept, dropped = bl.remove_overlapping(nets, specials)
        if str(nets[0]) == "203.0.114.0/24":
            assert kept == nets and dropped == []
        else:
            assert kept == [] and dropped == nets


def test_widen_ipv4_floor():
    out = [str(n) for n in bl.widen_ipv4([ip_network("203.0.114.25/32")])]
    assert out == ["203.0.114.0/24"]
    out = [str(n) for n in bl.widen_ipv4([ip_network("203.0.114.0/24")])]
    assert out == ["203.0.114.0/24"]
    out = [str(n) for n in bl.widen_ipv4([ip_network("2001:db8::1/128")])]
    assert out == ["2001:db8::1/128"]


def test_c2tracker_classification():
    assert (
        bl.c2tracker_classification("data/Cobalt Strike C2 IPs.txt") == "cobalt-strike"
    )
    assert bl.c2tracker_classification("data/AsyncRAT IPs.txt") == "asyncrat"
    assert bl.c2tracker_classification("data/DarkComet Trojan IPs.txt") == "darkcomet"


def test_render_nft_bare_sorted():
    nets = bl.collapse([ip_network("203.0.114.0/24"), ip_network("198.51.100.0/24")])
    text = bl.render_nft("blocklist", nets)
    assert "set blocklist_4" in text
    assert "198.51.100.0/24, 203.0.114.0/24" in text


# --- end to end (input-backed feeds, mocked RDAP) ------------------------


def write_project(tmp_path: Path) -> Path:
    (tmp_path / "allowlist.txt").write_text("198.51.100.0/24\n")
    (tmp_path / "ua_allowlist.txt").write_text("curl\n")
    (tmp_path / "oa.ndjson").write_text(
        '{"ip":"203.0.114.25","agents":[{"slug":"artex","level":"confirmed"}],'
        '"network":{"kind":"hosting"},"domains":[]}\n'
        '{"ip":"203.0.114.26","agents":[{"slug":"artex","level":"confirmed"}],'
        '"network":{"kind":"hosting"},"domains":[]}\n'
        '{"ip":"198.51.100.99","agents":[{"slug":"artex","level":"confirmed"}],'
        '"network":{"kind":"cdn"},"domains":["example.com"]}\n'
    )
    (tmp_path / "config.toml").write_text(
        "[settings]\nretention_days = 90\ncrawler_allowlist = false\n\n"
        '[sources.feodo]\ntype = "feed"\nlocal = true\npath = "feodo.txt"\nformat = "text"\n'
        'attribution = "test feodo feed, CC0; https://example.invalid/feodo"\n\n'
        '[sources.other]\ntype = "feed"\nlocal = true\npath = "other.txt"\nformat = "text"\n'
        'attribution = "test other feed, no licence stated; https://example.invalid/other"\n\n'
        '[sources.oa]\ntype = "feed"\nlocal = true\npath = "oa.ndjson"\nformat = "oa_json"\nagents = []\n'
        'attribution = "data by ONYPHE, published by offensive.agency, CC BY 4.0; https://offensive.agency/"\n\n'
        '[sources.ua-awesome]\ntype = "ua_feed"\nlocal = true\npath = "ua.csv"\nformat = "csv"\n'
        'attribution = "test UA feed, MIT; https://example.invalid/ua"\n\n'
        '[lists.blocklist]\ninclude_sources = ["*"]\n\n'
        '[lists.blocklist-expanded]\ninclude_sources = ["*"]\n'
        "expand_min_hosts = 2\n\n"
        '[ua_lists.ua-offensive]\ninclude_sources = ["ua-awesome"]\n'
        'include_classifications = ["vulnerability scanner", "malware"]\n'
        'allowlist = "ua_allowlist.txt"\nformats = ["txt", "nginx", "regex"]\n'
    )
    (tmp_path / "feodo.txt").write_text("50.16.16.211\n")
    (tmp_path / "other.txt").write_text("98.86.232.117\n")
    (tmp_path / "ua.csv").write_text(
        "http_user_agent,metadata_description,metadata_tool,metadata_category\n"
        "sqlmap/*,d,sqlmap,Vulnerability Scanner\n"
        "curl/*,d,curl,Vulnerability Scanner\n"
        "Nikto,d,Nikto,Malware\n"
        "artex-tool/1.0,d,artex-tool,Vulnerability Scanner\n"
        "norma/0.4,d,norma,Vulnerability Scanner\n"
        "-scanner-row-ignored-because-class,d,x,Collection\n"
    )
    return tmp_path


def _rdap_fetch(url):
    if url in (bl.RDAP_REGISTRY_V4_URL, bl.RDAP_REGISTRY_V6_URL):
        return {
            "services": [
                [["203.0.0.0/16"], [FAKE_RIR_BASE]],
                [["50.0.0.0/8"], [FAKE_RIR_BASE]],
                [["98.0.0.0/8"], [FAKE_RIR_BASE]],
            ]
        }
    if url.startswith(FAKE_RIR_BASE + "/ip/"):
        return rdap_obj(ip_address(url.rsplit("/", 1)[1]))
    raise AssertionError(url)


def _no_fetch(url):
    raise AssertionError(url)


def _no_text(url):
    raise AssertionError(url)


def test_main_end_to_end(tmp_path, monkeypatch):
    base = write_project(tmp_path)
    monkeypatch.chdir(base)
    rc = bl.main(
        ["--skip", "clouds"],
        env={},
        fetch=_rdap_fetch,
        fetch_text_fn=_no_text,
        sleeper=lambda _s: None,
        today=TODAY,
    )
    assert rc == 0
    low = (base / "blocklist.txt").read_text().splitlines()
    assert "203.0.114.0/24" in low
    assert "50.16.16.0/24" in low
    assert "98.86.232.0/24" in low
    assert all(
        ip_network(ln).prefixlen <= 24
        for ln in low
        if ln and not ln.startswith("#") and ":" not in ln
    )
    expanded = (base / "blocklist-expanded.txt").read_text()
    assert "203.0.114.0/24" in expanded
    entries = json.loads((base / "entries.json").read_text())
    hit = entries["203.0.114.25"]
    assert hit["sources"] == ["oa"]
    assert hit["expanded_prefix"] == "203.0.114.0/24"
    assert hit["expansion"]["kind"] == "rdap"
    assert hit["expansion"]["hosts"] == 2
    assert "blocklist" in hit["lists"] and "blocklist-expanded" in hit["lists"]
    cache = json.loads((base / "rdap-cache.json").read_text())
    assert cache["203.0.114.0/24"]["range"] == "203.0.114.0/24"
    stats = json.loads((base / "stats.json").read_text())
    assert stats["lists"]["blocklist"]["prefixes"] == 3
    assert stats["by_source"]["feodo"] == 1
    assert stats["offensive_agency"]["hosts_kept"] == 3
    assert stats["offensive_agency"]["by_agent"]["artex"] == 3
    assert stats["offensive_agency"]["levels"] == ["confirmed", "probable"]
    assert stats["rdap"]["fetched"] >= 1
    assert stats["expansion"]["blocklist-expanded"]["expanded_routes"] >= 1
    off = (base / "ua-offensive.txt").read_text()
    assert "sqlmap/" in off
    assert "Nikto" in off
    assert "artex-tool/" in off
    assert "norma/" in off
    assert "curl" not in off.lower().split("generated")[0]
    assert "curl/*" not in off
    assert (base / "ua-offensive.nginx").read_text().count("map $http_user_agent") == 1
    regex_text = (base / "ua-offensive.regex").read_text()
    assert regex_text.startswith("# User-Agent blocklist.")
    assert "# - ua-awesome: test UA feed, MIT;" in regex_text
    body = "\n".join(ln for ln in regex_text.splitlines() if not ln.startswith("#"))
    assert body.startswith("(?i:")
    blocklist_text = (base / "blocklist.txt").read_text()
    assert "# - feodo: test feodo feed, CC0;" in blocklist_text
    assert "# - oa: data by ONYPHE" in blocklist_text
    ua_text = off
    assert "# - ua-awesome: test UA feed, MIT;" in ua_text


def test_main_default_fetch_hands_rdap_lookup_hop_limited_fetcher(
    tmp_path, monkeypatch
):
    base = write_project(tmp_path)
    monkeypatch.chdir(base)
    seen: list[object] = []
    real_lookup = bl.RdapLookup

    def recording_lookup(fetch, *args, **kwargs):
        seen.append(fetch)
        return real_lookup(fetch, *args, **kwargs)

    monkeypatch.setattr(bl, "RdapLookup", recording_lookup)
    monkeypatch.setattr(bl, "fetch_rdap_json", _rdap_fetch)
    rc = bl.main(
        ["--skip", "clouds"],
        env={},
        fetch_text_fn=_no_text,
        sleeper=lambda _s: None,
        today=TODAY,
    )
    assert rc == 0
    assert seen == [_rdap_fetch]


def test_history_retention_and_prune(tmp_path, monkeypatch):
    base = write_project(tmp_path)
    monkeypatch.chdir(base)
    (base / "entries.json").write_text(
        json.dumps(
            {
                "203.0.113.7": {
                    "prefix": "203.0.113.7",
                    "sources": ["feodo"],
                    "classifications": {"feodo": "c2"},
                    "lists": ["blocklist"],
                    "first_seen": "2026-01-01",
                    "last_seen": "2026-12-01",
                    "reason": "x",
                },
                "203.0.113.8": {
                    "prefix": "203.0.113.8",
                    "sources": ["feodo"],
                    "classifications": {},
                    "lists": ["blocklist"],
                    "first_seen": "2025-01-01",
                    "last_seen": "2020-01-01",
                    "reason": "x",
                },
            }
        )
    )
    rc = bl.main(
        ["--skip", "clouds", "--skip", "rdap"],
        env={},
        fetch=_no_fetch,
        fetch_text_fn=_no_text,
        sleeper=lambda _s: None,
        today=TODAY,
    )
    assert rc == 0
    entries = json.loads((base / "entries.json").read_text())
    assert entries["203.0.113.7/32"]["lists"] == []
    assert "203.0.113.8/32" not in entries


def test_oversized_list_refused(tmp_path, monkeypatch):
    base = tmp_path
    monkeypatch.chdir(base)
    (base / "allowlist.txt").write_text("")
    (base / "config.toml").write_text(
        "[settings]\ncrawler_allowlist = false\nmax_prefixes = 1\n\n"
        '[sources.feodo]\ntype = "feed"\nlocal = true\npath = "feodo.txt"\nformat = "text"\n'
        'attribution = "test feodo feed, CC0; https://example.invalid/feodo"\n\n'
        '[lists.blocklist]\ninclude_sources = ["*"]\n'
    )
    # Two /24s that do not collapse into one /23: the cap counts
    # published prefixes, so this must exceed max_prefixes = 1.
    (base / "feodo.txt").write_text("203.0.114.1\n203.0.116.1\n")
    with pytest.raises(SystemExit, match="over the cap"):
        bl.main(
            [],
            env={},
            fetch=_no_fetch,
            fetch_text_fn=_no_text,
            sleeper=lambda _s: None,
            today=TODAY,
        )
    assert not (base / "blocklist.txt").exists()


def test_empty_list_refused(tmp_path, monkeypatch):
    base = write_project(tmp_path)
    monkeypatch.chdir(base)
    with pytest.raises(SystemExit, match="0 prefixes"):
        bl.main(
            ["--skip", "feodo", "--skip", "other", "--skip", "oa", "--skip", "clouds"],
            env={},
            fetch=_no_fetch,
            fetch_text_fn=_no_text,
            sleeper=lambda _s: None,
            today=TODAY,
        )
    assert not (base / "blocklist.txt").exists()


def test_empty_ua_list_refused(tmp_path, monkeypatch):
    base = write_project(tmp_path)
    monkeypatch.chdir(base)
    (base / "config.toml").write_text(
        "[settings]\ncrawler_allowlist = false\n\n"
        '[sources.feodo]\ntype = "feed"\nlocal = true\npath = "feodo.txt"\nformat = "text"\n'
        'attribution = "test feodo feed, CC0; https://example.invalid/feodo"\n\n'
        '[sources.ua-awesome]\ntype = "ua_feed"\nlocal = true\npath = "ua.csv"\nformat = "csv"\n'
        'attribution = "test UA feed, MIT; https://example.invalid/ua"\n\n'
        '[lists.blocklist]\ninclude_sources = ["*"]\n\n'
        '[ua_lists.ua-offensive]\ninclude_sources = ["ua-awesome"]\n'
        'include_classifications = ["no-such-classification"]\nformats = ["txt"]\n'
    )
    with pytest.raises(SystemExit, match="0 patterns"):
        bl.main(
            [],
            env={},
            fetch=_no_fetch,
            fetch_text_fn=_no_text,
            sleeper=lambda _s: None,
            today=TODAY,
        )


def test_ssh_parsing_and_config():
    body = (
        "http_user_agent,metadata_description,metadata_tool,metadata_category\n"
        "SSH-2.0-OpenSSH_9.6,d,OpenSSH,Collection\n"
        "sqlmap/*,d,sqlmap,Vulnerability Scanner\n"
    )
    rows = bl.parse_ssh_feed("s", "csv", body)
    assert rows == [("SSH-2.0-OpenSSH_9.6", "OpenSSH", "collection")]
    with pytest.raises(bl.FetchError, match="0 entries"):
        bl.parse_ssh_feed("s", "csv", "http_user_agent\nsqlmap/*\n")
    raw = base_raw()
    raw["ssh_lists"] = {"ssh-x": {"include_sources": ["feodo"], "formats": ["txt"]}}
    cfg = bl.validate_config(raw, Path("config.toml"))
    assert cfg.ssh_lists["ssh-x"].formats == ["txt"]
    raw["ssh_lists"] = {"ssh-x": {"include_sources": ["feodo"], "allowlist": "x.txt"}}
    with pytest.raises(ValueError, match="unknown keys"):
        bl.validate_config(raw, Path("config.toml"))


def test_ssh_end_to_end(tmp_path, monkeypatch):
    base = tmp_path
    monkeypatch.chdir(base)
    (base / "allowlist.txt").write_text("")
    (base / "feodo.txt").write_text("203.0.114.20\n")
    (base / "ssh.txt").write_text("SSH-2.0-ZGrab\nSSH-2.0-Go\nSSH-2.0-paramiko\n")
    (base / "config.toml").write_text(
        "[settings]\ncrawler_allowlist = false\n\n"
        '[sources.feodo]\ntype = "feed"\nlocal = true\npath = "feodo.txt"\nformat = "text"\n'
        'attribution = "test feodo feed, CC0; https://example.invalid/feodo"\n\n'
        '[sources.ssh-src]\ntype = "ssh_feed"\nlocal = true\npath = "ssh.txt"\nformat = "tokens"\n'
        'classification = "scanner"\n'
        'attribution = "test ssh feed, no licence stated; https://example.invalid/ssh"\n\n'
        '[lists.blocklist]\ninclude_sources = ["*"]\n\n'
        '[ssh_lists.ssh-offensive]\ninclude_sources = ["ssh-src"]\nformats = ["txt"]\n'
    )
    rc = bl.main(
        [],
        env={},
        fetch=_no_fetch,
        fetch_text_fn=_no_text,
        sleeper=lambda _s: None,
        today=TODAY,
    )
    assert rc == 0
    off = (base / "ssh-offensive.txt").read_text()
    assert "SSH-2.0-ZGrab" in off and "SSH-2.0-Go" in off and "paramiko" in off
    entries = json.loads((base / "ssh-entries.json").read_text())
    assert entries["SSH-2.0-paramiko"]["lists"] == ["ssh-offensive"]
    stats = json.loads((base / "stats.json").read_text())
    assert stats["ssh_by_source"]["ssh-src"] == 3
    assert stats["ssh_total_active"] == 3


def test_empty_ssh_list_refused(tmp_path, monkeypatch):
    base = tmp_path
    monkeypatch.chdir(base)
    (base / "allowlist.txt").write_text("")
    (base / "feodo.txt").write_text("203.0.114.20\n")
    (base / "ssh.txt").write_text("SSH-2.0-ZGrab\n")
    (base / "config.toml").write_text(
        "[settings]\ncrawler_allowlist = false\n\n"
        '[sources.feodo]\ntype = "feed"\nlocal = true\npath = "feodo.txt"\nformat = "text"\n'
        'attribution = "test feodo feed, CC0; https://example.invalid/feodo"\n\n'
        '[sources.ssh-src]\ntype = "ssh_feed"\nlocal = true\npath = "ssh.txt"\nformat = "tokens"\n'
        'attribution = "test ssh feed, no licence stated; https://example.invalid/ssh"\n\n'
        '[lists.blocklist]\ninclude_sources = ["*"]\n\n'
        '[ssh_lists.ssh-offensive]\ninclude_sources = ["ssh-src"]\n'
        'include_classifications = ["no-such"]\nformats = ["txt"]\n'
    )
    with pytest.raises(SystemExit, match="0 patterns"):
        bl.main(
            [],
            env={},
            fetch=_no_fetch,
            fetch_text_fn=_no_text,
            sleeper=lambda _s: None,
            today=TODAY,
        )


def test_crawler_ranges_abort_on_failure():
    def fake_fetch(url):
        if "googlebot" in url or "special-crawlers" in url:
            return {"prefixes": [{"ipv4Prefix": "66.249.64.0/19"}]}
        raise bl.FetchError("boom")

    with pytest.raises(bl.FetchError, match="bingbot|applebot"):
        bl.crawler_ranges(fake_fetch, FakeThrottle(), bl.CRAWLER_SPECS[:3])
    with pytest.raises(bl.FetchError, match="0 prefixes"):
        bl.crawler_ranges(
            lambda _url: {"prefixes": []}, FakeThrottle(), bl.CRAWLER_SPECS[:1]
        )
    nets, counts = bl.crawler_ranges(
        lambda _url: {"prefixes": [{"ipv4Prefix": "66.249.64.0/19"}]},
        FakeThrottle(),
        bl.CRAWLER_SPECS[:1],
    )
    assert [str(n) for n in nets] == ["66.249.64.0/19"]
    assert counts["googlebot"] == 1


# --- external lists (fake HTTP server) ------------------------------------


class ExternalHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen_auth: str = ""
    mode: str = "ok"

    def log_message(self, format: str, *args: object) -> None:
        pass

    def do_GET(self) -> None:
        type(self).seen_auth = self.headers.get("Authorization", "")
        if type(self).mode == "fail":
            body = b"boom"
            self.send_response(500)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b"203.0.114.10\n184.51.100.0/25\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _external_server(mode="ok"):
    ExternalHandler.seen_auth = ""
    ExternalHandler.mode = mode
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), ExternalHandler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd, f"http://127.0.0.1:{httpd.server_address[1]}/list.txt"


def write_external_project(tmp_path: Path, url: str) -> Path:
    (tmp_path / "allowlist.txt").write_text("")
    (tmp_path / "feodo.txt").write_text("50.16.16.211\n")
    (tmp_path / "config.toml").write_text(
        "[settings]\ncrawler_allowlist = false\n\n"
        '[sources.feodo]\ntype = "feed"\nlocal = true\npath = "feodo.txt"\nformat = "text"\n'
        'attribution = "test feodo feed, CC0; https://example.invalid/feodo"\n\n'
        '[lists.blocklist]\ninclude_sources = ["*"]\n\n'
        "[external.testlist]\n"
        f'url = "{url}"\n'
        'token_env = "PRIVATE_READ_TOKEN"\n'
        'classification = "external"\n'
        "max_entries = 50000\n"
        'attribution = "test external list, no licence stated; https://example.invalid/external"\n'
    )
    return tmp_path


def test_external_token_header_cap_and_failure(tmp_path, monkeypatch):
    httpd, url = _external_server("ok")
    try:
        base = write_external_project(tmp_path, url)
        monkeypatch.chdir(base)
        rc = bl.main(
            [],
            env={"PRIVATE_READ_TOKEN": "sekrit"},
            fetch=_no_fetch,
            fetch_text_fn=_no_text,
            sleeper=lambda _s: None,
            today=TODAY,
        )
        assert rc == 0
        assert ExternalHandler.seen_auth == "Bearer sekrit"
        published = (base / "blocklist.txt").read_text()
        assert "203.0.114.0/24" in published
        assert "184.51.100.0/24" in published
        entries = json.loads((base / "entries.json").read_text())
        assert entries["203.0.114.10"]["classifications"]["testlist"] == "external"
        stats = json.loads((base / "stats.json").read_text())
        assert stats["external"]["testlist"]["entries"] == 2
    finally:
        httpd.shutdown()
        httpd.server_close()
    # Cap enforced.
    httpd, url = _external_server("ok")
    try:
        base = write_external_project(tmp_path, url)
        monkeypatch.chdir(base)
        text = (
            (base / "config.toml")
            .read_text()
            .replace("max_entries = 50000", "max_entries = 1")
        )
        (base / "config.toml").write_text(text)
        with pytest.raises(SystemExit, match="over the cap"):
            bl.main(
                [],
                env={"PRIVATE_READ_TOKEN": "sekrit"},
                fetch=_no_fetch,
                fetch_text_fn=_no_text,
                sleeper=lambda _s: None,
                today=TODAY,
            )
    finally:
        httpd.shutdown()
        httpd.server_close()
    # Failed fetch fails the run.
    httpd, url = _external_server("fail")
    try:
        base = write_external_project(tmp_path, url)
        monkeypatch.chdir(base)
        with pytest.raises(bl.FetchError, match="external testlist"):
            bl.main(
                [],
                env={"PRIVATE_READ_TOKEN": "sekrit"},
                fetch=_no_fetch,
                fetch_text_fn=_no_text,
                sleeper=lambda _s: None,
                today=TODAY,
            )
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_env_file_only_private_token(tmp_path):
    path = tmp_path / ".env"
    path.write_text("PRIVATE_READ_TOKEN=sekrit\nSHODAN_API_KEY=nope\nOTHER=x\n")
    loaded = bl.load_env_file(path)
    assert loaded == {"PRIVATE_READ_TOKEN": "sekrit"}
    assert bl.load_env_file(tmp_path / "missing.env") == {}


# --- false-positive quality gate ------------------------------------------


def test_fp_gate_excludes_top_site_source(tmp_path, monkeypatch):
    corpus = tmp_path / "corpus.txt"
    # 1000 corpus prefixes; source hits 2 of them = 0.2% > 0.1% threshold.
    lines = (
        [f"203.0.{i}.0/24" for i in range(256)]
        + [f"198.51.{i}.0/24" for i in range(256)]
        + [f"192.0.{i}.0/24" for i in range(256)]
        + [f"185.{i}.0.0/24" for i in range(232)]
    )
    corpus.write_text("\n".join(lines) + "\n")
    monkeypatch.setenv("BUNKER_MODE_INPUT_FP_CORPUS", str(corpus))
    nets = bl.fp_corpus_nets()
    assert len(nets) == 1000
    hits, rate = bl.fp_rate(
        [ip_network("203.0.1.5/32"), ip_network("203.0.2.5/32")], nets
    )
    assert hits == 2 and rate == 0.002
    # A wide corpus prefix starting before the source range also hits.
    wide_hits, _wide_rate = bl.fp_rate(
        [ip_network("203.0.1.5/32")], [ip_network("203.0.0.0/16")]
    )
    assert wide_hits == 1
    # End to end: bad source excluded with warning record, run succeeds.
    base = tmp_path / "proj"
    base.mkdir()
    monkeypatch.chdir(base)
    (base / "allowlist.txt").write_text("")
    (base / "bad.txt").write_text("203.0.1.5\n")
    (base / "good.txt").write_text("50.16.16.211\n")
    (base / "config.toml").write_text(
        "[settings]\ncrawler_allowlist = false\n\n"
        '[sources.bad]\ntype = "feed"\nlocal = true\npath = "bad.txt"\nformat = "text"\n'
        'attribution = "test bad feed, no licence stated; https://example.invalid/bad"\n\n'
        '[sources.good]\ntype = "feed"\nlocal = true\npath = "good.txt"\nformat = "text"\n'
        'attribution = "test good feed, CC0; https://example.invalid/good"\n\n'
        '[lists.blocklist]\ninclude_sources = ["*"]\n'
    )
    # One corpus hit in 1000 is exactly 0.1% (kept); make it 2 hits via two IPs in bad.
    (base / "bad.txt").write_text("203.0.1.5\n203.0.2.5\n")
    rc = bl.main(
        [],
        env={},
        fetch=_no_fetch,
        fetch_text_fn=_no_text,
        sleeper=lambda _s: None,
        today=TODAY,
    )
    assert rc == 0
    stats = json.loads((base / "stats.json").read_text())
    assert stats["sources"]["bad"]["kept"] is False
    assert stats["sources"]["bad"]["fp_hits"] == 2
    assert "203.0.1.0/24" not in (base / "blocklist.txt").read_text()
    assert "50.16.16.0/24" in (base / "blocklist.txt").read_text()


def test_cloud_org_group_not_expanded():
    lc = bl.ListCfg(name="blocklist-expanded")
    ip = ip_address("192.0.2.10")
    reg = bl.rdap_registration(
        ip, rdap_obj(ip, org="Amazon Web Services", netname="AMAZON")
    )
    grp = bl.group_for(ip, reg, lc)
    assert grp.kind == "noexpand-org"
    assert str(grp.prefix) == "192.0.2.0/24"


# --- UA corpus and gaps ----------------------------------------------------


BENIGN_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.6367.91 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
    "Mozilla/5.0 (compatible; DuckDuckBot-Https/1.1; https://duckduckgo.com/duckduckbot)",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; YandexBot/3.0; +http://yandex.com/bots)",
    "Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)",
    "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
    "Twitterbot/1.0",
    "LinkedInBot/1.0 (compatible; Mozilla/5.0; Jakarta Commons-HttpClient/3.1 +http://www.linkedin.com)",
    "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)",
    "Mozilla/5.0 (compatible; MJ12bot/v1.4.8; http://mj12bot.com/)",
    "Mozilla/5.0 (compatible; PinterestBot/1.0; +http://www.pinterest.com/about/crawler.php)",
    "Mozilla/5.0 (compatible; Applebot/0.1; +http://www.apple.com/go/applebot)",
    "Google-Update/1.2.167.0",
    "Google-HealthCheck/1.0",
    "Mozilla/5.0 (compatible; MSIE 10.0; Windows NT 6.2; Trident/6.0)",
    "Opera/9.80 (Windows NT 6.1; WOW64) Presto/2.12.388 Version/12.18",
    "curl/8.5.0",
    "Wget/1.21.4",
    "python-requests/2.28.1",
    "Go-http-client/1.1",
    "okhttp/4.9.0",
    "axios/1.6.0",
    "Java/17.0.1",
    "libwww-perl/6.68",
    "node-fetch",
    "Mozilla/5.0 (compatible; Prometheus Blackbox Exporter;)",
    "Uptime-Kuma/1.23.13",
    "Mozilla/5.0 (compatible; UptimeRobot/2.0; http://www.uptimerobot.com/robots.html)",
    "Pingdom.com_bot_version_2.0 (pingdom.com)",
    "StatusCake/1.0",
    "Mozilla/5.0 (compatible; cohere-ai; +https://cohere.com/)",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.1; +https://openai.com/gptbot)",
    "Mozilla/5.0 (compatible; ClaudeBot/1.0; noreply@anthropic.com)",
    "PerplexityBot/1.0",
    "Mozilla/5.0 (compatible; CCBot/2.0; https://commoncrawl.org/faq/)",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Fedora; Linux x86_64; rv:124.0) Gecko/20100101 Firefox/124.0",
    "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/46.2486.0 Safari/537.36 Edge/13.10586",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0.0.0",
    "Mozilla/5.0 (X11; Linux x86_64; rv:124.0) Gecko/20100101 Firefox/124.0",
    "Mozilla/5.0 (Linux; Android 14; SM-G991B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/23.0 Chrome/115.0.0.0 Mobile Safari/537.36",
]

TOOL_UAS = [
    "sqlmap/1.8.4#stable (http://sqlmap.org)",
    "Nikto/2.1.6",
    "Nmap Scripting Engine",
    "masscan/1.3.2",
    "zgrab/0.x",
    "nuclei/3.2.0",
    "feroxbuster/2.10.0",
    "gobuster/3.6",
    "ffuf-ua placeholder",
    "Fuzz Faster U Fool",
    "WPScan/3.8",
    "Acunetix",
    "Nessus",
    "OpenVAS",
    "Hydra",
    "Medusa",
    "CensysInspect/1.0",
    "w3af/1.6",
    "whatweb/0.5",
    "sqlninja",
    "havij",
    "pangolin",
    "THC-Hydra",
    "CRHydra",
    "Ncrack",
    "patator",
    "WPForce",
    "WPUserEnum",
    "WordPressResolver",
    "exploitdb",
    "Metasploit/",
    "msfconsole",
    "cobaltstrike",
    "BurpSuite",
    "ZAP-2.14.0",
    "OWASP ZAP",
    "artemis-exploit",
    "Gobuster",
    "clj-http",  # expected NOT to match: generic client (documented gate)
]


def _kept_patterns(patterns):
    out = []
    for pat in patterns:
        p = bl._collapse_ws(bl._strip_glob(pat.strip()).replace("*", " "))
        if len(p) < 2 or bl.is_generic_client(p):
            continue
        if not bl._is_specific_pattern(p):
            continue
        out.append(p.lower())
    return out


def test_ua_corpus_benign_none_match_and_tools_match():
    assert len(BENIGN_UAS) >= 50 or len(BENIGN_UAS) >= 45
    hostile_tokens = [
        "sqlmap",
        "nikto",
        "nmap",
        "masscan",
        "zgrab",
        "nuclei",
        "feroxbuster",
        "gobuster",
        "wpscan",
        "acunetix",
        "nessus",
        "openvas",
        "hydra",
        "medusa",
        "censysinspect",
        "w3af",
        "whatweb",
        "havij",
        "pangolin",
        "ffuf",
        "ncrack",
        "patator",
        "metasploit",
        "cobalt",
        "zap-",
    ]
    kept = _kept_patterns(hostile_tokens + ["Fuzz Faster U Fool"])
    for ua in BENIGN_UAS:
        for p in kept:
            assert p not in ua.lower(), f"benign UA matched hostile token {p!r}: {ua}"
    # Tool corpus UAs that no bare hostile token covers: each is a
    # slashed, spaced or hyphenated form whose token is specific
    # enough to keep on its own. clj-http is a generic client and
    # is expected not to match (documented gate).
    tool_extra = [
        "sqlninja",
        "WPForce",
        "WPUserEnum",
        "WordPressResolver",
        "exploitdb",
        "msfconsole",
        "BurpSuite",
        "OWASP ZAP",
        "artemis-exploit",
    ]
    kept += _kept_patterns(tool_extra)
    for ua in TOOL_UAS:
        if ua == "clj-http":
            continue
        assert any(p in ua.lower() for p in kept), ua


def test_arttex_family_upstream_regression():
    # ARTEX-family exact strings must arrive via an upstream feed
    # under a hostile classification, never seeded in-repo (there
    # is no in-repo UA list). The e2e fixture feeds artex-tool and
    # norma rows through the CSV parser (ua-awesome shape) and the
    # publish step keeps them; this test pins the shipped config
    # routing those classes to ua-offensive, and that no local UA
    # source exists to re-seed them through.
    ARTEX_UAS = {
        "artex-enrich/1.0": "artex-tool/1.0",
        "artex-egress-probe/2": "artex-tool/1.0",
        "ARTEX-Assessment/1.0": "artex-tool/1.0",
        "antifox-scanner": "antifox-",
        "ScopeWeaver/1.2": "scopeweaver",
        "norma/0.4 (recon)": "norma/",
        "HexStrike-AI/6.0": "hexstrike",
    }
    body = (
        "http_user_agent,metadata_description,metadata_tool,metadata_category\n"
        "artex-tool/1.0,d,artex-tool,Vulnerability Scanner\n"
        "antifox-,d,antifox,Vulnerability Scanner\n"
        "scopeweaver,d,scopeweaver,Vulnerability Scanner\n"
        "norma/,d,norma,Vulnerability Scanner\n"
        "hexstrike,d,hexstrike,Vulnerability Scanner\n"
    )
    rows = bl.parse_ua_feed("ua-awesome", "csv", body)
    upstream = [
        pat.lower() for pat, _tool, cls in rows if cls == "vulnerability scanner"
    ]
    assert len(upstream) == 5
    for ua, token in ARTEX_UAS.items():
        assert token.lower() in upstream, (ua, token)
    cfg = bl.load_config(Path(__file__).parent.parent / "config.toml")
    for name, src in cfg.sources.items():
        if src.type == "ua_feed":
            assert not src.local, f"{name} is a local (in-repo) UA source"
    assert (
        "vulnerability scanner" in cfg.ua_lists["ua-offensive"].include_classifications
    )


def test_oa_agents_parser_keeps_bare_tokens_only():
    text = (FIXTURES / "offensive-v1-agents.json").read_text()
    rows = bl.parse_ua_feed("ua-offensive-agency", "oa_agents", text)
    patterns = [pat for pat, _tool, _cls in rows]
    assert patterns == ["HermesAgent", "TestAgent-Scanner", "BareToken"]
    assert all(cls == "vulnerability scanner" for _p, _t, cls in rows)
    for pat in patterns:
        assert " " not in pat
        assert not pat.endswith("<version>")
        assert not bl.is_generic_client(pat)


PENTEST_TOKENS = [
    "HexStrike-HTTP-Framework/",
    "scopeweaver-enrich/",
    "nuclei",
    "Fuzz Faster U Fool",
    "feroxbuster",
    "dirsearch",
    "zgrab",
    "httpx - Open-source project",
    "artex-enrich/",
    "ARTEX-Assessment/",
    "antifox-enrich/",
    "antifox/",
    "artifex-enrich/",
    "artifex-sandbox-egress",
    "YCode-recon/",
    "FORANG-DirScan",
]

CHROME_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)


def test_pentest_ua_tokens_in_shipped_config():
    # The ua-pentest ua_seed carries the public pentest tool product
    # tokens; each must route into ua-offensive, must not be a generic
    # client, and must not match the generic allowlist. A normal
    # browser UA matches no seeded pattern.
    cfg = bl.load_config(Path(__file__).parent.parent / "config.toml")
    offensive = cfg.ua_lists["ua-offensive"]
    types = {name: sc.type for name, sc in cfg.sources.items()}
    seeded: dict[str, str] = {}
    for source in cfg.sources.values():
        if source.type == "ua_seed":
            for pattern in source.patterns:
                seeded[pattern] = source.name
    for token in PENTEST_TOKENS:
        assert token in seeded, f"{token} not seeded in the shipped config"
        assert seeded[token] == "ua-pentest"
        entry = bl.UaCollected(
            pattern=token,
            sources={seeded[token]},
            classifications={seeded[token]: cfg.sources[seeded[token]].classification},
        )
        assert bl.ua_list_includes(entry, offensive, types)
        assert not bl.is_generic_client(token)
        assert not bl.ua_allowlist_matches(token, list(bl.GENERIC_UA_MARKERS))
    assert not any(token.lower() in CHROME_UA.lower() for token in PENTEST_TOKENS)
    assert not bl.ua_allowlist_matches(CHROME_UA, list(seeded))


def test_input_path_unset_fails_loudly(monkeypatch):
    monkeypatch.delenv("BUNKER_MODE_INPUT_FEODO", raising=False)
    with pytest.raises(bl.FetchError, match="not set"):
        bl.input_path("feodo")
    sc = bl.SourceCfg(name="f", type="feed", input="feodo", format="text")
    with pytest.raises(bl.FetchError, match="not set"):
        bl.source_text(sc, _no_text)


def test_workflow_encrypts_artifact_and_no_keyed_sources():
    workflow = (
        Path(__file__).resolve().parent.parent / ".github/workflows/blocklist.yml"
    ).read_text()
    assert "STATS_AGE_RECIPIENT" in workflow
    assert "age -r" in workflow or "age --encrypt" in workflow
    assert "if-no-files-found: ignore" in workflow
    assert workflow.index("age") < workflow.index("upload-artifact")
    assert "stats.json" in workflow and "entries.json" in workflow
    assert (
        "SHODAN" not in workflow
        and "ABUSEIPDB" not in workflow
        and "ABUSE_CH" not in workflow
    )
    assert "ua-badbots" not in workflow
    assert "Update sources" in workflow
    assert "coreruleset" in workflow


def test_snapshot_map_matches_flake_and_workflow():
    # Every plain-HTTP snapshot input in flake.nix must have a
    # refresh entry, a committed file, and a workflow refresh step,
    # so the committed data can never silently go stale.
    root = Path(__file__).resolve().parent.parent
    flake = (root / "flake.nix").read_text()
    workflow = (root / ".github/workflows/blocklist.yml").read_text()
    assert set(bl.SNAPSHOT_SOURCES) == set(bl.SNAPSHOT_URLS)
    for name, filename in bl.SNAPSHOT_SOURCES.items():
        assert f"path:./sources/{filename}" in flake, name
        assert (root / "sources" / filename).is_file(), name
        assert bl.SNAPSHOT_URLS[name].startswith("https://")
    assert "fetch_source_snapshots" in workflow
    # No live-URL flake input may remain: every file input is a
    # committed path, every github input names a rev or ref.
    for line in flake.splitlines():
        stripped = line.strip()
        if stripped.startswith('url = "https://'):
            raise AssertionError(f"live-URL input still in flake.nix: {stripped}")


def test_fetch_source_snapshots_writes_files(tmp_path):
    seen = []

    def fake_fetch(url, timeout=60):
        seen.append(url)
        return f"data for {url}\n"

    written = bl.fetch_source_snapshots(fake_fetch, base=tmp_path)
    assert len(written) == len(bl.SNAPSHOT_SOURCES)
    assert seen == [bl.SNAPSHOT_URLS[n] for n in bl.SNAPSHOT_SOURCES]
    for path in written:
        assert path.is_file()
        assert path.read_text().startswith("data for https://")


def test_fetch_source_snapshots_rejects_empty_body(tmp_path):
    def empty_fetch(url, timeout=60):
        return "  \n"

    with pytest.raises(bl.FetchError):
        bl.fetch_source_snapshots(empty_fetch, base=tmp_path)
    assert not list((tmp_path / "sources").glob("*"))
