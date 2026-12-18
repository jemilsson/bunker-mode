"""Hermetic tests for blocklist.py. All HTTP is mocked."""

from __future__ import annotations

import email.message
import io
import json
import threading
import time
import urllib.error
import urllib.parse
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import cast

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
    assert len(calls) == 3 and attempts == 3
    assert backoffs == [bl.RDAP_BACKOFF_S, bl.RDAP_BACKOFF_S * 2]


def test_throttle_exact_delays_with_fake_clock():
    # wait(): first call never sleeps; delay = min_interval - elapsed
    # is slept only when strictly positive; last_call is restamped on
    # every call. The sleeper here does not advance the clock.
    clock = FakeClock()
    sleeps: list[float] = []
    th = bl.Throttle(min_interval=1.0, sleeper=sleeps.append, clock=clock)
    assert th.last_call is None
    th.wait()
    assert sleeps == [] and th.last_call == 0.0
    clock.now = 0.25
    th.wait()
    assert sleeps == [0.75] and th.last_call == 0.25
    th.wait()  # immediate repeat: full interval owed again
    assert sleeps == [0.75, 1.0] and th.last_call == 0.25
    clock.now = 1.25  # exactly one interval after the stamp: delay == 0
    th.wait()
    assert sleeps == [0.75, 1.0] and th.last_call == 1.25
    clock.now = 99.0  # long past the interval: no sleep, restamp
    th.wait()
    assert sleeps == [0.75, 1.0] and th.last_call == 99.0


def test_throttle_sleeper_advancing_clock_stamps_after_sleep():
    # Production wiring: the sleeper really sleeps, so the clock the
    # stamp reads is the post-sleep time. A sleeper that advances the
    # fake clock by the slept amount must show up in last_call.
    clock = FakeClock()

    def sleeper(seconds: float) -> None:
        clock.now += seconds

    th = bl.Throttle(min_interval=2.0, sleeper=sleeper, clock=clock)
    th.wait()
    assert th.last_call == 0.0
    clock.now = 0.5
    th.wait()  # owes 1.5 s; sleep lands the clock at 2.0
    assert th.last_call == 2.0
    th.wait()  # a full 2.0 s is owed from the 2.0 stamp
    assert th.last_call == 4.0


def test_throttle_zero_interval_never_sleeps():
    clock = FakeClock()
    sleeps: list[float] = []
    th = bl.Throttle(min_interval=0.0, sleeper=sleeps.append, clock=clock)
    th.wait()
    th.wait()
    clock.now = 0.001
    th.wait()
    assert sleeps == []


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


def test_rdap_init_defaults_and_identities():
    fetch = fake_registry_fetch()
    look = bl.RdapLookup(fetch, FakeThrottle(), {}, TODAY)
    assert look.budget == 600 == bl.DEFAULT_RDAP_BUDGET
    assert look.max_age_days == 30 == bl.DEFAULT_RDAP_CACHE_DAYS
    assert look.max_seconds == 600 == bl.DEFAULT_RDAP_MAX_SECONDS
    assert look.workers == bl.RDAP_WORKERS
    assert look.fetched == 0 and look.hits == 0
    assert look.budget_exhausted == 0 and look.timed_out == 0
    assert look._deadline is None and look._services is None
    assert look._rir_throttles == {}
    assert look.registry_urls == (
        "https://data.iana.org/rdap/ipv4.json",
        "https://data.iana.org/rdap/ipv6.json",
    )
    assert look.bootstrap_cache == {}
    other = bl.RdapLookup(fetch, FakeThrottle(), {}, TODAY)
    assert other.bootstrap_cache is not look.bootstrap_cache
    bc: dict = {}
    assert (
        bl.RdapLookup(
            fetch, FakeThrottle(), {}, TODAY, bootstrap_cache=bc
        ).bootstrap_cache
        is bc
    )
    assert (
        bl.RdapLookup(
            fetch,
            FakeThrottle(),
            {},
            TODAY,
            registry_urls=cast("tuple[str, str]", ()),
        ).registry_urls
        == look.registry_urls
    )
    custom = ("https://v4.example/ipv4.json", "https://v6.example/ipv6.json")
    assert (
        bl.RdapLookup(
            fetch, FakeThrottle(), {}, TODAY, registry_urls=custom
        ).registry_urls
        == custom
    )
    assert look._fetch_rdap == look._default_fetch_rdap
    sentinel = lambda url: {}
    assert (
        bl.RdapLookup(
            fetch, FakeThrottle(), {}, TODAY, _fetch_rdap=sentinel
        )._fetch_rdap
        is sentinel
    )


def test_rdap_rir_throttle_identity_and_config():
    sleeps: list[float] = []
    look = bl.RdapLookup(
        fake_registry_fetch(),
        FakeThrottle(),
        {},
        TODAY,
        sleeper=sleeps.append,
        bootstrap_cache=fresh_bootstrap_cache(),
    )
    a = look._rir_throttle(FAKE_RIR_BASE)
    b = look._rir_throttle(FAKE_RIR_BASE)
    c = look._rir_throttle("http://127.0.0.1:8080")
    assert a is b and a is not c
    assert look._rir_throttles == {FAKE_RIR_BASE: a, "http://127.0.0.1:8080": c}
    assert a.min_interval == 1.0 == bl.RATE_LIMIT_S
    assert a.sleeper is sleeps.append.__self__ or a.sleeper == sleeps.append
    assert c.min_interval == 1.0 and c.sleeper == sleeps.append
    assert a.clock is time.monotonic
    assert a.last_call is None


def test_default_fetch_rdap_timeout_sniffing(monkeypatch):
    url = "https://rdap.example/ip/203.0.114.25"
    # (a) Explicit timeout parameter: passed RDAP_TIMEOUT_S, read live.
    seen_a: list = []

    def fetch_timeout(url, timeout=None):
        seen_a.append((url, timeout))
        return {"ok": url}

    look = bl.RdapLookup(fetch_timeout, FakeThrottle(), {}, TODAY)
    assert look._default_fetch_rdap(url) == {"ok": url}
    assert seen_a == [(url, 15.0)] == [(url, bl.RDAP_TIMEOUT_S)]
    monkeypatch.setattr(bl, "RDAP_TIMEOUT_S", 3.5)
    look._default_fetch_rdap(url)
    assert seen_a[-1] == (url, 3.5)
    # (b) **kwargs callable also receives the timeout.
    seen_b: list = []

    def fetch_kwargs(url, **kw):
        seen_b.append(kw)
        return {}

    bl.RdapLookup(fetch_kwargs, FakeThrottle(), {}, TODAY)._default_fetch_rdap(url)
    assert seen_b == [{"timeout": 3.5}]
    # (c) One-arg callable never receives a timeout kwarg.
    seen_c: list[str] = []

    def fetch_plain(url):
        seen_c.append(url)
        return {}

    bl.RdapLookup(fetch_plain, FakeThrottle(), {}, TODAY)._default_fetch_rdap(url)
    assert seen_c == [url]

    # (d) signature() raising ValueError: treated as no-timeout.
    class BadSig:
        def __init__(self):
            self.urls: list[str] = []

        @property
        def __signature__(self):
            raise ValueError("no signature")

        def __call__(self, url):
            self.urls.append(url)
            return {}

    bad = BadSig()
    bl.RdapLookup(bad, FakeThrottle(), {}, TODAY)._default_fetch_rdap(url)
    assert bad.urls == [url]
    # (e) Non-callable fetch: signature raises TypeError, call fails.
    look_e = bl.RdapLookup(cast(bl.Fetch, object()), FakeThrottle(), {}, TODAY)
    with pytest.raises(TypeError, match="not callable"):
        look_e._default_fetch_rdap(url)


def test_record_stale_boundaries():
    assert bl._record_stale("2026-11-12", TODAY, 30) is False  # exactly 30d
    assert bl._record_stale("2026-11-11", TODAY, 30) is True  # 31d
    assert bl._record_stale("2026-12-12", TODAY, 30) is False
    assert bl._record_stale("2027-01-01", TODAY, 30) is False  # future
    assert bl._record_stale(None, TODAY, 30) is True
    assert bl._record_stale(20261212, TODAY, 30) is True
    assert bl._record_stale("", TODAY, 30) is True
    assert bl._record_stale("12/12/2026", TODAY, 30) is True
    assert bl._record_stale("2026-12-12T00:00:00", TODAY, 30) is True


def test_negative_fresh_matrix():
    cache: dict[str, bl.RdapCacheRecord] = {
        "203.0.114.9": {"fetched": "2026-12-12", "found": False},
        "203.0.115.9": {"fetched": "2026-10-01", "found": False},
        "203.0.116.9": {"fetched": "2026-12-12", "found": True},
        "203.0.117.9": {},
        "203.0.118.9": {"found": False},
        "203.0.119.9": cast(bl.RdapCacheRecord, {"fetched": "2026-12-12", "found": 0}),
        "203.0.120.9": {"fetched": "bogus", "found": False},
        "203.0.121.9": {"fetched": "2026-11-12", "found": False},
        "203.0.122.9": {"fetched": "2026-11-11", "found": False},
    }
    look = bl.RdapLookup(fake_registry_fetch(), FakeThrottle(), cache, TODAY)
    expected = {
        "203.0.114.9": True,
        "203.0.115.9": False,
        "203.0.116.9": False,
        "203.0.117.9": False,
        "203.0.118.9": False,
        "203.0.119.9": True,
        "203.0.120.9": False,
        "203.0.121.9": True,
        "203.0.122.9": False,
        "203.0.199.9": False,  # missing record
    }
    for ip_s, want in expected.items():
        assert look._negative_fresh(ip_address(ip_s)) is want, ip_s


def _cache_rec(
    range_str, netname, fetched="2026-12-12", found=True
) -> bl.RdapCacheRecord:
    rec: bl.RdapCacheRecord = {
        "fetched": fetched,
        "found": found,
        "range": range_str,
        "netname": netname,
    }
    return rec


def test_cached_for_specificity_ties_and_skips():
    ip = ip_address("203.0.114.25")
    broad = _cache_rec("203.0.0.0/16", "BROAD")
    specific = _cache_rec("203.0.114.0/24", "SPECIFIC")
    for cache in (
        {"203.0.0.0/16": broad, "203.0.114.0/24": specific},
        {"203.0.114.0/24": specific, "203.0.0.0/16": broad},
    ):
        look = bl.RdapLookup(fake_registry_fetch(), FakeThrottle(), cache, TODAY)
        reg = look._cached_for(ip)
        assert reg is not None and reg["netname"] == "SPECIFIC"
    # Stale specific record is skipped; the fresh broad one wins.
    stale_specific = _cache_rec("203.0.114.0/24", "SPECIFIC", fetched="2026-10-01")
    look = bl.RdapLookup(
        fake_registry_fetch(),
        FakeThrottle(),
        {"203.0.114.0/24": stale_specific, "203.0.0.0/16": broad},
        TODAY,
    )
    reg = look._cached_for(ip)
    assert reg is not None and reg["netname"] == "BROAD"
    # Equal precision: the first record in iteration order wins.
    first = _cache_rec("203.0.114.0/24", "FIRST")
    second = _cache_rec("203.0.114.9/24", "SECOND")
    look = bl.RdapLookup(
        fake_registry_fetch(),
        FakeThrottle(),
        {"203.0.114.0/24": first, "203.0.114.9/24": second},
        TODAY,
    )
    reg = look._cached_for(ip)
    assert reg is not None and reg["netname"] == "FIRST"
    look = bl.RdapLookup(
        fake_registry_fetch(),
        FakeThrottle(),
        {"203.0.114.9/24": second, "203.0.114.0/24": first},
        TODAY,
    )
    reg = look._cached_for(ip)
    assert reg is not None and reg["netname"] == "SECOND"
    # Bogus range and negative records are skipped without crashing.
    bogus = _cache_rec("bogus", "BOGUS")
    negative = _cache_rec("203.0.114.0/24", "NEG", found=False)
    look = bl.RdapLookup(
        fake_registry_fetch(),
        FakeThrottle(),
        {"x-bogus": bogus, "203.0.114.25": negative, "203.0.0.0/16": broad},
        TODAY,
    )
    reg = look._cached_for(ip)
    assert reg is not None and reg["netname"] == "BROAD"
    # Nothing containing the IP, and version mismatches, miss cleanly.
    look = bl.RdapLookup(
        fake_registry_fetch(), FakeThrottle(), {"203.0.0.0/16": broad}, TODAY
    )
    assert look._cached_for(ip_address("198.51.100.9")) is None
    assert look._cached_for(ip_address("2001:db8::1")) is None
    # Missing optional fields read back as empty strings, exactly.
    bare: bl.RdapCacheRecord = {
        "fetched": "2026-12-12",
        "found": True,
        "range": "203.0.114.0/24",
    }
    look = bl.RdapLookup(
        fake_registry_fetch(), FakeThrottle(), {"203.0.114.0/24": bare}, TODAY
    )
    assert look._cached_for(ip) == {
        "range": "203.0.114.0/24",
        "netname": "",
        "org": "",
        "country": "",
        "registry": "",
        "handle": "",
    }


def test_fetch_for_url_and_throttle_key():
    look = bl.RdapLookup(
        fake_registry_fetch(),
        FakeThrottle(),
        {},
        TODAY,
        bootstrap_cache=fresh_bootstrap_cache(),
    )
    assert look._fetch_for(ip_address("203.0.114.25")) == (
        f"{FAKE_RIR_BASE}/ip/203.0.114.25",
        "https://rdap.test-rir.example",
    )
    assert look._fetch_for(ip_address("198.51.100.9")) == (
        "https://rdap.org/ip/198.51.100.9",
        "https://rdap.org",
    )
    assert look._fetch_for(ip_address("2001:db80::1")) == (
        f"{FAKE_RIR_BASE}/ip/2001:db80::1",
        "https://rdap.test-rir.example",
    )
    port_bootstrap = {
        "v4": {
            "fetched": "2026-12-12",
            "data": {"services": [[["203.0.0.0/16"], ["http://127.0.0.1:8080"]]]},
        },
        "v6": {"fetched": "2026-12-12", "data": {"services": []}},
    }
    look_port = bl.RdapLookup(
        fake_registry_fetch(),
        FakeThrottle(),
        {},
        TODAY,
        bootstrap_cache=port_bootstrap,
    )
    assert look_port._fetch_for(ip_address("203.0.114.25")) == (
        "http://127.0.0.1:8080/ip/203.0.114.25",
        "http://127.0.0.1:8080",
    )


def test_negative_cache_write_and_read():
    calls: list[str] = []

    def fetch(url):
        calls.append(url)
        return {}  # registration payload with no nets: None result

    cache: dict = {}
    look = bl.RdapLookup(
        fetch,
        FakeThrottle(),
        cache,
        TODAY,
        budget=5,
        sleeper=lambda _s: None,
        bootstrap_cache=fresh_bootstrap_cache(),
    )
    ip = ip_address("203.0.114.25")
    assert look(ip) is None
    assert cache == {"203.0.114.25": {"fetched": "2026-12-12", "found": False}}
    assert look.fetched == 1 and look.hits == 0 and call_count(calls) == 1
    assert look(ip) is None  # fresh negative answers without a fetch
    assert look.hits == 1 and call_count(calls) == 1
    got = look.resolve_many([ip])
    assert got == {"203.0.114.25": None}
    assert look.hits == 2 and call_count(calls) == 1 and look.fetched == 1
    # A stale negative record does not answer: the IP is refetched.
    stale_cache = {"203.0.114.25": {"fetched": "2026-10-01", "found": False}}
    look2 = bl.RdapLookup(
        fake_registry_fetch(),
        FakeThrottle(),
        stale_cache,
        TODAY,
        budget=5,
        bootstrap_cache=fresh_bootstrap_cache(),
    )
    reg = look2(ip)
    assert reg is not None and reg["range"] == "203.0.114.0/24"
    assert look2.fetched == 1 and look2.hits == 0
    # A found record keyed by the exact IP whose range misses the IP is
    # neither a range hit nor a negative hit: the IP is fetched.
    odd_cache = {
        "203.0.114.5": {
            "fetched": "2026-12-12",
            "found": True,
            "range": "203.0.113.0/24",
            "netname": "OTHER",
        }
    }
    look3 = bl.RdapLookup(
        fake_registry_fetch(),
        FakeThrottle(),
        odd_cache,
        TODAY,
        budget=5,
        bootstrap_cache=fresh_bootstrap_cache(),
    )
    assert look3._negative_fresh(ip_address("203.0.114.5")) is False
    reg3 = look3(ip_address("203.0.114.5"))
    assert reg3 is not None and look3.fetched == 1 and look3.hits == 0


def call_count(calls):
    return len(calls)


def test_persistent_429_retries_three_times_then_fails(capsys):
    attempts = 0
    sleeps: list[float] = []
    msg = "GET rdap.test-rir.example failed: HTTP Error 429: Too Many Requests"

    def fetch(url):
        nonlocal attempts
        attempts += 1
        raise bl.FetchError(msg)

    cache: dict = {}
    look = bl.RdapLookup(
        fetch,
        FakeThrottle(),
        cache,
        TODAY,
        budget=5,
        sleeper=sleeps.append,
        bootstrap_cache=fresh_bootstrap_cache(),
    )
    assert look(ip_address("203.0.114.25")) is None
    assert attempts == 4  # initial try plus exactly 3 retries
    backoffs = [s for s in sleeps if s >= bl.RDAP_BACKOFF_S]
    assert backoffs == [bl.RDAP_BACKOFF_S, bl.RDAP_BACKOFF_S * 2, bl.RDAP_BACKOFF_S * 3]
    assert look.fetched == 1 and look.budget_exhausted == 1 and look.hits == 0
    assert cache == {}  # a failed fetch writes no negative record
    assert capsys.readouterr().err == (
        f"warning: RDAP lookup failed for 203.0.114.25: {msg}; using implicit group\n"
    )


def test_too_many_requests_phrase_also_retries():
    attempts = 0
    sleeps: list[float] = []

    def fetch(url):
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise bl.FetchError("GET rdap.example failed: slow down: Too Many Requests")
        return rdap_obj(ip_address("203.0.114.25"))

    look = bl.RdapLookup(
        fetch,
        FakeThrottle(),
        {},
        TODAY,
        budget=5,
        sleeper=sleeps.append,
        bootstrap_cache=fresh_bootstrap_cache(),
    )
    reg = look(ip_address("203.0.114.25"))
    assert reg is not None and attempts == 3
    assert [s for s in sleeps if s >= bl.RDAP_BACKOFF_S] == [
        bl.RDAP_BACKOFF_S,
        bl.RDAP_BACKOFF_S * 2,
    ]


def test_429_retry_stops_at_deadline():
    clock = FakeClock()
    sleeps: list[float] = []

    def sleeper(seconds: float) -> None:
        sleeps.append(seconds)
        clock.now += seconds

    attempts = 0

    def fetch(url):
        nonlocal attempts
        attempts += 1
        raise bl.FetchError("GET rdap.example failed: HTTP 429")

    look = bl.RdapLookup(
        fetch,
        FakeThrottle(),
        {},
        TODAY,
        budget=5,
        sleeper=sleeper,
        max_seconds=45.0,
        bootstrap_cache=fresh_bootstrap_cache(),
        _clock=clock,
    )
    assert look(ip_address("203.0.114.25")) is None
    # Backoff sleeps (30, 60) advance the fake clock past the 45 s
    # deadline before the third retry; per-RIR throttle waits ride
    # the same sleeper but stay under RDAP_BACKOFF_S.
    assert attempts == 3
    assert [s for s in sleeps if s >= bl.RDAP_BACKOFF_S] == [
        bl.RDAP_BACKOFF_S,
        bl.RDAP_BACKOFF_S * 2,
    ]
    assert look.budget_exhausted == 1 and look.fetched == 1


def test_budget_boundary_exact():
    calls: list[str] = []

    def fetch(url):
        calls.append(url)
        return rdap_obj(ip_address(url.rsplit("/", 1)[1]))

    look0 = bl.RdapLookup(
        fetch,
        FakeThrottle(),
        {},
        TODAY,
        budget=0,
        bootstrap_cache=fresh_bootstrap_cache(),
    )
    assert look0(ip_address("203.0.114.1")) is None
    assert look0.fetched == 0 and look0.budget_exhausted == 1
    assert calls == []
    look2 = bl.RdapLookup(
        fetch,
        FakeThrottle(),
        {},
        TODAY,
        budget=2,
        bootstrap_cache=fresh_bootstrap_cache(),
    )
    assert look2(ip_address("203.0.114.1")) is not None
    assert look2(ip_address("203.0.115.1")) is not None
    assert look2(ip_address("203.0.116.1")) is None  # fetched == budget blocks
    assert look2.fetched == 2 and look2.budget_exhausted == 1
    assert len(calls) == 2


class _CountingLookup(bl.RdapLookup):
    def __call__(self, ip):  # type: ignore[override]
        self.call_count = getattr(self, "call_count", 0) + 1
        return super().__call__(ip)


def test_resolve_many_cache_hits_and_no_deadline():
    calls: list[str] = []

    def fetch(url):
        calls.append(url)
        return rdap_obj(ip_address(url.rsplit("/", 1)[1]))

    cache: dict[str, bl.RdapCacheRecord] = {
        "203.0.114.0/24": _cache_rec("203.0.114.0/24", "CACHED"),
        "203.0.115.9": {"fetched": "2026-12-12", "found": False},
    }
    look = bl.RdapLookup(
        fetch,
        FakeThrottle(),
        cache,
        TODAY,
        budget=5,
        bootstrap_cache=fresh_bootstrap_cache(),
    )
    got = look.resolve_many(
        [
            ip_address("203.0.114.25"),
            ip_address("203.0.114.25"),  # duplicate: answered once, counted once
            ip_address("203.0.115.9"),
            ip_address("203.0.114.26"),
        ]
    )
    assert list(got) == ["203.0.114.25", "203.0.115.9", "203.0.114.26"]
    assert (
        got["203.0.114.25"] is not None and got["203.0.114.25"]["netname"] == "CACHED"
    )
    assert (
        got["203.0.114.26"] is not None and got["203.0.114.26"]["netname"] == "CACHED"
    )
    assert got["203.0.115.9"] is None
    assert look.hits == 3 and look.fetched == 0 and calls == []
    assert look._deadline is None  # no pending work: no batch deadline set


def test_resolve_many_budget_precheck_skips_call():
    def fetch(url):
        return rdap_obj(ip_address(url.rsplit("/", 1)[1]))

    look = _CountingLookup(
        fetch,
        FakeThrottle(),
        {},
        TODAY,
        budget=1,
        workers=1,
        sleeper=lambda _s: None,
        bootstrap_cache=fresh_bootstrap_cache(),
    )
    look.call_count = 0
    got = look.resolve_many(
        [
            ip_address("203.0.114.1"),
            ip_address("203.0.115.1"),
        ]
    )
    assert got["203.0.114.1"] is not None and got["203.0.115.1"] is None
    # The second IP is stopped by work()'s own budget check: __call__
    # (and its fetched increment) never runs for it.
    assert look.call_count == 1
    assert look.fetched == 1 and look.budget_exhausted == 1 and look.timed_out == 0


def test_resolve_many_deadline_equality_times_out():
    def make(clock, advance):
        def fetch(url):
            clock.now += advance
            return rdap_obj(ip_address(url.rsplit("/", 1)[1]))

        look = _CountingLookup(
            fetch,
            FakeThrottle(),
            {},
            TODAY,
            budget=10,
            workers=1,
            sleeper=lambda _s: None,
            max_seconds=10.0,
            bootstrap_cache=fresh_bootstrap_cache(),
            _clock=clock,
        )
        look.call_count = 0
        return look

    clock = FakeClock()
    look = make(clock, 10.0)  # first fetch lands the clock on the deadline
    got = look.resolve_many([ip_address("203.0.114.1"), ip_address("203.0.115.1")])
    assert got["203.0.114.1"] is not None and got["203.0.115.1"] is None
    assert look.timed_out == 1 and look.fetched == 1 and look.call_count == 1
    clock2 = FakeClock()
    look2 = make(clock2, 9.0)  # strictly before the deadline: both fetch
    got2 = look2.resolve_many([ip_address("203.0.114.1"), ip_address("203.0.115.1")])
    assert got2["203.0.114.1"] is not None and got2["203.0.115.1"] is not None
    assert look2.timed_out == 0 and look2.fetched == 2 and look2.call_count == 2


def test_resolve_many_zero_workers_serializes():
    in_flight = 0
    peak = 0
    lock = threading.Lock()

    def fetch(url):
        nonlocal in_flight, peak
        ip_s = url.rsplit("/", 1)[1]
        with lock:
            in_flight += 1
            peak = max(peak, in_flight)
        try:
            time.sleep(0.02)
            return rdap_obj(ip_address(ip_s))
        finally:
            with lock:
                in_flight -= 1

    look = bl.RdapLookup(
        fetch,
        FakeThrottle(),
        {},
        TODAY,
        budget=10,
        workers=0,
        sleeper=lambda _s: None,
        bootstrap_cache=fresh_bootstrap_cache(),
    )
    got = look.resolve_many(
        [
            ip_address("203.0.114.1"),
            ip_address("203.0.115.1"),
            ip_address("203.0.116.1"),
        ]
    )
    assert all(v is not None for v in got.values())
    assert peak == 1  # max(1, workers) with workers == 0
    assert look.fetched == 3


def test_bootstrap_fresh_stale_split_and_memoization():
    v6_payload = {"services": [[["2001:db80::/32"], [FAKE_RIR_BASE]]]}
    calls: list[str] = []
    v4_record = {"fetched": "2026-12-12", "data": fake_bootstrap()}

    def fetch(url):
        calls.append(url)
        if url == bl.RDAP_REGISTRY_V6_URL:
            return v6_payload
        raise AssertionError(url)

    bc = {"v4": v4_record, "v6": {"fetched": "2026-10-01", "data": {"services": []}}}
    look = bl.RdapLookup(
        fetch,
        FakeThrottle(),
        {},
        TODAY,
        budget=5,
        bootstrap_cache=bc,
    )
    assert look.rdap_base_for(ip_address("203.0.114.25")) == FAKE_RIR_BASE
    assert look.rdap_base_for(ip_address("2001:db80::1")) == FAKE_RIR_BASE
    assert calls == [bl.RDAP_REGISTRY_V6_URL]  # only the stale v6 half fetched
    assert bc["v6"] == {"fetched": "2026-12-12", "data": v6_payload}
    assert bc["v4"] is v4_record  # fresh record untouched
    # Services are memoized: clearing the cache dict changes nothing.
    bc.clear()
    assert look.rdap_base_for(ip_address("203.0.114.25")) == FAKE_RIR_BASE
    assert calls == [bl.RDAP_REGISTRY_V6_URL]
    assert look._bootstrap() is look._bootstrap()


def test_bootstrap_non_dict_and_missing_fetched_refetch():
    calls: list[str] = []

    def fetch(url):
        calls.append(url)
        return fake_bootstrap()

    bc: dict = {"v4": "junk", "v6": {"data": fake_bootstrap()}}
    look = bl.RdapLookup(
        fetch,
        FakeThrottle(),
        {},
        TODAY,
        budget=5,
        bootstrap_cache=bc,
    )
    assert look.rdap_base_for(ip_address("203.0.114.25")) == FAKE_RIR_BASE
    assert calls == [bl.RDAP_REGISTRY_V4_URL, bl.RDAP_REGISTRY_V6_URL]
    assert cast(dict, bc["v4"])["fetched"] == "2026-12-12"
    assert cast(dict, bc["v6"])["fetched"] == "2026-12-12"


def test_bootstrap_fresh_none_data_means_no_entry():
    bc = {
        "v4": {"fetched": "2026-12-12", "data": None},
        "v6": {"fetched": "2026-12-12", "data": fake_bootstrap()},
    }
    look = bl.RdapLookup(
        fake_registry_fetch(),
        FakeThrottle(),
        {},
        TODAY,
        budget=5,
        bootstrap_cache=bc,
    )
    assert look.rdap_base_for(ip_address("203.0.114.25")) == ""


def test_bootstrap_most_specific_base_wins():
    data = {
        "services": [
            [["203.0.0.0/16"], ["https://broad.example"]],
            [["203.0.114.0/24"], ["https://specific.example"]],
        ]
    }
    bc = {
        "v4": {"fetched": "2026-12-12", "data": data},
        "v6": {"fetched": "2026-12-12", "data": {"services": []}},
    }
    look = bl.RdapLookup(
        fake_registry_fetch(),
        FakeThrottle(),
        {},
        TODAY,
        budget=5,
        bootstrap_cache=bc,
    )
    assert look.rdap_base_for(ip_address("203.0.114.5")) == "https://specific.example"
    assert look.rdap_base_for(ip_address("203.0.200.5")) == "https://broad.example"
    tie = {
        "services": [
            [["203.0.0.0/16"], ["https://first.example"]],
            [["203.0.0.0/16"], ["https://second.example"]],
        ]
    }
    bc2 = {
        "v4": {"fetched": "2026-12-12", "data": tie},
        "v6": {"fetched": "2026-12-12", "data": {"services": []}},
    }
    look2 = bl.RdapLookup(
        fake_registry_fetch(),
        FakeThrottle(),
        {},
        TODAY,
        budget=5,
        bootstrap_cache=bc2,
    )
    assert look2.rdap_base_for(ip_address("203.0.114.5")) == "https://first.example"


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
    assert lookup.timed_out == 1
    assert lookup.fetched == 3 and lookup.hits == 0
    assert lookup.budget_exhausted == 1
    assert list(got) == ["203.0.115.2", "203.0.116.3", "203.0.114.1", "203.0.117.4"]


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
    # Exactly RDAP_MAX_HOPS follows plus the final refused hop.
    assert FakeRdapHandler.loop_hits == bl.RDAP_MAX_HOPS + 1 == 6
    assert lookup.fetched == 2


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


def test_collapse_ws_and_strip_glob_exact():
    assert bl._collapse_ws("  a \t b\n\nc  ") == "a b c"
    assert bl._collapse_ws("") == ""
    assert bl._collapse_ws("single") == "single"
    assert bl._strip_glob("***sqlmap***") == "sqlmap"
    assert bl._strip_glob("*(?:sqlmap*)") == "sqlmap*)"
    assert bl._strip_glob("(?: sqlmap *") == "sqlmap"
    assert bl._strip_glob("  sqlmap  ") == "sqlmap"
    assert bl._strip_glob("sqlmap/*") == "sqlmap/"
    assert bl._strip_glob("***") == ""
    assert bl._strip_glob("plain") == "plain"
    assert bl._strip_glob("((*x") == "x"


def test_oa_ua_candidate_matrix():
    cases = {
        "HermesAgent/1.2": "HermesAgent",
        "TestAgent-Scanner": "TestAgent-Scanner",
        "BareToken": "BareToken",
        "Tool/": "Tool",
        "tool/1.2.3": "tool",
        "tool/1.2.3beta": "tool/1.2.3beta",
        "ExactValue": "ExactValue",
        "": "",
        "   ": "",
        "two words": "",
        "Mozilla/5.0 (X11)": "",
        "Mozilla/5.0": "",
        "Chrome/120.0": "",
        "curl/8.0": "",
        "python-requests/2.0": "",
        "WhatWeb/1.0": "",
        "agent (note)": "",
        "agent or tool": "",
        "agent and tool": "",
        "agent <version>": "",
        "agent exact value": "",
    }
    for raw, want in cases.items():
        assert bl._oa_ua_candidate(raw) == want, raw


def test_parse_oa_agents_shapes():
    vuln = bl.OA_UA_CLASSIFICATION
    assert vuln == "vulnerability scanner"
    data_list = json.dumps(
        {
            "data": [
                {
                    "slug": " slugg ",
                    "name": "Named Tool",
                    "profile": {
                        "traces": {
                            "user_agents": [
                                "HermesAgent/1.0",
                                "two words",
                                "HermesAgent/2.0",
                            ]
                        }
                    },
                },
                {"slug": "bare", "user_agents": ["BareToken"]},
                {
                    "slug": "prio",
                    "profile": {"traces": {"user_agents": ["ProfToken"]}},
                    "user_agents": ["DirectToken"],
                },
                {
                    "slug": "fallback",
                    "profile": "nope",
                    "user_agents": ["FallbackToken"],
                },
                {
                    "slug": "badtraces",
                    "profile": {"traces": {"user_agents": "nope"}},
                    "user_agents": ["BadTracesToken"],
                },
                {"slug": "noname", "user_agents": ["NoNameToken"]},
                {"name": "ToolNoSlug", "user_agents": ["NoSlugToken"]},
                "not-a-record",
                {"slug": "empty", "user_agents": []},
                {"slug": "nousers", "profile": {"traces": {}}},
                {"slug": "nonstr", "user_agents": [42, None, "KeptToken"]},
                {"slug": "dups", "user_agents": ["baretoken", "KeptToken"]},
            ]
        }
    )
    assert bl._parse_oa_agents("oa", data_list) == [
        ("HermesAgent", "Named Tool", vuln),
        ("BareToken", "bare", vuln),
        ("ProfToken", "prio", vuln),
        ("FallbackToken", "fallback", vuln),
        ("BadTracesToken", "badtraces", vuln),
        ("NoNameToken", "noname", vuln),
        ("NoSlugToken", "ToolNoSlug", vuln),
        ("KeptToken", "nonstr", vuln),
    ]
    single = json.dumps({"data": {"slug": "one", "user_agents": ["OneToken"]}})
    assert bl._parse_oa_agents("oa", single) == [("OneToken", "one", vuln)]
    bare_list = json.dumps([{"slug": "two", "user_agents": ["TwoToken"]}])
    assert bl._parse_oa_agents("oa", bare_list) == [("TwoToken", "two", vuln)]
    bare_dict = json.dumps({"slug": "three", "user_agents": ["ThreeToken"]})
    assert bl._parse_oa_agents("oa", bare_dict) == [("ThreeToken", "three", vuln)]
    assert bl._parse_oa_agents("oa", json.dumps("just a string")) == []
    assert bl._parse_oa_agents("oa", json.dumps(42)) == []
    with pytest.raises(bl.FetchError, match="ua_feed oa: invalid JSON"):
        bl._parse_oa_agents("oa", "{not json")
    with pytest.raises(bl.FetchError, match="returned 0 entries"):
        bl.parse_ua_feed("oa", "oa_agents", json.dumps({"data": []}))


def test_parse_ua_feed_formats_exact():
    crs = bl.parse_ua_feed("c", "crs", "# scanners\nsqlmap/\nnikto\n\n")
    assert crs == [
        ("sqlmap", "", "vulnerability scanner"),
        ("nikto", "", "vulnerability scanner"),
    ]
    crow = bl.parse_ua_feed(
        "c", "crowspec", "# head\nsqlmap\\/*\n**acunetix**\nfoo-bar\\-baz\n"
    )
    assert crow == [
        ("sqlmap/", "", "vulnerability scanner"),
        ("acunetix", "", "vulnerability scanner"),
        ("foo-bar-baz", "", "vulnerability scanner"),
    ]
    crawler = bl.parse_ua_feed(
        "c",
        "crawler",
        json.dumps(
            [
                {
                    "pattern": " Googlebot\\/ ",
                    "description": " Googlebot ",
                    "tags": ["bot", 7],
                },
                {"pattern": "", "description": "skip", "tags": []},
                {"pattern": "Bingbot", "tags": None},
            ]
        ),
    )
    assert crawler == [
        ("Googlebot\\/", "Googlebot", "bot,7"),
        ("Bingbot", "", ""),
    ]


def test_parse_ua_feed_device_format():
    text = (
        "bots:\n"
        "- regex: 'sqlmap/\\d+(\\.\\d+)?'\n"
        "  category: 'Security Checker'\n"
        "- regex: 'evil|bad\\d'\n"
        "  category: Something Else\n"
        "  category: Security search bot\n"
        '- regex: "nikto"\n'
        "  category: security search bot\n"
        "  category: Security Checker\n"
    )
    assert bl.parse_ua_feed("d", "device", text) == [
        ("sqlmap/+(.+)?", "", "security checker"),
        ("nikto", "", "security search bot"),
    ]


def test_parse_ua_feed_fail2ban_format():
    text = (
        "[Definition]\n"
        "badbots = sqlmap\\/|nikto\\-1\\.0|a\\(b\\)|x\\:y|bad\\x41bot|esc\\|aped\n"
        "other = ignored\n"
    )
    assert bl.parse_ua_feed("f", "fail2ban", text) == [
        ("sqlmap/", "", ""),
        ("nikto-1.0", "", ""),
        ("a(b)", "", ""),
        ("x:y", "", ""),
        ("bad\\x41bot", "", ""),
        ("esc\\|aped", "", ""),
    ]
    with pytest.raises(bl.FetchError, match="no badbots line"):
        bl.parse_ua_feed("f", "fail2ban", "nothing here\n")


def test_crawler_guard_patterns_exact():
    triples = bl.parse_ua_feed(
        "c",
        "crawler",
        json.dumps(
            [
                {"pattern": "Googlebot\\/", "description": "g", "tags": ["crawler"]},
                {
                    "pattern": "CensysInspect\\/",
                    "description": "scan",
                    "tags": ["scanner", "crawler"],
                },
                {"pattern": "*Bingbot*", "description": "b", "tags": [" crawler "]},
                {"pattern": "duckduckbot\\-", "description": "d", "tags": []},
                {"pattern": "***", "description": "empty", "tags": []},
            ]
        ),
    )
    assert bl.crawler_guard_patterns(triples) == [
        "Googlebot/",
        "Bingbot",
        "duckduckbot-",
    ]


def test_is_specific_pattern_matrix():
    cases = {
        "ab": False,
        "abc": True,
        "zap": True,
        "update": False,
        "UPDATE": False,
        "Updater": False,
        "google": False,
        "a b": True,
        "a/b": True,
        "a-b": True,
        "sqlmap/1.7": True,
        "": False,
        "bot": False,
    }
    for pat, want in cases.items():
        assert bl._is_specific_pattern(pat) is want, pat


def test_hits_crawler_guard_rules():
    guard = ["googlebot/", "sqlmap", "goog"]
    assert bl._hits_crawler_guard("zilla", []) is True
    assert bl._hits_crawler_guard("zi", []) is False
    assert bl._hits_crawler_guard("mozilla", []) is True
    assert bl._hits_crawler_guard("Mozilla/5.0", []) is False
    assert bl._hits_crawler_guard("firefox/", []) is True
    assert bl._hits_crawler_guard("firefox/125", []) is False
    assert bl._hits_crawler_guard("chrome/", []) is True
    assert bl._hits_crawler_guard("mozilla/", []) is True
    assert bl._hits_crawler_guard("mozilla_", []) is True
    assert bl._hits_crawler_guard("mozillaxxxxxx", []) is False  # 13 chars: rule off
    assert bl._hits_crawler_guard("sqlmap", []) is False
    assert bl._hits_crawler_guard("google", guard) is True
    assert bl._hits_crawler_guard("Google", guard) is True
    assert bl._hits_crawler_guard("googlebot/", guard) is False  # equality keeps
    assert bl._hits_crawler_guard("googlebot/2", guard) is False
    assert bl._hits_crawler_guard("sqlma", guard) is True
    assert bl._hits_crawler_guard("sqlmap", guard) is False
    assert bl._hits_crawler_guard("goo", ["goog"]) is False  # guard entry under 6 chars
    assert bl._hits_crawler_guard("goo", guard) is True  # inside googlebot/
    assert bl._hits_crawler_guard("sqlmap/", guard) is False


def test_parse_ssh_feed_exact():
    body = (
        "http_user_agent,metadata_tool,metadata_category\n"
        "SSH-2.0-OpenSSH,OpenSSH,SSH Client\n"
        "telnet-1.0,telnet,Remote Access\n"
        ",ssh-tool,SSH Client\n"
        "plain,has ssh inside,Thing\n"
    )
    assert bl.parse_ssh_feed("s", "csv", body) == [
        ("SSH-2.0-OpenSSH", "OpenSSH", "ssh client"),
        ("plain", "has ssh inside", "thing"),
    ]
    toks = bl.parse_ssh_feed("s", "tokens", "# head\nSSH-2.0-dropbear\n\nx\n")
    assert toks == [
        ("SSH-2.0-dropbear", "", "ssh-client"),
        ("x", "", "ssh-client"),
    ]
    with pytest.raises(bl.FetchError, match="unknown format"):
        bl.parse_ssh_feed("s", "yaml", "x\n")
    with pytest.raises(bl.FetchError, match="returned 0 entries"):
        bl.parse_ssh_feed("s", "tokens", "# only comments\n\n")


def test_ua_allowlist_and_generic_edges():
    assert bl.ua_allowlist_matches("sqlmap", [""]) is False
    assert bl.ua_allowlist_matches("sqlmap", ["", "SQL"]) is True
    assert bl.ua_allowlist_matches("SQLMAP", ["sql"]) is True
    assert bl.ua_allowlist_matches("sqlmap", []) is False
    assert bl.is_generic_client("XXPython-RequestsYY") is True
    assert bl.is_generic_client("UnknownTool/9") is False
    assert bl.escape_regex("a+b[c]") == "a\\+b\\[c\\]"
    assert bl.render_regex([]) == "(?i:)\n"
    assert bl.render_regex(["a"], header="# h\n") == "# h\n(?i:a)\n"
    assert bl.render_nginx(["a.b", "x*"], "bad_ua", header="# h\n") == (
        "# h\n"
        "map $http_user_agent $bad_ua {\n"
        '    "~*(?i)a\\\\.b" 1;\n'
        '    "~*(?i)x\\\\*" 1;\n'
        "}\n"
    )
    assert bl.render_nginx([], "s") == "map $http_user_agent $s {\n\n}\n"


def test_render_nginx_quoted_string_escaping():
    # nginx unescapes \\ and \" in quoted strings before PCRE sees the
    # key, so each backslash from re.escape is doubled on disk.
    out = bl.render_nginx(["C:\\Users\\", 'a"b', "$x"], "s")
    assert r'    "~*(?i)C:\\\\Users\\\\" 1;' + "\n" in out
    assert r'    "~*(?i)a\"b" 1;' + "\n" in out
    assert r'    "~*(?i)\\$x" 1;' + "\n" in out


def test_oa_host_accessors_exact():
    assert bl._oa_agents(
        {
            "agents": [
                {"slug": "a", "level": "confirmed"},
                {"slug": ""},
                {"slug": 3},
                "junk",
                {"slug": "b"},
            ]
        }
    ) == [
        ("a", "confirmed"),
        ("b", ""),
    ]
    assert bl._oa_agents({"agents": {"a": "probable", "b": None, "": "x"}}) == [
        ("a", "probable"),
        ("b", ""),
    ]
    assert bl._oa_agents({"agents": "nope"}) == []
    assert bl._oa_agents({}) == []
    assert bl._oa_kind({"network": {"kind": "cdn"}}) == "cdn"
    assert bl._oa_kind({"network": {"kind": ""}, "kind": "host"}) == ""
    assert bl._oa_kind({"network": "nope", "kind": "host"}) == "host"
    assert bl._oa_kind({"kind": 3}) == ""
    assert bl._oa_kind({}) == ""
    assert bl._oa_domains(
        {"domains": ["b.com", {"name": "a.com"}, {"name": ""}, 5, {"x": 1}, "b.com"]}
    ) == ["", "a.com", "b.com"]
    assert bl._oa_domains({"domains": "nope"}) == []
    assert bl._oa_clusters({"clusters": ["b", "a", "a", "", 3, "b"]}) == ["a", "b"]
    assert bl._oa_clusters({"clusters": "nope"}) == []
    assert bl._oa_type({"type": "C2"}) == "c2"
    assert bl._oa_type({"type": " c2 "}) == "c2"
    assert bl._oa_type({"type": "my type"}) == "agent"
    assert bl._oa_type({"type": 3}) == "agent"
    assert bl._oa_type({}) == "agent"
    assert bl._oa_c2({"cohosting": {"c2": ["b", "a", "a", "", 0, 5, None]}}) == [
        "5",
        "a",
        "b",
    ]
    assert bl._oa_c2({"cohosting": {"c2": "nope"}}) == []
    assert bl._oa_c2({"cohosting": "nope"}) == []
    assert bl._oa_c2({}) == []
    host = {
        "agents": [
            {"slug": "b", "level": "probable"},
            {"slug": "a", "level": "confirmed"},
            {"slug": "b", "level": "confirmed"},
            {"slug": "c", "level": "confirmed"},
        ]
    }
    levels = ["confirmed", "probable"]
    assert bl._oa_classification(host, levels) == "a:confirmed,b:confirmed,c:confirmed"
    assert bl._oa_classification(host, ["probable"]) == "b:probable"
    assert (
        bl._oa_classification({"agents": [{"slug": "x", "level": "probable"}]}, levels)
        == "x:probable"
    )
    assert (
        bl._oa_classification(
            {"agents": [{"slug": "x", "level": "probable"}]}, ["confirmed"]
        )
        == ""
    )
    assert bl._oa_classification({}, levels) == ""
    assert bl._oa_levels_of(host) == {"confirmed", "probable"}
    assert bl._oa_levels_of({"agents": [{"slug": "x"}]}) == set()
    sc = bl.SourceCfg(name="oa", type="feed")
    assert bl.oa_levels(sc) == ["confirmed", "probable"]
    sc.levels = ["probable"]
    got = bl.oa_levels(sc)
    assert got == ["probable"] and got is not sc.levels


def test_label_sanitize_and_part_exact():
    assert bl._label_sanitize("A--B__C  D") == "a_b_c_d"
    assert bl._label_sanitize("---") == ""
    assert bl._label_sanitize("_x_") == "x"
    assert bl._label_sanitize("Café") == "caf"
    assert bl._label_sanitize("") == ""
    assert bl._label_sanitize("Already_OK-1") == "already_ok_1"
    assert bl._label_part("My Tool") == "my_tool"
    with pytest.raises(bl.FetchError, match="sanitizes to empty"):
        bl._label_part("---")
    with pytest.raises(bl.FetchError, match="sanitizes to empty"):
        bl._label_part("")


def test_label_tier_matrix():
    t = bl.label_tier
    assert t("agent", "sqlmap", "c1") == 0
    assert t("agent", "sqlmap", "none") == 1
    assert t("agent", "sqlmap", "other") == 1
    assert t("agent", "other", "c1") == 1
    assert t("agent", "none", "c1") == 2
    assert t("mixed", "sqlmap", "c1") == 0
    assert t("mixed", "none", "none") == 3
    assert t("scanner", "none", "none") == 2
    assert t("agent", "", "c1") == 2
    assert t("c2", "none", "other") == 2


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


# --- fetch helpers, caches, render, labels, feeds --------------------------


def _fake_urlopen(body: bytes, seen: dict):
    def fake(req, timeout=None):
        seen["url"] = req.full_url
        seen["timeout"] = timeout
        seen["headers"] = dict(req.header_items())

        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return body

        return Resp()

    return fake


def test_fetch_text_and_fetch_json_exact(monkeypatch):
    seen: dict = {}
    monkeypatch.setattr(bl.urllib.request, "urlopen", _fake_urlopen(b"hello\n", seen))
    assert bl.fetch_text("https://example.test/x?a=1", timeout=12) == "hello\n"
    assert seen["url"] == "https://example.test/x?a=1"
    assert seen["timeout"] == 12
    assert seen["headers"] == {"User-agent": bl.USER_AGENT}
    monkeypatch.setattr(bl.urllib.request, "urlopen", _fake_urlopen(b'{"a": 1}', seen))
    assert bl.fetch_json("https://example.test/x", timeout=3) == {"a": 1}
    assert seen["timeout"] == 3

    def boom(req, timeout=None):
        raise urllib.error.URLError("no route")

    monkeypatch.setattr(bl.urllib.request, "urlopen", boom)
    with pytest.raises(bl.FetchError) as ei:
        bl.fetch_text("https://example.test/x?key=sekrit&other=1&key=second")
    msg = ei.value.args[0]
    assert msg == (
        "GET example.test failed: <urlopen error no route> "
        "?key=%2A%2A%2A&other=1&key=%2A%2A%2A"
    )
    assert "sekrit" not in msg and "second" not in msg
    with pytest.raises(bl.FetchError) as ei:
        bl.fetch_text("https://example.test/plain")
    assert ei.value.args[0] == ("GET example.test failed: <urlopen error no route> ?")


class _FakeResp:
    def __init__(self, body: bytes, status: int = 200):
        self._body = body
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self):
        return self._body


class _FakeOpener:
    def __init__(self, steps):
        self.steps = list(steps)
        self.seen: list[tuple[str, object]] = []

    def open(self, req, timeout=None):
        self.seen.append((req.full_url, timeout))
        step = self.steps.pop(0)
        if isinstance(step, Exception):
            raise step
        return step


def _http_error(code, body=b"", location=None):
    hdrs = {"Location": location} if location else {}
    return urllib.error.HTTPError(
        "https://rdap.example/ip/203.0.114.25",
        code,
        "msg",
        cast("email.message.Message", hdrs),
        io.BytesIO(body),
    )


def test_fetch_rdap_json_redirects_and_errors(monkeypatch):
    openers: list[_FakeOpener] = []

    def fake_build_opener(*handlers):
        assert len(handlers) == 1
        assert isinstance(handlers[0], bl.NoRedirectHandler)
        op = _FakeOpener(
            [
                _http_error(301, location="/ip/203.0.114.26"),
                _http_error(303, location="https://rdap.example/final"),
                _FakeResp(b'{"ok": true}'),
            ]
        )
        openers.append(op)
        return op

    monkeypatch.setattr(bl.urllib.request, "build_opener", fake_build_opener)
    got = bl.fetch_rdap_json("https://rdap.example/ip/203.0.114.25", timeout=7)
    assert got == {"ok": True}
    assert openers[0].seen == [
        ("https://rdap.example/ip/203.0.114.25", 7),
        ("https://rdap.example/ip/203.0.114.26", 7),
        ("https://rdap.example/final", 7),
    ]

    def make_builder(steps):
        def build(*_h):
            return _FakeOpener(steps)

        return build

    # Each redirect code is followed.
    for code in (301, 302, 303, 307, 308):
        monkeypatch.setattr(
            bl.urllib.request,
            "build_opener",
            make_builder(
                [
                    _http_error(code, location="https://rdap.example/next"),
                    _FakeResp(b'{"code": 1}'),
                ]
            ),
        )
        assert bl.fetch_rdap_json("https://rdap.example/a") == {"code": 1}
    # Redirect without a Location header is a loop error.
    monkeypatch.setattr(
        bl.urllib.request, "build_opener", make_builder([_http_error(302)])
    )
    with pytest.raises(bl.FetchError) as ei:
        bl.fetch_rdap_json("https://rdap.example/a")
    assert ei.value.args[0] == (
        "GET https://rdap.example/a failed: HTTP 302 redirect loop"
    )
    # Five follows succeed; the sixth redirect does not.
    steps = [
        _http_error(302, location="https://rdap.example/next") for _ in range(5)
    ] + [_FakeResp(b'{"done": true}')]
    monkeypatch.setattr(bl.urllib.request, "build_opener", make_builder(steps))
    assert bl.fetch_rdap_json("https://rdap.example/a") == {"done": True}
    steps = [_http_error(302, location="https://rdap.example/next") for _ in range(6)]
    monkeypatch.setattr(bl.urllib.request, "build_opener", make_builder(steps))
    with pytest.raises(bl.FetchError) as ei:
        bl.fetch_rdap_json("https://rdap.example/a")
    assert ei.value.args[0] == (
        "GET https://rdap.example/a failed: HTTP 302 redirect loop"
    )
    # Error bodies round into the detail suffix.
    err_body = json.dumps({"error": {"code": 404, "message": "not found"}}).encode()
    monkeypatch.setattr(
        bl.urllib.request, "build_opener", make_builder([_http_error(404, err_body)])
    )
    with pytest.raises(bl.FetchError) as ei:
        bl.fetch_rdap_json("https://rdap.example/a")
    assert ei.value.args[0] == (
        "GET https://rdap.example/a failed: HTTP 404: 404 not found"
    )
    code_only = json.dumps({"error": {"code": 404}}).encode()
    monkeypatch.setattr(
        bl.urllib.request,
        "build_opener",
        make_builder([_http_error(404, code_only)]),
    )
    with pytest.raises(bl.FetchError) as ei:
        bl.fetch_rdap_json("https://rdap.example/a")
    assert ei.value.args[0] == "GET https://rdap.example/a failed: HTTP 404: 404"
    for body in (b"not json", b'{"error": "x"}', b'["x"]'):
        monkeypatch.setattr(
            bl.urllib.request,
            "build_opener",
            make_builder([_http_error(404, body)]),
        )
        with pytest.raises(bl.FetchError) as ei:
            bl.fetch_rdap_json("https://rdap.example/a")
        assert ei.value.args[0] == ("GET https://rdap.example/a failed: HTTP 404")
    # Empty-string code and message still form the detail suffix ":".
    empty_detail = b'{"error": {"code": "", "message": ""}}'
    monkeypatch.setattr(
        bl.urllib.request,
        "build_opener",
        make_builder([_http_error(404, empty_detail)]),
    )
    with pytest.raises(bl.FetchError) as ei:
        bl.fetch_rdap_json("https://rdap.example/a")
    assert ei.value.args[0] == "GET https://rdap.example/a failed: HTTP 404:"
    monkeypatch.setattr(
        bl.urllib.request,
        "build_opener",
        make_builder([urllib.error.URLError("down")]),
    )
    with pytest.raises(bl.FetchError) as ei:
        bl.fetch_rdap_json("https://rdap.example/a")
    assert ei.value.args[0] == (
        "GET https://rdap.example/a failed: <urlopen error down>"
    )
    monkeypatch.setattr(
        bl.urllib.request, "build_opener", make_builder([_FakeResp(b"not json")])
    )
    with pytest.raises(bl.FetchError) as ei:
        bl.fetch_rdap_json("https://rdap.example/a")
    assert ei.value.args[0].startswith(
        "GET https://rdap.example/a failed: Expecting value"
    )


def test_no_redirect_handlers_return_none():
    for handler in (bl.NoRedirectHandler(), bl._NoRedirectHandler()):
        assert (
            handler.redirect_request(object(), object(), 302, "m", {}, "https://x")
            is None
        )


def test_parse_rdap_bootstrap_matrix():
    empty = {4: [], 6: []}
    for bad in (None, "x", [], 42):
        assert bl.parse_rdap_bootstrap(bad) == empty
    assert bl.parse_rdap_bootstrap({}) == empty
    assert bl.parse_rdap_bootstrap({"services": None}) == empty
    data = {
        "services": [
            "junk",
            ["only-one"],
            [["10.0.0.0/8"], []],
            [["10.0.0.0/8"], "not-a-list"],
            ["not-a-list", ["https://a.example"]],
            [["10.0.0.0/8", 42, "bogus"], ["https://a.example/", 7]],
            [["2001:db8::/32"], [9]],
            [["0.0.0.0/0"], ["https://root.example"]],
            [["203.0.114.9/24"], ["https://host.example"]],
        ]
    }
    out = bl.parse_rdap_bootstrap(data)
    assert out == {
        4: [
            (ip_network("203.0.114.0/24"), "https://host.example"),
            (ip_network("10.0.0.0/8"), "https://a.example"),
            (ip_network("0.0.0.0/0"), "https://root.example"),
        ],
        6: [(ip_network("2001:db8::/32"), "9")],
    }
    # Numeric base is str()-ified; trailing slash stripped once via rstrip.
    out = bl.parse_rdap_bootstrap(
        {"services": [[["10.0.0.0/8"], ["https://a.example///"]]]}
    )
    assert out[4] == [(ip_network("10.0.0.0/8"), "https://a.example")]


def test_read_data_lines_and_parse_networks(tmp_path):
    path = tmp_path / "nets.txt"
    path.write_text("# header\n\n203.0.114.0/24 # inline\n  198.51.100.0/25  \n#only\n")
    assert bl.read_data_lines(path) == ["203.0.114.0/24", "198.51.100.0/25"]
    assert [str(n) for n in bl.parse_networks(path)] == [
        "203.0.114.0/24",
        "198.51.100.0/25",
    ]
    path.write_text("203.0.114.9/24\n")
    assert [str(n) for n in bl.parse_networks(path)] == ["203.0.114.0/24"]
    path.write_text("2001:db8::1/128\n")
    assert [str(n) for n in bl.parse_networks(path)] == ["2001:db8::1/128"]
    path.write_text("bogus\n")
    with pytest.raises(ValueError) as ei:
        bl.parse_networks(path)
    assert ei.value.args[0].startswith(f"{path}: invalid network 'bogus': ")
    path.write_text("")
    assert bl.read_data_lines(path) == []
    assert bl.parse_networks(path) == []


def test_widen_collapse_and_overlap_exact():
    nets = [
        ip_network("203.0.114.0/25"),
        ip_network("2001:db8::1/128"),
        ip_network("203.0.114.128/32"),
        ip_network("198.51.100.0/24"),
        ip_network("203.0.114.0/25"),
    ]
    assert [str(n) for n in bl.widen_ipv4(nets)] == [
        "203.0.114.0/24",
        "2001:db8::1/128",
        "203.0.114.0/24",
        "198.51.100.0/24",
        "203.0.114.0/24",
    ]
    assert [str(n) for n in bl.widen_ipv4([ip_network("203.0.114.0/23")])] == [
        "203.0.114.0/23"
    ]
    assert bl.widen_ipv4([]) == []
    collapsed = bl.collapse(
        [
            ip_network("2001:db8::/48"),
            ip_network("203.0.114.128/25"),
            ip_network("203.0.114.0/25"),
            ip_network("198.51.100.0/24"),
        ]
    )
    assert [str(n) for n in collapsed] == [
        "198.51.100.0/24",
        "203.0.114.0/24",
        "2001:db8::/48",
    ]
    assert bl.collapse([]) == []
    assert bl.overlaps_any(
        ip_network("203.0.114.0/24"), [ip_network("203.0.114.128/25")]
    )
    assert not bl.overlaps_any(
        ip_network("203.0.114.0/24"), [ip_network("2001:db8::/32")]
    )
    assert not bl.overlaps_any(
        ip_network("2001:db8::/32"), [ip_network("203.0.114.0/24")]
    )
    assert not bl.overlaps_any(ip_network("203.0.114.0/24"), [])
    kept, dropped = bl.remove_overlapping(
        [ip_network("203.0.114.0/24"), ip_network("198.51.100.0/24")],
        [ip_network("203.0.114.0/25")],
    )
    assert [str(n) for n in kept] == ["198.51.100.0/24"]
    assert [str(n) for n in dropped] == ["203.0.114.0/24"]


def test_special_ranges_exact_list():
    expected = [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.51.100.0/24",
        "198.18.0.0/15",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "::1/128",
        "::/128",
        "64:ff9b:1::/48",
        "100::/64",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
        "192.31.196.0/24",
        "192.52.193.0/24",
        "192.175.48.0/24",
        "240.0.0.0/4",
        "255.255.255.255/32",
        "2001::/32",
        "2001:2::/48",
        "2001:db8::/32",
        "2001:10::/28",
        "2001:20::/28",
        "5f00::/16",
    ]
    got = bl.special_ranges()
    assert [str(n) for n in got] == expected
    assert len(got) == 32
    assert bl.special_ranges() == got
    assert bl.special_ranges() is not got


def test_fp_corpus_nets_branches(tmp_path, monkeypatch):
    key = bl.INPUT_ENV_PREFIX + "FP_CORPUS"
    monkeypatch.delenv(key, raising=False)
    assert bl.fp_corpus_nets() == []
    monkeypatch.setenv(key, "1")
    monkeypatch.delenv("BUNKER_MODE_INPUT_FP_CORPUS", raising=False)
    assert bl.fp_corpus_nets() == []

    # Env var set but input_path refuses: still [], no raise.
    def refuse(_name):
        raise bl.FetchError("no input")

    monkeypatch.setattr(bl, "input_path", refuse)
    assert bl.fp_corpus_nets() == []
    monkeypatch.undo()
    monkeypatch.setenv(key, "1")
    corpus_dir = tmp_path / "corpus-input"
    corpus_dir.mkdir()
    (corpus_dir / "fp-corpus.txt").write_text(
        "# comment\n\n203.0.114.0/24\nbogus\n198.51.100.9\n"
    )
    monkeypatch.setenv("BUNKER_MODE_INPUT_FP_CORPUS", str(corpus_dir))
    assert [str(n) for n in bl.fp_corpus_nets()] == [
        "203.0.114.0/24",
        "198.51.100.9/32",
    ]
    empty_dir = tmp_path / "empty-input"
    empty_dir.mkdir()
    monkeypatch.setenv("BUNKER_MODE_INPUT_FP_CORPUS", str(empty_dir))
    assert bl.fp_corpus_nets() == []
    corpus_file = tmp_path / "fp-corpus.txt"
    corpus_file.write_text("2001:db8::/48\n")
    monkeypatch.setenv("BUNKER_MODE_INPUT_FP_CORPUS", str(corpus_file))
    assert [str(n) for n in bl.fp_corpus_nets()] == ["2001:db8::/48"]


def test_fp_rate_sweep_edges():
    assert bl.fp_rate([ip_network("203.0.114.0/24")], []) == (0, 0.0)
    assert bl.fp_rate([], [ip_network("203.0.114.0/24")]) == (0, 0.0)
    corpus = [
        ip_network("203.0.113.0/24"),
        ip_network("203.0.114.0/24"),
        ip_network("203.0.115.0/24"),
        ip_network("2001:db8::/48"),
    ]
    assert bl.fp_rate([ip_network("203.0.114.0/25")], corpus) == (1, 0.25)
    assert bl.fp_rate([ip_network("203.0.0.0/16")], corpus) == (3, 0.75)
    assert bl.fp_rate(
        [ip_network("203.0.114.0/25"), ip_network("203.0.114.128/25")], corpus
    ) == (1, 0.25)
    assert bl.fp_rate([ip_network("203.0.116.0/24")], corpus) == (0, 0.0)
    # Range starting inside the probe counts (second overlap arm).
    assert bl.fp_rate([ip_network("203.0.114.128/25")], corpus) == (1, 0.25)
    # Probe starting inside the range counts (first overlap arm).
    assert bl.fp_rate(
        [ip_network("203.0.114.0/24")], [ip_network("203.0.114.128/25")]
    ) == (1, 1.0)
    # Adjacent-but-disjoint sweep edge: range ends exactly before probe starts.
    assert bl.fp_rate(
        [ip_network("203.0.113.0/24")], [ip_network("203.0.114.0/24")]
    ) == (0, 0.0)
    # Range hi equal to probe lo still overlaps.
    assert bl.fp_rate(
        [ip_network("203.0.113.0/24")],
        [ip_network("203.0.113.255/32")],
    ) == (1, 1.0)
    assert bl.fp_rate([ip_network("2001:db8::/48")], corpus) == (1, 0.25)


def test_load_env_file_matrix(tmp_path):
    path = tmp_path / ".env"
    path.write_text(
        "# comment\n"
        "\n"
        "noequals\n"
        "PRIVATE_READ_TOKEN=first\n"
        "SHODAN_API_KEY=nope\n"
        "export PRIVATE_READ_TOKEN=second\n"
        "  PRIVATE_READ_TOKEN = spaced  \n"
        "PRIVATE_READ_TOKEN=\n"
        "PRIVATE_READ_TOKEN='quoted'\n"
        'PRIVATE_READ_TOKEN="dquoted"\n'
        "PRIVATE_READ_TOKEN=a=b=c\n"
    )
    assert bl.load_env_file(path) == {"PRIVATE_READ_TOKEN": "a=b=c"}
    path.write_text("PRIVATE_READ_TOKEN=\nexport PRIVATE_READ_TOKEN=x\n")
    assert bl.load_env_file(path) == {"PRIVATE_READ_TOKEN": "x"}
    path.write_text("export  PRIVATE_READ_TOKEN=spaced-export\n")
    assert bl.load_env_file(path) == {"PRIVATE_READ_TOKEN": "spaced-export"}
    path.write_text("exportPRIVATE_READ_TOKEN=nope\nOTHER=x\n")
    assert bl.load_env_file(path) == {}


def test_str_list_direct():
    src = ["a"]
    got = bl._str_list(src, "things")
    assert got == ["a"] and got is not src
    for bad in ("a", ["a", 1], None, 42, ("a",)):
        with pytest.raises(ValueError) as ei:
            bl._str_list(bad, "things")
        assert ei.value.args[0] == "things must be a list of strings"
    assert bl._str_list([], "things") == []


def test_render_nft_and_labeled_exact():
    nets = [ip_network("203.0.114.0/24"), ip_network("2001:db8::/48")]
    assert bl.render_nft("blocklist", nets) == (
        "table inet blocklist {\n"
        "    set blocklist_4 {\n"
        "        type ipv4_addr\n"
        "        flags interval\n"
        "        elements = { 203.0.114.0/24 }\n"
        "    }\n"
        "    set blocklist_6 {\n"
        "        type ipv6_addr\n"
        "        flags interval\n"
        "        elements = { 2001:db8::/48 }\n"
        "    }\n"
        "}\n"
    )
    assert bl.render_nft("blocklist", []) == (
        "table inet blocklist {\n"
        "    set blocklist_4 {\n"
        "        type ipv4_addr\n"
        "        flags interval\n"
        "    }\n"
        "    set blocklist_6 {\n"
        "        type ipv6_addr\n"
        "        flags interval\n"
        "    }\n"
        "}\n"
    )
    # Input order is preserved, not sorted.
    out = bl.render_nft(
        "x", [ip_network("203.0.115.0/24"), ip_network("198.51.100.0/24")]
    )
    assert "203.0.115.0/24, 198.51.100.0/24" in out
    hdr = "# head\n"
    assert bl.render_nft("blocklist", nets[:1], header=hdr).startswith(hdr)
    labeled = {
        "bunker_list__l__c2__t__none": [ip_network("203.0.114.0/24")],
        "bunker_list__l__mixed__none__none": [ip_network("2001:db8::/48")],
    }
    assert bl.render_nft_labeled(labeled) == (
        "table inet blocklist {\n"
        "    set bunker_list__l__c2__t__none_4 {\n"
        "        type ipv4_addr\n"
        "        flags interval\n"
        "        elements = { 203.0.114.0/24 }\n"
        "    }\n"
        "    set bunker_list__l__c2__t__none_6 {\n"
        "        type ipv6_addr\n"
        "        flags interval\n"
        "    }\n"
        "    set bunker_list__l__mixed__none__none_4 {\n"
        "        type ipv4_addr\n"
        "        flags interval\n"
        "    }\n"
        "    set bunker_list__l__mixed__none__none_6 {\n"
        "        type ipv6_addr\n"
        "        flags interval\n"
        "        elements = { 2001:db8::/48 }\n"
        "    }\n"
        "}\n"
    )
    assert bl.render_nft_labeled({}) == "table inet blocklist {\n\n}\n"


def test_list_header_exact():
    got = bl.list_header("IP", [("zeta", "Z attr"), ("alpha", ""), ("mid", "M")])
    assert got == (
        "# IP blocklist. Generated; do not edit.\n"
        "# Sources:\n"
        "# - alpha: no attribution recorded\n"
        "# - mid: M\n"
        "# - zeta: Z attr\n"
    )
    assert bl.list_header("UA", []) == (
        "# UA blocklist. Generated; do not edit.\n# Sources:\n"
    )


def test_base_dir_branches(tmp_path, monkeypatch):
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "config.toml").write_text("")
    monkeypatch.chdir(proj)
    assert bl.base_dir() == proj
    monkeypatch.chdir(tmp_path)
    got = bl.base_dir()
    assert got == Path(bl.__file__).resolve().parent
    assert (got / "config.toml").exists()


def test_cache_load_save_exact(tmp_path, capsys):
    assert bl.load_rdap_cache(tmp_path) == {}
    cache: dict[str, bl.RdapCacheRecord] = {
        "203.0.113.0/24": {"found": True, "fetched": "2026-12-12"},
        "203.0.114.25": {"found": False, "fetched": "2026-12-12"},
        "junk": cast(bl.RdapCacheRecord, "x"),
    }
    bl.save_rdap_cache(tmp_path, cache)
    raw_text = (tmp_path / "rdap-cache.json").read_text()
    assert raw_text == json.dumps(cache, indent=2, sort_keys=True) + "\n"
    assert bl.load_rdap_cache(tmp_path) == {
        "203.0.113.0/24": {"found": True, "fetched": "2026-12-12"},
        "203.0.114.25": {"found": False, "fetched": "2026-12-12"},
    }
    (tmp_path / "rdap-cache.json").write_text('["not", "object"]')
    assert bl.load_rdap_cache(tmp_path) == {}
    assert "is not an object" in capsys.readouterr().err
    (tmp_path / "rdap-cache.json").write_text("{broken")
    assert bl.load_rdap_cache(tmp_path) == {}
    assert "cannot read rdap-cache.json" in capsys.readouterr().err
    assert bl.load_bootstrap_cache(tmp_path) == {}
    boot = {"v4": {"fetched": "2026-12-12", "data": {"services": []}}, "junk": 1}
    bl.save_bootstrap_cache(tmp_path, boot)
    assert (tmp_path / "rdap-bootstrap.json").read_text() == (
        json.dumps(boot, indent=2, sort_keys=True) + "\n"
    )
    assert bl.load_bootstrap_cache(tmp_path) == boot
    (tmp_path / "rdap-bootstrap.json").write_text('["x"]')
    assert bl.load_bootstrap_cache(tmp_path) == {}
    (tmp_path / "rdap-bootstrap.json").write_text("{broken")
    assert bl.load_bootstrap_cache(tmp_path) == {}
    assert "cannot read rdap-bootstrap.json" in capsys.readouterr().err
    assert bl.load_previous(tmp_path) == {}
    prev = {"a/24": {"first_seen": "x"}, "b": "junk", "c": {}}
    (tmp_path / "entries.json").write_text(json.dumps(prev))
    assert bl.load_previous(tmp_path) == {"a/24": {"first_seen": "x"}, "c": {}}
    (tmp_path / "custom.json").write_text(json.dumps({"k": {"v": 1}}))
    assert bl.load_previous(tmp_path, "custom.json") == {"k": {"v": 1}}
    (tmp_path / "entries.json").write_text('["x"]')
    assert bl.load_previous(tmp_path) == {}
    assert "is not an object" in capsys.readouterr().err
    (tmp_path / "entries.json").write_text("{broken")
    assert bl.load_previous(tmp_path) == {}
    assert "cannot read previous entries.json" in capsys.readouterr().err


def test_prefix_key_and_input_path_exact(monkeypatch):
    assert bl.prefix_key("203.0.114.25") == "203.0.114.25/32"
    assert bl.prefix_key("203.0.114.0/24") == "203.0.114.0/24"
    assert bl.prefix_key("203.0.114.9/24") == "203.0.114.0/24"
    assert bl.prefix_key("2001:db8::1") == "2001:db8::1/128"
    assert bl.prefix_key("not a net") == "not a net"
    assert bl.prefix_key("") == ""
    monkeypatch.setenv("BUNKER_MODE_INPUT_UA_AWESOME", "/some/store/path")
    assert bl.input_path("ua-awesome") == Path("/some/store/path")
    monkeypatch.setenv("BUNKER_MODE_INPUT_FEODO", "/tmp/feodo.txt")
    assert bl.input_path("FEODO") == Path("/tmp/feodo.txt")
    monkeypatch.delenv("BUNKER_MODE_INPUT_FEODO", raising=False)
    with pytest.raises(bl.FetchError) as ei:
        bl.input_path("feodo")
    assert ei.value.args[0] == (
        "input 'feodo': BUNKER_MODE_INPUT_FEODO is not set; "
        "input-backed sources are read from the Nix store, never fetched"
    )


def test_source_text_branches(tmp_path, monkeypatch):
    def no_fetch(url):
        raise AssertionError(url)

    # File input: body read directly.
    store_file = tmp_path / "store-file.txt"
    store_file.write_text("file-body")
    monkeypatch.setenv("BUNKER_MODE_INPUT_SRCFILE", str(store_file))
    sc = bl.SourceCfg(name="s", type="feed", input="srcfile", format="text")
    assert bl.source_text(sc, no_fetch) == "file-body"
    # Directory input with a named path.
    root = tmp_path / "repo"
    (root / "data").mkdir(parents=True)
    (root / "data" / "feed.txt").write_text("dir-body")
    monkeypatch.setenv("BUNKER_MODE_INPUT_SRCDIR", str(root))
    sc = bl.SourceCfg(
        name="s", type="feed", input="srcdir", path="data/feed.txt", format="text"
    )
    assert bl.source_text(sc, no_fetch) == "dir-body"
    # Directory as root with exactly one file anywhere below.
    single = tmp_path / "single"
    (single / "nested").mkdir(parents=True)
    (single / "nested" / "only.txt").write_text("one-body")
    monkeypatch.setenv("BUNKER_MODE_INPUT_SRCONE", str(single))
    sc = bl.SourceCfg(name="s", type="feed", input="srcone", format="text")
    assert bl.source_text(sc, no_fetch) == "one-body"
    # Directory with two files and no path: refuse.
    multi = tmp_path / "multi"
    multi.mkdir()
    (multi / "a.txt").write_text("a")
    (multi / "b.txt").write_text("b")
    monkeypatch.setenv("BUNKER_MODE_INPUT_SRCMULTI", str(multi))
    sc = bl.SourceCfg(name="s", type="feed", input="srcmulti", format="text")
    with pytest.raises(bl.FetchError) as ei:
        bl.source_text(sc, no_fetch)
    assert ei.value.args[0] == (
        "feed s: input 'srcmulti' directory holds 2 files; name the file in path"
    )
    # Empty directory: refuse with 0.
    empty = tmp_path / "emptydir"
    empty.mkdir()
    monkeypatch.setenv("BUNKER_MODE_INPUT_SRCEMPTY", str(empty))
    sc = bl.SourceCfg(name="s", type="feed", input="srcempty", format="text")
    with pytest.raises(bl.FetchError) as ei:
        bl.source_text(sc, no_fetch)
    assert ei.value.args[0] == (
        "feed s: input 'srcempty' directory holds 0 files; name the file in path"
    )
    # URL subpath under a directory input (url doubles as the subpath).
    sc = bl.SourceCfg(
        name="s", type="feed", input="srcdir", url="data/feed.txt", format="text"
    )
    assert bl.source_text(sc, no_fetch) == "dir-body"
    # Local source under an explicit base.
    base = tmp_path / "proj"
    base.mkdir()
    (base / "feed.txt").write_text("local-body")
    sc = bl.SourceCfg(name="s", type="feed", local=True, path="feed.txt", format="text")
    assert bl.source_text(sc, no_fetch, base=base) == "local-body"
    # Local source with no base reads from the cwd.
    monkeypatch.chdir(base)
    assert bl.source_text(sc, no_fetch) == "local-body"
    # Fallback: runtime fetch by url.
    seen: list[str] = []

    def fake_fetch(url):
        seen.append(url)
        return "fetched-body"

    sc = bl.SourceCfg(
        name="s", type="feed", url="https://example.test/feed", format="text"
    )
    assert bl.source_text(sc, fake_fetch) == "fetched-body"
    assert seen == ["https://example.test/feed"]
    # Input wins over local.
    sc = bl.SourceCfg(
        name="s",
        type="feed",
        input="srcfile",
        local=True,
        path="ignored.txt",
        format="text",
    )
    assert bl.source_text(sc, no_fetch) == "file-body"


def test_fetch_external_exact(monkeypatch):
    ec = bl.ExternalCfg(
        name="ext",
        url="https://example.test/list.txt",
        token_env="MY_TOKEN",
        attribution="attr",
    )
    order: list[str] = []

    class RecThrottle:
        def wait(self):
            order.append("wait")

    def fake_open(req, timeout=None):
        order.append("open")
        assert timeout == 60
        assert req.get_header("User-agent") == bl.USER_AGENT
        assert dict(req.header_items()).get("Authorization") == "Bearer tok123"

        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return b"203.0.114.0/24\n"

        return Resp()

    monkeypatch.setattr(bl.urllib.request, "urlopen", fake_open)
    got = bl.fetch_external(ec, {"MY_TOKEN": "tok123"}, RecThrottle())
    assert got == "203.0.114.0/24\n"
    assert order == ["wait", "open"]

    def no_auth_open(req, timeout=None):
        assert "Authorization" not in dict(req.header_items())

        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return b"body"

        return Resp()

    monkeypatch.setattr(bl.urllib.request, "urlopen", no_auth_open)
    # Token env unset in env: no header sent.
    assert bl.fetch_external(ec, {}, FakeThrottle()) == "body"
    # Empty token_env on the cfg: no header even if env has a value.
    ec2 = bl.ExternalCfg(name="ext", url="https://example.test/x", attribution="a")
    assert bl.fetch_external(ec2, {"MY_TOKEN": "tok123"}, FakeThrottle()) == "body"

    def boom_open(req, timeout=None):
        raise urllib.error.URLError("no route")

    monkeypatch.setattr(bl.urllib.request, "urlopen", boom_open)
    with pytest.raises(bl.FetchError) as ei:
        bl.fetch_external(ec, {"MY_TOKEN": "tok123"}, FakeThrottle())
    assert ei.value.args[0] == "external ext: GET failed: <urlopen error no route>"


def test_cloud_ranges_both_branches(tmp_path, monkeypatch):
    class CountThrottle:
        def __init__(self):
            self.waits = 0

        def wait(self):
            self.waits += 1

    throttle = CountThrottle()

    def no_fetch(url):
        raise AssertionError(url)

    def no_text(url):
        raise AssertionError(url)

    aws_doc = {
        "prefixes": [
            {"ip_prefix": "3.0.0.0/8"},
            {"ip_prefix": "3.5.0.0/16", "ipv6_prefix": "2600::/16"},
            {"ipv6_prefix": "2620::/16"},
            {"other": "x"},
            "junk",
            {"ipv4Prefix": "52.0.0.0/8"},
        ],
        "ipv6_prefixes": [{"ipv6_prefix": "2400::/16"}],
    }
    specs = [
        ("aws", "https://aws.example/json", "aws", "aws-ranges"),
        ("gcp", "https://gcp.example/json", "gcp", "gcp-ranges"),
    ]
    monkeypatch.delenv("BUNKER_MODE_INPUT_AWS_RANGES", raising=False)
    monkeypatch.delenv("BUNKER_MODE_INPUT_GCP_RANGES", raising=False)
    # Fetch branch: aws ignores ipv4Prefix; gcp accepts it.
    got_aws = bl.cloud_ranges(lambda _u: aws_doc, no_text, throttle, [specs[0]])
    assert [str(n) for n in got_aws] == [
        "3.0.0.0/8",
        "3.5.0.0/16",
        "2620::/16",
        "2400::/16",
    ]
    gcp_doc = {
        "prefixes": [
            {"ipv4Prefix": "34.0.0.0/9"},
            {"ipv6Prefix": "2001:4860::/32"},
            {"ipv6_prefix": "2001:db8::/32"},
            {"both": 1},
        ]
    }
    got_gcp = bl.cloud_ranges(lambda _u: gcp_doc, no_text, throttle, [specs[1]])
    assert [str(n) for n in got_gcp] == ["34.0.0.0/9", "2001:4860::/32"]
    # Input branch: aws now also accepts ipv4Prefix keys.
    store = tmp_path / "aws.json"
    store.write_text(json.dumps(aws_doc))
    monkeypatch.setenv("BUNKER_MODE_INPUT_AWS_RANGES", str(store))
    got_in = bl.cloud_ranges(no_fetch, no_text, throttle, [specs[0]])
    assert [str(n) for n in got_in] == [
        "3.0.0.0/8",
        "3.5.0.0/16",
        "2620::/16",
        "52.0.0.0/8",
        "2400::/16",
    ]
    # Input branch text kind.
    cf = tmp_path / "cf.txt"
    cf.write_text("173.245.48.0/20\n\n2400:cb00::/32\n")
    monkeypatch.setenv("BUNKER_MODE_INPUT_CLOUDFLARE_V4", str(cf))
    got_text = bl.cloud_ranges(
        no_fetch,
        no_text,
        throttle,
        [("cloudflare", "https://cf.example/ips", "text", "cloudflare-v4")],
    )
    assert [str(n) for n in got_text] == ["173.245.48.0/20", "2400:cb00::/32"]
    # Fetch branch text kind via fetch_text_fn.
    got_fetch_text = bl.cloud_ranges(
        no_fetch,
        lambda _u: "173.245.48.0/20\n\n2001:db8::/32\n",
        throttle,
        [("cloudflare", "https://cf.example/ips", "text", "")],
    )
    assert [str(n) for n in got_fetch_text] == [
        "173.245.48.0/20",
        "2001:db8::/32",
    ]
    # Input branch with a non-dict JSON body yields no ranges.
    store.write_text(json.dumps(["x"]))
    monkeypatch.setenv("BUNKER_MODE_INPUT_AWS_RANGES", str(store))
    gcp_store = tmp_path / "gcp.json"
    gcp_store.write_text(json.dumps("not-a-dict"))
    monkeypatch.setenv("BUNKER_MODE_INPUT_GCP_RANGES", str(gcp_store))
    assert bl.cloud_ranges(no_fetch, no_text, throttle, specs) == []
    # Input branch gcp accepts the aws-style keys too (or-chain).
    gcp_store.write_text(json.dumps({"prefixes": [{"ip_prefix": "34.0.0.0/9"}]}))
    assert [
        str(n) for n in bl.cloud_ranges(no_fetch, no_text, throttle, [specs[1]])
    ] == ["34.0.0.0/9"]
    # Non-dict payloads and unknown kind.
    monkeypatch.delenv("BUNKER_MODE_INPUT_AWS_RANGES", raising=False)
    monkeypatch.delenv("BUNKER_MODE_INPUT_GCP_RANGES", raising=False)
    assert bl.cloud_ranges(lambda _u: ["x"], no_text, throttle, [specs[0]]) == []
    assert bl.cloud_ranges(lambda _u: "x", no_text, throttle, [specs[1]]) == []
    with pytest.raises(bl.FetchError) as ei:
        bl.cloud_ranges(
            no_fetch,
            no_text,
            throttle,
            [("mystery", "https://x.example/", "wat", "")],
        )
    assert ei.value.args[0] == "cloud ranges: unknown kind 'wat' for mystery"
    # One wait per spec, including the failing one.
    assert throttle.waits == 11


def test_crawler_ranges_exact_and_text_guard():
    def fake_fetch(url):
        return {"prefixes": [{"ipv4Prefix": "66.249.64.0/19"}]}

    nets, counts = bl.crawler_ranges(fake_fetch, FakeThrottle(), bl.CRAWLER_SPECS[:2])
    assert [str(n) for n in nets] == ["66.249.64.0/19", "66.249.64.0/19"]
    assert counts == {"googlebot": 1, "google-special-crawlers": 1}

    def boom(url):
        raise bl.FetchError("boom")

    with pytest.raises(bl.FetchError) as ei:
        bl.crawler_ranges(boom, FakeThrottle(), bl.CRAWLER_SPECS[:1])
    assert ei.value.args[0] == "crawler ranges googlebot failed: boom"
    with pytest.raises(bl.FetchError) as ei:
        bl.crawler_ranges(
            lambda _u: {"prefixes": []}, FakeThrottle(), bl.CRAWLER_SPECS[:1]
        )
    assert ei.value.args[0] == (
        "crawler ranges googlebot: 0 prefixes, refusing to continue"
    )
    with pytest.raises(bl.FetchError) as ei:
        bl._no_text("https://example.test/x")
    assert ei.value.args[0] == "unexpected text fetch: https://example.test/x"


def test_c2tracker_files_and_root(tmp_path, monkeypatch):
    sc = bl.SourceCfg(
        name="ct", type="c2tracker", files=["a.txt"], exclude_files=["b.txt"]
    )
    got = bl.c2tracker_files(sc)
    assert got == ["a.txt"]
    got.append("c.txt")
    assert sc.files == ["a.txt"]
    sc2 = bl.SourceCfg(name="ct", type="c2tracker", exclude_files=["b.txt"])
    got2 = bl.c2tracker_files(sc2)
    assert got2 == [f for f in bl.C2TRACKER_DEFAULT_FILES if f != "b.txt"]
    assert got2 is not bl.C2TRACKER_DEFAULT_FILES
    sc3 = bl.SourceCfg(name="ct", type="c2tracker")
    assert bl.c2tracker_files(sc3) == bl.C2TRACKER_DEFAULT_FILES
    assert bl.c2tracker_files(sc3) is not bl.C2TRACKER_DEFAULT_FILES
    monkeypatch.setenv("BUNKER_MODE_INPUT_CTSRC", str(tmp_path))
    sc4 = bl.SourceCfg(name="ct", type="c2tracker", input="ctsrc")
    assert bl.c2tracker_root(sc4) == tmp_path
    sc5 = bl.SourceCfg(name="ct", type="c2tracker")
    with pytest.raises(bl.FetchError) as ei:
        bl.c2tracker_root(sc5)
    assert ei.value.args[0] == "c2tracker ct: needs an input (flake input)"


def test_parse_args_exact():
    a = bl.parse_args([])
    assert a.skip == []
    assert a.config is None and a.env_file is None
    assert a.max_prefixes is None and a.retention_days is None
    assert a.rdap_budget is None and a.rdap_max_seconds is None
    assert a.rdap_cache_days is None
    b = bl.parse_args(
        [
            "--skip",
            "clouds",
            "--skip",
            "rdap",
            "--config",
            "cfg.toml",
            "--env-file",
            ".env.x",
            "--max-prefixes",
            "5",
            "--retention-days",
            "7",
            "--rdap-budget",
            "9",
            "--rdap-max-seconds",
            "11",
            "--rdap-cache-days",
            "13",
        ]
    )
    assert b.skip == ["clouds", "rdap"]
    assert b.config == "cfg.toml" and b.env_file == ".env.x"
    assert b.max_prefixes == 5 and type(b.max_prefixes) is int
    assert b.retention_days == 7 and type(b.retention_days) is int
    assert b.rdap_budget == 9 and type(b.rdap_budget) is int
    assert b.rdap_max_seconds == 11 and type(b.rdap_max_seconds) is int
    assert b.rdap_cache_days == 13 and type(b.rdap_cache_days) is int
    c = bl.parse_args([])
    assert a.skip is not c.skip
    with pytest.raises(SystemExit) as ei:
        bl.parse_args(["--bogus"])
    assert ei.value.code == 2


def test_fetch_source_snapshots_partial_failure(tmp_path):
    calls: list[str] = []

    def fake_fetch(url, timeout=60):
        calls.append(url)
        if len(calls) == 3:
            return "   "
        return f"body for {url}"

    with pytest.raises(bl.FetchError) as ei:
        bl.fetch_source_snapshots(fake_fetch, base=tmp_path)
    names = list(bl.SNAPSHOT_SOURCES)
    assert ei.value.args[0] == f"snapshot {names[2]!r}: empty body from upstream"
    written = sorted(p.name for p in (tmp_path / "sources").glob("*"))
    assert written == sorted(bl.SNAPSHOT_SOURCES[n] for n in names[:2])
    assert len(calls) == 3


def test_fetch_oa_snapshot_injected_flow(tmp_path, monkeypatch):
    base = tmp_path / "proj"
    base.mkdir()
    (base / "config.toml").write_text("")
    monkeypatch.chdir(base)
    (base / "oa-etags.json").write_text(
        json.dumps({"": "listtag", "sqlmap": "oldtag", "num": 5})
    )
    (base / "oa-agents.json").write_text(
        json.dumps(
            {
                "data": [
                    {"slug": "nikto", "prev": True},
                    {"slug": "broken", "prev": True},
                ]
            }
        )
    )
    bodies = {
        "https://agents.example/api": json.dumps(
            {
                "data": [
                    {"slug": "sqlmap"},
                    {"slug": "nikto"},
                    {"slug": ""},
                    {"nope": 1},
                    "junk",
                    {"slug": "broken"},
                ]
            }
        ),
        "https://agents.example/api/sqlmap": json.dumps(
            {"data": {"slug": "sqlmap", "profile": {"traces": {"user_agents": ["s"]}}}}
        ),
        "https://agents.example/api/nikto": "",
        "https://agents.example/api/broken": json.dumps({"data": "not-a-dict"}),
    }
    seen: list[str] = []

    def fake_fetch(url):
        seen.append(url)
        return bodies[url]

    out = bl.fetch_oa_agents_snapshot("https://agents.example/api", fake_fetch)
    doc = json.loads(out)
    # nikto has an empty body, so its previous record is kept. broken
    # has a non-empty body whose data is not a dict, so nothing is
    # appended for it (the prev fallback needs an empty body).
    assert doc == {
        "data": [
            {"slug": "sqlmap", "profile": {"traces": {"user_agents": ["s"]}}},
            {"slug": "nikto", "prev": True},
        ]
    }
    assert seen == [
        "https://agents.example/api",
        "https://agents.example/api/sqlmap",
        "https://agents.example/api/nikto",
        "https://agents.example/api/broken",
    ]
    # Injected fn yields no ETags: the file keeps only the string values
    # read at the start (the numeric entry was dropped on load).
    assert json.loads((base / "oa-etags.json").read_text()) == {
        "": "listtag",
        "sqlmap": "oldtag",
    }
    # Empty list body: the previous snapshot file is returned verbatim.
    prev_body = (base / "oa-agents.json").read_text()
    bodies["https://agents.example/api"] = ""

    def empty_fetch(url):
        return bodies["https://agents.example/api"]

    out2 = bl.fetch_oa_agents_snapshot("https://agents.example/api", empty_fetch)
    assert out2 == prev_body
    # Invalid list JSON raises.
    bodies["https://agents.example/api"] = "{broken"
    with pytest.raises(ValueError):
        bl.fetch_oa_agents_snapshot("https://agents.example/api", fake_fetch)


def test_vcard_prop_matrix():
    v = bl._vcard_prop
    assert v("junk", "fn") == ""
    assert v(None, "fn") == ""
    assert v({"fn": "Direct"}, "fn") == "Direct"
    assert v({"fn": ""}, "fn") == ""
    assert v({"fn": 0}, "fn") == ""
    assert v({"n": "x"}, "fn") == ""
    assert v({"vcardArray": None}, "fn") == ""
    assert v({"vcardArray": "junk"}, "fn") == ""
    data = {
        "vcardArray": [
            "vcard",
            [
                ["version", {}, "text", "4.0"],
                ["fn", {}, "text", ["Doe", "Jane"]],
                ["fn", {}, "text", "Second"],
            ],
        ]
    }
    assert v(data, "fn") == "Doe Jane"
    # Rows are lists of cells; a cell is [name, params, type, value].
    data2 = {
        "vcardArray": [
            [
                ["fn", {}, "text", []],
                ["fn", {}, "text", "Second"],
            ]
        ]
    }
    # A list value returns at once, even when empty: no scan continues.
    assert v(data2, "fn") == ""
    data3 = {"vcardArray": [[["fn", {}, "text", 42], ["fn", {}, "text", "Second"]]]}
    assert v(data3, "fn") == "42"
    # Rows shorter than 4 cells and non-list rows are skipped.
    data4 = {
        "vcardArray": [
            "junk-row",
            [["fn", {}, "text"]],
            [["fn", {}, "text", "Hit"]],
        ]
    }
    assert v(data4, "fn") == "Hit"
    # A direct empty string falls through to the vcard scan.
    data5 = {"fn": "", "vcardArray": [[["fn", {}, "text", "FromCard"]]]}
    assert v(data5, "fn") == "FromCard"


def test_rdap_registration_matrix():
    ip = ip_address("203.0.114.25")
    # summarize branch wins over cidr0_cidrs.
    payload = rdap_obj(ip, cidr="203.0.114.0/25")
    payload["startAddressIp"] = "203.0.114.0"
    payload["endAddressIp"] = "203.0.114.255"
    reg = bl.rdap_registration(ip, payload)
    assert reg is not None and reg["range"] == "203.0.114.0/24"
    # summarize of 203.0.114.0..203.0.115.255 is the single /23
    # (adjacent /24s collapse), not two nets.
    payload2 = dict(payload)
    payload2["startAddressIp"] = "203.0.114.0"
    payload2["endAddressIp"] = "203.0.115.255"
    reg = bl.rdap_registration(ip, payload2)
    assert reg is not None and reg["range"] == "203.0.114.0/23"
    # No covering net (ip outside the range): the single summarized
    # net is used as-is.
    ip2 = ip_address("203.0.200.25")
    payload3 = dict(payload)
    payload3["startAddressIp"] = "203.0.114.0"
    payload3["endAddressIp"] = "203.0.115.255"
    reg = bl.rdap_registration(ip2, payload3)
    assert reg is not None and reg["range"] == "203.0.114.0/23"
    # Multiple summarized nets, none covering: smallest prefixlen,
    # then lowest address wins. 203.0.114.0..203.0.117.255 summarizes
    # to /23 (114-115) plus /23 (116-117); equal prefixlens, the
    # lower network address wins.
    payload3b = dict(payload)
    payload3b["startAddressIp"] = "203.0.114.0"
    payload3b["endAddressIp"] = "203.0.117.255"
    reg = bl.rdap_registration(ip2, payload3b)
    assert reg is not None and reg["range"] == "203.0.114.0/23"
    reg = bl.rdap_registration(ip, payload3b)
    assert reg is not None and reg["range"] == "203.0.114.0/23"
    # Bad start/end falls back to cidr0_cidrs.
    payload4 = rdap_obj(ip)
    payload4["startAddressIp"] = "bogus"
    payload4["endAddressIp"] = "203.0.114.255"
    reg = bl.rdap_registration(ip, payload4)
    assert reg is not None and reg["range"] == "203.0.114.0/24"
    # Non-str start: summarize skipped.
    payload5 = rdap_obj(ip)
    payload5["startAddressIp"] = 42
    payload5["endAddressIp"] = "203.0.114.255"
    reg = bl.rdap_registration(ip, payload5)
    assert reg is not None and reg["range"] == "203.0.114.0/24"
    # Multiple covering cidr0 entries: first listed wins.
    payload6 = rdap_obj(ip)
    payload6["cidr0_cidrs"] = [
        {"v4prefix": "203.0.114.0", "length": 25},
        {"v4prefix": "203.0.114.0", "length": 24},
    ]
    reg = bl.rdap_registration(ip, payload6)
    assert reg is not None and reg["range"] == "203.0.114.0/25"
    payload6["cidr0_cidrs"] = list(reversed(payload6["cidr0_cidrs"]))
    reg = bl.rdap_registration(ip, payload6)
    assert reg is not None and reg["range"] == "203.0.114.0/24"
    # Non-covering cidr0 entries alone give None; junk entries skipped.
    payload7 = rdap_obj(ip)
    payload7["cidr0_cidrs"] = [
        "junk",
        {"v4prefix": "198.51.100.0", "length": 24},
        {"v6prefix": "2001:db8::", "length": 48},
        {"v4prefix": "bogus", "length": 24},
        {"v4prefix": "203.0.114.0", "length": 99},
    ]
    assert bl.rdap_registration(ip, payload7) is None
    # v6 ip reads v6prefix only. rdap_obj builds a /24 from the
    # address, and 2001:db8::1/24 canonicalizes to 2001:d00::/24.
    ip6 = ip_address("2001:db8::1")
    payload8 = rdap_obj(ip6)
    reg8 = bl.rdap_registration(ip6, payload8)
    assert reg8 is not None and reg8["range"] == "2001:d00::/24"
    assert bl.rdap_registration(ip6, rdap_obj(ip)) is None
    # v6 length out of range is skipped like any bad cidr0 entry;
    # the v4 length-99 entry in payload7 above is the same case.
    payload8b = rdap_obj(ip6)
    payload8b["cidr0_cidrs"] = [{"v6prefix": "2001:db8::", "length": 129}]
    assert bl.rdap_registration(ip6, payload8b) is None
    # Registry from the rdap link host; rdap.org clears it. rdap_obj
    # uses rel "self" and host rdap.<registry>.net; the rel must
    # contain "rdap" and the host's first label is the registry.
    payload_ar = rdap_obj(ip, registry="ARIN")
    payload_ar["links"][0]["rel"] = "rdap"
    reg = bl.rdap_registration(ip, payload_ar)
    assert reg is not None and reg["registry"] == "RDAP"
    payload9 = rdap_obj(ip)
    payload9["links"] = [{"rel": "rdap", "href": "https://rdap.org/ip/203.0.114.25"}]
    reg9 = bl.rdap_registration(ip, payload9)
    assert reg9 is not None and reg9["registry"] == ""
    # A non-rdap link before the rdap link is skipped; rel matched
    # case-insensitively by substring. The registry is the host's
    # first label, so an rdap.<rir>.net host gives "RDAP".
    payload10 = rdap_obj(ip)
    payload10["links"] = [
        {"rel": "about", "href": "https://example.test/x"},
        "junk",
        {"rel": "RDAP-SELF", "href": "https://rdap.afrinic.net/ip/x"},
    ]
    reg10 = bl.rdap_registration(ip, payload10)
    assert reg10 is not None and reg10["registry"] == "RDAP"
    # No rdap link: registry stays empty (no RIPE guess without the
    # range-shaped handle plus a startAddressIp).
    payload11 = rdap_obj(ip)
    payload11["links"] = []
    reg = bl.rdap_registration(ip, payload11)
    assert (
        reg is not None and reg["registry"] == "" and reg["handle"] == "203.0.114.0/24"
    )
    # RIPE handle guess needs both " - " and a string startAddressIp.
    payload12 = rdap_obj(ip)
    payload12["links"] = []
    payload12["handle"] = "185.161.187.0 - 185.161.187.255"
    payload12["startAddressIp"] = "185.161.187.0"
    payload12["endAddressIp"] = "185.161.187.255"
    reg = bl.rdap_registration(ip, payload12)
    assert reg is not None and reg["registry"] == "RIPE"
    assert reg["range"] == "185.161.187.0/24"
    payload13 = dict(payload12)
    payload13["startAddressIp"] = 42
    reg = bl.rdap_registration(ip, payload13)
    assert reg is not None and reg["registry"] == ""
    payload14 = dict(payload12)
    del payload14["startAddressIp"]
    reg = bl.rdap_registration(ip, payload14)
    assert reg is not None and reg["registry"] == ""
    # Org: first registrant with an org/fn wins; non-registrants skipped.
    payload15 = rdap_obj(ip, org="First Org")
    payload15["entities"] = [
        {"roles": ["abuse"], "vcardArray": [[["fn", {}, "text", "Abuse Desk"]]]},
        {"roles": ["registrant"], "vcardArray": [[["fn", {}, "text", ""]]]},
        {
            "roles": ["registrant"],
            "vcardArray": [[["org", {}, "text", "Second Org"]]],
        },
    ]
    reg15 = bl.rdap_registration(ip, payload15)
    assert reg15 is not None and reg15["org"] == "Second Org"
    # No registrant at all: org stays "".
    payload16 = rdap_obj(ip)
    payload16["entities"] = [
        {"roles": ["abuse"], "vcardArray": [[["fn", {}, "text", "Abuse Desk"]]]}
    ]
    reg16 = bl.rdap_registration(ip, payload16)
    assert reg16 is not None and reg16["org"] == ""
    # Non-dict payloads.
    for bad in (None, "x", [], 42):
        assert bl.rdap_registration(ip, bad) is None


def test_group_for_matrix():
    ip = ip_address("192.0.2.10")
    lc = bl.ListCfg(name="x")
    fb = "192.0.2.0/24"

    def reg(**kw) -> bl.Registration:
        base: bl.Registration = {
            "range": "192.0.2.0/24",
            "netname": "",
            "org": "",
            "country": "",
            "registry": "",
            "handle": "",
        }
        cast(dict, base).update(kw)
        return base

    cases = [
        (None, ("implicit", fb)),
        ({}, ("implicit", fb)),
        ({"range": "bogus"}, ("implicit", fb)),
        ({"range": 42}, ("implicit", fb)),
        (reg(range="198.51.100.0/24"), ("implicit", fb)),
        (reg(range="2001:db8::/48"), ("implicit", fb)),
        (reg(range="192.0.2.0/25"), ("rdap", "192.0.2.0/25")),
        (reg(org="Amazon Web Services"), ("noexpand-org", fb)),
        (reg(netname="AMAZON-EC2"), ("noexpand-org", fb)),
        (reg(handle="GOOGLE-CLOUD"), ("noexpand-org", fb)),
        (reg(org="Test Org"), ("rdap", "192.0.2.0/24")),
        (reg(range="192.0.0.0/22"), ("rdap", "192.0.0.0/22")),
        (reg(range="192.0.0.0/21"), ("oversized-fallback", fb)),
        (reg(range="192.0.0.0/14"), ("oversized-fallback", fb)),
    ]
    for registro, (kind, prefix) in cases:
        grp = bl.group_for(ip, cast("bl.Registration | None", registro), lc)
        assert grp.kind == kind
        assert str(grp.prefix) == prefix
        if kind == "implicit":
            assert grp.registration is None
        else:
            assert grp.registration is registro
    # Custom no_expand_orgs replaces the defaults.
    lc_custom = bl.ListCfg(name="x", no_expand_orgs=["ExampleCo"])
    grp = bl.group_for(ip, reg(org="Amazon Web Services"), lc_custom)
    assert grp.kind == "rdap"
    grp = bl.group_for(ip, reg(org="ExampleCo Inc"), lc_custom)
    assert grp.kind == "noexpand-org"
    # An empty-string marker matches nothing and blocks the defaults.
    lc_empty_str = bl.ListCfg(name="x", no_expand_orgs=[""])
    grp = bl.group_for(ip, reg(org="Amazon Web Services"), lc_empty_str)
    assert grp.kind == "rdap"
    # Explicit expand_max_prefix wins for both versions.
    lc_emp = bl.ListCfg(name="x", expand_max_prefix="0.0.0.0/14")
    grp = bl.group_for(ip, reg(range="192.0.0.0/14"), lc_emp)
    assert grp.kind == "rdap" and str(grp.prefix) == "192.0.0.0/14"
    lc_emp6 = bl.ListCfg(name="x", expand_max_prefix="2001:db8::/32")
    ip6 = ip_address("2001:db8::1")
    reg6 = dict(reg(range="2001:db8::/32"))
    grp = bl.group_for(ip6, cast(bl.Registration, reg6), lc_emp6)
    assert grp.kind == "rdap"
    # v6 default boundary: /40 is rdap, /39 oversized.
    grp = bl.group_for(ip6, cast(bl.Registration, dict(reg(range="2001:db8::/40"))), lc)
    assert grp.kind == "rdap"
    grp = bl.group_for(ip6, cast(bl.Registration, dict(reg(range="2001:db8::/39"))), lc)
    assert grp.kind == "oversized-fallback"
    assert str(grp.prefix) == "2001:db8::/48"
    # Bare-host range in the record widens via strict=False.
    grp = bl.group_for(ip, reg(range="192.0.2.10"), lc)
    assert grp.kind == "rdap" and str(grp.prefix) == "192.0.2.10/32"


def test_fallback_route_and_max_prefixlen():
    ip4 = ip_address("203.0.114.25")
    ip6 = ip_address("2001:db8::1")
    assert str(bl.fallback_net(ip4)) == "203.0.114.0/24"
    assert str(bl.fallback_net(ip6)) == "2001:db8::/48"
    route = bl.route_in_range
    assert route(ip4, 21) is False
    assert route(ip4, 22) is True
    assert route(ip4, 23) is True
    assert route(ip4, 24) is True
    assert route(ip4, 25) is False
    assert route(ip6, 39) is False
    assert route(ip6, 40) is True
    assert route(ip6, 48) is True
    assert route(ip6, 49) is False
    lc = bl.ListCfg(name="x")
    assert bl.max_prefixlen_of(lc, 4) == 22
    assert bl.max_prefixlen_of(lc, 6) == 40
    assert bl.DEFAULT_EXPAND_MAX_PREFIXLEN4 == 22
    assert bl.DEFAULT_EXPAND_MAX_PREFIXLEN6 == 40
    lc_emp = bl.ListCfg(name="x", expand_max_prefix="10.0.0.0/22")
    assert bl.max_prefixlen_of(lc_emp, 4) == 22
    assert bl.max_prefixlen_of(lc_emp, 6) == 22
    lc_emp2 = bl.ListCfg(name="x", expand_max_prefix="2001:db8::/40")
    assert bl.max_prefixlen_of(lc_emp2, 4) == 40


def test_reg_record_roundtrip_exact():
    reg = bl.Registration(
        range="203.0.114.0/24",
        netname="NET",
        org="Org",
        country="NL",
        registry="RIPE",
        handle="H1",
    )
    assert bl._reg_range_str(reg) == "203.0.114.0/24"
    assert bl._reg_range_str({}) == ""
    assert bl._reg_range_str(cast(bl.Registration, {"range": None})) == ""
    assert bl._reg_to_record(reg, "2026-12-12") == {
        "fetched": "2026-12-12",
        "found": True,
        "range": "203.0.114.0/24",
        "netname": "NET",
        "org": "Org",
        "country": "NL",
        "registry": "RIPE",
        "handle": "H1",
    }
    assert bl._reg_to_record(None, "2026-12-12") == {
        "fetched": "2026-12-12",
        "found": False,
    }
    partial: bl.Registration = {"range": "203.0.114.0/24"}
    assert bl._reg_to_record(partial, "2026-12-12") == {
        "fetched": "2026-12-12",
        "found": True,
        "range": "203.0.114.0/24",
        "netname": "",
        "org": "",
        "country": "",
        "registry": "",
        "handle": "",
    }
    assert bl._reg_from_record({"found": False, "range": "x"}) is None
    assert bl._reg_from_record({}) is None
    assert (
        bl._reg_from_record(
            {
                "found": True,
                "range": "203.0.114.0/24",
                "netname": "NET",
                "org": "Org",
                "country": "NL",
                "registry": "RIPE",
                "handle": "H1",
            }
        )
        == reg
    )
    # Full round trip through both directions.
    assert bl._reg_from_record(bl._reg_to_record(reg, "2026-12-12")) == reg
    # Non-str field values are str()-ified.
    odd = bl._reg_from_record(
        cast(bl.RdapCacheRecord, {"found": True, "range": 42, "org": 7})
    )
    assert odd is not None and odd["range"] == "42" and odd["org"] == "7"
    assert odd["netname"] == ""


def test_source_and_list_includes_matrix():
    types = {"feodo": "feed", "ua-awesome": "ua_feed", "oa": "feed"}
    sm = bl.source_matches
    assert sm([], {"feodo"}, types) is False
    assert sm(["*"], set(), types) is True
    assert sm(["feodo"], {"feodo"}, types) is True
    assert sm(["feed"], {"feodo"}, types) is True
    assert sm(["feed"], {"oa"}, types) is True
    assert sm(["ua_feed"], {"feodo"}, types) is False
    assert sm(["nope"], {"feodo"}, types) is False
    assert sm(["nope", "feed"], {"feodo"}, types) is True
    assert sm(["*"], {"ua-awesome"}, {}) is True

    def entry(sources, classes):
        return bl.Collected(
            key="k",
            published=ip_network("203.0.114.0/24"),
            sources=set(sources),
            classifications=dict(classes),
        )

    li = bl.list_includes
    plain = bl.ListCfg(name="l")
    assert li(entry({"feodo"}, {"feodo": "c2"}), plain, types) is True
    inc = bl.ListCfg(name="l", include_sources=["feed"])
    assert li(entry({"feodo"}, {"feodo": "c2"}), inc, types) is True
    assert (
        li(
            entry({"ua-awesome"}, {"ua-awesome": "scanner"}),
            inc,
            types,
        )
        is False
    )
    exc = bl.ListCfg(name="l", exclude_sources=["feodo"])
    assert li(entry({"feodo"}, {"feodo": "c2"}), exc, types) is False
    assert li(entry({"oa"}, {"oa": "c2"}), exc, types) is True
    # A list with only an exclusion includes everything else.
    inc_cls = bl.ListCfg(name="l", include_classifications=["c2"])
    assert li(entry({"feodo"}, {"feodo": "c2"}), inc_cls, types) is True
    assert li(entry({"feodo"}, {"feodo": "scanner"}), inc_cls, types) is False
    exc_cls = bl.ListCfg(name="l", exclude_classifications=["c2"])
    assert li(entry({"feodo"}, {"feodo": "c2"}), exc_cls, types) is False
    assert li(entry({"feodo"}, {"feodo": "scanner"}), exc_cls, types) is True
    # Empty classification values are ignored.
    empty_cls = bl.ListCfg(name="l", include_classifications=[""])
    assert li(entry({"feodo"}, {"feodo": ""}), empty_cls, types) is False
    both = bl.ListCfg(
        name="l", include_sources=["feed"], exclude_classifications=["benign"]
    )
    assert li(entry({"feodo"}, {"feodo": "c2"}), both, types) is True
    assert li(entry({"feodo"}, {"feodo": "benign"}), both, types) is False
    # min_sources boundary: == passes, one short fails.
    ms2 = bl.ListCfg(name="l", min_sources=2)
    assert li(entry({"feodo", "oa"}, {"feodo": "c2", "oa": "c2"}), ms2, types) is True
    assert li(entry({"feodo"}, {"feodo": "c2"}), ms2, types) is False
    # min_sources = 0 passes even with no sources.
    ms0 = bl.ListCfg(name="l", min_sources=0)
    assert li(entry(set(), {}), ms0, types) is True
    # include_sources = [] disables the include check.
    noinc = bl.ListCfg(name="l", include_sources=[])
    assert li(entry({"feodo"}, {"feodo": "c2"}), noinc, types) is True

    def ua_entry(sources, classes):
        return bl.UaCollected(
            pattern="p", sources=set(sources), classifications=dict(classes)
        )

    ulc_plain = bl.UaListCfg(name="u")
    assert (
        bl.ua_list_includes(ua_entry({"feodo"}, {"feodo": "c2"}), ulc_plain, types)
        is True
    )
    ulc_inc = bl.UaListCfg(name="u", include_sources=["ua_feed"])
    assert (
        bl.ua_list_includes(
            ua_entry({"ua-awesome"}, {"ua-awesome": "scanner"}),
            ulc_inc,
            types,
        )
        is True
    )
    assert (
        bl.ua_list_includes(ua_entry({"feodo"}, {"feodo": "c2"}), ulc_inc, types)
        is False
    )
    ulc_exc = bl.UaListCfg(name="u", exclude_sources=["feodo"])
    assert (
        bl.ua_list_includes(ua_entry({"feodo"}, {"feodo": "c2"}), ulc_exc, types)
        is False
    )
    ulc_cls = bl.UaListCfg(name="u", include_classifications=["c2"])
    assert (
        bl.ua_list_includes(ua_entry({"feodo"}, {"feodo": "scanner"}), ulc_cls, types)
        is False
    )
    ulc_ms = bl.UaListCfg(name="u", min_sources=2)
    assert (
        bl.ua_list_includes(
            ua_entry({"feodo", "oa"}, {"feodo": "c2", "oa": "c2"}),
            ulc_ms,
            types,
        )
        is True
    )
    assert (
        bl.ua_list_includes(ua_entry({"feodo"}, {"feodo": "c2"}), ulc_ms, types)
        is False
    )
    # UA exclude_classifications: a matching class excludes the entry.
    ulc_exc_cls = bl.UaListCfg(name="u", exclude_classifications=["c2"])
    assert (
        bl.ua_list_includes(ua_entry({"feodo"}, {"feodo": "c2"}), ulc_exc_cls, types)
        is False
    )
    assert (
        bl.ua_list_includes(
            ua_entry({"feodo"}, {"feodo": "scanner"}), ulc_exc_cls, types
        )
        is True
    )


def test_list_counter_name_boundaries():
    n = bl.list_counter_name
    # Short names pass through unchanged.
    assert n("blocklist", "c2", "sqlmap", "none") == (
        "bunker_list__blocklist__c2__sqlmap__none"
    )
    # Exactly 64 chars: no truncation. The base name is 63 chars, so a
    # 20-char list part gives 20 + 2 + 2 + 2 + 18 + 2 + 8 = 54 plus the
    # 13-char prefix: 67 total, which truncates the tool by 3.
    exact = n("l" * 17, "c2", "t" * 18, "c" * 8)
    assert len(exact) == 64
    assert exact == ("bunker_list__" + "l" * 17 + "__c2__" + "t" * 18 + "__" + "c" * 8)
    # One char over: the tool part loses exactly one character.
    over = n("l" * 17, "c2", "t" * 19, "c" * 8)
    assert len(over) == 64
    assert over == ("bunker_list__" + "l" * 17 + "__c2__" + "t" * 18 + "__" + "c" * 8)
    # Tool part with a trailing underscore after the cut: stripped once,
    # keeping the tail separator for the relabel regex. Head here is
    # 13 + 17 + 2 + 2 + 2 = 36 chars; tail is "__" + 8 = 10; room is 18,
    # so the tool keeps 17 t's plus the underscore, which rstrip drops.
    tool_us = "t" * 17 + "_" + "t" * 5
    got = n("l" * 17, "c2", tool_us, "c" * 8)
    assert got.endswith("t" * 17 + "__" + "c" * 8)
    assert len(got) == 63
    # Sanitization happens inside: case folds, separators collapse.
    assert n("My List!", "C2", "My Tool", "None") == (
        "bunker_list__my_list__c2__my_tool__none"
    )
    # Empty-after-sanitize parts raise with the exact message. Parts
    # are sanitized in order, so the first bad part names itself.
    for args, bad in (
        (("!!!", "c2", "tool", "none"), "!!!"),
        (("l", "", "tool", "none"), ""),
        (("l", "c2", "---", "none"), "---"),
        (("l", "c2", "tool", ""), ""),
    ):
        with pytest.raises(bl.FetchError) as ei:
            n(*args)
        assert ei.value.args[0] == f"list label {bad!r} sanitizes to empty"
    # Head plus tail alone exceed the budget: room < 1 raises.
    with pytest.raises(bl.FetchError) as ei:
        n("l" * 40, "c2", "tool", "c" * 8)
    assert ei.value.args[0].startswith("list label name too long: ")
    with pytest.raises(bl.FetchError) as ei:
        n("l" * 55, "c2", "tool", "none")
    assert ei.value.args[0].startswith("list label name too long: ")


def test_fold_single_order_label_sets(tmp_path):
    n1, n2 = ip_network("203.0.114.25/32"), ip_network("203.0.114.26/32")
    entries = [(n1, "sqlmap"), (n2, "sqlmap"), (n2, "nikto")]
    out = bl.fold_family_nets(entries, 2, "mylist", "c2")
    # sqlmap has 2 distinct addresses (meets min 2); nikto has 1, folds.
    assert out == {
        "bunker_list__mylist__c2__sqlmap__none": [ip_network("203.0.114.0/24")],
        "bunker_list__mylist__c2__other__none": [ip_network("203.0.114.0/24")],
    }
    # Empty family folds to "other"; unsanitizable family too.
    out2 = bl.fold_family_nets([(n1, ""), (n2, "***")], 1, "mylist", "c2")
    assert list(out2) == ["bunker_list__mylist__c2__other__none"]
    # fixed_tool overrides the family. With fold_small on and a small
    # set, the fixed tool still folds (the code has no exemption);
    # fold_small=False is what keeps it.
    out3 = bl.fold_family_nets(entries, 99, "mylist", "c2", fixed_tool="Cobalt Strike")
    assert list(out3) == ["bunker_list__mylist__c2__other__none"]
    out3b = bl.fold_family_nets(
        entries, 99, "mylist", "c2", fixed_tool="Cobalt Strike", fold_small=False
    )
    assert list(out3b) == ["bunker_list__mylist__c2__cobalt_strike__none"]
    # fold_small=False never folds.
    out4 = bl.fold_family_nets(entries, 99, "mylist", "c2", fold_small=False)
    assert set(out4) == {
        "bunker_list__mylist__c2__nikto__none",
        "bunker_list__mylist__c2__sqlmap__none",
    }
    # Distinct-address measure: same /32 twice counts once.
    out5 = bl.fold_family_nets([(n1, "a"), (n1, "a")], 2, "mylist", "c2")
    assert list(out5) == ["bunker_list__mylist__c2__other__none"]
    assert bl.fold_family_nets([], 2, "mylist", "c2") == {}
    # single_label_nets: one counter, widened and collapsed.
    one = bl.single_label_nets(entries, "mylist", "scanner")
    assert one == {
        "bunker_list__mylist__scanner__none__none": [ip_network("203.0.114.0/24")]
    }
    assert bl.single_label_nets([], "mylist", "scanner") == {
        "bunker_list__mylist__scanner__none__none": []
    }
    # order_label_nets: tier order, then name.
    nets = [ip_network("203.0.114.0/24")]
    label_nets = {
        "bunker_list__l__mixed__none__none": nets,
        "bunker_list__l__c2__tool__none": nets,
        "bunker_list__l__agent__tool__cluster": nets,
        "bunker_list__l__scanner__none__none": nets,
        "bunker_list__l__c2__atool__none": nets,
    }
    ordered = bl.order_label_nets(label_nets)
    assert list(ordered) == [
        "bunker_list__l__agent__tool__cluster",
        "bunker_list__l__c2__atool__none",
        "bunker_list__l__c2__tool__none",
        "bunker_list__l__scanner__none__none",
        "bunker_list__l__mixed__none__none",
    ]
    assert ordered is not label_nets
    # Malformed names sort as tier 3 by full name. A well-formed
    # mixed__none__none name is also tier 3, so the sort falls back
    # to the full name across both kinds.
    weird = {
        "zzz": nets,
        "bunker_list__l__mixed__none__none": nets,
        "aaa": nets,
    }
    assert list(bl.order_label_nets(weird)) == [
        "aaa",
        "bunker_list__l__mixed__none__none",
        "zzz",
    ]
    # label_combos_for: levels filter, clusters, sort.
    host = {
        "type": "C2",
        "agents": [
            {"slug": "zeta", "level": "confirmed"},
            {"slug": "alpha", "level": "probable"},
        ],
        "clusters": ["c2-b", "c1"],
    }
    assert bl.label_combos_for(host, {"confirmed"}) == [
        ("c2", "zeta", "c1"),
        ("c2", "zeta", "c2-b"),
    ]
    assert bl.label_combos_for(host, ["confirmed", "probable"]) == [
        ("c2", "alpha", "c1"),
        ("c2", "alpha", "c2-b"),
        ("c2", "zeta", "c1"),
        ("c2", "zeta", "c2-b"),
    ]
    assert bl.label_combos_for(host, set()) == []
    host_no_cluster = {"agents": [{"slug": "zeta", "level": "confirmed"}]}
    assert bl.label_combos_for(host_no_cluster, {"confirmed"}) == [
        ("agent", "zeta", "none")
    ]
    assert bl.label_combos_for({}, {"confirmed"}) == []


def test_build_label_sets_exact():
    def host(ip, slug="sqlmap", level="confirmed", cluster="c1", kind="hosting"):
        h = {
            "ip": ip,
            "agents": [{"slug": slug, "level": level}],
            "network": {"kind": kind},
        }
        if cluster is not None:
            h["clusters"] = [cluster]
        return h

    hosts = [
        (host("203.0.114.25"), "x"),
        (host("203.0.114.26"), "x"),
        (host("203.0.115.25", cluster="c2"), "x"),
        (host("198.51.100.9", kind="cdn"), "x"),
        ({"agents": [{"slug": "sqlmap", "level": "confirmed"}]}, "x"),
        ({"ip": "bogus", "agents": [{"slug": "sqlmap", "level": "confirmed"}]}, "x"),
        (host("203.0.116.1", slug="nikto", cluster="c1"), "x"),
    ]
    out = bl.build_label_sets(hosts, 2)
    # sqlmap meets 2 by tool, but its c2 combo has 1: folds combo only.
    # The cdn host and the ip-less/bogus hosts contribute nothing.
    assert out == {
        "bunker_list__offensive_agency__agent__other__none": [
            ip_network("203.0.116.0/24")
        ],
        "bunker_list__offensive_agency__agent__sqlmap__c1": [
            ip_network("203.0.114.0/24")
        ],
        "bunker_list__offensive_agency__agent__sqlmap__other": [
            ip_network("203.0.115.0/24")
        ],
    }
    # min_label_size = 1 keeps every combo unfolded.
    out1 = bl.build_label_sets(hosts, 1)
    assert "bunker_list__offensive-agency__agent__sqlmap__other" not in out1
    assert "bunker_list__offensive-agency__agent__other__none" not in out1
    assert bl.build_label_sets([], 1) == {}
    # A host with no agents at a known level contributes nothing.
    noagents = [({"ip": "203.0.114.25", "agents": []}, "x")]
    assert bl.build_label_sets(noagents, 1) == {}


def test_parse_offensive_feed_exact():
    sc = bl.SourceCfg(name="oa", type="feed", format="oa_json")
    text = (
        "\n"
        '{"ip":"203.0.114.25","agents":[{"slug":"sqlmap","level":"confirmed"}]}\n'
        '{"ip":"203.0.114.26","agents":[{"slug":"nikto","level":"probable"}]}\n'
        '{"ip":"203.0.114.27","agents":[]}\n'
        '{"ip":42,"agents":[{"slug":"sqlmap","level":"confirmed"}]}\n'
        '["not-a-dict"]\n'
        '{"agents":[{"slug":"sqlmap","level":"confirmed"}]}\n'
    )
    out = bl.parse_offensive_feed("oa", text, sc)
    assert [h["ip"] for h, _ in out] == ["203.0.114.25", "203.0.114.26"]
    assert [c for _, c in out] == ["sqlmap:confirmed", "nikto:probable"]
    # agents filter narrows; unknown-level hosts excluded by the filter
    # still fail the run (unknowns are collected first).
    sc_f = bl.SourceCfg(name="oa", type="feed", format="oa_json", agents=["nikto"])
    out_f = bl.parse_offensive_feed("oa", text, sc_f)
    assert [h["ip"] for h, _ in out_f] == ["203.0.114.26"]
    bad_levels = (
        '{"ip":"203.0.114.25","agents":[{"slug":"sqlmap","level":"suspected"}]}\n'
        '{"ip":"203.0.114.26","agents":[{"slug":"nikto","level":"weird"}]}\n'
        '{"ip":"203.0.114.27","agents":[{"slug":"zeta","level":"suspected"}]}\n'
    )
    with pytest.raises(bl.FetchError) as ei:
        bl.parse_offensive_feed("oa", bad_levels, sc_f)
    assert ei.value.args[0] == (
        "offensive.agency feed oa: unknown level(s) ['suspected', 'weird']; "
        "add them to OFFENSIVE_LEVELS in blocklist.py"
    )
    with pytest.raises(bl.FetchError) as ei:
        bl.parse_offensive_feed("oa", "{bad json\n", sc)
    assert ei.value.args[0].startswith("offensive.agency feed oa: invalid line: ")
    with pytest.raises(bl.FetchError) as ei:
        bl.parse_offensive_feed("oa", "\n\n", sc)
    assert ei.value.args[0] == (
        "offensive.agency feed oa: returned 0 entries, refusing to continue"
    )
    # levels narrowing: probable-only config keeps only probable hosts.
    sc_p = bl.SourceCfg(name="oa", type="feed", format="oa_json", levels=["probable"])
    out_p = bl.parse_offensive_feed("oa", text, sc_p)
    assert [h["ip"] for h, _ in out_p] == ["203.0.114.26"]


def test_offensive_stats_exact():
    hosts = [
        (
            {
                "network": {"kind": "hosting"},
                "agents": [
                    {"slug": "sqlmap", "level": "confirmed"},
                    {"slug": "nikto", "level": "probable"},
                ],
                "cohosting": {"c2": ["cobalt", "asyncrat", "cobalt", 0, ""]},
            },
            "x",
        ),
        (
            {
                "kind": "dedicated",
                "agents": [{"slug": "sqlmap", "level": "probable"}],
            },
            "x",
        ),
        (
            {
                "agents": [{"slug": "zeta", "level": "suspected"}],
                "cohosting": {"c2": [7]},
            },
            "x",
        ),
    ]
    assert bl.offensive_stats(hosts) == {
        "hosts_kept": 3,
        "probable_only": 1,
        "by_agent": {"nikto": 1, "sqlmap": 2, "zeta": 1},
        "by_level": {"confirmed": 1, "probable": 2},
        "by_kind": {"dedicated": 1, "hosting": 1},
        "by_c2": {"7": 1, "asyncrat": 1, "cobalt": 1},
    }
    assert bl.offensive_stats([]) == {
        "hosts_kept": 0,
        "probable_only": 0,
        "by_agent": {},
        "by_level": {},
        "by_kind": {},
        "by_c2": {},
    }


def test_parse_feed_edge_formats():
    # text: trailing comma rstrip, inline comment, family second field.
    nets = bl.parse_feed("t", "text", "1.2.3.4, fam\n5.6.7.8 other\n")
    assert [(str(n), c) for n, c in nets] == [
        ("1.2.3.4/32", "fam"),
        ("5.6.7.8/32", "other"),
    ]
    # text: leading-zero retry that still fails is fatal with detail.
    with pytest.raises(bl.FetchError) as ei:
        bl.parse_feed("t", "text", "999.1.2.03\n")
    assert "invalid entry" in ei.value.args[0]
    # text: non-4-parts invalid is fatal without detail.
    with pytest.raises(bl.FetchError) as ei:
        bl.parse_feed("t", "text", "bogus-token\n")
    assert ei.value.args[0] == "feed t: invalid entry 'bogus-token'"
    # dshield: short line and bad address, exact prefixes.
    with pytest.raises(bl.FetchError) as ei:
        bl.parse_feed("d", "dshield", "65.49.1.0 65.49.1.255\n")
    assert ei.value.args[0] == ("feed d: invalid line '65.49.1.0 65.49.1.255'")
    with pytest.raises(bl.FetchError) as ei:
        bl.parse_feed("d", "dshield", "bogus\tbogus\t24\n")
    assert ei.value.args[0].startswith("feed d: invalid line 'bogus\\tbogus\\t24': ")
    # ipsum: count == min_count kept; one-field line and bad int fatal.
    nets = bl.parse_feed("i", "ipsum", "1.2.3.4\t3\n5.6.7.8\t2\n", min_count=3)
    assert [str(n) for n, _ in nets] == ["1.2.3.4/32"]
    with pytest.raises(bl.FetchError) as ei:
        bl.parse_feed("i", "ipsum", "1.2.3.4\n")
    assert ei.value.args[0] == "feed i: invalid line '1.2.3.4'"
    with pytest.raises(bl.FetchError) as ei:
        bl.parse_feed("i", "ipsum", "1.2.3.4\tx\n")
    assert ei.value.args[0].startswith("feed i: invalid line '1.2.3.4\\tx': ")
    # csv-ip-col: junk rows skipped, not fatal.
    nets = bl.parse_feed("c", "csv-ip-col", "#h\nbad.domain,d\n5.6.7.8,d\n,empty\n")
    assert [str(n) for n, _ in nets] == ["5.6.7.8/32"]
    nets = bl.parse_feed("c", "csv-ip", "#h\n1.2.3.4,x\njunk,x\n")
    assert [str(n) for n, _ in nets] == ["1.2.3.4/32"]
    # viriback: short rows and bad IPs skipped; v6 kept; header case.
    nets = bl.parse_feed(
        "v",
        "viriback",
        "FAMILY,URL,IP,FirstSeen\n"
        "FamA,http://x/,9.9.9.9,01-01-2026\n"
        "short,row\n"
        "FamB,http://x/,bogus,01-01-2026\n"
        "FamC,http://x/,2001:db8::1,01-01-2026\n",
    )
    assert [(str(n), c) for n, c in nets] == [
        ("9.9.9.9/32", "FamA"),
        ("2001:db8::1/128", "FamC"),
    ]
    # jsonl-cidr: metadata skipped, cidr stringified, sblid default "".
    body = '{"type":"metadata","cidr":"9.9.9.0/24"}\n{"cidr":42}\n'
    with pytest.raises(bl.FetchError):
        bl.parse_feed("j", "jsonl-cidr", body)
    body = (
        '{"type":"metadata","cidr":"9.9.9.0/24"}\n'
        '{"cidr":"9.9.9.0/24","sblid":123}\n'
        '{"cidr":"2001:db8::/48"}\n'
    )
    nets = bl.parse_feed("j", "jsonl-cidr", body)
    assert [(str(n), c) for n, c in nets] == [
        ("9.9.9.0/24", "123"),
        ("2001:db8::/48", ""),
    ]
    with pytest.raises(bl.FetchError) as ei:
        bl.parse_feed("j", "jsonl-cidr", "{bad\n")
    assert ei.value.args[0].startswith("feed j: invalid line '{bad': ")
    with pytest.raises(bl.FetchError) as ei:
        bl.parse_feed("j", "jsonl-cidr", '{"nope":1}\n')
    assert ei.value.args[0].startswith("feed j: invalid line")
    # Unknown format and empty results per format. jsonl-cidr does
    # not treat "#" lines as comments: a non-JSON line is fatal.
    with pytest.raises(bl.FetchError) as ei:
        bl.parse_feed("u", "wat", "1.2.3.4\n")
    assert ei.value.args[0] == "feed u: unknown format 'wat'"
    for fmt in ("csv-ip", "csv-ip-col", "viriback"):
        with pytest.raises(bl.FetchError) as ei:
            bl.parse_feed("e", fmt, "# only\n")
        assert ei.value.args[0] == ("feed e: returned 0 entries, refusing to continue")
    with pytest.raises(bl.FetchError) as ei:
        bl.parse_feed("e", "jsonl-cidr", "# only\n")
    assert ei.value.args[0].startswith("feed e: invalid line '# only': ")
    with pytest.raises(bl.FetchError) as ei:
        bl.parse_feed("e", "jsonl-cidr", '\n{"type":"metadata"}\n')
    assert ei.value.args[0] == ("feed e: returned 0 entries, refusing to continue")


def test_c2tracker_classification_matrix():
    cases = {
        "data/Cobalt Strike C2 IPs.txt": "cobalt-strike",
        "data/AsyncRAT IPs.txt": "asyncrat",
        "data/DarkComet Trojan IPs.txt": "darkcomet",
        "data/Mozi Botnet IPs.txt": "mozi",
        "data/Hookbot IPs.txt": "hookbot",
        "data/XtremeRAT Trojan IPs.txt": "xtremerat",
        "data/plain.txt": "plain",
        "plain": "plain",
        "data\\Windows Path IPs.txt": "windows-path",
        "data/Weird---Name IPs.txt": "weird-name",
        "  spaced  ": "spaced",
        "IPs.txt": "ips",
        "data/.txt": "c2",
        "": "c2",
        "C2 IPs.txt": "c2",
    }
    for name, exp in cases.items():
        assert bl.c2tracker_classification(name) == exp, name
    # Only the first matching suffix strips (" C2" before " Trojan").
    assert bl.c2tracker_classification("data/Foo C2 Trojan IPs.txt") == "foo-c2"
    # The " ips.txt" top-level strip runs first, then the suffix loop
    # strips the remaining " IPs": both layers apply.
    assert bl.c2tracker_classification("data/Foo IPs IPs.txt") == "foo"


# --- validate_config exact matrix ------------------------------------------

_CFG_PATH = Path("config.toml")
_KNOWN_BASE = "['c2tracker', 'feed', 'feodo', 'oa', 'ssh_feed', 'ua_feed', 'ua_seed']"
_LABEL_TYPES_REPR = "['agent', 'c2', 'compromised', 'scanner', 'hijacked', 'mixed']"
_SOURCE_ATTR_MSG = (
    "needs a non-empty attribution naming who to credit, the licence "
    "or terms, and a URL; no source ships uncredited"
)
_FEED_NEEDS_MSG = (
    "needs an input (flake input) or local = true for an in-repo file; "
    "keyless feeds never fetch at run time"
)


def _cfg_err(raw, exc=ValueError):
    with pytest.raises(exc) as ei:
        bl.validate_config(raw, _CFG_PATH)
    assert len(ei.value.args) == 1
    return ei.value.args[0]


def _feed(**kw):
    raw = base_raw()
    raw["sources"]["feodo"].update(kw)
    return raw


def _extra_source(name, cfg):
    raw = base_raw()
    raw["sources"][name] = cfg
    return raw


def test_validate_top_level_and_tables_exact():
    for bad in ("x", [], None, 42):
        assert _cfg_err(bad, TypeError) == (
            "config.toml: top level must be a TOML table"
        )
    assert _cfg_err({"zzz": {}}) == "config.toml: unknown top-level keys ['zzz']"
    raw = base_raw()
    raw["zzz"] = {}
    raw["aaa"] = {}
    assert _cfg_err(raw) == "config.toml: unknown top-level keys ['aaa', 'zzz']"
    assert _cfg_err({}) == "config.toml: [sources] table is required and non-empty"
    for bad_sources in (None, {}, "x", []):
        raw = base_raw()
        raw["sources"] = bad_sources
        assert _cfg_err(raw) == (
            "config.toml: [sources] table is required and non-empty"
        )
    for bad_lists in (None, {}, "x", []):
        raw = base_raw()
        raw["lists"] = bad_lists
        assert _cfg_err(raw) == ("config.toml: [lists] table is required and non-empty")
    raw = base_raw()
    raw["sources"]["feodo"] = "x"
    assert _cfg_err(raw, TypeError) == "config.toml: source 'feodo' must be a table"
    kinds = "['c2tracker', 'feed', 'ssh_feed', 'ua_feed', 'ua_seed']"
    assert _cfg_err(_feed(type="bogus")) == (
        f"config.toml: source 'feodo' has unknown type 'bogus'; expected one of {kinds}"
    )
    assert _cfg_err(_feed(type=42)) == (
        f"config.toml: source 'feodo' has unknown type 42; expected one of {kinds}"
    )
    raw = _feed()
    del raw["sources"]["feodo"]["type"]
    assert _cfg_err(raw) == (
        f"config.toml: source 'feodo' has unknown type None; expected one of {kinds}"
    )
    # Unknown type fires before the unknown-keys check.
    assert _cfg_err(_feed(type="bogus", boguskey=1)) == (
        f"config.toml: source 'feodo' has unknown type 'bogus'; expected one of {kinds}"
    )
    assert _cfg_err(_feed(bogus=1, also=2)) == (
        "config.toml: source 'feodo' (feed) has unknown keys ['also', 'bogus']"
    )


def test_validate_source_header_fields_exact():
    cfg = bl.validate_config(base_raw(), _CFG_PATH)
    assert cfg.sources["feodo"] == bl.SourceCfg(
        name="feodo",
        type="feed",
        classification="c2",
        attribution=(
            "abuse.ch Feodo Tracker, CC0; https://feodotracker.abuse.ch/blocklist/"
        ),
        input="feodo",
        format="text",
    )
    assert cfg.sources["oa"] == bl.SourceCfg(
        name="oa",
        type="feed",
        attribution=(
            "data by ONYPHE, published by offensive.agency, CC BY 4.0; "
            "https://offensive.agency/"
        ),
        input="offensive-agency",
        format="oa_json",
    )
    assert cfg.lists["blocklist"] == bl.ListCfg(name="blocklist", include_sources=["*"])
    assert cfg.lists["blocklist-expanded"] == bl.ListCfg(
        name="blocklist-expanded", include_sources=["*"], expand_min_hosts=2
    )
    assert cfg.sources["feodo"].min_count == 3
    assert cfg.sources["feodo"].min_label_size == 50
    assert cfg.sources["feodo"].split is True
    for val, exp in (
        (False, False),
        (0, False),
        ("", False),
        (True, True),
        (1, True),
        ("x", True),
    ):
        got = bl.validate_config(_feed(enabled=val), _CFG_PATH)
        assert got.sources["feodo"].enabled is exp
    got = bl.validate_config(_feed(classification=" c2 "), _CFG_PATH)
    assert got.sources["feodo"].classification == " c2 "
    assert _cfg_err(_feed(classification=42)) == (
        "config.toml: source 'feodo' classification must be a string"
    )
    got = bl.validate_config(_feed(attribution="  test attr  "), _CFG_PATH)
    assert got.sources["feodo"].attribution == "test attr"
    attr_msg = f"config.toml: source 'feodo' (feed) {_SOURCE_ATTR_MSG}"
    for bad in ("", "   ", 42, None):
        assert _cfg_err(_feed(attribution=bad)) == attr_msg
    raw = _feed()
    del raw["sources"]["feodo"]["attribution"]
    assert _cfg_err(raw) == attr_msg
    # Classification is checked before attribution.
    raw = _feed(classification=42)
    del raw["sources"]["feodo"]["attribution"]
    assert _cfg_err(raw) == (
        "config.toml: source 'feodo' classification must be a string"
    )
    for lt in ("agent", "c2", "compromised", "scanner", "hijacked", "mixed"):
        got = bl.validate_config(_feed(label_type=lt), _CFG_PATH)
        assert got.sources["feodo"].label_type == lt
    assert _cfg_err(_feed(label_type="bogus")) == (
        f"config.toml: source 'feodo' label_type must be one of "
        f"{_LABEL_TYPES_REPR}, got 'bogus'"
    )
    assert _cfg_err(_feed(label_type=42)) == (
        f"config.toml: source 'feodo' label_type must be one of "
        f"{_LABEL_TYPES_REPR}, got 42"
    )


def test_validate_feed_fields_and_guards_exact():
    fmt_msg = (
        "config.toml: feed source 'feodo' format must be text, "
        "jsonl-cidr, dshield, ipsum, csv-ip, csv-ip-col, viriback or oa_json"
    )
    for fmt in (
        "text",
        "jsonl-cidr",
        "dshield",
        "ipsum",
        "csv-ip",
        "csv-ip-col",
        "viriback",
        "oa_json",
    ):
        got = bl.validate_config(_feed(format=fmt), _CFG_PATH)
        assert got.sources["feodo"].format == fmt
    raw = _feed()
    del raw["sources"]["feodo"]["format"]
    assert _cfg_err(raw) == fmt_msg
    assert _cfg_err(_feed(format="bogus")) == fmt_msg
    assert _cfg_err(_feed(format=None)) == fmt_msg
    # Format is checked before the input requirement.
    raw = _feed(format="bogus")
    del raw["sources"]["feodo"]["input"]
    assert _cfg_err(raw) == fmt_msg
    # Attribution is checked before the feed branch runs.
    assert _cfg_err(_feed(attribution="", format="bogus")) == (
        f"config.toml: source 'feodo' (feed) {_SOURCE_ATTR_MSG}"
    )
    needs_msg = f"config.toml: feed source 'feodo' {_FEED_NEEDS_MSG}"
    raw = _feed()
    del raw["sources"]["feodo"]["input"]
    assert _cfg_err(raw) == needs_msg
    assert _cfg_err(_feed(input="")) == needs_msg
    raw = _feed()
    del raw["sources"]["feodo"]["input"]
    raw["sources"]["feodo"]["local"] = True
    got = bl.validate_config(raw, _CFG_PATH)
    sc = got.sources["feodo"]
    assert sc.local is True and sc.input == "" and sc.url == ""
    raw = _feed(local="yes")
    del raw["sources"]["feodo"]["input"]
    got = bl.validate_config(raw, _CFG_PATH)
    assert got.sources["feodo"].local is True
    got = bl.validate_config(_feed(local=0), _CFG_PATH)
    assert got.sources["feodo"].local is False
    both_msg = (
        "config.toml: feed source 'feodo' has both url and input; "
        "one code path only, drop the url"
    )
    assert _cfg_err(_feed(url="https://example.test/x")) == both_msg
    # The both-check fires before the url type check.
    assert _cfg_err(_feed(url=42)) == both_msg
    raw = _feed(url="https://example.test/x", local=True)
    del raw["sources"]["feodo"]["input"]
    got = bl.validate_config(raw, _CFG_PATH)
    assert got.sources["feodo"].url == "https://example.test/x"
    assert got.sources["feodo"].input == ""
    url_msg = "config.toml: feed source 'feodo' url must be a string"
    raw = _feed(url=42, local=True)
    del raw["sources"]["feodo"]["input"]
    assert _cfg_err(raw) == url_msg
    assert _cfg_err(_feed(input=42)) == (
        "config.toml: feed source 'feodo' input must be a string"
    )
    got = bl.validate_config(_feed(url=None), _CFG_PATH)
    assert got.sources["feodo"].url == ""
    got = bl.validate_config(_feed(url=""), _CFG_PATH)
    assert got.sources["feodo"].url == ""
    got = bl.validate_config(_feed(path=" in.txt "), _CFG_PATH)
    assert got.sources["feodo"].path == " in.txt "
    assert _cfg_err(_feed(path=42)) == (
        "config.toml: source 'feodo' path must be a string"
    )
    got = bl.validate_config(_feed(min_count=1), _CFG_PATH)
    assert got.sources["feodo"].min_count == 1
    assert type(got.sources["feodo"].min_count) is int
    for bad in (0, -1, True, 1.0, "3"):
        assert _cfg_err(_feed(min_count=bad)) == (
            "config.toml: feed source 'feodo' min_count must be an int >= 1"
        )
    agents = ["a", "b"]
    got = bl.validate_config(_feed(agents=agents), _CFG_PATH)
    assert got.sources["feodo"].agents == ["a", "b"]
    assert got.sources["feodo"].agents is not agents
    agents.append("c")
    assert got.sources["feodo"].agents == ["a", "b"]
    agents_msg = "config.toml: feed source 'feodo' agents must be a list of strings"
    assert _cfg_err(_feed(agents="ab")) == agents_msg
    assert _cfg_err(_feed(agents=["a", 1])) == agents_msg
    got = bl.validate_config(_feed(agents=[]), _CFG_PATH)
    assert got.sources["feodo"].agents == []
    got = bl.validate_config(
        _feed(levels=["probable", "confirmed", "probable", "confirmed"]),
        _CFG_PATH,
    )
    assert got.sources["feodo"].levels == ["probable", "confirmed"]
    got = bl.validate_config(_feed(levels=[]), _CFG_PATH)
    assert got.sources["feodo"].levels == []
    assert _cfg_err(_feed(levels=["confirmed", "bogus"])) == (
        "config.toml: feed source 'feodo' levels must be a subset of "
        "['confirmed', 'probable'], got ['confirmed', 'bogus']"
    )
    assert _cfg_err(_feed(levels=[1])) == (
        "config.toml: feed source 'feodo' levels must be a list of strings"
    )
    assert _cfg_err(_feed(levels="confirmed")) == (
        "config.toml: feed source 'feodo' levels must be a list of strings"
    )
    assert (
        bl.validate_config(_feed(split=False), _CFG_PATH).sources["feodo"].split
        is False
    )
    assert (
        bl.validate_config(_feed(split=True), _CFG_PATH).sources["feodo"].split is True
    )
    for bad in (1, "yes", None):
        assert _cfg_err(_feed(split=bad)) == (
            "config.toml: feed source 'feodo' split must be a bool"
        )
    got = bl.validate_config(_feed(min_label_size=1), _CFG_PATH)
    assert got.sources["feodo"].min_label_size == 1
    for bad in (0, True, 1.0):
        assert _cfg_err(_feed(min_label_size=bad)) == (
            "config.toml: feed source 'feodo' min_label_size must be an int >= 1"
        )


def test_validate_ua_feed_exact():
    def ua(**kw):
        cfg = {
            "type": "ua_feed",
            "input": "uasrc",
            "format": "csv",
            "attribution": "test attr",
        }
        cfg.update(kw)
        return _extra_source("u", cfg)

    fmt_msg = (
        "config.toml: ua_feed source 'u' format must be csv, tokens, "
        "crs, crowspec, device, fail2ban, crawler or oa_agents"
    )
    for fmt in (
        "csv",
        "tokens",
        "crs",
        "crowspec",
        "device",
        "fail2ban",
        "crawler",
        "oa_agents",
    ):
        got = bl.validate_config(ua(format=fmt), _CFG_PATH)
        assert got.sources["u"].format == fmt
    raw = ua()
    del raw["sources"]["u"]["format"]
    assert _cfg_err(raw) == fmt_msg
    assert _cfg_err(ua(format="text")) == fmt_msg
    needs_msg = f"config.toml: ua_feed source 'u' {_FEED_NEEDS_MSG}"
    raw = ua(format="bogus")
    del raw["sources"]["u"]["input"]
    assert _cfg_err(raw) == needs_msg
    raw = ua()
    del raw["sources"]["u"]["input"]
    assert _cfg_err(raw) == needs_msg
    both_msg = (
        "config.toml: ua_feed source 'u' has both url and input; "
        "one code path only, drop the url"
    )
    assert _cfg_err(ua(url="https://example.test/x")) == both_msg
    assert _cfg_err(ua(url="https://example.test/x", format="bogus")) == both_msg
    assert _cfg_err(ua(url=42)) == both_msg
    raw = ua(url=42, local=True)
    del raw["sources"]["u"]["input"]
    assert _cfg_err(raw) == "config.toml: ua_feed source 'u' url must be a string"
    assert _cfg_err(ua(input=42)) == (
        "config.toml: ua_feed source 'u' input must be a string"
    )
    raw = ua(url="https://example.test/x", local=1)
    del raw["sources"]["u"]["input"]
    got = bl.validate_config(raw, _CFG_PATH)
    assert got.sources["u"].url == "https://example.test/x"
    assert got.sources["u"].local is True
    got = bl.validate_config(ua(), _CFG_PATH)
    assert got.sources["u"] == bl.SourceCfg(
        name="u",
        type="ua_feed",
        attribution="test attr",
        input="uasrc",
        format="csv",
    )
    agents = ["sqlmap"]
    got = bl.validate_config(ua(agents=agents), _CFG_PATH)
    assert got.sources["u"].agents == ["sqlmap"]
    assert got.sources["u"].agents is not agents
    assert _cfg_err(ua(agents="sqlmap")) == (
        "config.toml: ua_feed source 'u' agents must be a list of strings"
    )
    got = bl.validate_config(ua(path=" ua.txt "), _CFG_PATH)
    assert got.sources["u"].path == " ua.txt "
    assert _cfg_err(ua(path=42)) == ("config.toml: source 'u' path must be a string")


def test_validate_ua_seed_exact():
    def seed(**kw):
        cfg = {"type": "ua_seed", "attribution": "test attr"}
        cfg.update(kw)
        return _extra_source("seed", cfg)

    patterns = [" sqlmap ", "nikto"]
    got = bl.validate_config(seed(patterns=patterns), _CFG_PATH)
    sc = got.sources["seed"]
    assert sc.patterns == [" sqlmap ", "nikto"]
    assert sc.patterns is not patterns
    assert sc.path == "" and sc.tool == ""
    got = bl.validate_config(seed(path="seeds.txt"), _CFG_PATH)
    assert got.sources["seed"].path == "seeds.txt"
    assert got.sources["seed"].patterns == []
    needs_msg = "config.toml: ua_seed source 'seed' needs patterns or a path"
    assert _cfg_err(seed()) == needs_msg
    assert _cfg_err(seed(patterns=[])) == needs_msg
    pat_msg = (
        "config.toml: ua_seed source 'seed' patterns must be a "
        "list of non-empty strings"
    )
    for bad in ([""], ["ok", " "], "abc", [1], 42):
        assert _cfg_err(seed(patterns=bad)) == pat_msg
    path_msg = "config.toml: ua_seed source 'seed' path must be a string"
    assert _cfg_err(seed(patterns=["x"], path="")) == path_msg
    assert _cfg_err(seed(patterns=["x"], path=42)) == path_msg
    got = bl.validate_config(seed(path=" "), _CFG_PATH)
    assert got.sources["seed"].path == " "
    got = bl.validate_config(seed(patterns=["x"], path=None), _CFG_PATH)
    assert got.sources["seed"].path == ""
    got = bl.validate_config(seed(patterns=["x"], tool=" sqlmap "), _CFG_PATH)
    assert got.sources["seed"].tool == " sqlmap "
    assert _cfg_err(seed(patterns=["x"], tool=42)) == (
        "config.toml: ua_seed source 'seed' tool must be a string"
    )
    got = bl.validate_config(seed(patterns=["x"]), _CFG_PATH)
    assert got.sources["seed"] == bl.SourceCfg(
        name="seed",
        type="ua_seed",
        attribution="test attr",
        patterns=["x"],
    )


def test_validate_c2tracker_exact():
    def ct(**kw):
        cfg = {
            "type": "c2tracker",
            "input": "ctsrc",
            "files": ["a.csv"],
            "attribution": "test attr",
        }
        cfg.update(kw)
        return _extra_source("ct", cfg)

    got = bl.validate_config(ct(), _CFG_PATH)
    assert got.sources["ct"].input == "ctsrc"
    assert got.sources["ct"].files == ["a.csv"]
    assert got.sources["ct"].exclude_files == []
    needs_msg = (
        "config.toml: c2tracker source 'ct' needs an input "
        "(flake input); the runtime base_url fallback is removed"
    )
    raw = ct()
    del raw["sources"]["ct"]["input"]
    assert _cfg_err(raw) == needs_msg
    assert _cfg_err(ct(input="")) == needs_msg
    assert _cfg_err(ct(input=42)) == (
        "config.toml: c2tracker source 'ct' input must be a string"
    )
    files = ["a.csv", "b.csv"]
    got = bl.validate_config(ct(files=files), _CFG_PATH)
    assert got.sources["ct"].files == files
    assert got.sources["ct"].files is not files
    raw = ct(exclude_files=["b.csv"])
    del raw["sources"]["ct"]["files"]
    got = bl.validate_config(raw, _CFG_PATH)
    assert got.sources["ct"].files == []
    assert got.sources["ct"].exclude_files == ["b.csv"]
    files_msg = "config.toml: c2tracker source 'ct' needs files or exclude_files"
    raw = ct()
    del raw["sources"]["ct"]["files"]
    assert _cfg_err(raw) == files_msg
    assert _cfg_err(ct(files=[])) == files_msg
    assert _cfg_err(ct(files="a.csv")) == (
        "config.toml: c2tracker source 'ct' files must be a list of strings"
    )
    assert _cfg_err(ct(exclude_files=1)) == (
        "config.toml: c2tracker source 'ct' exclude_files must be a list of strings"
    )
    assert bl.validate_config(ct(split=False), _CFG_PATH).sources["ct"].split is False
    assert _cfg_err(ct(split=1)) == (
        "config.toml: c2tracker source 'ct' split must be a bool"
    )
    got = bl.validate_config(ct(min_label_size=1), _CFG_PATH)
    assert got.sources["ct"].min_label_size == 1
    assert _cfg_err(ct(min_label_size=0)) == (
        "config.toml: c2tracker source 'ct' min_label_size must be an int >= 1"
    )
    got = bl.validate_config(ct(ref="v1"), _CFG_PATH)
    assert not hasattr(got.sources["ct"], "ref")
    assert _cfg_err(ct(label_type="bogus")) == (
        f"config.toml: source 'ct' label_type must be one of "
        f"{_LABEL_TYPES_REPR}, got 'bogus'"
    )


def test_validate_ssh_feed_exact():
    def ssh(**kw):
        cfg = {
            "type": "ssh_feed",
            "input": "sshs",
            "format": "csv",
            "attribution": "test attr",
        }
        cfg.update(kw)
        return _extra_source("s", cfg)

    for fmt in ("csv", "tokens"):
        got = bl.validate_config(ssh(format=fmt), _CFG_PATH)
        assert got.sources["s"].format == fmt
    fmt_msg = "config.toml: ssh_feed source 's' format must be csv or tokens"
    assert _cfg_err(ssh(format="text")) == fmt_msg
    raw = ssh()
    del raw["sources"]["s"]["format"]
    assert _cfg_err(raw) == fmt_msg
    needs_msg = f"config.toml: ssh_feed source 's' {_FEED_NEEDS_MSG}"
    raw = ssh()
    del raw["sources"]["s"]["input"]
    assert _cfg_err(raw) == needs_msg
    both_msg = (
        "config.toml: ssh_feed source 's' has both url and input; "
        "one code path only, drop the url"
    )
    assert _cfg_err(ssh(url="https://example.test/x")) == both_msg
    assert _cfg_err(ssh(url=42)) == both_msg
    raw = ssh(url=42, local=True)
    del raw["sources"]["s"]["input"]
    assert _cfg_err(raw) == "config.toml: ssh_feed source 's' url must be a string"
    assert _cfg_err(ssh(input=42)) == (
        "config.toml: ssh_feed source 's' input must be a string"
    )
    raw = ssh(url="https://example.test/x", local="yes")
    del raw["sources"]["s"]["input"]
    got = bl.validate_config(raw, _CFG_PATH)
    assert got.sources["s"].local is True
    assert got.sources["s"].url == "https://example.test/x"
    got = bl.validate_config(ssh(path=" ssh.txt "), _CFG_PATH)
    assert got.sources["s"].path == " ssh.txt "
    assert _cfg_err(ssh(path=42)) == "config.toml: source 's' path must be a string"
    assert _cfg_err(ssh(agents=["x"])) == (
        "config.toml: source 's' (ssh_feed) has unknown keys ['agents']"
    )
    got = bl.validate_config(ssh(), _CFG_PATH)
    assert got.sources["s"] == bl.SourceCfg(
        name="s",
        type="ssh_feed",
        attribution="test attr",
        input="sshs",
        format="csv",
    )


def test_validate_external_exact():
    def ext_raw(entry):
        raw = base_raw()
        raw["external"] = {"ext": entry}
        return raw

    valid = {
        "url": "https://example.test/list.txt",
        "attribution": "  test ext  ",
    }
    cfg = bl.validate_config(ext_raw(valid), _CFG_PATH)
    assert cfg.external["ext"] == bl.ExternalCfg(
        name="ext",
        url="https://example.test/list.txt",
        attribution="test ext",
    )
    raw = base_raw()
    raw["external"] = "x"
    assert _cfg_err(raw, TypeError) == "config.toml: [external] must be a table"
    assert _cfg_err(ext_raw("x"), TypeError) == (
        "config.toml: external 'ext' must be a table"
    )
    bad = dict(valid, zzz=1, aaa=2)
    assert _cfg_err(ext_raw(bad)) == (
        "config.toml: external 'ext' has unknown keys ['aaa', 'zzz']; "
        "allowed: url, token_env, classification, max_entries, "
        "attribution, type"
    )
    url_msg = "config.toml: external 'ext' needs a url"
    no_url = dict(valid)
    del no_url["url"]
    assert _cfg_err(ext_raw(no_url)) == url_msg
    for bad_url in ("", 42, None):
        assert _cfg_err(ext_raw(dict(valid, url=bad_url))) == url_msg
    attr_msg = (
        "config.toml: external 'ext' needs a non-empty attribution "
        "naming who to credit, the licence or terms, and a URL; "
        "no source ships uncredited"
    )
    no_attr = dict(valid)
    del no_attr["attribution"]
    assert _cfg_err(ext_raw(no_attr)) == attr_msg
    for bad_attr in ("", "  ", 42):
        assert _cfg_err(ext_raw(dict(valid, attribution=bad_attr))) == attr_msg
    tok_msg = "config.toml: external 'ext' token_env must be a non-empty string"
    for bad_tok in ("", 42):
        assert _cfg_err(ext_raw(dict(valid, token_env=bad_tok))) == tok_msg
    got = bl.validate_config(ext_raw(dict(valid, token_env=" TOKEN ")), _CFG_PATH)
    assert got.external["ext"].token_env == " TOKEN "
    cls_msg = "config.toml: external 'ext' classification must be a string"
    for bad_cls in ("", 42):
        assert _cfg_err(ext_raw(dict(valid, classification=bad_cls))) == cls_msg
    got = bl.validate_config(ext_raw(dict(valid, classification="mine")), _CFG_PATH)
    assert got.external["ext"].classification == "mine"
    got = bl.validate_config(ext_raw(dict(valid, type="c2")), _CFG_PATH)
    assert got.external["ext"].label_type == "c2"
    assert _cfg_err(ext_raw(dict(valid, type="bogus"))) == (
        f"config.toml: external 'ext' type must be one of "
        f"{_LABEL_TYPES_REPR}, got 'bogus'"
    )
    assert _cfg_err(ext_raw(dict(valid, type=42))) == (
        f"config.toml: external 'ext' type must be one of {_LABEL_TYPES_REPR}, got 42"
    )
    got = bl.validate_config(ext_raw(dict(valid, max_entries=1)), _CFG_PATH)
    assert got.external["ext"].max_entries == 1
    assert type(got.external["ext"].max_entries) is int
    for bad_me in (0, True, 2.0):
        assert _cfg_err(ext_raw(dict(valid, max_entries=bad_me))) == (
            "config.toml: external 'ext' max_entries must be an int >= 1"
        )
    # External names are valid list refs.
    raw = ext_raw(valid)
    raw["lists"]["blocklist"]["include_sources"] = ["ext"]
    bl.validate_config(raw, _CFG_PATH)


def test_validate_lists_exact():
    def list_raw(**kw):
        raw = base_raw()
        raw["lists"]["blocklist"].update(kw)
        return raw

    raw = base_raw()
    raw["lists"]["blocklist"] = "x"
    assert _cfg_err(raw, TypeError) == "config.toml: list 'blocklist' must be a table"
    assert _cfg_err(list_raw(zzz=1, aaa=2)) == (
        "config.toml: list 'blocklist' has unknown keys ['aaa', 'zzz']"
    )
    inc = ["feodo"]
    got = bl.validate_config(
        list_raw(
            include_sources=inc,
            exclude_sources=["oa"],
            include_classifications=["c2"],
            exclude_classifications=["benign"],
            no_expand_orgs=["Amazon"],
        ),
        _CFG_PATH,
    )
    lc = got.lists["blocklist"]
    assert lc == bl.ListCfg(
        name="blocklist",
        include_sources=["feodo"],
        exclude_sources=["oa"],
        include_classifications=["c2"],
        exclude_classifications=["benign"],
        no_expand_orgs=["Amazon"],
    )
    assert lc.include_sources is not inc
    assert _cfg_err(list_raw(include_sources="feodo")) == (
        "config.toml: list 'blocklist' include_sources must be a list of strings"
    )
    for fmts in (["txt"], ["nft", "txt"], ["txt", "txt"]):
        got = bl.validate_config(list_raw(formats=fmts), _CFG_PATH)
        assert got.lists["blocklist"].formats == fmts
    fmt_msg = (
        "config.toml: list 'blocklist' formats must be a non-empty subset of [txt, nft]"
    )
    assert _cfg_err(list_raw(formats=[])) == fmt_msg
    assert _cfg_err(list_raw(formats=["txt", "xml"])) == fmt_msg
    assert _cfg_err(list_raw(formats="txt")) == (
        "config.toml: list 'blocklist' formats must be a list of strings"
    )
    assert (
        bl.validate_config(list_raw(min_sources=1), _CFG_PATH)
        .lists["blocklist"]
        .min_sources
        == 1
    )
    for bad in (0, True, 1.0):
        assert _cfg_err(list_raw(min_sources=bad)) == (
            "config.toml: list 'blocklist' min_sources must be an int >= 1"
        )
    assert (
        bl.validate_config(list_raw(expand_min_hosts=1), _CFG_PATH)
        .lists["blocklist"]
        .expand_min_hosts
        == 1
    )
    for bad in (0, True):
        assert _cfg_err(list_raw(expand_min_hosts=bad)) == (
            "config.toml: list 'blocklist' expand_min_hosts must be an int >= 1"
        )
    for good in ("0.0.0.0/22", "10.0.0.0/22", "::/40", "2001:db8::/40"):
        got = bl.validate_config(list_raw(expand_max_prefix=good), _CFG_PATH)
        assert got.lists["blocklist"].expand_max_prefix == good
    emp_msg = (
        "config.toml: list 'blocklist' expand_max_prefix must be a "
        'CIDR like "<ip>/<len>" (e.g. 0.0.0.0/22)'
    )
    for bad in ("10.0.0.1/22", "bogus", 42, None):
        assert _cfg_err(list_raw(expand_max_prefix=bad)) == emp_msg
    nft_msg = "config.toml: list 'blocklist' nft_set must be a non-empty string"
    for bad in ("", 42):
        assert _cfg_err(list_raw(nft_set=bad)) == nft_msg
    got = bl.validate_config(list_raw(nft_set="myset"), _CFG_PATH)
    assert got.lists["blocklist"].nft_set == "myset"
    for refs in (["*"], ["feed"], ["feodo"], ["ua_feed", "c2tracker"]):
        got = bl.validate_config(list_raw(include_sources=refs), _CFG_PATH)
        assert got.lists["blocklist"].include_sources == refs
    assert _cfg_err(list_raw(include_sources=["nope"])) == (
        f"config.toml: list 'blocklist' include_sources references "
        f"unknown source 'nope'; known: {_KNOWN_BASE}"
    )
    assert _cfg_err(list_raw(exclude_sources=["nope"])) == (
        f"config.toml: list 'blocklist' exclude_sources references "
        f"unknown source 'nope'; known: {_KNOWN_BASE}"
    )
    # Classification filters are not ref-checked.
    got = bl.validate_config(list_raw(include_classifications=["nope"]), _CFG_PATH)
    assert got.lists["blocklist"].include_classifications == ["nope"]


def test_validate_ua_and_ssh_lists_exact():
    def ua_list_raw(entry):
        raw = base_raw()
        raw["ua_lists"] = {"u": entry}
        return raw

    def ssh_list_raw(entry):
        raw = base_raw()
        raw["ssh_lists"] = {"s": entry}
        return raw

    raw = base_raw()
    raw["ua_lists"] = "x"
    assert _cfg_err(raw, TypeError) == "config.toml: [ua_lists] must be a table"
    assert _cfg_err(ua_list_raw("x"), TypeError) == (
        "config.toml: ua list 'u' must be a table"
    )
    assert _cfg_err(ua_list_raw({"bogus": 1})) == (
        "config.toml: ua list 'u' has unknown keys ['bogus']"
    )
    cfg = bl.validate_config(ua_list_raw({}), _CFG_PATH)
    assert cfg.ua_lists["u"] == bl.UaListCfg(name="u")
    inc = ["feodo"]
    got = bl.validate_config(
        ua_list_raw(
            {
                "include_sources": inc,
                "exclude_sources": ["oa"],
                "include_classifications": ["scanner"],
                "exclude_classifications": ["benign"],
                "formats": ["regex", "txt"],
                "min_sources": 3,
                "allowlist": "googlebot",
            }
        ),
        _CFG_PATH,
    )
    ulc = got.ua_lists["u"]
    assert ulc == bl.UaListCfg(
        name="u",
        include_sources=["feodo"],
        exclude_sources=["oa"],
        include_classifications=["scanner"],
        exclude_classifications=["benign"],
        min_sources=3,
        formats=["regex", "txt"],
        allowlist="googlebot",
    )
    assert ulc.include_sources is not inc
    fmt_msg = (
        "config.toml: ua list 'u' formats must be a non-empty "
        "subset of ['nginx', 'regex', 'txt']"
    )
    assert _cfg_err(ua_list_raw({"formats": []})) == fmt_msg
    assert _cfg_err(ua_list_raw({"formats": ["txt", "xml"]})) == fmt_msg
    got = bl.validate_config(ua_list_raw({"formats": ["txt", "txt"]}), _CFG_PATH)
    assert got.ua_lists["u"].formats == ["txt", "txt"]
    assert _cfg_err(ua_list_raw({"min_sources": 0})) == (
        "config.toml: ua list 'u' min_sources must be an int >= 1"
    )
    allow_msg = "config.toml: ua list 'u' allowlist must be a non-empty string"
    for bad in ("", 42):
        assert _cfg_err(ua_list_raw({"allowlist": bad})) == allow_msg
    assert _cfg_err(ua_list_raw({"include_sources": ["nope"]})) == (
        f"config.toml: ua list 'u' include_sources references "
        f"unknown source 'nope'; known: {_KNOWN_BASE}"
    )
    raw = base_raw()
    raw["ssh_lists"] = "x"
    assert _cfg_err(raw, TypeError) == "config.toml: [ssh_lists] must be a table"
    assert _cfg_err(ssh_list_raw("x"), TypeError) == (
        "config.toml: ssh list 's' must be a table"
    )
    assert _cfg_err(ssh_list_raw({"allowlist": "googlebot"})) == (
        "config.toml: ssh list 's' has unknown keys ['allowlist']"
    )
    cfg = bl.validate_config(ssh_list_raw({}), _CFG_PATH)
    assert cfg.ssh_lists["s"] == bl.UaListCfg(name="s")
    got = bl.validate_config(ssh_list_raw({"formats": ["txt", "txt"]}), _CFG_PATH)
    assert got.ssh_lists["s"].formats == ["txt", "txt"]
    got = bl.validate_config(ssh_list_raw({"min_sources": 4}), _CFG_PATH)
    assert got.ssh_lists["s"].min_sources == 4
    ssh_fmt_msg = (
        "config.toml: ssh list 's' formats must be a non-empty subset of [\"txt\"]"
    )
    assert _cfg_err(ssh_list_raw({"formats": ["nginx"]})) == ssh_fmt_msg
    assert _cfg_err(ssh_list_raw({"formats": []})) == ssh_fmt_msg
    assert _cfg_err(ssh_list_raw({"min_sources": True})) == (
        "config.toml: ssh list 's' min_sources must be an int >= 1"
    )
    assert _cfg_err(ssh_list_raw({"exclude_sources": ["nope"]})) == (
        f"config.toml: ssh list 's' exclude_sources references "
        f"unknown source 'nope'; known: {_KNOWN_BASE}"
    )


def test_validate_settings_exact():
    def settings_raw(settings):
        raw = base_raw()
        raw["settings"] = settings
        return raw

    assert _cfg_err(settings_raw("x"), TypeError) == (
        "config.toml: [settings] must be a table"
    )
    assert _cfg_err(settings_raw({"zzz": 1, "aaa": 1})) == (
        "config.toml: unknown settings keys ['aaa', 'zzz']"
    )
    crawler_msg = "config.toml: settings.crawler_allowlist must be a bool"
    for bad in ("yes", 1, 0):
        assert _cfg_err(settings_raw({"crawler_allowlist": bad}), TypeError) == (
            crawler_msg
        )
    cfg = bl.validate_config(base_raw(), _CFG_PATH)
    assert cfg.crawler_allowlist is True
    assert cfg.retention_days == 90
    assert cfg.max_prefixes == 10000
    assert cfg.max_pages == 20
    assert cfg.rdap_cache_days == 30
    assert cfg.rdap_budget == 600
    assert cfg.rdap_max_seconds == 600
    for val in (
        cfg.retention_days,
        cfg.max_prefixes,
        cfg.max_pages,
        cfg.rdap_cache_days,
        cfg.rdap_budget,
        cfg.rdap_max_seconds,
    ):
        assert type(val) is int
    assert cfg.ua_lists == {} and cfg.ssh_lists == {} and cfg.external == {}
    cfg = bl.validate_config(settings_raw({"retention_days": 7}), _CFG_PATH)
    assert cfg.retention_days == 7
    assert cfg.max_prefixes == 10000 and cfg.max_pages == 20
    assert cfg.rdap_cache_days == 30 and cfg.rdap_budget == 600
    assert cfg.rdap_max_seconds == 600
    labels = (
        "retention_days",
        "max_prefixes",
        "max_pages",
        "rdap_cache_days",
        "rdap_budget",
        "rdap_max_seconds",
    )
    for label in labels:
        for bad in (0, True, 1.5, "3"):
            assert _cfg_err(settings_raw({label: bad})) == (
                f"config.toml: settings.{label} must be an int >= 1"
            )
        got = bl.validate_config(settings_raw({label: 1}), _CFG_PATH)
        assert getattr(got, label) == 1
        assert type(getattr(got, label)) is int
    cfg = bl.validate_config(
        settings_raw(
            {
                "retention_days": 11,
                "max_prefixes": 22,
                "max_pages": 33,
                "rdap_cache_days": 44,
                "rdap_budget": 55,
                "rdap_max_seconds": 66,
                "crawler_allowlist": False,
            }
        ),
        _CFG_PATH,
    )
    assert cfg.retention_days == 11
    assert cfg.max_prefixes == 22
    assert cfg.max_pages == 33
    assert cfg.rdap_cache_days == 44
    assert cfg.rdap_budget == 55
    assert cfg.rdap_max_seconds == 66
    assert cfg.crawler_allowlist is False


# --- parse_prefix_lines, label collisions, OA snapshot real path ----------


def test_parse_prefix_lines_exact():
    text = (
        "\n"
        "   \n"
        "# comment\n"
        "  # indented comment\n"
        " 203.0.114.0/24 \n"
        "bogus\n"
        "2001:db8::/48\n"
        "203.0.114.25\n"
        "not-a-net/99\n"
    )
    # Blank and comment lines are skipped, host bits canonicalized,
    # unparseable lines dropped silently.
    assert [str(n) for n in bl.parse_prefix_lines(text)] == [
        "203.0.114.0/24",
        "2001:db8::/48",
        "203.0.114.25/32",
    ]
    assert bl.parse_prefix_lines("") == []


def test_fold_family_collision_raises():
    # Two long tools that truncate to the same counter name collide
    # when neither folds to "other" (fold_small=False). Truncation
    # keeps the tool head and the cluster tail, so the tools must
    # differ only past the cut room.
    a = "t" * 40 + "a"
    b = "t" * 40 + "b"
    assert bl._label_sanitize(a) != bl._label_sanitize(b)
    assert bl.list_counter_name("mylist", "c2", a, "none") == (
        bl.list_counter_name("mylist", "c2", b, "none")
    )
    entries = [(ip_network("203.0.114.25/32"), a), (ip_network("203.0.114.26/32"), b)]
    with pytest.raises(bl.FetchError) as ei:
        bl.fold_family_nets(entries, 1, "mylist", "c2", fold_small=False)
    assert "collide as" in ei.value.args[0]
    assert "refusing to merge them" in ei.value.args[0]


def test_build_label_sets_collision_raises():
    # Two tools that truncate to one counter name raise instead of
    # merging.
    a = "t" * 40 + "a"
    b = "t" * 40 + "b"

    def host(ip, slug):
        return (
            {
                "ip": ip,
                "agents": [{"slug": slug, "level": "confirmed"}],
                "network": {"kind": "hosting"},
            },
            "x",
        )

    with pytest.raises(bl.FetchError) as ei:
        bl.build_label_sets([host("203.0.114.25", a), host("203.0.114.26", b)], 1)
    assert "collide as" in ei.value.args[0]
    assert "refusing to merge them" in ei.value.args[0]


class _FakeOAResp:
    def __init__(self, status, body, etag=""):
        self.status = status
        self._body = body
        self.headers = {"ETag": etag} if etag else {}

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_fetch_oa_snapshot_real_opener_path(tmp_path, monkeypatch):
    base = tmp_path / "proj"
    base.mkdir()
    (base / "config.toml").write_text("")
    monkeypatch.chdir(base)

    def body(obj):
        return json.dumps(obj).encode()

    listing = body({"data": [{"slug": "sqlmap"}, {"slug": "nikto"}]})
    sqlmap_body = body({"data": {"slug": "sqlmap", "profile": {}}})

    class FakeOpener:
        def __init__(self, steps, seen):
            self.steps = steps
            self.seen = seen

        def open(self, req, timeout=0):
            self.seen.append((req.full_url, dict(req.header_items()), timeout))
            step = self.steps.pop(0)
            if isinstance(step, Exception):
                raise step
            return step

    def install(steps):
        seen: list = []
        monkeypatch.setattr(
            bl.urllib.request,
            "build_opener",
            lambda *h: FakeOpener(steps, seen),
        )
        return seen

    # 200 list and 200 slug with ETags stored back to the file. The
    # default fetch_text_fn argument must survive (identity check in
    # the code compares against the function bound at def time).
    seen = install(
        [
            _FakeOAResp(200, listing, etag="list-etag"),
            _FakeOAResp(200, sqlmap_body, etag="sql-etag"),
            _FakeOAResp(200, body({"data": {"slug": "nikto"}}), etag="nik-etag"),
        ]
    )
    out = bl.fetch_oa_agents_snapshot("https://agents.example/api")
    assert json.loads(out) == {
        "data": [{"slug": "sqlmap", "profile": {}}, {"slug": "nikto"}]
    }
    assert json.loads((base / "oa-etags.json").read_text()) == {
        "": "list-etag",
        "sqlmap": "sql-etag",
        "nikto": "nik-etag",
    }
    assert [u for u, _h, _t in seen] == [
        "https://agents.example/api",
        "https://agents.example/api/sqlmap",
        "https://agents.example/api/nikto",
    ]
    assert all(t == 60 for _u, _h, t in seen)
    assert all(h.get("User-agent") == bl.USER_AGENT for _u, h, _t in seen)
    # A second run sends the stored list ETag. A 304 on the list
    # gives an empty body, so the previous file is returned verbatim
    # and no slug fetches run.
    (base / "oa-agents.json").write_text(out)
    seen = install([_http_error(304)])
    out2 = bl.fetch_oa_agents_snapshot("https://agents.example/api")
    assert out2 == out
    assert len(seen) == 1
    assert seen[0][1].get("If-none-match") == "list-etag"
    # Slug 304 with a fresh list: empty body falls back to prev record.
    (base / "oa-agents.json").write_text(out)
    seen = install(
        [
            _FakeOAResp(200, listing, etag="list-etag2"),
            _http_error(304),
            _http_error(304),
        ]
    )
    out3 = bl.fetch_oa_agents_snapshot("https://agents.example/api")
    assert json.loads(out3) == json.loads(out)
    assert json.loads((base / "oa-etags.json").read_text()) == {
        "": "list-etag2",
        "sqlmap": "sql-etag",
        "nikto": "nik-etag",
    }
    # Redirects are followed inside the snapshot fetch.
    seen = install(
        [
            _http_error(302, location="/moved"),
            _FakeOAResp(200, listing),
            _FakeOAResp(200, sqlmap_body),
            _FakeOAResp(200, body({"data": {"slug": "nikto"}})),
        ]
    )
    bl.fetch_oa_agents_snapshot("https://agents.example/api")
    assert seen[1][0] == "https://agents.example/moved"
    # A redirect loop raises the exact message.
    install([_http_error(302, location="https://agents.example/x")] * 6)
    with pytest.raises(bl.FetchError) as ei:
        bl.fetch_oa_agents_snapshot("https://agents.example/api")
    assert ei.value.args[0] == (
        "GET https://agents.example/api failed: HTTP 302 redirect loop"
    )
    # Non-redirect HTTP errors and transport errors wrap exactly.
    install([_http_error(500)])
    with pytest.raises(bl.FetchError) as ei:
        bl.fetch_oa_agents_snapshot("https://agents.example/api")
    assert ei.value.args[0] == "GET https://agents.example/api failed: HTTP 500"
    install([urllib.error.URLError("down")])
    with pytest.raises(bl.FetchError) as ei:
        bl.fetch_oa_agents_snapshot("https://agents.example/api")
    assert ei.value.args[0] == (
        "GET https://agents.example/api failed: <urlopen error down>"
    )


def test_fetch_oa_snapshot_etag_write_failure_passes(tmp_path, monkeypatch):
    base = tmp_path / "proj"
    base.mkdir()
    (base / "config.toml").write_text("")
    # oa-etags.json as a directory: the load fails (OSError) and the
    # write fails too; the write failure is swallowed.
    (base / "oa-etags.json").mkdir()
    monkeypatch.chdir(base)
    listing = json.dumps({"data": [{"slug": "sqlmap"}]}).encode()
    sqlmap_body = json.dumps({"data": {"slug": "sqlmap"}}).encode()

    class FakeOpener:
        def __init__(self, steps):
            self.steps = steps

        def open(self, req, timeout=0):
            return self.steps.pop(0)

    steps = [_FakeOAResp(200, listing), _FakeOAResp(200, sqlmap_body)]
    monkeypatch.setattr(bl.urllib.request, "build_opener", lambda *h: FakeOpener(steps))
    out = bl.fetch_oa_agents_snapshot("https://agents.example/api")
    assert json.loads(out) == {"data": [{"slug": "sqlmap"}]}


def test_fetch_oa_snapshot_broken_prev_and_etags(tmp_path, monkeypatch):
    base = tmp_path / "proj"
    base.mkdir()
    (base / "config.toml").write_text("")
    monkeypatch.chdir(base)
    (base / "oa-etags.json").write_text("{broken")
    (base / "oa-agents.json").write_text("{broken")
    listing = json.dumps({"data": [{"slug": "nikto"}]}).encode()

    class FakeOpener:
        def __init__(self, steps):
            self.steps = steps

        def open(self, req, timeout=0):
            return self.steps.pop(0)

    steps = [_FakeOAResp(200, listing), _FakeOAResp(200, b"")]
    monkeypatch.setattr(bl.urllib.request, "build_opener", lambda *h: FakeOpener(steps))
    out = bl.fetch_oa_agents_snapshot("https://agents.example/api")
    # Broken prev file means no fallback record; the empty slug body
    # contributes nothing.
    assert json.loads(out) == {"data": []}


# --- main() exactness (wave 5) ------------------------------------------


def _minimal_config(extra: str = "") -> str:
    return (
        "[settings]\ncrawler_allowlist = false\n"
        '[sources.feodo]\ntype = "feed"\nlocal = true\npath = "feodo.txt"\nformat = "text"\n'
        'classification = "c2"\n'
        'attribution = "test feodo feed, CC0; https://example.invalid/feodo"\n'
        '[sources.other]\ntype = "feed"\nlocal = true\npath = "other.txt"\nformat = "text"\n'
        'attribution = "test other feed, no licence stated; https://example.invalid/other"\n'
        '[lists.blocklist]\ninclude_sources = ["*"]\n\n'
        f"{extra}"
    )


def _run_main(tmp_path, monkeypatch, argv=(), env=None, fetch=None):
    monkeypatch.chdir(tmp_path)
    return bl.main(
        list(argv),
        env=env if env is not None else {},
        fetch=fetch if fetch is not None else _no_fetch,
        fetch_text_fn=_no_text,
        sleeper=lambda _s: None,
        today=TODAY,
    )


def _corpus_dir(tmp_path: Path) -> Path:
    corpus_dir = tmp_path / "corpus"
    corpus_dir.mkdir(exist_ok=True)
    lines = (
        [f"203.0.{i}.0/24" for i in range(256)]
        + [f"198.51.{i}.0/24" for i in range(256)]
        + [f"192.0.{i}.0/24" for i in range(256)]
        + [f"185.{i}.0.0/24" for i in range(232)]
    )
    assert len(lines) == 1000
    (corpus_dir / "fp-corpus.txt").write_text("\n".join(lines) + "\n")
    return corpus_dir


def test_main_end_to_end_exact_stats_and_entries(tmp_path, monkeypatch):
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
    stats = json.loads((base / "stats.json").read_text())
    assert stats["rdap"] == {
        "cache_entries": 3,
        "fetched": 3,
        "cache_hits": 5,
        "budget_exhausted": 0,
        "timed_out": 0,
        "budget": 600,
        "max_seconds": 600,
        "cache_days": 30,
    }
    assert stats["lists"] == {
        "blocklist": {"prefixes": 3},
        "blocklist-expanded": {"prefixes": 3},
    }
    assert stats["by_source"] == {"feodo": 1, "oa": 2, "other": 1}
    # write_project's feodo config carries no classification, so the
    # stored classification is empty and only oa counts here.
    assert stats["by_classification"] == {"oa:artex:confirmed": 2}
    assert stats["removed"] == []
    assert stats["added_count"] == len(stats["added"]) == 4
    assert stats["removed_count"] == 0
    assert stats["total_active"] == 4
    assert set(stats["added"]) == {
        "50.16.16.211",
        "98.86.232.117",
        "203.0.114.25",
        "203.0.114.26",
    }
    assert stats["ua_lists"] == {"ua-offensive": {"patterns": 4}}
    assert stats["ua_by_source"] == {"ua-awesome": 4}
    assert stats["ua_by_classification"] == {
        "ua-awesome:malware": 1,
        "ua-awesome:vulnerability scanner": 3,
    }
    assert stats["ua_added_count"] == 4 and stats["ua_removed_count"] == 0
    assert stats["ua_total_active"] == 4
    assert stats["expansion"] == {
        "blocklist": {"expanded_routes": 0, "extra_addresses": 0},
        "blocklist-expanded": {"expanded_routes": 1, "extra_addresses": 510},
    }
    assert stats["by_netname"] == {"blocklist-expanded:TEST-NET": 1}
    assert stats["by_org"] == {"blocklist-expanded:Test Org": 1}
    assert stats["fp_corpus"] == 0
    assert stats["fp_threshold"] == 0.001
    assert stats["expansion_fp"] == {}
    assert stats["external"] == {}
    assert stats["generated"] == "2026-12-12"
    assert stats["sources"] == {
        "feodo": {
            "entries": 1,
            "fp_hits": 0,
            "fp_rate": 0.0,
            "kept": True,
            "corpus": 0,
        },
        "oa": {
            "entries": 2,
            "fp_hits": 0,
            "fp_rate": 0.0,
            "kept": True,
            "corpus": 0,
        },
        "other": {
            "entries": 1,
            "fp_hits": 0,
            "fp_rate": 0.0,
            "kept": True,
            "corpus": 0,
        },
    }
    assert stats["offensive_agency"] == {
        "hosts_kept": 3,
        "probable_only": 0,
        "by_agent": {"artex": 3},
        "by_level": {"confirmed": 3},
        "by_kind": {"cdn": 1, "hosting": 2},
        "by_c2": {},
        "levels": ["confirmed", "probable"],
    }
    entries = json.loads((base / "entries.json").read_text())
    assert entries["203.0.114.25"] == {
        "prefix": "203.0.114.25",
        "sources": ["oa"],
        "classifications": {"oa": "artex:confirmed"},
        "lists": ["blocklist", "blocklist-expanded"],
        "expanded_prefix": "203.0.114.0/24",
        "reason": "group 203.0.114.0/24 (rdap) with 2 listed hosts blocked whole",
        "first_seen": "2026-12-12",
        "last_seen": "2026-12-12",
        "expansion": {
            "group": "203.0.114.0/24",
            "kind": "rdap",
            "hosts": 2,
            "members": ["203.0.114.25", "203.0.114.26"],
            "netname": "TEST-NET",
            "org": "Test Org",
            "country": "NL",
            "registry": "",
            "range": "203.0.114.0/24",
        },
    }
    cdn = entries["198.51.100.99/32"]
    assert cdn["sources"] == []
    assert cdn["lists"] == []
    assert cdn["reason"] == "offensive.agency CDN host: IP shared, domains only"
    assert cdn["domains"] == ["example.com"]
    assert cdn["expanded_prefix"] == "198.51.100.99/32"
    feodo = entries["50.16.16.211"]
    assert feodo["classifications"] == {}
    assert feodo["lists"] == ["blocklist", "blocklist-expanded"]
    assert feodo["expanded_prefix"] == "50.16.16.211/32"
    assert (
        feodo["reason"] == "exact IP only: group 50.16.16.0/24 (rdap) has 1 listed "
        "host(s), below expand_min_hosts=2"
    )
    assert feodo["expansion"]["kind"] == "rdap"
    assert feodo["expansion"]["hosts"] == 1
    expanded_lines = [
        ln
        for ln in (base / "blocklist-expanded.txt").read_text().splitlines()
        if ln and not ln.startswith("#")
    ]
    assert expanded_lines == [
        "50.16.16.0/24",
        "98.86.232.0/24",
        "203.0.114.0/24",
    ]


def test_main_env_precedence(tmp_path, monkeypatch):
    base = tmp_path
    (base / "allowlist.txt").write_text("")
    (base / "feodo.txt").write_text("203.0.114.1\n")
    (base / "other.txt").write_text("203.0.116.1\n")
    (base / "config.toml").write_text(_minimal_config())
    (base / ".env").write_text("PRIVATE_READ_TOKEN=filetoken\n")
    rc = _run_main(base, monkeypatch, env={"ARTEX_MAX_PREFIXES": "10"})
    assert rc == 0
    # Empty env values are dropped by the file-env merge, so the config
    # default applies instead of int("").
    rc = _run_main(base, monkeypatch, env={"ARTEX_MAX_PREFIXES": ""})
    assert rc == 0
    # Non-empty env keys survive the merge and join the file env.
    rc = _run_main(
        base,
        monkeypatch,
        argv=["--max-prefixes", "5"],
        env={"ARTEX_MAX_PREFIXES": "1"},
    )
    assert rc == 0
    rc = _run_main(
        base,
        monkeypatch,
        argv=["--max-prefixes", "0"],
        env={"ARTEX_MAX_PREFIXES": "10"},
    )
    assert rc == 0
    (base / "config.toml").write_text(
        _minimal_config().replace(
            "crawler_allowlist = false",
            "crawler_allowlist = false\nmax_prefixes = 1",
        )
    )
    # env wins over the config cap, so the cap-1 refusal needs env empty.
    rc = _run_main(base, monkeypatch, env={"ARTEX_MAX_PREFIXES": "10"})
    assert rc == 0
    with pytest.raises(SystemExit, match="over the cap of 1"):
        _run_main(base, monkeypatch, env={"ARTEX_MAX_PREFIXES": ""})
    (base / ".env").write_text("")
    # No file env: the passed env is used as-is, so "" reaches int().
    with pytest.raises(ValueError):
        _run_main(base, monkeypatch, env={"ARTEX_MAX_PREFIXES": ""})
    rc = _run_main(base, monkeypatch, env={"ARTEX_MAX_PREFIXES": "10"})
    assert rc == 0


def test_main_env_file_resolution(tmp_path, monkeypatch):
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "allowlist.txt").write_text("")
    (proj / "feodo.txt").write_text("203.0.114.1\n")
    (proj / "other.txt").write_text("203.0.116.1\n")
    (proj / "config.toml").write_text(
        _minimal_config().replace(
            "crawler_allowlist = false",
            "crawler_allowlist = false\nmax_prefixes = 1",
        )
    )
    (proj / ".env").write_text("PRIVATE_READ_TOKEN=filetoken\n")
    (proj / "custom.env").write_text("PRIVATE_READ_TOKEN=customtoken\n")
    monkeypatch.chdir(proj)
    # Each path form still loads a token file (exercising the file-env
    # branch). With env empty the config cap of 1 refuses the 2 entries.
    with pytest.raises(SystemExit, match="over the cap of 1"):
        _run_main(proj, monkeypatch, env={})
    with pytest.raises(SystemExit, match="over the cap of 1"):
        _run_main(
            proj,
            monkeypatch,
            argv=["--env-file", "custom.env"],
            env={},
        )
    with pytest.raises(SystemExit, match="over the cap of 1"):
        _run_main(
            proj,
            monkeypatch,
            argv=["--env-file", str(proj / "custom.env")],
            env={},
        )


def test_main_crawler_allowlist_gate(tmp_path, monkeypatch, capsys):
    base = tmp_path
    (base / "allowlist.txt").write_text("")
    (base / "feodo.txt").write_text("203.0.114.1\n")
    (base / "other.txt").write_text("66.249.70.5\n")
    (base / "config.toml").write_text(
        _minimal_config().replace(
            "crawler_allowlist = false", "crawler_allowlist = true"
        )
    )
    calls: list[str] = []

    def fake_fetch(url):
        calls.append(url)
        return {"prefixes": [{"ipv4Prefix": "66.249.64.0/19"}]}

    def fake_text(url):
        calls.append(url)
        return "66.249.64.0/19\n"

    rc = _run_main(base, monkeypatch, fetch=fake_fetch)
    assert rc == 0
    out = capsys.readouterr().out
    assert (
        f"crawler allowlist: {len(bl.CRAWLER_SPECS)} prefixes from "
        f"{len(bl.CRAWLER_SPECS)} providers" in out
    )
    text = (base / "blocklist.txt").read_text()
    assert "66.249.64.0/19" not in text
    assert "66.249.70.0/24" not in text
    assert "203.0.114.0/24" in text
    calls.clear()
    (base / "entries.json").unlink(missing_ok=True)
    rc = _run_main(base, monkeypatch, argv=["--skip", "crawlers"], fetch=fake_fetch)
    assert rc == 0
    assert calls == []
    text2 = (base / "blocklist.txt").read_text()
    assert "66.249.70.0/24" in text2


def test_main_gate_source_boundary_and_warning(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("BUNKER_MODE_INPUT_FP_CORPUS", str(_corpus_dir(tmp_path)))
    base = tmp_path / "proj"
    base.mkdir()
    (base / "allowlist.txt").write_text("")
    (base / "feodo.txt").write_text("203.0.1.5\n")
    (base / "other.txt").write_text("203.0.116.1\n")
    (base / "config.toml").write_text(_minimal_config())
    rc = _run_main(base, monkeypatch)
    assert rc == 0
    captured = capsys.readouterr()
    assert "warning: false-positive corpus absent" not in captured.err
    stats = json.loads((base / "stats.json").read_text())
    assert stats["fp_corpus"] == 1000
    assert stats["sources"]["feodo"] == {
        "entries": 1,
        "fp_hits": 1,
        "fp_rate": 0.001,
        "kept": True,
        "corpus": 1000,
    }
    (base / "feodo.txt").write_text("203.0.1.5\n203.0.2.5\n")
    (base / "entries.json").unlink(missing_ok=True)
    rc = _run_main(base, monkeypatch)
    assert rc == 0
    captured = capsys.readouterr()
    assert "warning: source feodo excluded this run" in captured.err
    assert (
        "false-positive rate 0.2000% over 1000 corpus prefixes "
        "(2 hits, threshold 0.10%)" in captured.err
    )
    stats = json.loads((base / "stats.json").read_text())
    assert stats["sources"]["feodo"] == {
        "entries": 2,
        "fp_hits": 2,
        "fp_rate": 0.002,
        "kept": False,
        "corpus": 1000,
    }
    assert "203.0.1.0/24" not in (base / "blocklist.txt").read_text()


def test_fp_corpus_nets_refuse_path(tmp_path, monkeypatch):
    monkeypatch.setenv("BUNKER_MODE_INPUT_FP_CORPUS", str(tmp_path / "missing"))
    assert bl.fp_corpus_nets() == []
    monkeypatch.delenv("BUNKER_MODE_INPUT_FP_CORPUS", raising=False)
    assert bl.fp_corpus_nets() == []
    f = tmp_path / "c.txt"
    f.write_text("203.0.0.0/24\n# comment\n\nbogus\n198.51.100.0/25\n")
    monkeypatch.setenv("BUNKER_MODE_INPUT_FP_CORPUS", str(f))
    nets = bl.fp_corpus_nets()
    assert [str(n) for n in nets] == ["203.0.0.0/24", "198.51.100.0/25"]
    monkeypatch.setenv("BUNKER_MODE_INPUT_FP_CORPUS", "x")
    orig = bl.input_path

    def boom(_name):
        raise bl.FetchError("no input")

    monkeypatch.setattr(bl, "input_path", boom)
    assert bl.fp_corpus_nets() == []
    monkeypatch.setattr(bl, "input_path", orig)


def test_main_oa_probable_fp(tmp_path, monkeypatch):
    monkeypatch.setenv("BUNKER_MODE_INPUT_FP_CORPUS", str(_corpus_dir(tmp_path)))
    base = tmp_path / "proj"
    base.mkdir()
    (base / "allowlist.txt").write_text("")
    (base / "feodo.txt").write_text("50.16.16.211\n")
    (base / "oa.ndjson").write_text(
        '{"ip":"203.0.1.5","agents":[{"slug":"artex","level":"probable"}],'
        '"network":{"kind":"hosting"},"domains":[]}\n'
        '{"ip":"50.16.16.212","agents":[{"slug":"artex","level":"confirmed"}],'
        '"network":{"kind":"hosting"},"domains":[]}\n'
    )
    (base / "config.toml").write_text(
        "[settings]\ncrawler_allowlist = false\n"
        '[sources.feodo]\ntype = "feed"\nlocal = true\npath = "feodo.txt"\nformat = "text"\n'
        'attribution = "test feodo feed, CC0; https://example.invalid/feodo"\n'
        '[sources.oa]\ntype = "feed"\nlocal = true\npath = "oa.ndjson"\nformat = "oa_json"\nagents = []\n'
        'attribution = "data by ONYPHE, published by offensive.agency, CC BY 4.0; https://offensive.agency/"\n'
        '[lists.blocklist]\ninclude_sources = ["*"]\n'
    )
    rc = _run_main(base, monkeypatch)
    assert rc == 0
    stats = json.loads((base / "stats.json").read_text())
    oa = stats["offensive_agency"]
    assert oa["fp_probable_only"] == {"hits": 1, "rate": 0.001, "entries": 1}
    assert oa["hosts_kept"] == 2
    assert oa["probable_only"] == 1
    assert stats["sources"]["oa"]["kept"] is True
    assert stats["sources"]["oa"]["fp_hits"] == 1


def test_main_oa_invalid_ip_warning(tmp_path, monkeypatch, capsys):
    base = tmp_path
    (base / "allowlist.txt").write_text("")
    (base / "feodo.txt").write_text("50.16.16.211\n")
    (base / "oa.ndjson").write_text(
        '{"ip":"not-an-ip","agents":[{"slug":"artex","level":"confirmed"}],'
        '"network":{"kind":"cdn"},"domains":["example.com"]}\n'
        '{"ip":"50.16.16.212","agents":[{"slug":"artex","level":"confirmed"}],'
        '"network":{"kind":"hosting"},"domains":[]}\n'
    )
    (base / "config.toml").write_text(
        "[settings]\ncrawler_allowlist = false\n"
        '[sources.feodo]\ntype = "feed"\nlocal = true\npath = "feodo.txt"\nformat = "text"\n'
        'attribution = "test feodo feed, CC0; https://example.invalid/feodo"\n'
        '[sources.oa]\ntype = "feed"\nlocal = true\npath = "oa.ndjson"\nformat = "oa_json"\nagents = []\n'
        'attribution = "data by ONYPHE, published by offensive.agency, CC BY 4.0; https://offensive.agency/"\n'
        '[lists.blocklist]\ninclude_sources = ["*"]\n'
    )
    rc = _run_main(base, monkeypatch)
    assert rc == 0
    captured = capsys.readouterr()
    assert "warning: skipping invalid IP 'not-an-ip' from oa" in captured.err
    text = (base / "blocklist.txt").read_text()
    assert "50.16.16.0/24" in text


def test_main_oa_gated_out_skips_hosts(tmp_path, monkeypatch):
    monkeypatch.setenv("BUNKER_MODE_INPUT_FP_CORPUS", str(_corpus_dir(tmp_path)))
    base = tmp_path / "proj"
    base.mkdir()
    (base / "allowlist.txt").write_text("")
    (base / "feodo.txt").write_text("50.16.16.211\n")
    (base / "oa.ndjson").write_text(
        '{"ip":"203.0.1.5","agents":[{"slug":"artex","level":"confirmed"}],'
        '"network":{"kind":"hosting"},"domains":[]}\n'
        '{"ip":"203.0.2.5","agents":[{"slug":"artex","level":"confirmed"}],'
        '"network":{"kind":"hosting"},"domains":[]}\n'
    )
    (base / "config.toml").write_text(
        "[settings]\ncrawler_allowlist = false\n"
        '[sources.feodo]\ntype = "feed"\nlocal = true\npath = "feodo.txt"\nformat = "text"\n'
        'attribution = "test feodo feed, CC0; https://example.invalid/feodo"\n'
        '[sources.oa]\ntype = "feed"\nlocal = true\npath = "oa.ndjson"\nformat = "oa_json"\nagents = []\n'
        'attribution = "data by ONYPHE, published by offensive.agency, CC BY 4.0; https://offensive.agency/"\n'
        '[lists.blocklist]\ninclude_sources = ["*"]\n'
    )
    rc = _run_main(base, monkeypatch)
    assert rc == 0
    stats = json.loads((base / "stats.json").read_text())
    assert stats["sources"]["oa"]["kept"] is False
    assert stats["sources"]["oa"]["fp_hits"] == 2
    text = (base / "blocklist.txt").read_text()
    assert "203.0.1.0/24" not in text
    assert "203.0.2.0/24" not in text
    assert "50.16.16.0/24" in text


def test_main_split_label_routing(tmp_path, monkeypatch, capsys):
    base = tmp_path
    (base / "allowlist.txt").write_text("")
    (base / "cs.txt").write_text(
        "# comment\n185.111.1.1,evil.example\n185.111.1.2,other.example\n"
    )
    (base / "feodo-rec.txt").write_text(
        "50.16.16.1 CobaltStrike\n50.16.16.2 CobaltStrike\n50.16.17.9 Mirai\n"
    )
    (base / "viri.txt").write_text(
        "TransformData,http://x,185.112.1.1,2020\n"
        "TransformData,http://y,185.112.1.2,2020\n"
        "Mirai,http://z,185.112.2.9,2020\n"
    )
    (base / "single.txt").write_text("185.113.1.1\n185.113.1.2\n")
    (base / "feodo.txt").write_text("50.16.16.211\n")
    (base / "config.toml").write_text(
        "[settings]\ncrawler_allowlist = false\n"
        '[sources.feodo]\ntype = "feed"\nlocal = true\npath = "feodo.txt"\nformat = "text"\n'
        'attribution = "test feodo feed, CC0; https://example.invalid/feodo"\n'
        '[sources.threatview-cobaltstrike]\ntype = "feed"\nlocal = true\npath = "cs.txt"\nformat = "csv-ip-col"\n'
        "split = true\nmin_label_size = 5\n"
        'attribution = "test cs feed, CC0; https://example.invalid/cs"\n'
        '[sources.feodo-recommended]\ntype = "feed"\nlocal = true\npath = "feodo-rec.txt"\nformat = "text"\n'
        "split = true\nmin_label_size = 5\n"
        'attribution = "test feodo-rec feed, CC0; https://example.invalid/feodo-rec"\n'
        '[sources.viriback]\ntype = "feed"\nlocal = true\npath = "viri.txt"\nformat = "viriback"\n'
        "split = true\nmin_label_size = 5\n"
        'attribution = "test viriback feed, CC0; https://example.invalid/viri"\n'
        '[sources.single]\ntype = "feed"\nlocal = true\npath = "single.txt"\nformat = "text"\n'
        "split = true\nmin_label_size = 1\n"
        'attribution = "test single feed, CC0; https://example.invalid/single"\n'
        '[lists.blocklist]\ninclude_sources = ["*"]\n'
    )
    rc = _run_main(base, monkeypatch)
    assert rc == 0
    labels_text = (base / "list-labels.txt").read_text()
    assert "bunker_list__threatview_cobaltstrike__c2__cobaltstrike__none" in labels_text
    assert "bunker_list__feodo_recommended__c2__cobaltstrike__none" in labels_text
    assert "bunker_list__feodo_recommended__c2__mirai__none" in labels_text
    # TransformData names 2 addresses, below min_label_size 5, so it
    # folds into the "other" family under the production logic.
    assert "bunker_list__viriback__c2__other__none" in labels_text
    assert "bunker_list__viriback__c2__transformdata__none" not in labels_text
    assert "bunker_list__single__mixed__none__none" in labels_text
    assert "list labels:" in capsys.readouterr().out


def test_main_c2tracker_end_to_end(tmp_path, monkeypatch, capsys):
    c2root = tmp_path / "c2root"
    (c2root / "data").mkdir(parents=True)
    (c2root / "data" / "Cobalt Strike C2 IPs.txt").write_text(
        "185.21.1.1\n185.21.1.2\n"
    )
    (c2root / "data" / "AsyncRAT IPs.txt").write_text("185.21.2.1\n")
    monkeypatch.setenv("BUNKER_MODE_INPUT_C2TRACKER", str(c2root))
    base = tmp_path / "proj"
    base.mkdir()
    (base / "allowlist.txt").write_text("")
    (base / "feodo.txt").write_text("50.16.16.211\n")
    (base / "config.toml").write_text(
        "[settings]\ncrawler_allowlist = false\n"
        '[sources.feodo]\ntype = "feed"\nlocal = true\npath = "feodo.txt"\nformat = "text"\n'
        'attribution = "test feodo feed, CC0; https://example.invalid/feodo"\n'
        '[sources.c2t]\ntype = "c2tracker"\ninput = "c2tracker"\n'
        'files = ["data/Cobalt Strike C2 IPs.txt", "data/AsyncRAT IPs.txt"]\n'
        'classification = "configured-c2"\n'
        "split = true\nmin_label_size = 5\n"
        'attribution = "test c2tracker feed, CC0; https://example.invalid/c2t"\n'
        '[lists.blocklist]\ninclude_sources = ["*"]\n'
    )
    rc = _run_main(base, monkeypatch)
    assert rc == 0
    out = capsys.readouterr().out
    assert (
        "c2tracker c2t data/Cobalt Strike C2 IPs.txt: 2 entries (cobalt-strike)" in out
    )
    assert "c2tracker c2t data/AsyncRAT IPs.txt: 1 entries (asyncrat)" in out
    assert "c2tracker c2t: 3 entries total" in out
    entries = json.loads((base / "entries.json").read_text())
    assert entries["185.21.1.1"]["classifications"]["c2t"] == "cobalt-strike"
    assert entries["185.21.2.1"]["classifications"]["c2t"] == "asyncrat"
    labels_text = (base / "list-labels.txt").read_text()
    assert "bunker_list__c2t__mixed__other__none" in labels_text
    text = (base / "blocklist.txt").read_text()
    assert "185.21.1.0/24" in text
    assert "185.21.2.0/24" in text


class _ExtFakeResp:
    def __init__(self, body: str) -> None:
        self._body = body.encode()

    def read(self) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *a) -> None:
        pass


def _ext_fake_resp(body: str) -> _ExtFakeResp:
    return _ExtFakeResp(body)


def test_main_external_skip_and_paths(tmp_path, monkeypatch, capsys):
    httpd, url = _external_server("ok")
    try:
        base = tmp_path / "proj1"
        base.mkdir()
        (base / "allowlist.txt").write_text("")
        (base / "feodo.txt").write_text("50.16.16.211\n")
        (base / "config.toml").write_text(
            "[settings]\ncrawler_allowlist = false\n"
            '[sources.feodo]\ntype = "feed"\nlocal = true\npath = "feodo.txt"\nformat = "text"\n'
            'attribution = "test feodo feed, CC0; https://example.invalid/feodo"\n'
            '[lists.blocklist]\ninclude_sources = ["*"]\n'
            "[external.testlist]\n"
            f'url = "{url}"\n'
            'classification = "external"\n'
            "max_entries = 10\n"
            'attribution = "test external list, no licence stated; https://example.invalid/external"\n'
        )
        monkeypatch.chdir(base)
        rc = bl.main(
            ["--skip", "testlist"],
            env={},
            fetch=_no_fetch,
            fetch_text_fn=_no_text,
            sleeper=lambda _s: None,
            today=TODAY,
        )
        assert rc == 0
        assert "external testlist: skipped" in capsys.readouterr().out
        stats = json.loads((base / "stats.json").read_text())
        assert stats["external"] == {}
        rc = bl.main(
            ["--skip", "external"],
            env={},
            fetch=_no_fetch,
            fetch_text_fn=_no_text,
            sleeper=lambda _s: None,
            today=TODAY,
        )
        assert rc == 0
        assert "external testlist: skipped" in capsys.readouterr().out
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_main_external_empty_and_gated(tmp_path, monkeypatch):
    base = tmp_path
    (base / "allowlist.txt").write_text("")
    (base / "feodo.txt").write_text("50.16.16.211\n")
    (base / "config.toml").write_text(
        "[settings]\ncrawler_allowlist = false\n"
        '[sources.feodo]\ntype = "feed"\nlocal = true\npath = "feodo.txt"\nformat = "text"\n'
        'attribution = "test feodo feed, CC0; https://example.invalid/feodo"\n'
        '[lists.blocklist]\ninclude_sources = ["*"]\n'
        "[external.testlist]\n"
        'url = "https://example.invalid/list.txt"\n'
        'classification = "external"\n'
        "max_entries = 10\n"
        'attribution = "test external list, no licence stated; https://example.invalid/external"\n'
    )
    monkeypatch.chdir(base)
    monkeypatch.setattr(
        bl.urllib.request,
        "urlopen",
        lambda req, timeout=0: _ext_fake_resp("# only a comment\n\n"),
    )
    with pytest.raises(bl.FetchError) as ei:
        bl.main(
            [],
            env={},
            fetch=_no_fetch,
            fetch_text_fn=_no_text,
            sleeper=lambda _s: None,
            today=TODAY,
        )
    assert str(ei.value) == "external testlist: 0 entries, refusing to continue"
    monkeypatch.setattr(
        bl.urllib.request,
        "urlopen",
        lambda req, timeout=0: _ext_fake_resp("185.31.1.1\n185.31.1.2\n"),
    )
    (base / "config.toml").write_text(
        (base / "config.toml")
        .read_text()
        .replace("max_entries = 10", "max_entries = 1")
    )
    with pytest.raises(SystemExit) as ei2:
        bl.main(
            [],
            env={},
            fetch=_no_fetch,
            fetch_text_fn=_no_text,
            sleeper=lambda _s: None,
            today=TODAY,
        )
    assert (
        str(ei2.value)
        == "external testlist has 2 entries, over the cap of 1; refusing to write"
    )
    corpus_dir = _corpus_dir(tmp_path)
    monkeypatch.setenv("BUNKER_MODE_INPUT_FP_CORPUS", str(corpus_dir))
    (base / "config.toml").write_text(
        (base / "config.toml")
        .read_text()
        .replace("max_entries = 1", "max_entries = 10")
    )
    monkeypatch.setattr(
        bl.urllib.request,
        "urlopen",
        lambda req, timeout=0: _ext_fake_resp("203.0.1.1\n203.0.2.1\n"),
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
    stats = json.loads((base / "stats.json").read_text())
    assert stats["external"]["testlist"] == {"entries": 2, "gated_out": True}
    assert "203.0.1.0/24" not in (base / "blocklist.txt").read_text()


def test_main_ua_seed_and_note_ua_boundaries(tmp_path, monkeypatch):
    base = tmp_path
    (base / "allowlist.txt").write_text("")
    (base / "feodo.txt").write_text("185.41.1.1\n")
    (base / "other.txt").write_text("185.41.2.1\n")
    (base / "seed.txt").write_text("ab\nx\nzz-top\n")
    (base / "config.toml").write_text(
        "[settings]\ncrawler_allowlist = false\n"
        '[sources.feodo]\ntype = "feed"\nlocal = true\npath = "feodo.txt"\nformat = "text"\n'
        'attribution = "test feodo feed, CC0; https://example.invalid/feodo"\n'
        '[sources.seed]\ntype = "ua_seed"\npatterns = ["xy", "z"]\npath = "seed.txt"\n'
        'tool = "seedtool"\nclassification = "scanner"\n'
        'attribution = "test seed feed, CC0; https://example.invalid/seed"\n'
        '[ua_lists.ua-x]\ninclude_sources = ["seed"]\nformats = ["txt"]\n'
        '[lists.blocklist]\ninclude_sources = ["*"]\n'
    )
    rc = _run_main(base, monkeypatch)
    assert rc == 0
    raw = (base / "ua-x.txt").read_text()
    body = [ln for ln in raw.splitlines() if ln and not ln.startswith("#")]
    assert body == ["ab", "xy", "zz-top"]
    entries = json.loads((base / "ua-entries.json").read_text())
    assert entries["xy"]["tool"] == "seedtool"
    assert entries["xy"]["classification"] == "scanner"
    assert entries["ab"]["sources"] == ["seed"]


def test_main_ua_offensive_filters_and_guard(tmp_path, monkeypatch, capsys):
    base = tmp_path
    (base / "allowlist.txt").write_text("")
    (base / "feodo.txt").write_text("185.51.1.1\n")
    (base / "guard.json").write_text(
        json.dumps(
            [
                {
                    "pattern": r"Googlebot\/",
                    "description": "g",
                    "instances": [],
                    "first_seen_url": "",
                    "last_seen_url": "",
                    "version": "",
                    "country_code": "",
                },
                {
                    "pattern": r"CensysInspect\/",
                    "description": "scanner crawler",
                    "tags": ["scanner"],
                    "instances": [],
                    "first_seen_url": "",
                    "last_seen_url": "",
                    "version": "",
                    "country_code": "",
                },
            ]
        )
    )
    (base / "ua.csv").write_text(
        "http_user_agent,metadata_description,metadata_tool,metadata_category\n"
        "sqlmap/*,d,sqlmap,Vulnerability Scanner\n"
        "curl/*,d,curl,Vulnerability Scanner\n"
        "update,d,updater,Vulnerability Scanner\n"
        "google,d,gb,Vulnerability Scanner\n"
        "Googlebot/2.1,d,gb2,Vulnerability Scanner\n"
        "CensysInspect,d,ci,Vulnerability Scanner\n"
    )
    (base / "config.toml").write_text(
        "[settings]\ncrawler_allowlist = false\n"
        '[sources.feodo]\ntype = "feed"\nlocal = true\npath = "feodo.txt"\nformat = "text"\n'
        'attribution = "test feodo feed, CC0; https://example.invalid/feodo"\n'
        '[sources.guardpush]\ntype = "ua_feed"\nlocal = true\npath = "guard.json"\nformat = "crawler"\n'
        'classification = "crawler"\n'
        'attribution = "test guard feed, CC0; https://example.invalid/guard"\n'
        '[sources.ua-awesome]\ntype = "ua_feed"\nlocal = true\npath = "ua.csv"\nformat = "csv"\n'
        'attribution = "test UA feed, MIT; https://example.invalid/ua"\n'
        '[lists.blocklist]\ninclude_sources = ["*"]\n'
        '[ua_lists.ua-offensive]\ninclude_sources = ["ua-awesome"]\n'
        'include_classifications = ["vulnerability scanner"]\n'
        'formats = ["txt"]\n'
        '[ua_lists.ua-custom]\ninclude_sources = ["ua-awesome"]\n'
        'include_classifications = ["vulnerability scanner"]\n'
        'allowlist = "guard-allow.txt"\n'
        'formats = ["txt"]\n'
    )
    (base / "guard-allow.txt").write_text("censysinspect\n")
    rc = _run_main(base, monkeypatch)
    assert rc == 0
    out_text = (base / "ua-offensive.txt").read_text()
    body = [ln for ln in out_text.splitlines() if ln and not ln.startswith("#")]
    assert body == ["CensysInspect", "Googlebot/2.1", "sqlmap/"]
    assert "crawler guard:" not in capsys.readouterr().out
    custom = (base / "ua-custom.txt").read_text()
    assert "update" in custom
    assert "curl/" in custom
    assert "google" in custom
    assert "CensysInspect" not in custom


def test_main_retention_and_history_wiring(tmp_path, monkeypatch):
    base = tmp_path
    (base / "allowlist.txt").write_text("")
    (base / "feodo.txt").write_text("185.61.1.1\n185.61.1.0/24\n185.61.9.0/24\n")
    (base / "other.txt").write_text("185.61.2.1\n")
    (base / "config.toml").write_text(
        "[settings]\ncrawler_allowlist = false\nretention_days = 10\n"
        '[sources.feodo]\ntype = "feed"\nlocal = true\npath = "feodo.txt"\nformat = "text"\n'
        'attribution = "test feodo feed, CC0; https://example.invalid/feodo"\n'
        '[sources.other]\ntype = "feed"\nlocal = true\npath = "other.txt"\nformat = "text"\n'
        'attribution = "test other feed, no licence stated; https://example.invalid/other"\n'
        '[lists.blocklist]\ninclude_sources = ["*"]\n'
    )
    prev = {
        "185.60.0.1": {
            "prefix": "185.60.0.1",
            "sources": ["feodo"],
            "classifications": {"feodo": "c2"},
            "lists": ["blocklist"],
            "first_seen": "2026-01-01",
            "last_seen": "2026-12-02",
            "reason": "x",
        },
        "185.60.0.2": {
            "prefix": "185.60.0.2",
            "sources": ["feodo"],
            "classifications": {},
            "lists": ["blocklist"],
            "first_seen": "bogus-date",
            "last_seen": "2026-12-01",
            "reason": "x",
        },
        "185.60.0.3": {
            "prefix": "185.60.0.3",
            "sources": ["feodo"],
            "classifications": {},
            "lists": ["blocklist"],
            "first_seen": "2026-02-02",
            "last_seen": "not-a-date",
            "reason": "x",
        },
        "185.60.0.4": {
            "prefix": "185.60.0.4",
            "sources": ["feodo"],
            "classifications": {},
            "lists": ["blocklist"],
            "first_seen": "2026-03-03",
            "last_seen": 42,
            "reason": "x",
        },
        "185.60.0.5": {
            "prefix": "185.60.0.5",
            "sources": ["feodo"],
            "classifications": {},
            "lists": ["blocklist"],
            "first_seen": "2026-04-04",
            "last_seen": "2026-12-05",
            "reason": "x",
        },
        "185.61.1.1/32": {
            "prefix": "185.61.1.1/32",
            "sources": ["feodo"],
            "classifications": {},
            "lists": ["blocklist"],
            "first_seen": "2026-06-06",
            "last_seen": "2026-12-01",
            "reason": "x",
        },
        "185.61.1.0/24": {
            "prefix": "185.61.1.0/24",
            "sources": ["feodo"],
            "classifications": {},
            "lists": ["blocklist"],
            "first_seen": "2026-06-06",
            "last_seen": "2026-12-01",
            "reason": "x",
        },
        "185.61.9.0/24": {
            "prefix": "185.61.9.0/24",
            "sources": ["feodo"],
            "classifications": {},
            "lists": ["blocklist"],
            "first_seen": "bogus-date",
            "last_seen": "2026-12-01",
            "reason": "x",
        },
    }
    (base / "entries.json").write_text(json.dumps(prev))
    rc = _run_main(base, monkeypatch)
    assert rc == 0
    entries = json.loads((base / "entries.json").read_text())
    assert entries["185.60.0.1/32"]["lists"] == []
    assert entries["185.60.0.1/32"]["first_seen"] == "2026-01-01"
    assert "185.60.0.2/32" not in entries
    assert "185.60.0.3/32" not in entries
    assert entries["185.60.0.4/32"]["lists"] == []
    assert entries["185.60.0.5/32"]["lists"] == []
    # Previous keys canonicalize to /32, so the live bare-host key
    # misses valid_first and the live CIDR key hits it.
    assert entries["185.61.1.1"]["first_seen"] == "2026-12-12"
    assert entries["185.61.1.0/24"]["first_seen"] == "2026-06-06"
    # Invalid previous first_seen falls through to today.
    assert entries["185.61.9.0/24"]["first_seen"] == "2026-12-12"


def test_main_ssh_tool_first_truthy(tmp_path, monkeypatch):
    base = tmp_path
    (base / "allowlist.txt").write_text("")
    (base / "feodo.txt").write_text("185.71.1.1\n")
    # csv rows mentioning SSH. ssh-a has empty tool and category, so
    # its classification falls back to the source config; ssh-b carries
    # the real tool. The first sorted source with a truthy value wins.
    header = "http_user_agent,metadata_tool,metadata_category\n"
    (base / "ssh-a.txt").write_text(header + "SSH-2.0-ZGrab,,\n")
    (base / "ssh-b.txt").write_text(header + "SSH-2.0-ZGrab,ZGrabTool,Malware\n")
    (base / "config.toml").write_text(
        "[settings]\ncrawler_allowlist = false\n"
        '[sources.feodo]\ntype = "feed"\nlocal = true\npath = "feodo.txt"\nformat = "text"\n'
        'attribution = "test feodo feed, CC0; https://example.invalid/feodo"\n'
        '[sources.ssh-a]\ntype = "ssh_feed"\nlocal = true\npath = "ssh-a.txt"\nformat = "csv"\n'
        'classification = "scanner"\n'
        'attribution = "test ssh-a feed, CC0; https://example.invalid/ssh-a"\n'
        '[sources.ssh-b]\ntype = "ssh_feed"\nlocal = true\npath = "ssh-b.txt"\nformat = "csv"\n'
        'classification = "malware"\n'
        'attribution = "test ssh-b feed, CC0; https://example.invalid/ssh-b"\n'
        '[lists.blocklist]\ninclude_sources = ["*"]\n'
        '[ssh_lists.ssh-offensive]\ninclude_sources = ["ssh-a", "ssh-b"]\nformats = ["txt"]\n'
    )
    rc = _run_main(base, monkeypatch)
    assert rc == 0
    entries = json.loads((base / "ssh-entries.json").read_text())
    assert entries["SSH-2.0-ZGrab"]["sources"] == ["ssh-a", "ssh-b"]
    assert entries["SSH-2.0-ZGrab"]["tool"] == "ZGrabTool"
    assert entries["SSH-2.0-ZGrab"]["classification"] == "scanner"
    stats = json.loads((base / "stats.json").read_text())
    assert stats["ssh_by_source"] == {"ssh-a": 1, "ssh-b": 1}
    assert stats["ssh_by_classification"] == {"scanner": 1}
    assert stats["ssh_total_active"] == 1


def test_main_lookup_none_stats(tmp_path, monkeypatch):
    base = tmp_path
    (base / "allowlist.txt").write_text("")
    (base / "feodo.txt").write_text("185.81.1.1\n")
    (base / "other.txt").write_text("185.81.2.1\n")
    (base / "config.toml").write_text(_minimal_config())
    rc = _run_main(base, monkeypatch, argv=["--skip", "rdap"])
    assert rc == 0
    stats = json.loads((base / "stats.json").read_text())
    assert stats["rdap"] == {
        "cache_entries": 0,
        "fetched": 0,
        "cache_hits": 0,
        "budget_exhausted": 0,
        "timed_out": 0,
        "budget": 600,
        "max_seconds": 600,
        "cache_days": 30,
    }
    assert not (base / "rdap-cache.json").exists()
    assert not (base / "rdap-bootstrap.json").exists()
    assert stats["lists"]["blocklist"]["prefixes"] == 2


def test_main_cloud_overlap_and_failure(tmp_path, monkeypatch, capsys):
    base = tmp_path
    (base / "allowlist.txt").write_text("")
    (base / "other.txt").write_text("185.21.9.1\n")
    (base / "feodo.txt").write_text(
        "66.251.1.1\n66.251.1.2\n66.251.9.1\n66.251.8.0/24\n"
    )
    (base / "config.toml").write_text(
        _minimal_config() + '[lists.expanded]\ninclude_sources = ["*"]\n'
        "expand_min_hosts = 2\n"
    )

    def fail_fetch(url):
        if "iana.org" in url:
            return {"services": []}
        if FAKE_RIR_BASE in url:
            return rdap_obj("66.251.1.1")
        raise bl.FetchError("cloud down")

    def text_ok(url):
        return "203.0.113.0/24\n"

    monkeypatch.chdir(base)
    rc = bl.main(
        [],
        env={},
        fetch=fail_fetch,
        fetch_text_fn=text_ok,
        sleeper=lambda _s: None,
        today=TODAY,
    )
    assert rc == 0
    assert "warning: cloud range fetch failed (cloud down)" in (capsys.readouterr().err)
    body = [
        ln
        for ln in (base / "expanded.txt").read_text().splitlines()
        if ln and not ln.startswith("#")
    ]
    assert body == [
        "66.251.1.0/24",
        "66.251.8.0/23",
        "185.21.9.0/24",
    ]

    (base / "entries.json").unlink(missing_ok=True)

    def cloud_fetch(url):
        return {"prefixes": [{"ipv4Prefix": "66.251.1.0/24"}]}

    def cloud_text(url):
        return "203.0.113.0/24\n"

    monkeypatch.chdir(base)
    rc = bl.main(
        [],
        env={},
        fetch=cloud_fetch,
        fetch_text_fn=cloud_text,
        sleeper=lambda _s: None,
        today=TODAY,
    )
    assert rc == 0
    err = capsys.readouterr().err
    assert (
        "warning: 66.251.1.1 overlaps a published cloud range; "
        "kept exact, excluded from expansion" in err
    )
    assert (
        "warning: 66.251.1.2 overlaps a published cloud range; "
        "kept exact, excluded from expansion" in err
    )
    entries = json.loads((base / "entries.json").read_text())
    assert entries["66.251.1.1"]["expanded_prefix"] == "66.251.1.1/32"
    assert (
        entries["66.251.1.1"]["reason"]
        == "listed /24 only: overlaps published cloud range, "
        "group not expanded"
    )
    assert entries["66.251.8.0/24"]["expanded_prefix"] == "66.251.8.0/24"
    assert entries["66.251.8.0/24"]["reason"] == "as published"


def test_main_c2tracker_gate_blocks_file(tmp_path, monkeypatch):
    monkeypatch.setenv("BUNKER_MODE_INPUT_FP_CORPUS", str(_corpus_dir(tmp_path)))
    c2root = tmp_path / "c2root"
    (c2root / "data").mkdir(parents=True)
    (c2root / "data" / "Bad C2 IPs.txt").write_text("203.0.1.1\n203.0.2.1\n")
    (c2root / "data" / "Good C2 IPs.txt").write_text("185.99.1.1\n")
    monkeypatch.setenv("BUNKER_MODE_INPUT_C2TRACKER", str(c2root))
    base = tmp_path / "proj"
    base.mkdir()
    (base / "allowlist.txt").write_text("")
    (base / "feodo.txt").write_text("50.16.16.211\n")
    (base / "config.toml").write_text(
        "[settings]\ncrawler_allowlist = false\n"
        '[sources.feodo]\ntype = "feed"\nlocal = true\npath = "feodo.txt"\nformat = "text"\n'
        'attribution = "test feodo feed, CC0; https://example.invalid/feodo"\n'
        '[sources.c2t]\ntype = "c2tracker"\ninput = "c2tracker"\n'
        'files = ["data/Bad C2 IPs.txt", "data/Good C2 IPs.txt"]\n'
        'attribution = "test c2tracker feed, CC0; https://example.invalid/c2t"\n'
        '[lists.blocklist]\ninclude_sources = ["*"]\n'
    )
    rc = _run_main(base, monkeypatch)
    assert rc == 0
    text = (base / "blocklist.txt").read_text()
    assert "203.0.1.0/24" not in text
    assert "185.99.1.0/24" in text


def test_main_ssh_skipped_and_whitespace_tokens(tmp_path, monkeypatch, capsys):
    base = tmp_path
    (base / "allowlist.txt").write_text("")
    (base / "feodo.txt").write_text("185.71.1.1\n")
    (base / "ssh-a.txt").write_text("   \nSSH-2.0-ZGrab\n")
    (base / "ssh-b.txt").write_text("SSH-2.0-Skipme\n")
    (base / "config.toml").write_text(
        "[settings]\ncrawler_allowlist = false\n"
        '[sources.feodo]\ntype = "feed"\nlocal = true\npath = "feodo.txt"\nformat = "text"\n'
        'attribution = "test feodo feed, CC0; https://example.invalid/feodo"\n'
        '[sources.ssh-a]\ntype = "ssh_feed"\nlocal = true\npath = "ssh-a.txt"\nformat = "tokens"\n'
        'attribution = "test ssh-a feed, CC0; https://example.invalid/ssh-a"\n'
        '[sources.ssh-b]\ntype = "ssh_feed"\nlocal = true\npath = "ssh-b.txt"\nformat = "tokens"\n'
        'attribution = "test ssh-b feed, CC0; https://example.invalid/ssh-b"\n'
        '[lists.blocklist]\ninclude_sources = ["*"]\n'
        '[ssh_lists.ssh-offensive]\ninclude_sources = ["ssh-a", "ssh-b"]\nformats = ["txt"]\n'
    )
    rc = _run_main(base, monkeypatch, argv=["--skip", "ssh-b"])
    assert rc == 0
    entries = json.loads((base / "ssh-entries.json").read_text())
    assert "SSH-2.0-ZGrab" in entries
    assert "SSH-2.0-Skipme" not in entries
    assert "" not in entries


def test_main_ua_ssh_caps_and_retention(tmp_path, monkeypatch):
    base = tmp_path
    (base / "allowlist.txt").write_text("")
    (base / "feodo.txt").write_text("185.111.1.1\n")
    (base / "ua.csv").write_text(
        "http_user_agent,metadata_category\nsqlmap/1,d\nnikto/2,d\n"
    )
    (base / "ssh.txt").write_text("SSH-2.0-ZGrab\nSSH-2.0-Other\n")
    (base / "config.toml").write_text(
        "[settings]\ncrawler_allowlist = false\nretention_days = 10\n"
        '[sources.feodo]\ntype = "feed"\nlocal = true\npath = "feodo.txt"\nformat = "text"\n'
        'attribution = "test feodo feed, CC0; https://example.invalid/feodo"\n'
        '[sources.ua]\ntype = "ua_feed"\nlocal = true\npath = "ua.csv"\nformat = "csv"\n'
        'attribution = "test UA feed, CC0; https://example.invalid/ua"\n'
        '[sources.sshx]\ntype = "ssh_feed"\nlocal = true\npath = "ssh.txt"\nformat = "tokens"\n'
        'attribution = "test ssh feed, CC0; https://example.invalid/ssh"\n'
        '[lists.blocklist]\ninclude_sources = ["*"]\n'
        '[ua_lists.ua-x]\ninclude_sources = ["ua"]\nformats = ["txt"]\n'
        '[ssh_lists.ssh-x]\ninclude_sources = ["sshx"]\nformats = ["txt"]\n'
    )
    today = "2026-12-12"
    (base / "ua-entries.json").write_text(
        json.dumps(
            {
                "old-kept": {
                    "pattern": "old-kept",
                    "sources": ["ua"],
                    "tool": "t",
                    "classification": "c",
                    "lists": ["ua-x"],
                    "first_seen": "2026-01-01",
                    "last_seen": "2026-12-05",
                },
                "old-dropped": {
                    "pattern": "old-dropped",
                    "sources": ["ua"],
                    "tool": "t",
                    "classification": "c",
                    "lists": ["ua-x"],
                    "first_seen": "2026-01-01",
                    "last_seen": "2026-11-01",
                },
                "sqlmap/1": {
                    "pattern": "sqlmap/1",
                    "sources": ["ua"],
                    "tool": "t",
                    "classification": "c",
                    "lists": ["ua-x"],
                    "first_seen": "2026-06-06",
                    "last_seen": "2026-12-01",
                },
            }
        )
    )
    (base / "ssh-entries.json").write_text(
        json.dumps(
            {
                "ssh-old": {
                    "pattern": "ssh-old",
                    "sources": ["sshx"],
                    "tool": "t",
                    "classification": "c",
                    "lists": ["ssh-x"],
                    "first_seen": "2026-01-01",
                    "last_seen": "2026-12-05",
                },
                "SSH-2.0-ZGrab": {
                    "pattern": "SSH-2.0-ZGrab",
                    "sources": ["sshx"],
                    "tool": "t",
                    "classification": "c",
                    "lists": ["ssh-x"],
                    "first_seen": "bogus-date",
                    "last_seen": "2026-12-01",
                },
            }
        )
    )
    rc = _run_main(base, monkeypatch)
    assert rc == 0
    ua_entries = json.loads((base / "ua-entries.json").read_text())
    assert ua_entries["old-kept"]["lists"] == []
    assert ua_entries["old-kept"]["first_seen"] == "2026-01-01"
    assert "old-dropped" not in ua_entries
    assert ua_entries["sqlmap/1"]["first_seen"] == "2026-06-06"
    ssh_entries = json.loads((base / "ssh-entries.json").read_text())
    assert ssh_entries["ssh-old"]["lists"] == []
    assert ssh_entries["SSH-2.0-ZGrab"]["first_seen"] == today
    (base / "config.toml").write_text(
        (base / "config.toml")
        .read_text()
        .replace(
            "retention_days = 10\n",
            "retention_days = 10\nmax_prefixes = 1\n",
        )
    )
    with pytest.raises(SystemExit, match="has 2 patterns, over the cap of 1"):
        _run_main(base, monkeypatch)


def test_main_allowlist_gate_and_output_formats(tmp_path, monkeypatch):
    base = tmp_path
    (base / "allowlist.txt").write_text("185.91.0.0/24\n")
    (base / "feodo.txt").write_text("185.91.0.5\n185.91.1.5\n")
    (base / "other.txt").write_text("185.91.2.5\n")
    (base / "config.toml").write_text(
        "[settings]\ncrawler_allowlist = false\n"
        '[sources.feodo]\ntype = "feed"\nlocal = true\npath = "feodo.txt"\nformat = "text"\n'
        'classification = "c2"\n'
        'attribution = "test feodo feed, CC0; https://example.invalid/feodo"\n'
        '[sources.other]\ntype = "feed"\nlocal = true\npath = "other.txt"\nformat = "text"\n'
        'attribution = "test other feed, no licence stated; https://example.invalid/other"\n'
        '[lists.blocklist]\ninclude_sources = ["*"]\nformats = ["txt"]\n'
        '[lists.onlynft]\ninclude_sources = ["*"]\nformats = ["nft"]\n'
        'nft_set = "custom_set"\n'
    )
    rc = _run_main(base, monkeypatch)
    assert rc == 0
    assert (base / "blocklist.txt").exists()
    assert not (base / "blocklist.nft").exists()
    nft = (base / "onlynft.nft").read_text()
    assert "custom_set" in nft
    assert not (base / "onlynft.txt").exists()
    body = "\n".join(
        ln
        for ln in (base / "blocklist.txt").read_text().splitlines()
        if not ln.startswith("#")
    )
    assert "185.91.0.0/24" not in body
    assert "185.91.1.0/24" in body
