#!/usr/bin/env python3
"""Build IP blocklists from configured sources.

Sources and output lists are defined in ``config.toml`` (see that file for
the schema). Two lists ship by default, split by false-positive risk:

- ``blocklist``: exact IPs/CIDRs as published by every source.
- ``blocklist-expanded``: the same entries, with netname-group expansion
  applied to every bare host IP from every source. Each listed IP joins
  the group of its most specific address registration
  (inetnum/inet6num/NetRange from RDAP); a registration larger than
  ``expand_max_prefix`` (default /22 IPv4, /40 IPv6) falls back to the
  implicit /24 (IPv4) or /48 (IPv6), as does a missing registration. A
  group holding at least ``expand_min_hosts`` (default 2) distinct
  listed IPs is blocked whole; a single-host group stays the exact
  published IP. Entries already published as CIDRs are kept as-is and
  do not count as hosts. IPs overlapping published cloud ranges are
  kept exact, never expanded. Lists without ``expand_min_hosts`` set do
  not expand at all.

Local build state (``entries.json``, ``stats.json`` and caches) stays
local; only the generated list files are published. Published IPv4
entries are /24 or larger; narrower inputs are widened to their /24.
``allowlist.txt`` always wins over every source.
"""

from __future__ import annotations

import argparse
import csv
import inspect
import io
import json
import os
import re
import sys
import threading
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import date, timedelta
from ipaddress import (
    IPv4Address,
    IPv4Network,
    IPv6Address,
    IPv6Network,
    collapse_addresses,
    ip_address,
    ip_network,
    summarize_address_range,
)
from pathlib import Path
from typing import NamedTuple, Protocol, TypedDict

OFFENSIVE_URL = "https://www.offensive.agency/api/v1"
OFFENSIVE_LEVELS = ("confirmed", "probable")
DEFAULT_MIN_LABEL_SIZE = 50
# nft object names allow [a-zA-Z0-9_.-]; list drop counters and the
# labeled sets stay in [a-z0-9_] and under this length, and use "__"
# between the four label parts because a sanitized part never holds
# one. Counter names: bunker_list__<list>__<type>__<tool>__<cluster>.
LIST_NFT_NAME_MAX = 64
LIST_COUNTER_PREFIX = "bunker_list"
# Drop-counter label types. A source picks one with the optional
# `label_type` config key; without one the name and format defaults
# below apply, and anything else is mixed. UA and SSH feeds carry no
# IP counters, so they never take a label type.
LABEL_TYPES = ("agent", "c2", "compromised", "scanner", "hijacked", "mixed")


# (type, tool, cluster) for one source entry. tool "" means the
# entry carries no tool detail; cluster "" means no cluster detail.
# Specificity tiers for drop-rule order (most specific first; the
# first matching rule drops and counts once):
#   0 tool and cluster known        (offensive.agency with a cluster)
#   1 tool known, no cluster        (c2 families, cobaltstrike,
#                                    offensive.agency without a cluster,
#                                    folded tool-other buckets)
#   2 specific type, no tool        (compromised, scanner, hijacked)
#   3 mixed aggregates last         (firehol, threatview-ip, anything
#                                    else without a specific type)
def label_tier(kind: str, tool: str, cluster: str) -> int:
    if (
        tool
        and tool not in ("none", "other")
        and cluster
        and cluster not in ("none", "other")
    ):
        return 0
    if tool and tool != "none":
        return 1
    if kind != "mixed":
        return 2
    return 3


RDAP_REGISTRY_V4_URL = "https://data.iana.org/rdap/ipv4.json"
RDAP_REGISTRY_V6_URL = "https://data.iana.org/rdap/ipv6.json"
RATE_LIMIT_S = 1.0
DEFAULT_MAX_PREFIXES = 10000
DEFAULT_MAX_PAGES = 20
DEFAULT_RETENTION_DAYS = 90
DEFAULT_RDAP_CACHE_DAYS = 30
DEFAULT_RDAP_BUDGET = 600
# Wall-clock cap for all RDAP lookups in one run; later IPs use the
# implicit /24 or /48 group. A live run once spent over 90 minutes here.
DEFAULT_RDAP_MAX_SECONDS = 600
RDAP_WORKERS = 8
RDAP_TIMEOUT_S = 15.0
RDAP_MAX_HOPS = 5
CRAWLER_SPECS: list[tuple[str, str, str, str]] = [
    (
        "googlebot",
        "https://developers.google.com/search/apis/ipranges/googlebot.json",
        "gcp",
        "googlebot-ranges",
    ),
    (
        "google-special-crawlers",
        "https://developers.google.com/search/apis/ipranges/special-crawlers.json",
        "gcp",
        "googlebot-ranges",
    ),
    ("bingbot", "https://www.bing.com/toolbox/bingbot.json", "gcp", "bingbot-ranges"),
    (
        "applebot",
        "https://search.developer.apple.com/applebot.json",
        "gcp",
        "applebot-ranges",
    ),
]
# Shared CDN addresses in ViriBack rows are not C2 hosts; the IPs behind
# them are. Skip the well-known Cloudflare ranges in that feed only.
VIRIBACK_SKIP_NETS: list[NetT] = [
    ip_network("104.16.0.0/12"),
    ip_network("172.64.0.0/10"),
]
DEFAULT_EXPAND_MIN_HOSTS = 2
# Registration org/netname substrings whose groups never expand:
# major cloud, hosting and CDN providers publish shared ranges,
# so a listed IP there blocks only its own /24 (see group_for).
# A list overrides this with no_expand_orgs in config.
DEFAULT_NOEXPAND_ORGS = (
    "amazon",
    "google",
    "microsoft",
    "azure",
    "cloudflare",
    "akamai",
    "fastly",
    "ovh",
    "hetzner",
    "digitalocean",
    "linode",
    "oracle",
    "alibaba",
    "aliyun",
    "tencent",
    "baidu",
    "facebook",
    "apple",
    "netflix",
    "cloudfront",
)
DEFAULT_EXPAND_MAX_PREFIXLEN4 = 22
DEFAULT_EXPAND_MAX_PREFIXLEN6 = 40
DEFAULT_IPSUM_MIN_COUNT = 3
USER_AGENT = "bunker-mode/1.0"
RDAP_BACKOFF_S = 30.0

Fetch = Callable[..., object]
FetchText = Callable[[str], str]
Addr = IPv4Address | IPv6Address
NetT = IPv4Network | IPv6Network


class FetchError(RuntimeError):
    """An HTTP fetch failed or returned an unexpected payload."""


class Expansion(TypedDict, total=False):
    group: str
    kind: str
    hosts: int
    members: list[str]
    netname: str
    org: str
    country: str
    registry: str
    range: str


class Entry(TypedDict, total=False):
    prefix: str
    sources: list[str]
    classifications: dict[str, str]
    lists: list[str]
    expanded_prefix: str
    reason: str
    expansion: Expansion
    domains: list[str]
    first_seen: str
    last_seen: str


class Registration(TypedDict, total=False):
    range: str
    netname: str
    org: str
    country: str
    registry: str
    handle: str


class UaEntry(TypedDict, total=False):
    pattern: str
    sources: list[str]
    tool: str
    classification: str
    lists: list[str]
    first_seen: str
    last_seen: str


class Throttler(Protocol):
    """Anything with ``wait()``; real code uses Throttle, tests a no-op."""

    def wait(self) -> None: ...


@dataclass
class ExternalCfg:
    """One runtime-fetched external list ([external.*] in config).

    ``url`` is required. ``token_env`` names the environment variable
    holding a bearer token (never the value itself). ``max_entries``
    caps the accepted entries; 0 means the run cap (max_prefixes).
    A failed fetch fails the whole run: silently publishing a list
    that misses a configured source is worse than not publishing.
    """

    name: str
    url: str
    token_env: str = ""
    classification: str = "external"
    max_entries: int = 0
    attribution: str = ""
    # Optional drop-counter label type (`type` in config); "" means
    # mixed (tier 3) unless the name defaults say otherwise.
    label_type: str = ""


@dataclass
class SourceCfg:
    name: str
    type: str
    enabled: bool = True
    url: str = ""
    format: str = ""
    classification: str = ""
    attribution: str = ""
    path: str = ""
    local: bool = False
    files: list[str] = field(default_factory=list)
    exclude_files: list[str] = field(default_factory=list)
    min_count: int = DEFAULT_IPSUM_MIN_COUNT
    input: str = ""
    agents: list[str] = field(default_factory=list)
    levels: list[str] = field(default_factory=list)
    patterns: list[str] = field(default_factory=list)
    tool: str = ""
    # Per-source drop-counter label type (`label_type` in config);
    # "" means the name/format defaults. See LABEL_TYPES.
    label_type: str = ""
    # Labeled split (feed sources): one named set and counter per
    # (list, type, tool, cluster) combo; tools or combos under
    # min_label_size distinct IPs fold into the "other" buckets.
    # split = false keeps the aggregate drop only for this source.
    split: bool = True
    min_label_size: int = DEFAULT_MIN_LABEL_SIZE


@dataclass
class ListCfg:
    name: str
    include_sources: list[str] = field(default_factory=lambda: ["*"])
    exclude_sources: list[str] = field(default_factory=list)
    include_classifications: list[str] = field(default_factory=list)
    exclude_classifications: list[str] = field(default_factory=list)
    min_sources: int = 1
    expand_min_hosts: int | None = None
    expand_max_prefix: str = ""
    no_expand_orgs: list[str] = field(default_factory=list)
    formats: list[str] = field(default_factory=lambda: ["txt", "nft"])
    nft_set: str = ""


@dataclass
class UaListCfg:
    name: str
    include_sources: list[str] = field(default_factory=lambda: ["*"])
    exclude_sources: list[str] = field(default_factory=list)
    include_classifications: list[str] = field(default_factory=list)
    exclude_classifications: list[str] = field(default_factory=list)
    min_sources: int = 1
    formats: list[str] = field(default_factory=lambda: ["txt", "nginx", "regex"])
    allowlist: str = ""


@dataclass
class Config:
    sources: dict[str, SourceCfg]
    lists: dict[str, ListCfg]
    retention_days: int = DEFAULT_RETENTION_DAYS
    max_prefixes: int = DEFAULT_MAX_PREFIXES
    max_pages: int = DEFAULT_MAX_PAGES
    ua_lists: dict[str, UaListCfg] = field(default_factory=dict)
    ssh_lists: dict[str, UaListCfg] = field(default_factory=dict)
    rdap_cache_days: int = DEFAULT_RDAP_CACHE_DAYS
    rdap_budget: int = DEFAULT_RDAP_BUDGET
    rdap_max_seconds: int = DEFAULT_RDAP_MAX_SECONDS
    crawler_allowlist: bool = True
    external: dict[str, ExternalCfg] = field(default_factory=dict)


@dataclass
class UaCollected:
    pattern: str
    sources: set[str] = field(default_factory=set)
    tools: dict[str, str] = field(default_factory=dict)
    classifications: dict[str, str] = field(default_factory=dict)


SOURCE_TYPES = {
    "feed",
    "ua_feed",
    "ua_seed",
    "c2tracker",
    "ssh_feed",
}
SOURCE_KEYS = {
    "feed": {
        "type",
        "enabled",
        "url",
        "input",
        "path",
        "local",
        "format",
        "classification",
        "attribution",
        "min_count",
        "agents",
        "levels",
        "label_type",
        "split",
        "min_label_size",
    },
    "ua_feed": {
        "type",
        "enabled",
        "url",
        "input",
        "path",
        "local",
        "format",
        "classification",
        "attribution",
        "agents",
    },
    "ua_seed": {
        "type",
        "enabled",
        "path",
        "patterns",
        "classification",
        "attribution",
        "tool",
    },
    "ssh_feed": {
        "type",
        "enabled",
        "url",
        "input",
        "path",
        "local",
        "format",
        "classification",
        "attribution",
    },
    "c2tracker": {
        "type",
        "enabled",
        "input",
        "ref",
        "files",
        "exclude_files",
        "classification",
        "attribution",
        "label_type",
        "split",
        "min_label_size",
    },
}
LIST_KEYS = {
    "include_sources",
    "exclude_sources",
    "include_classifications",
    "exclude_classifications",
    "min_sources",
    "expand_min_hosts",
    "expand_max_prefix",
    "no_expand_orgs",
    "formats",
    "nft_set",
}
UA_LIST_KEYS = {
    "include_sources",
    "exclude_sources",
    "include_classifications",
    "exclude_classifications",
    "min_sources",
    "formats",
    "allowlist",
}
UA_FORMATS = {"txt", "nginx", "regex"}
SETTING_KEYS = {
    "retention_days",
    "max_prefixes",
    "max_pages",
    "rdap_cache_days",
    "rdap_budget",
    "rdap_max_seconds",
    "crawler_allowlist",
    # max_pages stays accepted for compatibility with older configs;
    # it has no effect since the keyed paging sources were removed.
}


def fetch_json(url: str, timeout: float = 60) -> object:
    return json.loads(fetch_text(url, timeout))


def fetch_text(url: str, timeout: float = 60) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8")
    except (urllib.error.URLError, TimeoutError) as e:
        safe = urllib.parse.urlencode(
            [
                (k, "***" if k == "key" else v)
                for k, v in urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query)
            ]
        )
        raise FetchError(
            f"GET {urllib.parse.urlsplit(url).hostname} failed: {e} ?{safe}"
        ) from e


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse automatic redirects; RDAP code follows them itself."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        del req, fp, code, msg, headers, newurl


def fetch_rdap_json(url: str, timeout: float = RDAP_TIMEOUT_S) -> object:
    """GET one RDAP URL; follow redirects manually, at most RDAP_MAX_HOPS.

    rdap.org answers some IPs with a redirect loop; following HTTP 303
    automatically loops there and a live run spent over 90 minutes in
    that loop. Manual following with a hop limit raises FetchError on
    a loop instead. The opener timeout bounds each hop.
    """
    opener = urllib.request.build_opener(NoRedirectHandler())
    current = url
    for _hop in range(RDAP_MAX_HOPS + 1):
        req = urllib.request.Request(
            current,
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code in (301, 302, 303, 307, 308):
                location = e.headers.get("Location", "")
                if location and _hop < RDAP_MAX_HOPS:
                    current = urllib.parse.urljoin(current, location)
                    continue
                raise FetchError(
                    f"GET {url} failed: HTTP {e.code} redirect loop"
                ) from e
            detail = ""
            try:
                err = json.loads(e.read().decode("utf-8", "replace"))
                if isinstance(err, dict) and isinstance(err.get("error"), dict):
                    detail = (
                        f": {err['error'].get('code', '')} "
                        f"{err['error'].get('message', '')}"
                    ).strip()
            except (ValueError, UnicodeDecodeError):
                pass
            raise FetchError(f"GET {url} failed: HTTP {e.code}{detail}") from e
        except (urllib.error.URLError, TimeoutError, ValueError) as e:
            raise FetchError(f"GET {url} failed: {e}") from e
    raise FetchError(f"GET {url} failed: redirect loop")


def parse_rdap_bootstrap(data: object) -> dict[int, list[tuple[NetT, str]]]:
    """IANA bootstrap JSON -> {version: [(CIDR, RIR base URL), ...]}.

    The IANA file lists, per RIR, the CIDR ranges it serves and the
    base URL to query directly. Malformed entries are skipped.
    """
    out: dict[int, list[tuple[NetT, str]]] = {4: [], 6: []}
    if not isinstance(data, dict):
        return out
    for service in data.get("services") or []:
        if not isinstance(service, list) or len(service) < 2:
            continue
        cidrs, bases = service[0], service[1]
        if not isinstance(cidrs, list) or not isinstance(bases, list) or not bases:
            continue
        base = str(bases[0]).rstrip("/")
        for c in cidrs:
            if not isinstance(c, str):
                continue
            try:
                net = ip_network(c, strict=False)
            except ValueError:
                continue
            out[net.version].append((net, base))
    for value in out.values():
        value.sort(key=lambda t: (-t[0].prefixlen, int(t[0].network_address)))
    return out


class Throttle:
    """Keep successive HTTP calls at least ``min_interval`` seconds apart."""

    def __init__(
        self,
        min_interval: float = RATE_LIMIT_S,
        sleeper: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.min_interval = min_interval
        self.sleeper = sleeper
        self.clock = clock
        self.last_call: float | None = None
        self._lock = threading.Lock()

    def wait(self) -> None:
        # Hold the lock across the sleep so concurrent workers are spaced
        # by min_interval from each other, not merely from the last caller.
        with self._lock:
            if self.last_call is not None:
                delay = self.min_interval - (self.clock() - self.last_call)
                if delay > 0:
                    self.sleeper(delay)
            self.last_call = self.clock()


def read_data_lines(path: Path) -> list[str]:
    """Non-empty, non-comment lines of a data file, inline comments stripped."""
    lines = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            lines.append(line)
    return lines


def parse_networks(path: Path) -> list[NetT]:
    nets: list[NetT] = []
    for line in read_data_lines(path):
        try:
            nets.append(ip_network(line, strict=False))
        except ValueError as e:
            raise ValueError(f"{path}: invalid network {line!r}: {e}") from e
    return nets


def widen_ipv4(nets: list[NetT]) -> list[NetT]:
    """Widen IPv4 prefixes narrower than /24 to their /24.

    Published IPv4 granularity never goes below /24. IPv6 is unchanged.
    """
    out: list[NetT] = []
    for net in nets:
        if net.version == 4 and net.prefixlen > 24:
            out.append(ip_network(f"{net.network_address}/24", strict=False))
        else:
            out.append(net)
    return out


def collapse(nets: list[NetT]) -> list[NetT]:
    out: list[NetT] = []
    v4 = [n for n in nets if isinstance(n, IPv4Network)]
    v6 = [n for n in nets if isinstance(n, IPv6Network)]
    out.extend(collapse_addresses(v4))
    out.extend(collapse_addresses(v6))
    return sorted(out, key=lambda n: (n.version, int(n.network_address), n.prefixlen))


def overlaps_any(net: NetT, ranges: list[NetT]) -> bool:
    return any(r.version == net.version and net.overlaps(r) for r in ranges)


def remove_overlapping(
    nets: list[NetT], blocked: list[NetT]
) -> tuple[list[NetT], list[NetT]]:
    kept: list[NetT] = []
    dropped: list[NetT] = []
    for net in nets:
        (dropped if overlaps_any(net, blocked) else kept).append(net)
    return kept, dropped


def special_ranges() -> list[NetT]:
    """Never-block ranges: private, loopback, link-local, doc, multicast."""
    cidrs = [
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
        # IANA IPv4 special-purpose additions (bogon filter):
        "192.31.196.0/24",
        "192.52.193.0/24",
        "192.175.48.0/24",
        "240.0.0.0/4",
        "255.255.255.255/32",
        # IANA IPv6 special-purpose additions:
        "2001::/32",
        "2001:2::/48",
        "2001:db8::/32",
        "2001:10::/28",
        "2001:20::/28",
        "5f00::/16",
    ]
    return [ip_network(c) for c in cidrs]


FP_CORPUS_MAX_RATE = 0.001
FP_CORPUS_INPUT = "fp-corpus"


def fp_corpus_nets() -> list[NetT]:
    """False-positive corpus from the pinned flake input, or [].

    The corpus input holds one plain prefix per line: Tranco top-10k
    resolved A records, major CDN/cloud published ranges and public
    DNS resolvers (see flake.nix). Without the input the gate is
    off and the run reports the corpus as absent; the shipped
    wrapper always sets it.
    """
    key = INPUT_ENV_PREFIX + "FP_CORPUS"
    if not os.environ.get(key):
        return []
    try:
        root = input_path(FP_CORPUS_INPUT)
    except FetchError:
        return []
    corpus_file = root / "fp-corpus.txt" if root.is_dir() else root
    try:
        body = corpus_file.read_text(encoding="utf-8")
    except OSError:
        return []
    nets: list[NetT] = []
    for line in body.splitlines():
        token = line.strip()
        if not token or token.startswith("#"):
            continue
        try:
            nets.append(ip_network(token, strict=False))
        except ValueError:
            continue
    return nets


def fp_rate(nets: list[NetT], corpus: list[NetT]) -> tuple[int, float]:
    """(hits, rate): corpus prefixes overlapped by any source prefix."""
    if not corpus:
        return 0, 0.0
    # Collapse the haystack once and sweep both sorted interval lists.
    # A corpus prefix overlaps a source prefix when either contains
    # the other's start. A linear scan (corpus size times the source
    # size) does not finish a live run at real magnitudes.
    cover = collapse(nets)
    hits = 0
    for version in (4, 6):
        ranges = [
            (int(r.network_address), int(r.broadcast_address))
            for r in cover
            if r.version == version
        ]
        probes = sorted(
            (int(c.network_address), int(c.broadcast_address))
            for c in corpus
            if c.version == version
        )
        j = 0
        for lo, hi in probes:
            while j < len(ranges) and ranges[j][1] < lo:
                j += 1
            if j < len(ranges) and (ranges[j][0] <= lo or (lo <= ranges[j][0] <= hi)):
                hits += 1
    return hits, hits / len(corpus)


# Only external-list bearer tokens are read from the env file.
# The variable name in an [external.*] entry (token_env) decides
# which name is honoured; PRIVATE_READ_TOKEN is the shipped name.
ENV_KEY_NAMES = ("PRIVATE_READ_TOKEN",)


def load_env_file(path: Path) -> dict[str, str]:
    """Load only the named provider keys from a dotenv file.

    Values are returned in memory and never printed or logged. A
    missing file yields an empty dict; malformed lines are ignored.
    """
    if not path.exists():
        return {}
    out: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export ") :].lstrip()
        name, _, value = line.partition("=")
        name = name.strip()
        if name not in ENV_KEY_NAMES:
            continue
        value = value.strip().strip("\"'")
        if value:
            out[name] = value
    return out


def load_config(path: Path) -> Config:
    with path.open("rb") as fh:
        raw = tomllib.load(fh)
    return validate_config(raw, path)


def _str_list(value: object, what: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ValueError(f"{what} must be a list of strings")
    return list(value)


def validate_config(raw: object, path: Path) -> Config:
    where = str(path)
    if not isinstance(raw, dict):
        raise TypeError(f"{where}: top level must be a TOML table")
    unknown = set(raw) - {
        "sources",
        "lists",
        "ua_lists",
        "ssh_lists",
        "settings",
        "external",
    }
    if unknown:
        raise ValueError(f"{where}: unknown top-level keys {sorted(unknown)}")
    raw_sources = raw.get("sources")
    raw_lists = raw.get("lists")
    if not isinstance(raw_sources, dict) or not raw_sources:
        raise ValueError(f"{where}: [sources] table is required and non-empty")
    if not isinstance(raw_lists, dict) or not raw_lists:
        raise ValueError(f"{where}: [lists] table is required and non-empty")

    sources: dict[str, SourceCfg] = {}
    for name, cfg in raw_sources.items():
        if not isinstance(cfg, dict):
            raise TypeError(f"{where}: source {name!r} must be a table")
        stype = cfg.get("type")
        if stype not in SOURCE_TYPES:
            raise ValueError(
                f"{where}: source {name!r} has unknown type {stype!r}; "
                f"expected one of {sorted(SOURCE_TYPES)}"
            )
        bad = set(cfg) - SOURCE_KEYS[str(stype)]
        if bad:
            raise ValueError(
                f"{where}: source {name!r} ({stype}) has unknown keys {sorted(bad)}"
            )
        sc = SourceCfg(
            name=name, type=str(stype), enabled=bool(cfg.get("enabled", True))
        )
        if "classification" in cfg:
            if not isinstance(cfg["classification"], str):
                raise ValueError(
                    f"{where}: source {name!r} classification must be a string"
                )
            sc.classification = cfg["classification"]
        attribution = cfg.get("attribution")
        if not isinstance(attribution, str) or not attribution.strip():
            raise ValueError(
                f"{where}: source {name!r} ({stype}) needs a non-empty "
                "attribution naming who to credit, the licence or terms, "
                "and a URL; no source ships uncredited"
            )
        sc.attribution = attribution.strip()
        if "label_type" in cfg:
            lt = cfg["label_type"]
            if lt not in LABEL_TYPES:
                raise ValueError(
                    f"{where}: source {name!r} label_type must be one of "
                    f"{list(LABEL_TYPES)}, got {lt!r}"
                )
            sc.label_type = str(lt)
        if stype == "feed":
            url, inp, fmt = cfg.get("url"), cfg.get("input"), cfg.get("format")
            fmt_ok = fmt in (
                "text",
                "jsonl-cidr",
                "dshield",
                "ipsum",
                "csv-ip",
                "csv-ip-col",
                "viriback",
                "oa_json",
            )
            if not fmt_ok:
                raise ValueError(
                    f"{where}: feed source {name!r} format must be text, "
                    "jsonl-cidr, dshield, ipsum, csv-ip, csv-ip-col, viriback or oa_json"
                )
            if not inp and not cfg.get("local"):
                raise ValueError(
                    f"{where}: feed source {name!r} needs an input "
                    "(flake input) or local = true for an in-repo file; "
                    "keyless feeds never fetch at run time"
                )
            if url and inp:
                raise ValueError(
                    f"{where}: feed source {name!r} has both url and input; "
                    "one code path only, drop the url"
                )
            if url is not None and not isinstance(url, str):
                raise ValueError(f"{where}: feed source {name!r} url must be a string")
            if inp is not None and not isinstance(inp, str):
                raise ValueError(
                    f"{where}: feed source {name!r} input must be a string"
                )
            sc.url, sc.input, sc.format = str(url or ""), str(inp or ""), str(fmt)
            sc.local = bool(cfg.get("local", False))
            if "path" in cfg:
                if not isinstance(cfg["path"], str):
                    raise ValueError(f"{where}: source {name!r} path must be a string")
                sc.path = cfg["path"]
            if "min_count" in cfg:
                mc = cfg["min_count"]
                if not isinstance(mc, int) or isinstance(mc, bool) or mc < 1:
                    raise ValueError(
                        f"{where}: feed source {name!r} min_count must be an int >= 1"
                    )
                sc.min_count = mc
            if "agents" in cfg:
                sc.agents = _str_list(
                    cfg["agents"], f"{where}: feed source {name!r} agents"
                )
            if "levels" in cfg:
                levels = _str_list(
                    cfg["levels"], f"{where}: feed source {name!r} levels"
                )
                bad_levels = [lv for lv in levels if lv not in OFFENSIVE_LEVELS]
                if bad_levels:
                    raise ValueError(
                        f"{where}: feed source {name!r} levels must be a "
                        f"subset of {list(OFFENSIVE_LEVELS)}, got {levels!r}"
                    )
                seen_lv: list[str] = []
                for lv in levels:
                    if lv not in seen_lv:
                        seen_lv.append(lv)
                sc.levels = seen_lv
            if "split" in cfg:
                if not isinstance(cfg["split"], bool):
                    raise ValueError(
                        f"{where}: feed source {name!r} split must be a bool"
                    )
                sc.split = cfg["split"]
            if "min_label_size" in cfg:
                mls = cfg["min_label_size"]
                if not isinstance(mls, int) or isinstance(mls, bool) or mls < 1:
                    raise ValueError(
                        f"{where}: feed source {name!r} min_label_size must be an int >= 1"
                    )
                sc.min_label_size = mls
        elif stype == "ua_feed":
            url, inp, fmt = cfg.get("url"), cfg.get("input"), cfg.get("format")
            if not inp and not cfg.get("local"):
                raise ValueError(
                    f"{where}: ua_feed source {name!r} needs an input "
                    "(flake input) or local = true for an in-repo file; "
                    "keyless feeds never fetch at run time"
                )
            if url and inp:
                raise ValueError(
                    f"{where}: ua_feed source {name!r} has both url and input; "
                    "one code path only, drop the url"
                )
            if url is not None and not isinstance(url, str):
                raise ValueError(
                    f"{where}: ua_feed source {name!r} url must be a string"
                )
            if inp is not None and not isinstance(inp, str):
                raise ValueError(
                    f"{where}: ua_feed source {name!r} input must be a string"
                )
            if fmt not in (
                "csv",
                "tokens",
                "crs",
                "crowspec",
                "device",
                "fail2ban",
                "crawler",
                "oa_agents",
            ):
                raise ValueError(
                    f"{where}: ua_feed source {name!r} format must be csv, tokens, "
                    "crs, crowspec, device, fail2ban, crawler or oa_agents"
                )
            sc.url, sc.input, sc.format = str(url or ""), str(inp or ""), str(fmt)
            sc.local = bool(cfg.get("local", False))
            if "path" in cfg:
                if not isinstance(cfg["path"], str):
                    raise ValueError(f"{where}: source {name!r} path must be a string")
                sc.path = cfg["path"]
            if "agents" in cfg:
                sc.agents = _str_list(
                    cfg["agents"], f"{where}: ua_feed source {name!r} agents"
                )
        elif stype == "ua_seed":
            patterns = cfg.get("patterns")
            path_v = cfg.get("path")
            if path_v is not None and (not isinstance(path_v, str) or not path_v):
                raise ValueError(
                    f"{where}: ua_seed source {name!r} path must be a string"
                )
            sc.path = str(path_v) if path_v else ""
            if patterns is not None:
                if not isinstance(patterns, list) or not all(
                    isinstance(pp, str) and pp.strip() for pp in patterns
                ):
                    raise ValueError(
                        f"{where}: ua_seed source {name!r} patterns must be a "
                        "list of non-empty strings"
                    )
                sc.patterns = list(patterns)
            if not sc.path and not sc.patterns:
                raise ValueError(
                    f"{where}: ua_seed source {name!r} needs patterns or a path"
                )
            if "tool" in cfg:
                if not isinstance(cfg["tool"], str):
                    raise ValueError(
                        f"{where}: ua_seed source {name!r} tool must be a string"
                    )
                sc.tool = cfg["tool"]
        elif stype == "c2tracker":
            inp = cfg.get("input")
            if inp is not None and not isinstance(inp, str):
                raise ValueError(
                    f"{where}: c2tracker source {name!r} input must be a string"
                )
            if not inp:
                raise ValueError(
                    f"{where}: c2tracker source {name!r} needs an input "
                    "(flake input); the runtime base_url fallback is removed"
                )
            sc.input = str(inp)
            for key in ("files", "exclude_files"):
                if key in cfg:
                    setattr(
                        sc,
                        key,
                        _str_list(
                            cfg[key], f"{where}: c2tracker source {name!r} {key}"
                        ),
                    )
            if not sc.files and not sc.exclude_files:
                raise ValueError(
                    f"{where}: c2tracker source {name!r} needs files or exclude_files"
                )
            if "split" in cfg:
                if not isinstance(cfg["split"], bool):
                    raise ValueError(
                        f"{where}: c2tracker source {name!r} split must be a bool"
                    )
                sc.split = cfg["split"]
            if "min_label_size" in cfg:
                mls = cfg["min_label_size"]
                if not isinstance(mls, int) or isinstance(mls, bool) or mls < 1:
                    raise ValueError(
                        f"{where}: c2tracker source {name!r} min_label_size "
                        "must be an int >= 1"
                    )
                sc.min_label_size = mls
        elif stype == "ssh_feed":
            url, inp, fmt = cfg.get("url"), cfg.get("input"), cfg.get("format")
            if not inp and not cfg.get("local"):
                raise ValueError(
                    f"{where}: ssh_feed source {name!r} needs an input "
                    "(flake input) or local = true for an in-repo file; "
                    "keyless feeds never fetch at run time"
                )
            if url and inp:
                raise ValueError(
                    f"{where}: ssh_feed source {name!r} has both url and input; "
                    "one code path only, drop the url"
                )
            if url is not None and not isinstance(url, str):
                raise ValueError(
                    f"{where}: ssh_feed source {name!r} url must be a string"
                )
            if inp is not None and not isinstance(inp, str):
                raise ValueError(
                    f"{where}: ssh_feed source {name!r} input must be a string"
                )
            if fmt not in ("csv", "tokens"):
                raise ValueError(
                    f"{where}: ssh_feed source {name!r} format must be csv or tokens"
                )
            sc.url, sc.input, sc.format = str(url or ""), str(inp or ""), str(fmt)
            sc.local = bool(cfg.get("local", False))
            if "path" in cfg:
                if not isinstance(cfg["path"], str):
                    raise ValueError(f"{where}: source {name!r} path must be a string")
                sc.path = cfg["path"]
        sources[name] = sc

    raw_external = raw.get("external", {})
    if not isinstance(raw_external, dict):
        raise TypeError(f"{where}: [external] must be a table")
    external: dict[str, ExternalCfg] = {}
    for name, cfg in raw_external.items():
        if not isinstance(cfg, dict):
            raise TypeError(f"{where}: external {name!r} must be a table")
        bad = set(cfg) - {
            "url",
            "token_env",
            "classification",
            "max_entries",
            "attribution",
            "type",
        }
        if bad:
            raise ValueError(
                f"{where}: external {name!r} has unknown keys {sorted(bad)}; "
                "allowed: url, token_env, classification, max_entries, attribution, type"
            )
        url = cfg.get("url")
        if not isinstance(url, str) or not url:
            raise ValueError(f"{where}: external {name!r} needs a url")
        attribution = cfg.get("attribution")
        if not isinstance(attribution, str) or not attribution.strip():
            raise ValueError(
                f"{where}: external {name!r} needs a non-empty attribution "
                "naming who to credit, the licence or terms, and a URL; "
                "no source ships uncredited"
            )
        ec = ExternalCfg(name=name, url=url, attribution=attribution.strip())
        if "token_env" in cfg:
            if not isinstance(cfg["token_env"], str) or not cfg["token_env"]:
                raise ValueError(
                    f"{where}: external {name!r} token_env must be a non-empty string"
                )
            ec.token_env = cfg["token_env"]
        if "classification" in cfg:
            if not isinstance(cfg["classification"], str) or not cfg["classification"]:
                raise ValueError(
                    f"{where}: external {name!r} classification must be a string"
                )
            ec.classification = cfg["classification"]
        if "type" in cfg:
            lt = cfg["type"]
            if lt not in LABEL_TYPES:
                raise ValueError(
                    f"{where}: external {name!r} type must be one of "
                    f"{list(LABEL_TYPES)}, got {lt!r}"
                )
            ec.label_type = str(lt)
        if "max_entries" in cfg:
            me = cfg["max_entries"]
            if not isinstance(me, int) or isinstance(me, bool) or me < 1:
                raise ValueError(
                    f"{where}: external {name!r} max_entries must be an int >= 1"
                )
            ec.max_entries = me
        external[name] = ec

    known_refs = set(sources) | set(external) | SOURCE_TYPES
    lists: dict[str, ListCfg] = {}
    for name, cfg in raw_lists.items():
        if not isinstance(cfg, dict):
            raise TypeError(f"{where}: list {name!r} must be a table")
        bad = set(cfg) - LIST_KEYS
        if bad:
            raise ValueError(f"{where}: list {name!r} has unknown keys {sorted(bad)}")
        lc = ListCfg(name=name)
        for key in (
            "include_sources",
            "exclude_sources",
            "include_classifications",
            "exclude_classifications",
            "no_expand_orgs",
        ):
            if key in cfg:
                setattr(lc, key, _str_list(cfg[key], f"{where}: list {name!r} {key}"))
        if "formats" in cfg:
            formats = _str_list(cfg["formats"], f"{where}: list {name!r} formats")
            if not formats or not set(formats) <= {"txt", "nft"}:
                raise ValueError(
                    f"{where}: list {name!r} formats must be a "
                    "non-empty subset of [txt, nft]"
                )
            lc.formats = formats
        if "min_sources" in cfg:
            ms = cfg["min_sources"]
            if not isinstance(ms, int) or isinstance(ms, bool) or ms < 1:
                raise ValueError(
                    f"{where}: list {name!r} min_sources must be an int >= 1"
                )
            lc.min_sources = ms
        if "expand_min_hosts" in cfg:
            mh = cfg["expand_min_hosts"]
            if not isinstance(mh, int) or isinstance(mh, bool) or mh < 1:
                raise ValueError(
                    f"{where}: list {name!r} expand_min_hosts must be an int >= 1"
                )
            lc.expand_min_hosts = mh
        if "expand_max_prefix" in cfg:
            emp = cfg["expand_max_prefix"]
            emp_net = None
            if isinstance(emp, str):
                try:
                    emp_net = ip_network(emp, strict=False)
                except ValueError:
                    emp_net = None
            if emp_net is None or str(emp_net.network_address) not in emp:
                raise ValueError(
                    f"{where}: list {name!r} expand_max_prefix must be a "
                    'CIDR like "<ip>/<len>" (e.g. 0.0.0.0/22)'
                )
            lc.expand_max_prefix = emp
        if "nft_set" in cfg:
            if not isinstance(cfg["nft_set"], str) or not cfg["nft_set"]:
                raise ValueError(
                    f"{where}: list {name!r} nft_set must be a non-empty string"
                )
            lc.nft_set = cfg["nft_set"]
        for key in ("include_sources", "exclude_sources"):
            for ref in getattr(lc, key):
                if ref != "*" and ref not in known_refs:
                    raise ValueError(
                        f"{where}: list {name!r} {key} references unknown "
                        f"source {ref!r}; known: {sorted(known_refs)}"
                    )
        lists[name] = lc

    raw_ua = raw.get("ua_lists", {})
    if not isinstance(raw_ua, dict):
        raise TypeError(f"{where}: [ua_lists] must be a table")
    ua_lists: dict[str, UaListCfg] = {}
    for name, cfg in raw_ua.items():
        if not isinstance(cfg, dict):
            raise TypeError(f"{where}: ua list {name!r} must be a table")
        bad = set(cfg) - UA_LIST_KEYS
        if bad:
            raise ValueError(
                f"{where}: ua list {name!r} has unknown keys {sorted(bad)}"
            )
        ulc = UaListCfg(name=name)
        for key in (
            "include_sources",
            "exclude_sources",
            "include_classifications",
            "exclude_classifications",
        ):
            if key in cfg:
                setattr(
                    ulc, key, _str_list(cfg[key], f"{where}: ua list {name!r} {key}")
                )
        if "formats" in cfg:
            formats = _str_list(cfg["formats"], f"{where}: ua list {name!r} formats")
            if not formats or not set(formats) <= UA_FORMATS:
                raise ValueError(
                    f"{where}: ua list {name!r} formats must be a non-empty "
                    f"subset of {sorted(UA_FORMATS)}"
                )
            ulc.formats = formats
        if "min_sources" in cfg:
            ms = cfg["min_sources"]
            if not isinstance(ms, int) or isinstance(ms, bool) or ms < 1:
                raise ValueError(
                    f"{where}: ua list {name!r} min_sources must be an int >= 1"
                )
            ulc.min_sources = ms
        if "allowlist" in cfg:
            if not isinstance(cfg["allowlist"], str) or not cfg["allowlist"]:
                raise ValueError(
                    f"{where}: ua list {name!r} allowlist must be a non-empty string"
                )
            ulc.allowlist = cfg["allowlist"]
        for key in ("include_sources", "exclude_sources"):
            for ref in getattr(ulc, key):
                if ref != "*" and ref not in known_refs:
                    raise ValueError(
                        f"{where}: ua list {name!r} {key} references unknown "
                        f"source {ref!r}; known: {sorted(known_refs)}"
                    )
        ua_lists[name] = ulc

    raw_ssh = raw.get("ssh_lists", {})
    if not isinstance(raw_ssh, dict):
        raise TypeError(f"{where}: [ssh_lists] must be a table")
    ssh_lists: dict[str, UaListCfg] = {}
    for name, cfg in raw_ssh.items():
        if not isinstance(cfg, dict):
            raise TypeError(f"{where}: ssh list {name!r} must be a table")
        bad = set(cfg) - (UA_LIST_KEYS - {"allowlist"})
        if bad:
            raise ValueError(
                f"{where}: ssh list {name!r} has unknown keys {sorted(bad)}"
            )
        ulc = UaListCfg(name=name)
        for key in (
            "include_sources",
            "exclude_sources",
            "include_classifications",
            "exclude_classifications",
        ):
            if key in cfg:
                setattr(
                    ulc, key, _str_list(cfg[key], f"{where}: ssh list {name!r} {key}")
                )
        if "formats" in cfg:
            formats = _str_list(cfg["formats"], f"{where}: ssh list {name!r} formats")
            if not formats or set(formats) - {"txt"}:
                raise ValueError(
                    f"{where}: ssh list {name!r} formats must be a "
                    'non-empty subset of ["txt"]'
                )
            ulc.formats = formats
        if "min_sources" in cfg:
            ms = cfg["min_sources"]
            if not isinstance(ms, int) or isinstance(ms, bool) or ms < 1:
                raise ValueError(
                    f"{where}: ssh list {name!r} min_sources must be an int >= 1"
                )
            ulc.min_sources = ms
        for key in ("include_sources", "exclude_sources"):
            for ref in getattr(ulc, key):
                if ref != "*" and ref not in known_refs:
                    raise ValueError(
                        f"{where}: ssh list {name!r} {key} references unknown "
                        f"source {ref!r}; known: {sorted(known_refs)}"
                    )
        ssh_lists[name] = ulc

    settings = raw.get("settings", {})
    if not isinstance(settings, dict):
        raise TypeError(f"{where}: [settings] must be a table")
    bad = set(settings) - SETTING_KEYS
    if bad:
        raise ValueError(f"{where}: unknown settings keys {sorted(bad)}")
    retention = settings.get("retention_days", DEFAULT_RETENTION_DAYS)
    max_prefixes = settings.get("max_prefixes", DEFAULT_MAX_PREFIXES)
    max_pages = settings.get("max_pages", DEFAULT_MAX_PAGES)
    rdap_cache_days = settings.get("rdap_cache_days", DEFAULT_RDAP_CACHE_DAYS)
    rdap_budget = settings.get("rdap_budget", DEFAULT_RDAP_BUDGET)
    rdap_max_seconds = settings.get("rdap_max_seconds", DEFAULT_RDAP_MAX_SECONDS)
    crawler_allowlist = settings.get("crawler_allowlist", True)
    if not isinstance(crawler_allowlist, bool):
        raise TypeError(f"{where}: settings.crawler_allowlist must be a bool")
    for label, val in (
        ("retention_days", retention),
        ("max_prefixes", max_prefixes),
        ("max_pages", max_pages),
        ("rdap_cache_days", rdap_cache_days),
        ("rdap_budget", rdap_budget),
        ("rdap_max_seconds", rdap_max_seconds),
    ):
        if not isinstance(val, int) or isinstance(val, bool) or val < 1:
            raise ValueError(f"{where}: settings.{label} must be an int >= 1")
    return Config(
        sources=sources,
        lists=lists,
        retention_days=int(retention),
        max_prefixes=int(max_prefixes),
        max_pages=int(max_pages),
        ua_lists=ua_lists,
        ssh_lists=ssh_lists,
        rdap_cache_days=int(rdap_cache_days),
        rdap_budget=int(rdap_budget),
        rdap_max_seconds=int(rdap_max_seconds),
        crawler_allowlist=crawler_allowlist,
        external=external,
    )


def source_matches(
    patterns: list[str], entry_sources: set[str], source_types: dict[str, str]
) -> bool:
    for pat in patterns:
        if pat == "*":
            return True
        for src in entry_sources:
            if pat == src or source_types.get(src) == pat:
                return True
    return False


@dataclass
class Collected:
    key: str
    published: NetT
    addr: Addr | None = None
    sources: set[str] = field(default_factory=set)
    classifications: dict[str, str] = field(default_factory=dict)


def list_includes(entry: Collected, lc: ListCfg, source_types: dict[str, str]) -> bool:
    if lc.include_sources and not source_matches(
        lc.include_sources, entry.sources, source_types
    ):
        return False
    if lc.exclude_sources and source_matches(
        lc.exclude_sources, entry.sources, source_types
    ):
        return False
    classes = {v for v in entry.classifications.values() if v}
    if lc.include_classifications and not classes & set(lc.include_classifications):
        return False
    if lc.exclude_classifications and classes & set(lc.exclude_classifications):
        return False
    return len(entry.sources) >= lc.min_sources


GENERIC_UA_MARKERS = (
    "curl",
    "wget",
    "python-requests",
    "python-urllib",
    "go-http-client",
    "okhttp",
    "axios",
    "libwww",
    "java/",
    "node-fetch",
)


def ua_list_includes(
    entry: UaCollected, lc: UaListCfg, source_types: dict[str, str]
) -> bool:
    if lc.include_sources and not source_matches(
        lc.include_sources, entry.sources, source_types
    ):
        return False
    if lc.exclude_sources and source_matches(
        lc.exclude_sources, entry.sources, source_types
    ):
        return False
    classes = {v for v in entry.classifications.values() if v}
    if lc.include_classifications and not classes & set(lc.include_classifications):
        return False
    if lc.exclude_classifications and classes & set(lc.exclude_classifications):
        return False
    return len(entry.sources) >= lc.min_sources


def _collapse_ws(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()


def _strip_glob(pat: str) -> str:
    """Drop leading/trailing ``*`` glob markers; patterns then match as
    literal substrings."""
    p = pat.strip()
    while p.startswith(("*", "(")):
        p = p[1:].lstrip()
    if p.startswith("?:"):
        p = p[2:].lstrip()
    while p.endswith("*"):
        p = p[:-1].rstrip()
    return p


OA_UA_CLASSIFICATION = "vulnerability scanner"

# A trace value is a full UA string only when it holds one product token
# and no prose. A value with a bracketed note, a sentence, a placeholder
# version, or a comma-joined prose list is a description of UAs, not a UA.
_OA_UA_PROSE = re.compile(
    r"\(|<version>|<tool>|<12 hex>|<reference>|\bexact value\b|"
    r"\bweak alone\b|\bdefault signatures\b|\bor\b|\band\b|\bfrom one source\b|"
    r"\btruncated\b|\bwhen\b|\bsince\b|\btowards?\b|\bnot sent\b|\bonly\b|"
    r"\bseen\b|\btriage\b|\bfallback\b|\bexact\b",
    re.IGNORECASE,
)
_OA_UA_GENERIC_FIRST = (
    "mozilla/",
    "chrome/",
    "curl/",
    "python-requests",
    "python-urllib",
    "go-http-client",
    "whatweb/",
)
_OA_UA_VERSION = re.compile(r"/[\d.]+$")


def _oa_ua_candidate(raw: str) -> str:
    """One usable product token from an OA trace string, or "" to drop.

    The traces mix full UA strings with prose notes about them.
    Only a single whitespace-free token with a product name survives;
    prose values, bracketed notes and placeholder versions drop.
    Generic browser or client strings drop here too, so a stock
    Mozilla or Chrome string never enters as a pattern.
    """
    low = raw.strip().lower()
    if not low or " " in low or _OA_UA_PROSE.search(raw):
        return ""
    if low.startswith(_OA_UA_GENERIC_FIRST):
        return ""
    tok = _OA_UA_VERSION.sub("", raw.strip()).removesuffix("/")
    return tok


def _parse_oa_agents(name: str, text: str) -> list[tuple[str, str, str]]:
    """UA triples from an offensive.agency agents snapshot.

    The snapshot is the agents list plus one detail record per agent.
    ``data`` is one record per agent (``slug``, ``profile.traces.
    user_agents``); a bare ``{"slug": ..., "user_agents": [...]}``
    record also parses, which keeps unit fixtures small. Tool is the
    agent name or slug, classification "vulnerability scanner".
    """
    try:
        doc = json.loads(text)
    except ValueError as e:
        raise FetchError(f"ua_feed {name}: invalid JSON: {e}") from e
    records: list = []
    if isinstance(doc, dict) and isinstance(doc.get("data"), list):
        records = doc["data"]
    elif isinstance(doc, dict) and isinstance(doc.get("data"), dict):
        records = [doc["data"]]
    elif isinstance(doc, list):
        records = doc
    elif isinstance(doc, dict):
        records = [doc]
    out: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    for rec in records:
        if not isinstance(rec, dict):
            continue
        slug = str(rec.get("slug") or "").strip()
        traces = (
            ((rec.get("profile") or {}).get("traces") or {})
            if isinstance(rec.get("profile"), dict)
            else {}
        )
        uas = traces.get("user_agents") if isinstance(traces, dict) else None
        if not isinstance(uas, list):
            uas = rec.get("user_agents")
        if not isinstance(uas, list):
            continue
        tool = str(rec.get("name") or slug or "").strip()
        for raw in uas:
            if not isinstance(raw, str):
                continue
            tok = _oa_ua_candidate(raw)
            if not tok:
                continue
            if tok.lower() in seen:
                continue
            seen.add(tok.lower())
            out.append((tok, tool, OA_UA_CLASSIFICATION))
    return out


def parse_ua_feed(name: str, fmt: str, text: str) -> list[tuple[str, str, str]]:
    """Parse one UA feed into (pattern, tool, classification) triples.

    Formats:
    ``csv``        mthcht/awesome-lists shape: pattern in
                   ``http_user_agent`` (often a glob like ``sqlmap/*``),
                   tool in ``metadata_tool``, classification in
                   ``metadata_category`` lowercased.
    ``crs``        OWASP Coreruleset ``scanners-user-agents.data``: one
                   token per non-comment line; any version matches, so
                   the trailing ``/`` is dropped. Classification
                   "vulnerability scanner".
    ``tokens``     one literal token per line (nginx-ultimate list;
                   backslash escapes before a dot are dropped).
    ``fail2ban``   fail2ban ``apache-badbots`` filter: the ``badbots``
                   alternation is flattened; regex escapes are left as
                   literal token characters, the same rendering rule
                   the feed families already use. Classification
                   applied by the caller (config classification) when
                   the entry carries none.
    ``crowspec``   CrowdSec hub bad-user-agent regex file: one escaped
                   regex token per line (case-insensitive group);
                   rendered as plain tokens. Classification
                   "vulnerability scanner" (the hub labels this
                   behaviour http:scan).
    ``device``     Matomo device-detector ``bots.yml``: only entries in
                   the configured scanner categories are kept
                   (Security Checker, Security search bot); the regex
                   is unescaped to a literal token. The categories are
                   the ones device-detector itself uses for the
                   scanner classes.
    ``crawler``    monperrus/crawler-user-agents JSON: returns
                   (pattern, description, tags) triples for the
                   legitimate-crawler guard; see
                   ``crawler_guard_patterns``.
    ``oa_agents``  offensive.agency agents snapshot: product tokens
                   from ``data.profile.traces.user_agents`` per agent;
                   prose traces and generic browser strings drop in
                   ``_oa_ua_candidate``. Classification
                   "vulnerability scanner".
    """
    out: list[tuple[str, str, str]] = []
    if fmt == "csv":
        for row in csv.DictReader(io.StringIO(text)):
            pattern = (row.get("http_user_agent") or "").strip()
            if not pattern:
                continue
            tool = (row.get("metadata_tool") or "").strip()
            classification = (row.get("metadata_category") or "").strip().lower()
            out.append((pattern, tool, classification))
    elif fmt == "crs":
        for raw in text.splitlines():
            token = raw.strip()
            if not token or token.startswith("#"):
                continue
            token = token.removesuffix("/")
            out.append((token, "", "vulnerability scanner"))
    elif fmt == "crowspec":
        for raw in text.splitlines():
            token = raw.strip()
            if not token or token.startswith("#"):
                continue
            token = token.replace("\\.", ".").replace("\\/", "/").replace("\\-", "-")
            out.append((token.strip("* "), "", "vulnerability scanner"))
    elif fmt == "device":
        wanted = {"security checker", "security search bot"}
        current_rx: str | None = None
        for line in text.splitlines():
            m = re.match(r"^-\s+regex:\s*(.+?)\s*$", line)
            if m:
                current_rx = m.group(1).strip("'\"")
                continue
            m = re.match(r"^\s+category:\s*(.+?)\s*$", line)
            if m and current_rx is not None:
                cat = m.group(1).strip("'\"").lower()
                if cat in wanted:
                    tok = current_rx.replace("\\.", ".").replace("\\/", "/")
                    tok = tok.replace("\\d", "").replace("|", " ")
                    out.append((_collapse_ws(tok), "", cat))
                current_rx = None
    elif fmt == "fail2ban":
        m = re.search(r"^badbots\s*=\s*(.+)$", text, re.MULTILINE)
        if not m:
            raise FetchError(f"ua_feed {name}: no badbots line in fail2ban filter")
        body = m.group(1)
        # Split on unescaped | only.
        alts = re.split(r"(?<!\\)\|", body)
        for alt in alts:
            tok = (
                alt.strip().replace("\\.", ".").replace("\\/", "/").replace("\\-", "-")
            )
            tok = tok.replace("\\:", ":").replace("\\(", "(").replace("\\)", ")")
            tok = re.sub(r"\\[0-9a-fA-F]{2}", "", tok)
            tok = _collapse_ws(tok)
            if tok:
                out.append((tok, "", ""))
    elif fmt == "tokens":
        for raw in text.splitlines():
            token = raw.strip()
            if not token or token.startswith("#"):
                continue
            token = token.replace("\\.", ".").replace("\\-", "-")
            out.append((token.strip(), "", "bad-bot"))
    elif fmt == "crawler":
        data = json.loads(text)
        for entry in data:
            pat = (entry.get("pattern") or "").strip()
            if not pat:
                continue
            desc = (entry.get("description") or "").strip()
            tags = ",".join(str(t) for t in entry.get("tags") or [])
            out.append((pat, desc, tags))
    elif fmt == "oa_agents":
        out.extend(_parse_oa_agents(name, text))
    else:
        raise FetchError(f"ua_feed {name}: unknown format {fmt!r}")
    if not out:
        raise FetchError(f"ua_feed {name}: returned 0 entries, refusing to continue")
    return out


def crawler_guard_patterns(triples: list[tuple[str, str, str]]) -> list[str]:
    """Legitimate-crawler patterns from the crawler-user-agents feed.

    The feed's ``pattern`` values are regexes (for example
    ``Googlebot\\/``). Unescaped backslash-dot and backslash-slash
    become literal characters, so the guard compares plain substrings
    against candidate patterns.

    Entries the feed itself tags ``scanner`` (``CensysInspect/``,
    description "Censys web crawler for security scanning") are
    hostile traffic misfiled as a crawler. They stay out of the
    guard, so a scanner pattern carrying the same token is not
    dropped for matching a scanner entry.
    """
    out: list[str] = []
    for pat, _desc, tags in triples:
        if "scanner" in {t.strip() for t in tags.split(",")}:
            continue
        tok = pat.replace("\\.", ".").replace("\\/", "/").replace("\\-", "-")
        tok = _strip_glob(tok.strip())
        if tok:
            out.append(tok)
    return out


# Substrings present in essentially every mainstream browser
# User-Agent. A candidate that is one of these, a fragment of one, or
# a full browser UA containing one matches ordinary browsers and
# drops, whatever feed carried it. Short tool tokens (sqlmap, nikto)
# contain none of these and survive.
BENIGN_UA_FRAGMENTS = (
    "mozilla",
    "applewebkit",
    "webkit",
    "chrome/",
    "chromium",
    "safari/",
    "firefox/",
    "gecko/",
    "khtml",
    "msie",
    "trident",
    "edge/",
    "edg/",
    "opr/",
)


GENERIC_UA_WORDS = (
    "update",
    "updater",
    "presto",
    "gecko",
    "webkit",
    "chrome",
    "safari",
    "firefox",
    "explorer",
    "internet",
    "browser",
    "bot",
    "spider",
    "crawler",
    "http",
    "google",
    "bing",
    "mozilla",
    "opera",
    "download",
    "manager",
    "toolbar",
    "helper",
)


def _is_specific_pattern(pattern: str) -> bool:
    """True when a candidate is specific enough to ban on.

    A multiword, slashed or hyphenated token names a tool. A bare
    single word that is an ordinary English word ("update",
    "presto") matches unrelated software UAs (Google Update,
    Opera) and drops, however hostile its feed row. Short real
    tool tokens ("zap", "nikto", "sqlmap") are not ordinary words
    and survive.
    """
    low = pattern.lower()
    if " " in pattern or "/" in pattern or "-" in pattern:
        return True
    return low not in GENERIC_UA_WORDS and len(pattern) >= 3


def _hits_crawler_guard(pattern: str, guard_lower: list[str]) -> bool:
    """True when a candidate pattern would match benign traffic.

    Two rules, both substring tests on the lowercased pattern:

    - Browser fragments, short candidates only: a candidate of 12
      characters or fewer that is a fragment of a
      BENIGN_UA_FRAGMENTS token ("zilla" inside "mozilla") drops.
      A short candidate that merely contains a fragment drops
      only when what follows the fragment is generic too (an
      empty tail, a version tail like "/5.0", or another fragment
      word): "firefox" drops, "Mozilla/5.0" stays a candidate for
      the specificity rule, because no real browser sends
      Mozilla/5.0 without a platform token after it. Longer
      candidates always survive this rule: a spoofed-browser
      hostile UA ("Mozilla/4.0 (Hydra)") is a specific string no
      real browser sends in full, and dropping it would hand the
      tool a free pass.
    - Crawler guard: the candidate is a strict substring of a
      legitimate-crawler pattern of at least 6 characters
      ("google" inside "googlebot/"). Drops. Equality does not
      drop: the crawler list carries bare scanner-shaped entries
      ("sqlmap", "nikto") equal to real hostile patterns, and
      equality there is the list's error, not the candidate's.
      A candidate longer than the guard string ("sqlmap/") is
      never inside it and survives.
    """
    pl = pattern.lower()
    if len(pl) <= 12:
        for frag in BENIGN_UA_FRAGMENTS:
            if len(pl) >= 3 and pl in frag:
                return True
            if frag in pl:
                tail = pl.replace(frag, "", 1)
                # A version tail ("/6.0", "/5.g") is not generic
                # filler: no browser sends Mozilla/6.0, and the
                # CRS token stays. Only an empty tail or a tail
                # made of separators drops the candidate.
                if not tail.strip(" /._-"):
                    return True
    return any(len(g) > len(pl) and len(g) >= 6 and pl in g for g in guard_lower)


def parse_ssh_feed(name: str, fmt: str, text: str) -> list[tuple[str, str, str]]:
    """Parse an SSH client-version feed into (pattern, tool, classification).

    ``csv`` is the mthcht/awesome-lists shape; only rows that mention SSH
    become banner patterns (classification from the category). ``tokens``
    is one banner substring per line, classification "ssh-client".
    """
    out: list[tuple[str, str, str]] = []
    if fmt == "csv":
        for row in csv.DictReader(io.StringIO(text)):
            pattern = (row.get("http_user_agent") or "").strip()
            if not pattern:
                continue
            tool = (row.get("metadata_tool") or "").strip()
            classification = (row.get("metadata_category") or "").strip().lower()
            if "ssh" not in (pattern + " " + tool).lower():
                continue
            out.append((pattern, tool, classification))
    elif fmt == "tokens":
        for raw in text.splitlines():
            token = raw.strip()
            if not token or token.startswith("#"):
                continue
            out.append((token, "", "ssh-client"))
    else:
        raise FetchError(f"ssh_feed {name}: unknown format {fmt!r}")
    if not out:
        raise FetchError(f"ssh_feed {name}: returned 0 entries, refusing to continue")
    return out


def is_generic_client(pattern: str) -> bool:
    low = pattern.lower()
    return any(m in low for m in GENERIC_UA_MARKERS)


def ua_allowlist_matches(pattern: str, allow_patterns: list[str]) -> bool:
    for pat in allow_patterns:
        if pat and pat.lower() in pattern.lower():
            return True
    return False


def escape_regex(pattern: str) -> str:
    """Escape a literal substring for a case-insensitive regex group."""
    return re.escape(pattern)


def nginx_quote(regex: str) -> str:
    """Escape a regex for an nginx double-quoted string.

    nginx unescapes ``\\\\`` and ``\\"`` inside quotes before PCRE sees the
    pattern. Map keys are not variable-expanded, so ``$`` needs nothing.
    """
    return regex.replace("\\", "\\\\").replace('"', '\\"')


def render_nginx(patterns: list[str], set_name: str, header: str = "") -> str:
    body = "\n".join(
        f'    "{nginx_quote("~*(?i)" + escape_regex(p))}" 1;' for p in patterns
    )
    return f"{header}" + f"map $http_user_agent ${set_name} {{\n{body}\n}}\n"


def render_regex(patterns: list[str], header: str = "") -> str:
    """One alternation; ``header`` comment lines precede it.

    Consumers that read the file as a bare pattern must strip the
    leading ``#`` comment block. The attribution requirement (every
    published list names its sources) applies to this file too, so
    the header is emitted rather than dropped.
    """
    return header + "(?i:" + "|".join(escape_regex(p) for p in patterns) + ")\n"


def fetch_external(ec: ExternalCfg, env: Mapping[str, str], throttle) -> str:
    """Fetch one external list over HTTP; return its text body.

    Sends ``Authorization: Bearer <value of env[ec.token_env]>`` when
    the named variable is set. A failed fetch raises FetchError so
    the run fails: publishing a list silently missing a configured
    source is worse than not publishing. Only the body is read; the
    caller parses bare prefixes with the same /24 widening and
    allowlist rules as every other source.
    """
    throttle.wait()
    req = urllib.request.Request(ec.url, headers={"User-Agent": USER_AGENT})
    if ec.token_env:
        token = env.get(ec.token_env, "")
        if token:
            req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.read().decode("utf-8")
    except (urllib.error.URLError, TimeoutError) as e:
        raise FetchError(f"external {ec.name}: GET failed: {e}") from e


def parse_prefix_lines(text: str) -> list[NetT]:
    """Bare prefixes, one per line; unparseable lines are skipped."""
    nets: list[NetT] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            nets.append(ip_network(line, strict=False))
        except ValueError:
            continue
    return nets


def _oa_agents(host: dict) -> list[tuple[str, str]]:
    """(slug, level) pairs from one ndjson host record (agents objects)."""
    out: list[tuple[str, str]] = []
    agents = host.get("agents")
    if isinstance(agents, list):
        for item in agents:
            if isinstance(item, dict):
                slug = item.get("slug")
                if isinstance(slug, str) and slug:
                    out.append((slug, str(item.get("level") or "")))
    elif isinstance(agents, dict):
        for slug, level in agents.items():
            if isinstance(slug, str) and slug:
                out.append((slug, str(level or "")))
    return out


def _oa_kind(host: dict) -> str:
    network = host.get("network")
    if isinstance(network, dict) and isinstance(network.get("kind"), str):
        return network["kind"]
    kind = host.get("kind")
    return kind if isinstance(kind, str) else ""


def _oa_domains(host: dict) -> list[str]:
    out: list[str] = []
    domains = host.get("domains")
    if isinstance(domains, list):
        for item in domains:
            if isinstance(item, str) and item:
                out.append(item)
            elif isinstance(item, dict) and isinstance(item.get("name"), str):
                out.append(item["name"])
    return sorted(set(out))


def _oa_clusters(host: dict) -> list[str]:
    clusters = host.get("clusters")
    if not isinstance(clusters, list):
        return []
    return sorted({c for c in clusters if isinstance(c, str) and c})


def _oa_type(host: dict) -> str:
    """Record category for the split labels: the feed's own ``type``
    field when present, else "agent" (every record in the pinned
    pull carries agent entries, so the category is the agent list)."""
    raw = host.get("type")
    if isinstance(raw, str) and raw.strip().lower() == _label_sanitize(raw):
        return raw.strip().lower()
    return "agent"


def _label_sanitize(value: str) -> str:
    """Lowercase ``value`` to [a-z0-9_]; runs of anything else become
    one underscore, edges are trimmed. "" when nothing survives."""
    out = re.sub(r"[^a-z0-9]+", "_", value.lower()).strip("_")
    return re.sub(r"_+", "_", out)


def _label_part(value: str) -> str:
    """One sanitized label part. Raises FetchError when the value has
    no [a-z0-9] character: an empty part would break the "__"
    separator the Prometheus relabel regex splits on."""
    part = _label_sanitize(value)
    if not part:
        raise FetchError(f"list label {value!r} sanitizes to empty")
    return part


def list_counter_name(list_name: str, kind: str, tool: str, cluster: str) -> str:
    """Counter/set base name for one (list, type, tool, cluster) combo:
    ``bunker_list__<list>__<type>__<tool>__<cluster>``. Each part is
    sanitized to [a-z0-9_] with no "__" inside, so the relabel regex
    ``bunker_list__([a-z0-9_]+?)__([a-z0-9_]+?)__([a-z0-9_]+?)__([a-z0-9_]+)``
    recovers the four parts. Over-long names truncate the tool, then
    the cluster, keeping the tail so distinct long labels stay
    distinct; a collision after truncation fails the run."""
    parts = [
        _label_part(list_name),
        _label_part(kind),
        _label_part(tool),
        _label_part(cluster),
    ]
    name = LIST_COUNTER_PREFIX + "__" + "__".join(parts)
    if len(name) <= LIST_NFT_NAME_MAX:
        return name
    head = LIST_COUNTER_PREFIX + "__" + parts[0] + "__" + parts[1] + "__"
    tail = "__" + parts[3]
    room = LIST_NFT_NAME_MAX - len(head) - len(tail)
    if room < 1:
        raise FetchError(f"list label name too long: {name!r}")
    mid = parts[2][:room].rstrip("_")
    if not mid:
        raise FetchError(f"list label name too long: {name!r}")
    name = head + mid + tail
    if len(name) > LIST_NFT_NAME_MAX:
        # The cluster part alone does not fit with the other parts.
        room2 = LIST_NFT_NAME_MAX - len(head) - len(mid) - 2
        if room2 < 1:
            raise FetchError(f"list label name too long: {name!r}")
        name = head + mid + "__" + parts[3][:room2].rstrip("_")
    return name


# Default label type by source name, used when the source sets no
# `label_type`. offensive-agency is agent; feodo, viriback and
# threatview-cobaltstrike are c2 with the family as tool; dshield
# and cins are scanner; spamhaus DROP v4/v6 are hijacked;
# et-compromised is compromised; firehol-level1 and
# threatview-ip are mixed. Anything else is mixed.
SOURCE_LABEL_TYPES: dict[str, str] = {
    "offensive-agency": "agent",
    "feodo-recommended": "c2",
    "viriback": "c2",
    "threatview-cobaltstrike": "c2",
    "c2tracker": "c2",
    "et-compromised": "compromised",
    "dshield": "scanner",
    "cins": "scanner",
    "spamhaus-drop-v4": "hijacked",
    "spamhaus-drop-v6": "hijacked",
    "firehol-level1": "mixed",
    "threatview-ip": "mixed",
}


def source_label_type(name: str, configured: str) -> str:
    """Label type for one source: the configured `label_type` wins,
    else the [external.*] `type` key (folded into the same field),
    else the name default, else mixed."""
    if configured:
        return configured
    return SOURCE_LABEL_TYPES.get(name, "mixed")


def fold_family_nets(
    entries: list[tuple[NetT, str]],
    min_label_size: int,
    list_name: str,
    kind: str,
    fixed_tool: str = "",
    fold_small: bool = True,
) -> dict[str, list[NetT]]:
    """{counter name: prefixes} for a feed whose rows carry a family.

    ``entries`` is (net, family) pairs. ``fixed_tool`` names one tool
    for every row (threatview-cobaltstrike); otherwise the family
    column is the tool. With ``fold_small`` set, families under
    ``min_label_size`` distinct addresses fold into tool "other";
    rows with no family fold there too. A tool the list itself sets
    (``fixed_tool``, or ``fold_small=False`` for feodo) never folds,
    at any size. Cluster is always "none" for family feeds.

    Measure: distinct addresses before widening. A host-route entry
    counts as its one address; a prefix entry counts as its network
    address, once per distinct prefix. Family feeds carry bare IPs,
    so the measure is the distinct-IP count for them.
    """
    by_tool: dict[str, set[str]] = defaultdict(set)
    tool_nets: dict[str, list[NetT]] = defaultdict(list)
    for net, family in entries:
        raw = fixed_tool or family
        tool = _label_sanitize(raw) if raw else "other"
        if not tool:
            tool = "other"
        by_tool[tool].add(str(net.network_address))
        tool_nets[tool].append(net)
    out: dict[str, list[NetT]] = {}
    for tool in sorted(tool_nets):
        small = len(by_tool[tool]) < min_label_size
        folded = "other" if fold_small and tool != "other" and small else tool
        name = list_counter_name(list_name, kind, folded, "none")
        if name in out and folded == tool:
            raise FetchError(
                f"list labels collide as {name!r} for tool {tool!r}; "
                "refusing to merge them"
            )
        out.setdefault(name, []).extend(tool_nets[tool])
    return {name: collapse(widen_ipv4(nets)) for name, nets in out.items()}


def single_label_nets(
    entries: list[tuple[NetT, str]], list_name: str, kind: str
) -> dict[str, list[NetT]]:
    """One counter for a source with no per-entry tool or cluster
    detail: ``bunker_list__<list>__<type>__none__none``."""
    name = list_counter_name(list_name, kind, "none", "none")
    return {name: collapse(widen_ipv4([n for n, _c in entries]))}


def order_label_nets(
    label_nets: Mapping[str, list[NetT]],
) -> dict[str, list[NetT]]:
    """Label sets in drop-rule order: specificity tier first (tool
    and cluster, then tool, then specific type, then mixed), then
    name. The module keeps the counter list order, so the published
    file order is the drop order."""

    def key(name: str) -> tuple[int, str]:
        body = name[len(LIST_COUNTER_PREFIX) + 2 :]
        parts = body.split("__")
        if len(parts) != 4:
            return (3, name)
        return (label_tier(parts[1], parts[2], parts[3]), name)

    return {name: label_nets[name] for name in sorted(label_nets, key=key)}


def label_combos_for(
    host: dict, levels: set[str] | list[str]
) -> list[tuple[str, str, str]]:
    """(type, tool, cluster) combos one host record belongs to, at the
    configured levels. Tools are the agent slugs at a configured
    level; clusters stay as published, or ["none"] when the record
    lists none. Sorted for a stable first-match order downstream."""
    tools = sorted({s for s, lv in _oa_agents(host) if lv in levels})
    if not tools:
        return []
    kind = _oa_type(host)
    clusters = _oa_clusters(host) or ["none"]
    return sorted((kind, tool, cluster) for tool in tools for cluster in clusters)


def build_label_sets(
    hosts: list[tuple[dict, str]],
    min_label_size: int,
    list_name: str = "offensive-agency",
) -> dict[str, list[NetT]]:
    """{counter name: published prefixes} for every surviving combo.

    Counts are distinct IPs per tool and per (tool, cluster) combo
    over the non-CDN kept hosts. A tool under ``min_label_size``
    folds into ``__other__none``; a combo of a surviving tool under
    ``min_label_size`` folds into ``__<tool>__other``. One IP in
    several combos lands in each combo set; the module rules then
    drop on the first matching combo in fixed order.
    """
    by_tool: dict[str, set[str]] = defaultdict(set)
    by_combo: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    combo_ips: dict[tuple[str, str, str], set[Addr]] = defaultdict(set)
    for host, _cls in hosts:
        if _oa_kind(host) == "cdn":
            continue
        try:
            ip = ip_address(str(host["ip"]))
        except (KeyError, ValueError):
            continue
        for kind, tool, cluster in label_combos_for(host, _oa_levels_of(host)):
            by_tool[tool].add(str(ip))
            by_combo[(kind, tool, cluster)].add(str(ip))
            combo_ips[(kind, tool, cluster)].add(ip)
    folded: dict[tuple[str, str, str], set[Addr]] = defaultdict(set)
    for (kind, tool, cluster), ips in combo_ips.items():
        if len(by_tool[tool]) < min_label_size:
            folded[(kind, "other", "none")].update(ips)
        elif (
            cluster != "none" and len(by_combo[(kind, tool, cluster)]) < min_label_size
        ):
            folded[(kind, tool, "other")].update(ips)
        else:
            folded[(kind, tool, cluster)].update(ips)
    out: dict[str, list[NetT]] = {}
    seen: dict[str, tuple[str, str, str]] = {}
    for combo in sorted(folded):
        name = list_counter_name(list_name, *combo)
        if name in seen and seen[name] != combo:
            raise FetchError(
                f"list labels {seen[name]!r} and {combo!r} "
                f"collide as {name!r}; refusing to merge them"
            )
        seen[name] = combo
        out[name] = collapse(widen_ipv4([ip_network(ip) for ip in folded[combo]]))
    return out


def _oa_c2(host: dict) -> list[str]:
    cohosting = host.get("cohosting")
    if isinstance(cohosting, dict) and isinstance(cohosting.get("c2"), list):
        return sorted({str(c) for c in cohosting["c2"] if c})
    return []


def _oa_classification(host: dict, levels: list[str]) -> str:
    """Per-entry classification: "slug:level" pairs joined by comma.

    A host with any agent at a configured level classifies by its best
    configured level: confirmed beats probable when both are configured.
    """
    pairs = [(s, lv) for s, lv in _oa_agents(host) if lv in levels]
    if not pairs:
        return ""
    best = "confirmed" if any(lv == "confirmed" for _, lv in pairs) else "probable"
    chosen = sorted({s for s, lv in pairs if lv == best})
    return ",".join(f"{s}:{best}" for s in chosen)


def oa_levels(sc: SourceCfg) -> list[str]:
    """Configured offensive.agency levels.

    An empty or omitted ``levels`` list means every level the API
    exposes (``OFFENSIVE_LEVELS``). An explicit list narrows the
    source to those levels only.
    """
    return list(sc.levels) or list(OFFENSIVE_LEVELS)


def _oa_levels_of(host: dict) -> set[str]:
    return {lv for _s, lv in _oa_agents(host) if lv}


def parse_offensive_feed(name: str, text: str, sc: SourceCfg) -> list[tuple[dict, str]]:
    """Parse the pinned offensive.agency ndjson pull into hosts.

    One host object per line, no pagination or credentials. Returns
    (host, classification) pairs for hosts with at least one agent
    at a configured level and, when ``agents`` is set, matching the
    agents filter. Unknown level values anywhere in the pull fail
    the run; add them to OFFENSIVE_LEVELS when the API grows one.
    """
    levels = oa_levels(sc)
    agents_filter = set(sc.agents)
    out: list[tuple[dict, str]] = []
    unknown: set[str] = set()
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            host = json.loads(line)
        except ValueError as e:
            raise FetchError(f"offensive.agency feed {name}: invalid line: {e}") from e
        if not isinstance(host, dict) or not isinstance(host.get("ip"), str):
            continue
        pairs = _oa_agents(host)
        unknown.update(lv for _, lv in pairs if lv and lv not in OFFENSIVE_LEVELS)
        if agents_filter and not any(s in agents_filter for s, _ in pairs):
            continue
        classification = _oa_classification(host, levels)
        if classification:
            out.append((host, classification))
    if unknown:
        raise FetchError(
            f"offensive.agency feed {name}: unknown level(s) {sorted(unknown)}; "
            "add them to OFFENSIVE_LEVELS in blocklist.py"
        )
    if not out:
        raise FetchError(
            f"offensive.agency feed {name}: returned 0 entries, refusing to continue"
        )
    return out


def offensive_stats(hosts: list[tuple[dict, str]]) -> dict:
    """Per-level and per-agent counts over the kept hosts."""
    by_agent: Counter[str] = Counter()
    by_level: Counter[str] = Counter()
    by_kind: Counter[str] = Counter()
    by_c2: Counter[str] = Counter()
    probable_only = 0
    for host, _cls in hosts:
        kind = _oa_kind(host)
        if kind:
            by_kind[kind] += 1
        levels_seen = set()
        for slug, level in _oa_agents(host):
            by_agent[slug] += 1
            if level in OFFENSIVE_LEVELS:
                by_level[level] += 1
                levels_seen.add(level)
        if levels_seen == {"probable"}:
            probable_only += 1
        for c2n in _oa_c2(host):
            by_c2[c2n] += 1
    return {
        "hosts_kept": len(hosts),
        "probable_only": probable_only,
        "by_agent": dict(sorted(by_agent.items())),
        "by_level": dict(sorted(by_level.items())),
        "by_kind": dict(sorted(by_kind.items())),
        "by_c2": dict(sorted(by_c2.items())),
    }


def parse_feed(
    name: str, fmt: str, text: str, min_count: int = DEFAULT_IPSUM_MIN_COUNT
) -> list[tuple[NetT, str]]:
    """Parse one feed body into (network, classification) pairs.

    Text format: first field is the IP/CIDR, optional second field is a
    family/classification (Feodo, C2-Tracker, Emerging Threats
    compromised-ips, CINS ci-badguys, FireHOL level1, maltrail
    mass_scanner). JSONL format: ``cidr`` plus optional ``sblid`` used
    as the classification (Spamhaus DROP). DShield format: tab columns
    start, end, prefix length; column 3 is the published /24.
    Ipsum format: IP plus a count of source lists in column 2; only
    rows with count >= ``min_count`` are kept.
    """
    nets: list[tuple[NetT, str]] = []
    if fmt == "text":
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            fields = line.split()
            token = fields[0].rstrip(",")
            if token.startswith("/"):
                # maltrail mass_scanner.txt carries two URI-path artefacts
                # (/w00tw00t...) among the IP lines; they are not entries.
                continue
            family = fields[1] if len(fields) > 1 else ""
            try:
                nets.append((ip_network(token, strict=False), family))
            except ValueError:
                # ThreatView pads some octets with a leading zero
                # (120.229.26.013); ipaddress rejects that form. Strip
                # the zero and retry once; any other invalid entry
                # stays fatal.
                parts = token.split(".")
                if len(parts) != 4 or not all(p.isdigit() for p in parts):
                    raise FetchError(f"feed {name}: invalid entry {token!r}") from None
                fixed = ".".join(str(int(p)) for p in parts)
                try:
                    nets.append((ip_network(fixed, strict=False), family))
                except ValueError as e:
                    raise FetchError(
                        f"feed {name}: invalid entry {token!r}: {e}"
                    ) from e
    elif fmt == "dshield":
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            fields = line.split("\t")
            if len(fields) < 3:
                raise FetchError(f"feed {name}: invalid line {line[:80]!r}")
            try:
                start = ip_address(fields[0].strip())
                net = ip_network(f"{start}/{fields[2].strip()}", strict=False)
                nets.append((net, ""))
            except ValueError as e:
                raise FetchError(f"feed {name}: invalid line {line[:80]!r}: {e}") from e
    elif fmt == "ipsum":
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            fields = line.split()
            if len(fields) < 2:
                raise FetchError(f"feed {name}: invalid line {line[:80]!r}")
            try:
                count = int(fields[1])
                net = ip_network(fields[0], strict=False)
            except ValueError as e:
                raise FetchError(f"feed {name}: invalid line {line[:80]!r}: {e}") from e
            if count >= min_count:
                nets.append((net, ""))
    elif fmt == "csv-ip":
        # One IP per row in column 1 with a ``#ip,...`` header (C2IntelFeeds
        # IPC2s). Comment and header lines are skipped; rows whose first
        # field is not an IP are skipped, not fatal.
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            token = line.split(",", 1)[0].strip()
            try:
                nets.append((ip_network(token, strict=False), ""))
            except ValueError:
                continue
    elif fmt == "csv-ip-col":
        # CSV with a comment header; column 1 may be a domain (ThreatView
        # Cobalt Strike feed). Keep IP rows only, skip the rest.
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            token = line.split(",", 1)[0].strip()
            try:
                nets.append((ip_network(token, strict=False), ""))
            except ValueError:
                continue
    elif fmt == "viriback":
        # ViriBack C2 dump: Family,URL,IP,FirstSeen. Column 3 is the IP,
        # column 1 the malware family (the drop counter tool); rows
        # behind shared Cloudflare ranges are skipped (the address is
        # the CDN edge, not the C2 host).
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.lower().startswith("family,"):
                continue
            fields = next(csv.reader(io.StringIO(line)), [])
            if len(fields) < 3:
                continue
            try:
                net = ip_network(fields[2].strip(), strict=False)
            except ValueError:
                continue
            if net.version == 4 and any(
                net.overlaps(skip) for skip in VIRIBACK_SKIP_NETS
            ):
                continue
            family = fields[0].strip() if fields else ""
            nets.append((net, family))
    elif fmt == "jsonl-cidr":
        for raw in text.splitlines():
            line = raw.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
                if isinstance(record, dict) and record.get("type") == "metadata":
                    continue
                cidr = str(record["cidr"])
                sblid = str(record.get("sblid", ""))
                nets.append((ip_network(cidr, strict=False), sblid))
            except (ValueError, KeyError, TypeError, AttributeError) as e:
                raise FetchError(f"feed {name}: invalid line {line[:80]!r}: {e}") from e
    else:
        raise FetchError(f"feed {name}: unknown format {fmt!r}")
    if not nets:
        raise FetchError(f"feed {name}: returned 0 entries, refusing to continue")
    return nets


def c2tracker_classification(filename: str) -> str:
    """Map a C2-Tracker ``data/<name> IPs.txt`` file name to a classification."""
    name = filename.strip().replace("\\", "/").rsplit("/", 1)[-1]
    if name.lower().endswith(" ips.txt"):
        name = name[: -len(" ips.txt")]
    if name.lower().endswith(".txt"):
        name = name[:-4]
    name = name.strip()
    for suffix in (" C2", " Trojan", " Botnet", " IPs", " IP"):
        if name.lower().endswith(suffix.lower()):
            name = name[: -len(suffix)].strip()
            break
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "c2"


C2TRACKER_DEFAULT_FILES = [
    "data/AsyncRAT IPs.txt",
    "data/Brute Ratel C4 IPs.txt",
    "data/Caldera C2 IPs.txt",
    "data/Cobalt Strike C2 IPs.txt",
    "data/Covenant C2 IPs.txt",
    "data/DarkComet Trojan IPs.txt",
    "data/DcRAT IPs.txt",
    "data/Gh0st RAT Trojan IPs.txt",
    "data/Hak5 Cloud C2 IPs.txt",
    "data/Havoc C2 IPs.txt",
    "data/Hookbot IPs.txt",
    "data/Metasploit Framework C2 IPs.txt",
    "data/Mozi Botnet IPs.txt",
    "data/Mythic C2 IPs.txt",
    "data/NanoCore RAT Trojan IPs.txt",
    "data/NetBus Trojan IPs.txt",
    "data/NimPlant C2 IPs.txt",
    "data/Orcus RAT Trojan IPs.txt",
    "data/PANDA C2 IPs.txt",
    "data/Pantegana C2 IPs.txt",
    "data/Posh C2 IPs.txt",
    "data/Quasar RAT IPs.txt",
    "data/RedGuard C2 IPs.txt",
    "data/Remcos RAT IPs.txt",
    "data/Sectop RAT IPs.txt",
    "data/ShadowPad IPs.txt",
    "data/Sliver C2 IPs.txt",
    "data/Supershell C2 IPs.txt",
    "data/Unam Web Panel IPs.txt",
    "data/Villain C2 IPs.txt",
    "data/Viper C2 IPs.txt",
    "data/XtremeRAT Trojan IPs.txt",
    "data/njRAT Trojan IPs.txt",
]


def c2tracker_files(sc: SourceCfg) -> list[str]:
    if sc.files:
        return list(sc.files)
    excluded = set(sc.exclude_files)
    return [f for f in C2TRACKER_DEFAULT_FILES if f not in excluded]


# (label, url, kind, flake input name or ""). The input, when its
# BUNKER_MODE_INPUT_* variable is set, is read instead of the
# URL: published guard ranges are pinned like every other
# keyless feed. Providers with a published feed (Cloudflare,
# AWS, GCP) are inputs here; providers without one (Azure
# service tags, Akamai, Fastly, OVH, Hetzner, DigitalOcean,
# Oracle, Alibaba, Tencent and similar) are covered by the
# no-expand org denylist in group_for.
CLOUD_SPECS: list[tuple[str, str, str, str]] = [
    ("cloudflare", "https://www.cloudflare.com/ips-v4", "text", "cloudflare-v4"),
    ("cloudflare6", "https://www.cloudflare.com/ips-v6", "text", "cloudflare-v6"),
    ("aws", "https://ip-ranges.amazonaws.com/ip-ranges.json", "aws", "aws-ranges"),
    ("gcp", "https://www.gstatic.com/ipranges/cloud.json", "gcp", "gcp-ranges"),
]


def cloud_ranges(
    fetch: Fetch,
    fetch_text_fn: FetchText,
    throttle: Throttler,
    specs: list[tuple[str, str, str, str]],
) -> list[NetT]:
    """Published ranges from official cloud JSON/text endpoints.

    A spec naming a flake input reads its BUNKER_MODE_INPUT_* store
    path when that variable is set, and fetches the URL otherwise.
    """
    nets: list[NetT] = []
    for label, url, kind, inp in specs:
        throttle.wait()
        if inp and os.environ.get(
            INPUT_ENV_PREFIX + re.sub(r"[^A-Za-z0-9]", "_", inp).upper()
        ):
            body = input_path(inp).read_text(encoding="utf-8")
            if kind == "text":
                for rawline in body.splitlines():
                    token = rawline.strip()
                    if token:
                        nets.append(ip_network(token, strict=False))
                continue
            data = json.loads(body)
            net_list: list = []
            if kind == "aws" and isinstance(data, dict):
                net_list = list(data.get("prefixes", [])) + list(
                    data.get("ipv6_prefixes", [])
                )
            elif kind == "gcp" and isinstance(data, dict):
                net_list = list(data.get("prefixes", []))
            for item in net_list:
                if isinstance(item, dict):
                    cidr = (
                        item.get("ip_prefix")
                        or item.get("ipv6_prefix")
                        or item.get("ipv4Prefix")
                        or item.get("ipv6Prefix")
                    )
                    if cidr:
                        nets.append(ip_network(str(cidr), strict=False))
            continue
        if kind == "text":
            for rawline in fetch_text_fn(url).splitlines():
                token = rawline.strip()
                if token:
                    nets.append(ip_network(token, strict=False))
        elif kind == "aws":
            data = fetch(url)
            items: list = []
            if isinstance(data, dict):
                items = list(data.get("prefixes", [])) + list(
                    data.get("ipv6_prefixes", [])
                )
            for item in items:
                if isinstance(item, dict):
                    cidr = item.get("ip_prefix") or item.get("ipv6_prefix")
                    if cidr:
                        nets.append(ip_network(str(cidr), strict=False))
        elif kind == "gcp":
            data = fetch(url)
            prefixes = data.get("prefixes", []) if isinstance(data, dict) else []
            for item in prefixes:
                if isinstance(item, dict):
                    cidr = item.get("ipv4Prefix") or item.get("ipv6Prefix")
                    if cidr:
                        nets.append(ip_network(str(cidr), strict=False))
        else:
            raise FetchError(f"cloud ranges: unknown kind {kind!r} for {label}")
    return nets


def crawler_ranges(
    fetch: Fetch,
    throttle: Throttler,
    specs: list[tuple[str, str, str, str]],
) -> tuple[list[NetT], dict[str, int]]:
    """Official crawler ranges (Google, Bing, Apple), fetched each run.

    Aborts the run when a provider fails or returns 0 prefixes: a
    partial crawler allowlist risks blocking official crawlers during
    expansion, so a dead provider must not pass silently. Counts are
    per provider prefix counts.
    """
    nets: list[NetT] = []
    counts: dict[str, int] = {}
    for label, url, kind, inp in specs:
        try:
            got = cloud_ranges(fetch, _no_text, throttle, [(label, url, kind, inp)])
        except Exception as e:
            raise FetchError(f"crawler ranges {label} failed: {e}") from e
        if not got:
            raise FetchError(
                f"crawler ranges {label}: 0 prefixes, refusing to continue"
            )
        counts[label] = len(got)
        nets.extend(got)
    return nets, counts


def _no_text(url: str) -> str:
    raise FetchError(f"unexpected text fetch: {url}")


def _vcard_prop(data: object, prop: str) -> str:
    if not isinstance(data, dict):
        return ""
    direct = data.get(prop)
    if isinstance(direct, str) and direct:
        return direct
    for row in data.get("vcardArray") or []:
        if isinstance(row, list):
            for cell in row:
                if isinstance(cell, list) and len(cell) >= 4 and cell[0] == prop:
                    value = cell[3]
                    return (
                        " ".join(str(x) for x in value)
                        if isinstance(value, list)
                        else str(value)
                    )
    return ""


def rdap_registration(ip: Addr, data: object) -> Registration | None:
    """One RDAP ip-network object -> the covering registration.

    Range comes from ``startAddressIp``/``endAddressIp`` when present,
    else from ``cidr0_cidrs`` (single covering CIDR only). Registry is
    read off the ``related`` link to the RIR server; org is the
    registrant entity's fn/org. Bare or malformed payloads give None.
    """
    if not isinstance(data, dict):
        return None
    start_s = data.get("startAddressIp")
    end_s = data.get("endAddressIp")
    nets: list[NetT] = []
    if isinstance(start_s, str) and isinstance(end_s, str):
        try:
            lo, hi = ip_address(start_s), ip_address(end_s)
            nets = list(summarize_address_range(lo, hi))
        except ValueError:
            nets = []
    if not nets:
        cidrs = data.get("cidr0_cidrs")
        if isinstance(cidrs, list):
            for c in cidrs:
                if not isinstance(c, dict):
                    continue
                if ip.version == 4 and isinstance(c.get("v4prefix"), str):
                    try:
                        net = ip_network(
                            f"{c['v4prefix']}/{c.get('length')}", strict=False
                        )
                    except ValueError:
                        continue
                elif ip.version == 6 and isinstance(c.get("v6prefix"), str):
                    try:
                        net = ip_network(
                            f"{c['v6prefix']}/{c.get('length')}", strict=False
                        )
                    except ValueError:
                        continue
                else:
                    continue
                if ip in net:
                    nets.append(net)
    if not nets:
        return None
    if len(nets) == 1:
        net0 = nets[0]
    else:
        covering = [n for n in nets if ip in n]
        net0 = (
            covering[0]
            if covering
            else min(nets, key=lambda n: (n.prefixlen, int(n.network_address)))
        )
    registry = ""
    for link in data.get("links") or []:
        if isinstance(link, dict) and "rdap" in str(link.get("rel", "")).lower():
            href = str(link.get("href", ""))
            host = urllib.parse.urlsplit(href).hostname or ""
            registry = host.split(".")[0].upper() if host != "rdap.org" else ""
            break
    org = ""
    for ent in data.get("entities") or []:
        if isinstance(ent, dict) and "registrant" in (ent.get("roles") or []):
            org = _vcard_prop(ent, "org") or _vcard_prop(ent, "fn")
            if org:
                break
    if not registry:
        handle = str(data.get("handle") or "")
        # RIPE handles look like "185.161.187.0 - 185.161.187.255",
        # ARIN like "NET-50-3-88-0-1", APNIC plain ranges; registry
        # stays empty when the server link is absent.
        registry = (
            "RIPE"
            if " - " in handle and isinstance(data.get("startAddressIp"), str)
            else ""
        )
    return Registration(
        range=str(net0),
        netname=str(data.get("name") or ""),
        org=org,
        country=str(data.get("country") or ""),
        registry=registry,
        handle=str(data.get("handle") or ""),
    )


def fallback_net(ip: Addr) -> NetT:
    return ip_network(f"{ip}/24" if ip.version == 4 else f"{ip}/48", strict=False)


def route_in_range(ip: Addr, prefixlen: int) -> bool:
    if ip.version == 4:
        return 22 <= prefixlen <= 24
    return 40 <= prefixlen <= 48


def max_prefixlen_of(lc: ListCfg, version: int) -> int:
    if lc.expand_max_prefix:
        return ip_network(lc.expand_max_prefix, strict=False).prefixlen
    return (
        DEFAULT_EXPAND_MAX_PREFIXLEN4 if version == 4 else DEFAULT_EXPAND_MAX_PREFIXLEN6
    )


class Group(NamedTuple):
    prefix: NetT
    kind: str  # "rdap", "oversized-fallback", "implicit"
    registration: Registration | None


def group_for(ip: Addr, reg: Registration | None, lc: ListCfg) -> Group:
    """Grouping rule: usable RDAP registration, else /24 or /48."""
    fb = fallback_net(ip)
    if reg is None:
        return Group(fb, "implicit", None)
    try:
        net = ip_network(reg["range"], strict=False)
    except (KeyError, ValueError):
        return Group(fb, "implicit", None)
    if net.version != ip.version or ip not in net:
        return Group(fb, "implicit", None)
    markers = lc.no_expand_orgs or list(DEFAULT_NOEXPAND_ORGS)
    haystack = " ".join(
        str(reg.get(k) or "") for k in ("org", "netname", "handle")
    ).lower()
    if any(m.lower() in haystack for m in markers if m):
        return Group(fb, "noexpand-org", reg)
    if net.prefixlen < max_prefixlen_of(lc, ip.version):
        return Group(fb, "oversized-fallback", reg)
    return Group(net, "rdap", reg)


class RdapCacheRecord(TypedDict, total=False):
    fetched: str
    found: bool
    range: str
    netname: str
    org: str
    country: str
    registry: str
    handle: str


def _record_stale(fetched: object, today: date, max_age_days: int) -> bool:
    if not isinstance(fetched, str):
        return True
    try:
        return (today - date.fromisoformat(fetched)).days > max_age_days
    except ValueError:
        return True


def _reg_range_str(reg: Registration) -> str:
    return str(reg.get("range") or "")


def _reg_from_record(record: RdapCacheRecord) -> Registration | None:
    if not record.get("found"):
        return None
    return Registration(
        range=str(record.get("range") or ""),
        netname=str(record.get("netname") or ""),
        org=str(record.get("org") or ""),
        country=str(record.get("country") or ""),
        registry=str(record.get("registry") or ""),
        handle=str(record.get("handle") or ""),
    )


def _reg_to_record(reg: Registration | None, fetched: str) -> RdapCacheRecord:
    if reg is None:
        return RdapCacheRecord(fetched=fetched, found=False)
    return RdapCacheRecord(
        fetched=fetched,
        found=True,
        range=_reg_range_str(reg),
        netname=str(reg.get("netname") or ""),
        org=str(reg.get("org") or ""),
        country=str(reg.get("country") or ""),
        registry=str(reg.get("registry") or ""),
        handle=str(reg.get("handle") or ""),
    )


class RdapLookup:
    """RDAP registrations with a committed range-keyed cache and a budget.

    Cache records are keyed by registration range string (or by the
    queried IP string for negative records). An IP already inside a
    fresh cached range is answered from the cache without a fetch; a
    fresh negative record for its exact IP also answers without a
    fetch. Past the per-run budget, unknown IPs return None (the caller
    falls back to the implicit /24 or /48) and the cache fills over
    successive runs. HTTP 429 responses back off and retry up to 3
    times before failing loudly.

    Lookups bootstrap from the IANA RDAP registry (cached locally) and
    query the RIR server directly, never rdap.org: that service answers
    some IPs with HTTP 303 redirect loops, and one live run spent over
    90 minutes in those loops. ``resolve_many`` runs at most
    RDAP_WORKERS lookups at once, spaced per RIR by a throttle, each
    hop with its own timeout and at most RDAP_MAX_HOPS redirects. A
    wall-clock cap (``max_seconds``) bounds the whole batch: past it,
    remaining IPs get None (implicit group) without a fetch.
    """

    def __init__(
        self,
        fetch: Fetch,
        throttle: Throttler,
        cache: dict[str, RdapCacheRecord],
        today: date,
        max_age_days: int = DEFAULT_RDAP_CACHE_DAYS,
        budget: int = DEFAULT_RDAP_BUDGET,
        sleeper: Callable[[float], None] = time.sleep,
        *,
        max_seconds: float = DEFAULT_RDAP_MAX_SECONDS,
        workers: int = RDAP_WORKERS,
        bootstrap_cache: dict | None = None,
        registry_urls: tuple[str, str] | None = None,
        _clock: Callable[[], float] = time.monotonic,
        _fetch_rdap: Callable[[str], object] | None = None,
    ) -> None:
        self.fetch = fetch
        self.throttle = throttle
        self.cache = cache
        self.today = today
        self.max_age_days = max_age_days
        self.budget = budget
        self.sleeper = sleeper
        self.max_seconds = max_seconds
        self.workers = workers
        self.bootstrap_cache: dict = (
            bootstrap_cache if bootstrap_cache is not None else {}
        )
        self.registry_urls = registry_urls or (
            RDAP_REGISTRY_V4_URL,
            RDAP_REGISTRY_V6_URL,
        )
        self._clock = _clock
        self._fetch_rdap = _fetch_rdap or self._default_fetch_rdap
        self._deadline: float | None = None
        self._services: dict[int, list[tuple[NetT, str]]] | None = None
        self.fetched = 0
        self.hits = 0
        self.budget_exhausted = 0
        self.timed_out = 0
        # RLock, not Lock: __call__ holds this lock while _fetch_for
        # reaches _bootstrap, which takes the same lock to load the
        # IANA registry on a cold cache. A plain Lock self-deadlocks.
        self._lock = threading.RLock()
        self._rir_throttles: dict[str, Throttle] = {}
        self._rir_lock = threading.Lock()

    def _default_fetch_rdap(self, url: str) -> object:
        # Production fetch bounds each hop by RDAP_TIMEOUT_S. Injected
        # fetch callables (tests) take only the URL; the timeout is
        # theirs to enforce, so never pass it to a one-arg callable.
        try:
            params = inspect.signature(self.fetch).parameters
            wants_timeout = "timeout" in params or any(
                p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()
            )
        except (TypeError, ValueError):
            wants_timeout = False
        if wants_timeout:
            return self.fetch(url, timeout=RDAP_TIMEOUT_S)
        return self.fetch(url)

    def _rir_throttle(self, base: str) -> Throttle:
        with self._rir_lock:
            th = self._rir_throttles.get(base)
            if th is None:
                th = Throttle(min_interval=RATE_LIMIT_S, sleeper=self.sleeper)
                self._rir_throttles[base] = th
            return th

    def _bootstrap(self) -> dict[int, list[tuple[NetT, str]]]:
        if self._services is not None:
            return self._services
        with self._lock:
            if self._services is not None:
                return self._services
            return self._load_bootstrap_locked()

    def _load_bootstrap_locked(self) -> dict[int, list[tuple[NetT, str]]]:
        urls = self.registry_urls
        merged: dict[int, list[tuple[NetT, str]]] = {4: [], 6: []}
        for version, url in ((4, urls[0]), (6, urls[1])):
            key = f"v{version}"
            record = self.bootstrap_cache.get(key)
            if isinstance(record, dict) and not _record_stale(
                record.get("fetched"), self.today, self.max_age_days
            ):
                data = record.get("data")
            else:
                data = self._fetch_rdap(url)
                self.bootstrap_cache[key] = {
                    "fetched": self.today.isoformat(),
                    "data": data,
                }
            merged[version] = parse_rdap_bootstrap(data)[version]
            merged[version].sort(
                key=lambda t: (-t[0].prefixlen, int(t[0].network_address))
            )
        self._services = merged
        return merged

    def rdap_base_for(self, ip: Addr) -> str:
        """RIR base URL serving ip, from the IANA bootstrap. "" if none."""
        for net, base in self._bootstrap()[ip.version]:
            if ip in net:
                return base
        return ""

    def _lookup_url(self, ip: Addr) -> str:
        base = self.rdap_base_for(ip)
        if base:
            return f"{base}/ip/{ip}"
        # No bootstrap entry: fall back to rdap.org for this IP only.
        return f"https://rdap.org/ip/{ip}"

    def _cached_for(self, ip: Addr) -> Registration | None:
        # Most specific fresh range containing ip wins.
        best: tuple[int, Registration] | None = None
        for record in self.cache.values():
            if _record_stale(record.get("fetched"), self.today, self.max_age_days):
                continue
            reg = _reg_from_record(record)
            if reg is None:
                continue
            try:
                net = ip_network(_reg_range_str(reg), strict=False)
            except ValueError:
                continue
            if (
                net.version == ip.version
                and ip in net
                and (best is None or net.prefixlen > best[0])
            ):
                best = (net.prefixlen, reg)
        return best[1] if best else None

    def _negative_fresh(self, ip: Addr) -> bool:
        record = self.cache.get(str(ip))
        return bool(
            record
            and not record.get("found")
            and not _record_stale(record.get("fetched"), self.today, self.max_age_days)
        )

    def _fetch_for(self, ip: Addr) -> tuple[str, str]:
        """(URL, per-RIR throttle key) for one live lookup."""
        url = self._lookup_url(ip)
        base = urllib.parse.urlsplit(url)
        key = f"{base.scheme}://{base.hostname or ''}" + (
            f":{base.port}" if base.port else ""
        )
        return url, key

    def __call__(self, ip: Addr) -> Registration | None:
        reg = self._cached_for(ip)
        if reg is not None:
            with self._lock:
                self.hits += 1
            return reg
        if self._negative_fresh(ip):
            with self._lock:
                self.hits += 1
            return None
        with self._lock:
            if self.fetched >= self.budget:
                self.budget_exhausted += 1
                return None
            self.fetched += 1
            # The wall-clock cap is per batch, not per IP: resolve_many
            # sets _deadline once for the whole batch; a lone call gets
            # its own window from now. Backoff sleeps advance the same
            # clock, so a fake clock in tests bounds retries too.
            if self._deadline is None or self._clock() >= self._deadline:
                self._deadline = self._clock() + self.max_seconds
            url, rir_key = self._fetch_for(ip)
            deadline = self._deadline
            attempts = 0
        while True:
            self._rir_throttle(rir_key).wait()
            try:
                data: object = self._fetch_rdap(url)
                break
            except FetchError as e:
                msg = str(e)
                over_time = self._clock() >= deadline
                if (
                    ("429" in msg or "Too Many Requests" in msg)
                    and attempts < 3
                    and not over_time
                ):
                    attempts += 1
                    self.sleeper(RDAP_BACKOFF_S * attempts)
                    continue
                # One bad RDAP answer (redirect loop, 5xx, timeout) must
                # not kill the whole run: the caller falls back to the
                # implicit /24 or /48 group. Counted via budget_exhausted
                # so stats show the degradation.
                print(
                    f"warning: RDAP lookup failed for {ip}: {e}; using implicit group",
                    file=sys.stderr,
                )
                with self._lock:
                    self.budget_exhausted += 1
                return None
        hit = rdap_registration(ip, data)
        with self._lock:
            if hit is None:
                self.cache[str(ip)] = _reg_to_record(None, self.today.isoformat())
            else:
                self.cache[_reg_range_str(hit)] = _reg_to_record(
                    hit, self.today.isoformat()
                )
        return hit

    def resolve_many(self, ips: list[Addr]) -> dict[str, Registration | None]:
        """Resolve many IPs at once; bounded workers and wall time.

        IPs already answered from cache cost no fetch. The rest run
        through at most ``workers`` threads; once ``max_seconds`` of
        wall time has passed, queued IPs return None (implicit group)
        without fetching and count as timed_out. Returns one entry per
        distinct IP string.
        """
        from concurrent.futures import ThreadPoolExecutor

        results: dict[str, Registration | None] = {}
        pending: list[Addr] = []
        seen: set[str] = set()
        for ip in ips:
            key = str(ip)
            if key in seen:
                continue
            seen.add(key)
            reg = self._cached_for(ip)
            if reg is not None:
                with self._lock:
                    self.hits += 1
                results[key] = reg
            elif self._negative_fresh(ip):
                with self._lock:
                    self.hits += 1
                results[key] = None
            else:
                pending.append(ip)
        if not pending:
            return results
        deadline = self._clock() + self.max_seconds
        with self._lock:
            self._deadline = deadline

        def work(ip: Addr) -> Registration | None:
            if self._clock() >= deadline:
                with self._lock:
                    self.timed_out += 1
                return None
            with self._lock:
                if self.fetched >= self.budget:
                    self.budget_exhausted += 1
                    return None
            return self.__call__(ip)

        with ThreadPoolExecutor(max_workers=max(1, self.workers)) as pool:
            for ip, reg in zip(pending, pool.map(work, pending), strict=True):
                results[str(ip)] = reg
        return results


def render_nft(set_name: str, nets: list[NetT], header: str = "") -> str:
    blocks = []
    for suffix, version in (("4", 4), ("6", 6)):
        group = [n for n in nets if n.version == version]
        kw = "ipv4_addr" if version == 4 else "ipv6_addr"
        lines = [
            f"    set {set_name}_{suffix} {{",
            f"        type {kw}",
            "        flags interval",
        ]
        if group:
            elements = ", ".join(str(n) for n in group)
            lines.append(f"        elements = {{ {elements} }}")
        lines.append("    }")
        blocks.append("\n".join(lines))
    return header + "table inet blocklist {\n" + "\n".join(blocks) + "\n}\n"


def render_nft_labeled(label_nets: Mapping[str, list[NetT]], header: str = "") -> str:
    """One ``<counter>_4`` / ``<counter>_6`` set pair per label.

    ``label_nets`` maps a counter name (see ``list_counter_name``) to
    its prefixes. Output order follows the mapping order; callers
    pass counters in drop-rule order (see ``order_label_nets``).
    """
    blocks = []
    for name, nets in label_nets.items():
        for suffix, version in (("4", 4), ("6", 6)):
            group = [n for n in nets if n.version == version]
            kw = "ipv4_addr" if version == 4 else "ipv6_addr"
            lines = [
                f"    set {name}_{suffix} {{",
                f"        type {kw}",
                "        flags interval",
            ]
            if group:
                elements = ", ".join(str(n) for n in group)
                lines.append(f"        elements = {{ {elements} }}")
            lines.append("    }")
            blocks.append("\n".join(lines))
    return header + "table inet blocklist {\n" + "\n".join(blocks) + "\n}\n"


def list_header(
    kind: str,
    contributors: list[tuple[str, str]],
) -> str:
    """Header naming every contributing source with its attribution.

    ``contributors`` is ``(source name, attribution)`` pairs, sorted
    here so output is stable. A source with no attribution (a config
    built before the field was required) still gets a line naming it
    and saying no attribution is recorded, never a silent omission.
    """
    lines = [f"# {kind} blocklist. Generated; do not edit.\n", "# Sources:\n"]
    for name, attr in sorted(contributors):
        if attr:
            lines.append(f"# - {name}: {attr}\n")
        else:
            lines.append(f"# - {name}: no attribution recorded\n")
    return "".join(lines)


def base_dir() -> Path:
    cwd = Path.cwd()
    if (cwd / "config.toml").exists():
        return cwd
    return Path(__file__).resolve().parent


def load_rdap_cache(base: Path) -> dict[str, RdapCacheRecord]:
    path = base / "rdap-cache.json"
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        print(
            f"warning: cannot read rdap-cache.json ({e}); starting empty",
            file=sys.stderr,
        )
        return {}
    if not isinstance(data, dict):
        print(
            "warning: rdap-cache.json is not an object; starting empty", file=sys.stderr
        )
        return {}
    out: dict[str, RdapCacheRecord] = {}
    for key, value in data.items():
        if isinstance(value, dict):
            out[str(key)] = value
    return out


def save_rdap_cache(base: Path, cache: dict[str, RdapCacheRecord]) -> None:
    (base / "rdap-cache.json").write_text(
        json.dumps(cache, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


BOOTSTRAP_CACHE_FILE = "rdap-bootstrap.json"


def load_bootstrap_cache(base: Path) -> dict:
    """IANA RDAP bootstrap cache (v4/v6 records with fetched dates)."""
    path = base / BOOTSTRAP_CACHE_FILE
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        print(
            f"warning: cannot read {BOOTSTRAP_CACHE_FILE} ({e}); refetching",
            file=sys.stderr,
        )
        return {}
    return data if isinstance(data, dict) else {}


def save_bootstrap_cache(base: Path, cache: dict) -> None:
    (base / BOOTSTRAP_CACHE_FILE).write_text(
        json.dumps(cache, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def load_previous(base: Path, filename: str = "entries.json") -> dict[str, dict]:
    path = base / filename
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        print(
            f"warning: cannot read previous entries.json ({e}); starting fresh",
            file=sys.stderr,
        )
        return {}
    if not isinstance(data, dict):
        print(
            "warning: previous entries.json is not an object; starting fresh",
            file=sys.stderr,
        )
        return {}
    return {str(k): v for k, v in data.items() if isinstance(v, dict)}


def prefix_key(key: str) -> str:
    """Canonical entries.json key: prefix string, bare address for hosts.

    Older entries.json files keyed bare hosts by address and CIDRs by
    prefix; both forms map to the prefix string here.
    """
    try:
        return str(ip_network(key, strict=False))
    except ValueError:
        return key


INPUT_ENV_PREFIX = "BUNKER_MODE_INPUT_"


def input_path(name: str) -> Path:
    """Store path for one flake input, from BUNKER_MODE_INPUT_<NAME>.

    Variable names are uppercased with non-alphanumerics replaced by
    underscores, so ``ua-awesome`` reads from
    ``BUNKER_MODE_INPUT_UA_AWESOME``. Raises FetchError when unset:
    an input-backed source must never silently fall back to the
    network.
    """
    key = INPUT_ENV_PREFIX + re.sub(r"[^A-Za-z0-9]", "_", name).upper()
    value = os.environ.get(key, "")
    if not value:
        raise FetchError(
            f"input {name!r}: {key} is not set; input-backed sources are "
            "read from the Nix store, never fetched"
        )
    return Path(value)


def source_text(
    sc: SourceCfg, fetch_text_fn: FetchText, base: Path | None = None
) -> str:
    """Body of one feed source.

    Input-backed sources read from the store path named by
    ``BUNKER_MODE_INPUT_*``. The store path is a directory for
    github/git inputs (the file sits under its repo-relative
    ``path``) or a file directly for file inputs. Local sources
    (``local = true``) read ``path`` relative to the project base.
    Anything else is a runtime fetch and exists only for sources
    that must stay runtime; the shipped config makes every keyless
    feed input-backed, and validation rejects a feed with a url
    and no input.
    """
    if sc.input:
        root = input_path(sc.input)
        if root.is_dir():
            sub = (sc.path or sc.url).strip("/")
            cand = root / sub if sub else root
            if cand.is_dir():
                files = sorted(p for p in cand.rglob("*") if p.is_file())
                if len(files) != 1:
                    raise FetchError(
                        f"feed {sc.name}: input {sc.input!r} directory holds "
                        f"{len(files)} files; name the file in path"
                    )
                return files[0].read_text(encoding="utf-8")
            return cand.read_text(encoding="utf-8")
        return root.read_text(encoding="utf-8")
    if sc.local:
        root = base if base is not None else Path.cwd()
        return (root / sc.path).read_text(encoding="utf-8")
    return fetch_text_fn(sc.url)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse automatic redirects; manual following bounds the hops."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        del req, fp, code, msg, headers, newurl


def fetch_oa_agents_snapshot(
    agents_url: str = OFFENSIVE_URL + "/agents",
    fetch_text_fn: FetchText = fetch_text,
    timeout: float = 60,
) -> str:
    """Snapshot JSON for the ``oa_agents`` UA source.

    Reads ``GET /api/v1/agents`` for the slug list, then
    ``GET /api/v1/agents/<slug>`` per agent, and keeps
    ``data.profile.traces.user_agents`` under each slug. The API is
    keyless, refreshed daily, and answers ETag; a 304 keeps the
    previous body. ETags live in ``oa-etags.json`` beside
    ``config.toml`` (``base_dir``) and update only on a 200. At most
    one slug-list fetch plus one fetch per slug run; tests inject
    ``fetch_text_fn`` and never hit the network. The builder itself
    reads only the pinned snapshot input; this helper is the refresh
    path the daily workflow calls before bumping the input.
    """
    etag_path = base_dir() / "oa-etags.json"
    etags: dict[str, str] = {}
    try:
        raw = json.loads(etag_path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            etags = {str(k): str(v) for k, v in raw.items() if isinstance(v, str)}
    except (OSError, ValueError):
        etags = {}
    opener = urllib.request.build_opener(_NoRedirectHandler())

    def _get(url: str, etag: str) -> tuple[int, str, str]:
        current = url
        for _hop in range(RDAP_MAX_HOPS + 1):
            headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
            if etag:
                headers["If-None-Match"] = etag
            req = urllib.request.Request(current, headers=headers)
            try:
                with opener.open(req, timeout=timeout) as resp:
                    return (
                        resp.status,
                        resp.headers.get("ETag", ""),
                        resp.read().decode("utf-8"),
                    )
            except urllib.error.HTTPError as e:
                if e.code in (301, 302, 303, 307, 308):
                    loc = e.headers.get("Location", "")
                    if loc and _hop < RDAP_MAX_HOPS:
                        current = urllib.parse.urljoin(current, loc)
                        continue
                    raise FetchError(
                        f"GET {url} failed: HTTP {e.code} redirect loop"
                    ) from e
                if e.code == 304:
                    return 304, etag, ""
                raise FetchError(f"GET {url} failed: HTTP {e.code}") from e
            except (urllib.error.URLError, TimeoutError) as e:
                raise FetchError(f"GET {url} failed: {e}") from e
        raise FetchError(f"GET {url} failed: redirect loop")

    def _fetch(url: str, etag: str) -> tuple[str, str]:
        # Tests inject fetch_text_fn; it has no ETag channel, so it
        # always returns a fresh body and an empty ETag.
        if fetch_text_fn is not fetch_text:
            return fetch_text_fn(url), ""
        status, new_etag, body = _get(url, etag)
        if status == 304:
            return "", etag
        return body, new_etag

    list_body, list_etag = _fetch(agents_url, etags.get("", ""))
    if list_body:
        listing = json.loads(list_body)
        slugs = [
            str(a["slug"])
            for a in (listing.get("data") or [])
            if isinstance(a, dict) and a.get("slug")
        ]
        if list_etag:
            etags[""] = list_etag
        prev_vals = {}
        try:
            cur = json.loads(
                (base_dir() / "oa-agents.json").read_text(encoding="utf-8")
            )
            if isinstance(cur, dict):
                prev_vals = {
                    str(r.get("slug")): r
                    for r in (cur.get("data") or [])
                    if isinstance(r, dict) and r.get("slug")
                }
        except (OSError, ValueError):
            prev_vals = {}
        records: list[dict] = []
        for slug in slugs:
            body, tag = _fetch(f"{agents_url}/{slug}", etags.get(slug, ""))
            if body:
                doc = json.loads(body)
                rec = doc.get("data") if isinstance(doc, dict) else None
                if isinstance(rec, dict):
                    records.append(rec)
                if tag:
                    etags[slug] = tag
            elif slug in prev_vals:
                records.append(prev_vals[slug])
        snapshot = json.dumps({"data": records}, indent=1, sort_keys=True) + "\n"
    else:
        snapshot = (base_dir() / "oa-agents.json").read_text(encoding="utf-8")
    try:
        etag_path.write_text(
            json.dumps(etags, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    except OSError:
        pass
    return snapshot


# Plain-HTTP feeds with no versioned URL. These live in the repo as
# snapshots under sources/ (one file per flake input), refreshed by
# the daily workflow, so a change in upstream content never breaks
# flake evaluation the way a live-URL input does. The key is the
# flake input name; the value is the snapshot file name. Keep this
# map in step with the path inputs in flake.nix.
SNAPSHOT_SOURCES: dict[str, str] = {
    "feodo": "feodo.txt",
    "spamhaus-drop-v4": "spamhaus-drop-v4.json",
    "spamhaus-drop-v6": "spamhaus-drop-v6.json",
    "dshield": "dshield.txt",
    "cins": "cins.txt",
    "firehol-level1": "firehol-level1.netset",
    "threatview-ip": "threatview-ip.txt",
    "threatview-cobaltstrike": "threatview-cobaltstrike.txt",
    "et-compromised": "et-compromised.txt",
    "viriback": "viriback.csv",
    "offensive-agency": "offensive-agency.ndjson",
    "ua-crowdsec": "ua-crowdsec.txt",
    "cloudflare-v4": "cloudflare-v4.txt",
    "cloudflare-v6": "cloudflare-v6.txt",
    "aws-ranges": "aws-ranges.json",
    "gcp-ranges": "gcp-ranges.json",
    "googlebot-ranges": "googlebot-ranges.json",
    "bingbot-ranges": "bingbot-ranges.json",
    "applebot-ranges": "applebot-ranges.json",
}

# Upstream URL per snapshot input, used only by the refresh path.
# The builder never fetches these; it reads the committed snapshot.
SNAPSHOT_URLS: dict[str, str] = {
    "feodo": "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
    "spamhaus-drop-v4": "https://www.spamhaus.org/drop/drop_v4.json",
    "spamhaus-drop-v6": "https://www.spamhaus.org/drop/drop_v6.json",
    "dshield": "https://feeds.dshield.org/block.txt",
    "cins": "https://cinsscore.com/list/ci-badguys.txt",
    "firehol-level1": "https://iplists.firehol.org/files/firehol_level1.netset",
    "threatview-ip": "https://threatview.io/Downloads/IP-High-Confidence-Feed.txt",
    "threatview-cobaltstrike": "https://threatview.io/Downloads/High-Confidence-CobaltStrike-C2-Feeds.txt",
    "et-compromised": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
    "viriback": "https://tracker.viriback.com/dump.php?format=csv",
    "offensive-agency": "https://www.offensive.agency/api/v1/feeds/hosts.ndjson?scope=all",
    "ua-crowdsec": "https://hub-data.crowdsec.net/web/bad_user_agents.regex.txt",
    "cloudflare-v4": "https://www.cloudflare.com/ips-v4",
    "cloudflare-v6": "https://www.cloudflare.com/ips-v6",
    "aws-ranges": "https://ip-ranges.amazonaws.com/ip-ranges.json",
    "gcp-ranges": "https://www.gstatic.com/ipranges/cloud.json",
    "googlebot-ranges": "https://www.gstatic.com/ipranges/goog.json",
    "bingbot-ranges": "https://www.bing.com/toolbox/bingbot.json",
    "applebot-ranges": "https://search.developer.apple.com/applebot.json",
}


def fetch_source_snapshots(
    fetch_text_fn: FetchText = fetch_text,
    base: Path | None = None,
) -> list[Path]:
    """Refresh every snapshot file under sources/ from its upstream URL.

    Writes one file per entry in SNAPSHOT_SOURCES and returns the
    paths written. An empty body raises FetchError instead of
    overwriting a good snapshot with nothing. This is the refresh
    path the daily workflow calls; the builder reads only the
    committed snapshots through the pinned path inputs.
    """
    root = (base if base is not None else base_dir()) / "sources"
    root.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for name, filename in SNAPSHOT_SOURCES.items():
        body = fetch_text_fn(SNAPSHOT_URLS[name])
        if not body.strip():
            raise FetchError(f"snapshot {name!r}: empty body from upstream")
        path = root / filename
        path.write_text(body, encoding="utf-8")
        written.append(path)
    return written


def c2tracker_root(sc: SourceCfg) -> Path:
    if sc.input:
        return input_path(sc.input)
    raise FetchError(f"c2tracker {sc.name}: needs an input (flake input)")


def parse_args(argv) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--skip",
        action="append",
        default=[],
        metavar="SOURCE",
        help="skip a source by name or type (repeatable): "
        "rdap, clouds, ua_feed, ua_seed, c2tracker, external, or a feed name",
    )
    p.add_argument("--config", default=None, help="path to config.toml")
    p.add_argument(
        "--env-file",
        default=None,
        help="dotenv file for external-list tokens (default ./.env when "
        "present); only PRIVATE_READ_TOKEN is loaded, values never printed",
    )
    p.add_argument(
        "--max-prefixes",
        type=int,
        default=None,
        help="safety cap per output list (env ARTEX_MAX_PREFIXES)",
    )
    p.add_argument(
        "--retention-days",
        type=int,
        default=None,
        help="days to keep history records (env ARTEX_RETENTION_DAYS)",
    )
    p.add_argument(
        "--rdap-budget",
        type=int,
        default=None,
        help="live RDAP lookups this run (env ARTEX_RDAP_BUDGET, default from config)",
    )
    p.add_argument(
        "--rdap-max-seconds",
        type=int,
        default=None,
        help="wall-clock cap for RDAP lookups this run; later IPs use the "
        "implicit group (env ARTEX_RDAP_MAX_SECONDS, default from config)",
    )
    p.add_argument(
        "--rdap-cache-days",
        type=int,
        default=None,
        help="reuse rdap-cache.json records younger than N days "
        "(env ARTEX_RDAP_CACHE_DAYS, default from config)",
    )
    return p.parse_args(argv)


def main(
    argv=None,
    env=None,
    fetch: Fetch = fetch_json,
    fetch_text_fn: FetchText = fetch_text,
    sleeper: Callable[[float], None] = time.sleep,
    today: date | None = None,
) -> int:
    env = os.environ if env is None else env
    args = parse_args(argv)
    # Load provider keys from the env file (default ./.env). Explicit
    # process env wins over the file. Values are never printed.
    env_path = Path(args.env_file) if args.env_file else Path(".env")
    if not env_path.is_absolute():
        env_path = (
            base_dir() / env_path if args.env_file is None else Path.cwd() / env_path
        )
    file_env = load_env_file(env_path)
    if file_env:
        merged_env = dict(file_env)
        merged_env.update({k: v for k, v in env.items() if v})
        env = merged_env
    skip = set(args.skip)
    base = base_dir()
    config_path = Path(args.config) if args.config else base / "config.toml"
    cfg = load_config(config_path)
    today = today or date.today()
    today_iso = today.isoformat()

    max_prefixes = args.max_prefixes or int(
        env.get("ARTEX_MAX_PREFIXES", cfg.max_prefixes)
    )
    retention = args.retention_days or int(
        env.get("ARTEX_RETENTION_DAYS", cfg.retention_days)
    )
    rdap_cache_days = args.rdap_cache_days or int(
        env.get("ARTEX_RDAP_CACHE_DAYS", cfg.rdap_cache_days)
    )
    rdap_budget = args.rdap_budget or int(env.get("ARTEX_RDAP_BUDGET", cfg.rdap_budget))
    rdap_max_seconds = args.rdap_max_seconds or int(
        env.get("ARTEX_RDAP_MAX_SECONDS", cfg.rdap_max_seconds)
    )
    source_types = {name: sc.type for name, sc in cfg.sources.items()}
    source_types.update({name: "external" for name in cfg.external})

    def skipped(name: str) -> bool:
        sc = cfg.sources[name]
        return (
            not sc.enabled
            or name in skip
            or sc.type in skip
            or (sc.type == "feed" and "feeds" in skip)
        )

    throttle = Throttle(sleeper=sleeper)
    allow_nets = [*parse_networks(base / "allowlist.txt"), *special_ranges()]
    fp_corpus = fp_corpus_nets()
    fp_stats: dict[str, dict] = {}
    gated_out: set[str] = set()
    if not fp_corpus:
        print("warning: false-positive corpus absent; source gate off", file=sys.stderr)
    if cfg.crawler_allowlist and "crawlers" not in skip:
        crawler_nets, crawler_counts = crawler_ranges(fetch, throttle, CRAWLER_SPECS)
        allow_nets.extend(crawler_nets)
        print(
            f"crawler allowlist: {sum(crawler_counts.values())} prefixes "
            f"from {len(crawler_counts)} providers"
        )

    collected: dict[str, Collected] = {}

    def note_ip(ip: Addr, source: str, classification: str) -> None:
        net = ip_network(ip)
        entry = collected.get(str(net))
        if entry is None:
            entry = Collected(key=str(ip), published=net, addr=ip)
            collected[str(net)] = entry
        entry.sources.add(source)
        if classification:
            entry.classifications[source] = classification

    def note_net(net: NetT, source: str, classification: str) -> None:
        # Entries key by published prefix. A /32 or /128 from a feed
        # is a bare host IP and keys by address, so it merges with
        # the same host noted by IP and counts toward expansion groups.
        is_host = net.prefixlen == (32 if net.version == 4 else 128)
        addr: Addr | None = None
        if is_host:
            addr = net.network_address
            key = str(addr)
        else:
            key = str(net)
        entry = collected.get(str(net))
        if entry is None:
            entry = Collected(key=key, published=net, addr=addr)
            collected[str(net)] = entry
        entry.sources.add(source)
        if classification:
            entry.classifications[source] = classification

    def gate_source(src_name: str, src_nets: list[NetT]) -> bool:
        """Quality gate: True keeps the source in this run.

        A source whose /24-widened prefixes overlap over
        FP_CORPUS_MAX_RATE of the pinned corpus is excluded from
        this run's publish with a warning here and a record in
        stats["sources"]. The run never fails on the gate. OA
        probable-only and expanded-group rates are measured in
        their own sections, not overridden here.
        """
        if not fp_corpus:
            fp_stats[src_name] = {
                "entries": len(src_nets),
                "fp_hits": 0,
                "fp_rate": 0.0,
                "kept": True,
                "corpus": 0,
            }
            return True
        hits, rate = fp_rate(widen_ipv4(src_nets), fp_corpus)
        kept = rate <= FP_CORPUS_MAX_RATE
        fp_stats[src_name] = {
            "entries": len(src_nets),
            "fp_hits": hits,
            "fp_rate": round(rate, 6),
            "kept": kept,
            "corpus": len(fp_corpus),
        }
        if not kept:
            gated_out.add(src_name)
            print(
                f"warning: source {src_name} excluded this run: "
                f"false-positive rate {rate:.4%} over {len(fp_corpus)} "
                f"corpus prefixes ({hits} hits, threshold {FP_CORPUS_MAX_RATE:.2%})",
                file=sys.stderr,
            )
        return kept

    oa_stats: dict = {}
    oa_cdn_domains: dict[str, list[str]] = {}
    # Labeled drop output: {counter name: prefixes}. Every gated-in
    # IP feed source and external list lands here under the shared
    # bunker_list__<list>__<type>__<tool>__<cluster> scheme, then
    # allowlist-filtered like the aggregate lists, so a label set
    # never holds an allowed address the aggregate drop would have
    # spared. Ordered by specificity before publish (see
    # order_label_nets); the module keeps that order.
    label_nets: dict[str, list[NetT]] = {}
    label_sources: set[str] = set()

    def merge_labels(built: dict[str, list[NetT]]) -> None:
        for key, nets in built.items():
            held = label_nets.get(key, [])
            label_nets[key] = collapse(widen_ipv4([*held, *nets]))

    for name, sc in cfg.sources.items():
        if skipped(name):
            print(f"source {name}: skipped")
            continue
        elif sc.type == "feed" and sc.format == "oa_json":
            # Pinned ndjson pull (file input): whole pull per run.
            # The agents filter and levels live in the source config;
            # an empty levels list takes every level (oa_levels).
            oa_hosts = parse_offensive_feed(
                name, source_text(sc, fetch_text_fn, base), sc
            )
            oa_stats = offensive_stats(oa_hosts)
            if fp_corpus:
                _prob_nets = [
                    ip_network(h["ip"], strict=False)  # type: ignore[arg-type]
                    for h, _c in oa_hosts
                    if _oa_levels_of(h) == {"probable"} and _oa_kind(h) != "cdn"
                ]
                _ph, _pr = fp_rate(widen_ipv4(_prob_nets), fp_corpus)
                oa_stats["fp_probable_only"] = {
                    "hits": _ph,
                    "rate": round(_pr, 6),
                    "entries": len(_prob_nets),
                }
            oa_stats["levels"] = oa_levels(sc)
            if not gate_source(
                name,
                [
                    ip_network(h["ip"], strict=False)  # type: ignore[arg-type]
                    for h, _c in oa_hosts
                    if _oa_kind(h) != "cdn"
                ],
            ):
                continue
            if sc.split:
                merge_labels(build_label_sets(oa_hosts, sc.min_label_size, name))
                label_sources.add(name)
            noted = 0
            for host, classification in oa_hosts:
                try:
                    ip = ip_address(host["ip"])
                except ValueError:
                    print(
                        f"warning: skipping invalid IP {host['ip']!r} from {name}",
                        file=sys.stderr,
                    )
                    continue
                if _oa_kind(host) == "cdn":
                    domains = _oa_domains(host)
                    if domains:
                        oa_cdn_domains[str(ip)] = domains
                    continue
                note_ip(ip, name, classification or sc.classification or "offensive")
                noted += 1
            print(
                f"offensive.agency {name}: {noted} IPs noted "
                f"({oa_stats['hosts_kept']} hosts kept, "
                f"{oa_stats.get('probable_only', 0)} probable-only, "
                f"{sum(1 for h, _c in oa_hosts if _oa_kind(h) == 'cdn')} CDN excluded)"
            )
        elif sc.type == "feed":
            throttle.wait()
            pairs = parse_feed(
                name, sc.format, source_text(sc, fetch_text_fn, base), sc.min_count
            )
            print(f"feed {name}: {len(pairs)} entries")
            if not gate_source(name, [n for n, _c in pairs]):
                continue
            if sc.split:
                kind = source_label_type(name, sc.label_type)
                if name == "threatview-cobaltstrike":
                    merge_labels(
                        fold_family_nets(
                            pairs,
                            sc.min_label_size,
                            name,
                            kind,
                            "cobaltstrike",
                            fold_small=False,
                        )
                    )
                elif name == "feodo-recommended":
                    merge_labels(
                        fold_family_nets(
                            pairs, sc.min_label_size, name, kind, fold_small=False
                        )
                    )
                elif sc.format == "viriback":
                    merge_labels(fold_family_nets(pairs, sc.min_label_size, name, kind))
                else:
                    merge_labels(single_label_nets(pairs, name, kind))
                label_sources.add(name)
            for net, classification in pairs:
                note_net(net, name, classification or sc.classification)
        elif sc.type == "c2tracker":
            total_c2 = 0
            root = c2tracker_root(sc)
            for rel in c2tracker_files(sc):
                body = (root / rel).read_text(encoding="utf-8")
                pairs = parse_feed(name, "text", body)
                cls = c2tracker_classification(rel) or sc.classification
                print(f"c2tracker {name} {rel}: {len(pairs)} entries ({cls})")
                if not gate_source(f"{name}:{rel}", [n for n, _f in pairs]):
                    continue
                for net, _family in pairs:
                    note_net(net, name, cls)
                if sc.split:
                    kind = source_label_type(name, sc.label_type)
                    merge_labels(
                        fold_family_nets(
                            [(n, cls) for n, _f in pairs],
                            sc.min_label_size,
                            name,
                            kind,
                        )
                    )
                    label_sources.add(name)
                total_c2 += len(pairs)
            print(f"c2tracker {name}: {total_c2} entries total")

    # --- External lists -----------------------------------------------------
    # Runtime-fetched [external.*] entries. A failed fetch fails the
    # run (fetch_external raises); --skip external or --skip <name>
    # is the only way past one, and it is explicit.
    external_stats: dict[str, dict] = {}
    for ext_name, ec in cfg.external.items():
        if ext_name in skip or "external" in skip:
            print(f"external {ext_name}: skipped")
            continue
        body = fetch_external(ec, env, throttle)
        ext_nets = parse_prefix_lines(body)
        cap = ec.max_entries or max_prefixes
        if not ext_nets:
            raise FetchError(f"external {ext_name}: 0 entries, refusing to continue")
        if len(ext_nets) > cap:
            raise SystemExit(
                f"external {ext_name} has {len(ext_nets)} entries, over the cap "
                f"of {cap}; refusing to write"
            )
        if not gate_source(ext_name, ext_nets):
            external_stats[ext_name] = {"entries": len(ext_nets), "gated_out": True}
            continue
        kind = source_label_type(ext_name, ec.label_type)
        merge_labels(
            single_label_nets(
                [(n, ec.classification) for n in ext_nets], ext_name, kind
            )
        )
        label_sources.add(ext_name)
        for net in ext_nets:
            note_net(net, ext_name, ec.classification)
        external_stats[ext_name] = {"entries": len(ext_nets)}
        print(f"external {ext_name}: {len(ext_nets)} entries")

    # --- User-Agent sources -------------------------------------------------
    ua_collected: dict[str, UaCollected] = {}

    def note_ua(pattern: str, source: str, tool: str, classification: str) -> None:
        # Glob markers are not literal-substring matchable: drop the
        # "*" markers (sqlmap/* stays sqlmap/, *Nmap Scripting
        # Engine* stays Nmap Scripting Engine) and collapse space.
        pat = _collapse_ws(_strip_glob(pattern.strip()).replace("*", " "))
        if len(pat) < 2:
            return
        entry = ua_collected.get(pat)
        if entry is None:
            entry = UaCollected(pattern=pat)
            ua_collected[pat] = entry
        entry.sources.add(source)
        if tool:
            entry.tools[source] = tool
        if classification:
            entry.classifications[source] = classification

    ssh_collected: dict[str, UaCollected] = {}

    def note_ssh(pattern: str, source: str, tool: str, classification: str) -> None:
        pat = pattern.strip()
        if not pat:
            return
        entry = ssh_collected.get(pat)
        if entry is None:
            entry = UaCollected(pattern=pat)
            ssh_collected[pat] = entry
        entry.sources.add(source)
        if tool:
            entry.tools[source] = tool
        if classification:
            entry.classifications[source] = classification

    crawler_guard: list[str] = []
    for name, sc in cfg.sources.items():
        if sc.type == "ssh_feed":
            if skipped(name):
                continue
            throttle.wait()
            triples = parse_ssh_feed(
                name, sc.format, source_text(sc, fetch_text_fn, base)
            )
            for pattern, tool, classification in triples:
                note_ssh(pattern, name, tool, classification or sc.classification)
            print(f"ssh_feed {name}: {len(triples)} patterns ({sc.format})")
            continue
        if sc.type not in ("ua_feed", "ua_seed") or skipped(name):
            continue
        if sc.type == "ua_seed":
            patterns = list(sc.patterns)
            if sc.path:
                patterns.extend(read_data_lines(base / sc.path))
            for pattern in patterns:
                note_ua(pattern, name, sc.tool, sc.classification)
            print(f"ua_seed {name}: {len(patterns)} patterns")
            continue
        throttle.wait()
        triples = parse_ua_feed(name, sc.format, source_text(sc, fetch_text_fn, base))
        if sc.format == "crawler":
            # Legitimate-crawler guard only: never a list source.
            guard_pats = crawler_guard_patterns(triples)
            crawler_guard.extend(guard_pats)
            print(f"crawler guard {name}: {len(guard_pats)} patterns")
            continue
        for pattern, tool, classification in triples:
            note_ua(pattern, name, tool, classification or sc.classification)
        print(f"ua_feed {name}: {len(triples)} patterns ({sc.format})")

    allowing = [
        e for e in collected.values() if not overlaps_any(e.published, allow_nets)
    ]
    if len(allowing) != len(collected):
        print(
            f"allowlist/special ranges removed "
            f"{len(collected) - len(allowing)} entries",
            file=sys.stderr,
        )
    by_key = {e.key: e for e in allowing}

    if label_nets:
        cleaned: dict[str, list[NetT]] = {}
        for cname, nets in sorted(label_nets.items()):
            kept_nets, _drop = remove_overlapping(
                collapse(widen_ipv4(nets)), allow_nets
            )
            kept_nets = collapse(widen_ipv4(kept_nets))
            if kept_nets:
                cleaned[cname] = kept_nets
        label_nets = order_label_nets(cleaned)
        print(
            f"list labels: {len(label_nets)} label(s) "
            f"from {', '.join(sorted(label_sources))}"
        )

    any_expand = "rdap" not in skip and any(
        lc.expand_min_hosts is not None for lc in cfg.lists.values()
    )
    rdap_cache = load_rdap_cache(base) if any_expand else {}
    bootstrap_cache = load_bootstrap_cache(base) if any_expand else {}
    lookup = (
        RdapLookup(
            # Production RDAP needs the hop-limited fetcher; tests inject
            # their own fetch.
            fetch_rdap_json if fetch is fetch_json else fetch,
            throttle,
            rdap_cache,
            today,
            rdap_cache_days,
            rdap_budget,
            sleeper,
            max_seconds=float(rdap_max_seconds),
            bootstrap_cache=bootstrap_cache,
        )
        if any_expand
        else None
    )

    cloud_nets: list[NetT] = []
    if lookup is not None and "clouds" not in skip:
        try:
            cloud_nets = cloud_ranges(fetch, fetch_text_fn, throttle, CLOUD_SPECS)
            print(f"cloud ranges: {len(cloud_nets)} prefixes loaded")
        except FetchError as e:
            print(
                f"warning: cloud range fetch failed ({e}); expansion not gated",
                file=sys.stderr,
            )

    list_nets: dict[str, list[NetT]] = {}
    entry_lists: dict[str, list[str]] = defaultdict(list)
    entry_expansion: dict[str, Expansion] = {}
    entry_expanded: dict[str, tuple[str, str]] = {}
    expansion_stats: Counter[str] = Counter()
    expansion_extra: Counter[str] = Counter()
    by_netname: Counter[str] = Counter()
    by_org: Counter[str] = Counter()

    def entry_group(entry: Collected, lc: ListCfg) -> Group:
        """RDAP group for one bare host IP; CIDR entries keep their prefix."""
        assert lookup is not None
        if entry.addr is None:
            return Group(entry.published, "published", None)
        return group_for(entry.addr, lookup(entry.addr), lc)

    def pre_resolve_groups() -> dict[str, Group]:
        """Resolve RDAP groups for every bare host once, concurrently.

        Bounded by the RDAP wall-clock cap: IPs past it fall back to
        the implicit group inside ``group_for``.
        """
        assert lookup is not None
        hosts = [
            e
            for e in allowing
            if e.addr is not None
            and any(
                lc.expand_min_hosts is not None and list_includes(e, lc, source_types)
                for lc in cfg.lists.values()
            )
        ]
        resolved = lookup.resolve_many([e.addr for e in hosts if e.addr is not None])
        groups: dict[str, Group] = {}
        for entry in hosts:
            assert entry.addr is not None
            reg = resolved.get(str(entry.addr))
            for lc in cfg.lists.values():
                if lc.expand_min_hosts is None or not list_includes(
                    entry, lc, source_types
                ):
                    continue
                groups[f"{entry.addr!s}|{lc.name}"] = group_for(entry.addr, reg, lc)
        return groups

    pre_groups: dict[str, Group] = {}

    for list_name, lc in cfg.lists.items():
        nets: list[NetT] = []
        members = [e for e in allowing if list_includes(e, lc, source_types)]
        if lc.expand_min_hosts is not None and lookup is not None:
            # First pass: resolve the RDAP group of every bare host IP
            # once for the whole run, concurrently under the wall-clock
            # cap. Entries already published as CIDRs are not hosts:
            # they are kept as-is and never counted toward a group.
            if not pre_groups:
                pre_groups.update(pre_resolve_groups())
            group_of: dict[str, Group] = {}
            for entry in members:
                if entry.addr is not None:
                    group_of[entry.key] = pre_groups.get(
                        f"{entry.addr!s}|{list_name}",
                        entry_group(entry, lc),
                    )
            host_groups: dict[str, list[str]] = defaultdict(list)
            for entry in members:
                if entry.key in group_of:
                    host_groups[str(group_of[entry.key].prefix)].append(entry.key)
            over_cloud: set[str] = set()
            for entry in members:
                if entry.key not in group_of:
                    continue
                if entry.addr is None:
                    continue
                exact = ip_network(entry.addr)
                if cloud_nets and overlaps_any(exact, cloud_nets):
                    over_cloud.add(entry.key)
                    print(
                        f"warning: {entry.key} overlaps a published cloud "
                        f"range; kept exact, excluded from expansion",
                        file=sys.stderr,
                    )
            for entry in members:
                if entry.key in over_cloud or entry.key not in group_of:
                    continue
                if cloud_nets and overlaps_any(group_of[entry.key].prefix, cloud_nets):
                    over_cloud.add(entry.key)
            expand_decision: dict[str, tuple[NetT, str, Group, int, list[str]]] = {}
            for entry in members:
                if entry.key not in group_of:
                    continue
                grp = group_of[entry.key]
                gkey = str(grp.prefix)
                hosts = host_groups.get(gkey, [])
                n_hosts = len(set(hosts))
                if entry.key in over_cloud:
                    expand_decision[entry.key] = (
                        entry.published,
                        (
                            "listed /24 only: overlaps published "
                            "cloud range, group not expanded"
                        ),
                        grp,
                        n_hosts,
                        sorted(set(hosts)),
                    )
                elif n_hosts >= lc.expand_min_hosts:
                    expand_decision[entry.key] = (
                        grp.prefix,
                        (
                            f"group {grp.prefix} ({grp.kind}) with {n_hosts} "
                            f"listed hosts blocked whole"
                        ),
                        grp,
                        n_hosts,
                        sorted(set(hosts)),
                    )
                else:
                    expand_decision[entry.key] = (
                        entry.published,
                        (
                            f"exact IP only: group {grp.prefix} ({grp.kind}) "
                            f"has {n_hosts} listed host(s), below "
                            f"expand_min_hosts={lc.expand_min_hosts}"
                        ),
                        grp,
                        n_hosts,
                        sorted(set(hosts)),
                    )
            seen_groups: set[str] = set()
            for entry in members:
                if entry.key in expand_decision:
                    chosen, reason, grp, n_hosts, member_keys = expand_decision[
                        entry.key
                    ]
                    if overlaps_any(chosen, allow_nets) and chosen != entry.published:
                        chosen, reason = (
                            entry.published,
                            ("as published: expanded prefix overlaps allowlist"),
                        )
                    entry_expanded[entry.key] = (str(chosen), reason)
                    reg = grp.registration or {}
                    exp = Expansion(
                        group=str(grp.prefix),
                        kind=grp.kind,
                        hosts=n_hosts,
                        members=member_keys,
                        netname=str(reg.get("netname") or ""),
                        org=str(reg.get("org") or ""),
                        country=str(reg.get("country") or ""),
                        registry=str(reg.get("registry") or ""),
                        range=str(reg.get("range") or ""),
                    )
                    entry_expansion[entry.key] = exp
                    gkey = str(grp.prefix)
                    if gkey not in seen_groups:
                        seen_groups.add(gkey)
                        blocked_whole = chosen == grp.prefix and (
                            entry.addr is None or chosen != ip_network(entry.addr)
                        )
                        if blocked_whole:
                            expansion_stats[list_name] += 1
                            extra = 0
                            for mk in member_keys:
                                m = next(e for e in members if e.key == mk)
                                if (
                                    m.addr is not None
                                    and ip_network(m.addr) != grp.prefix
                                ):
                                    extra += grp.prefix.num_addresses - 1
                            expansion_extra[list_name] += max(extra, 0)
                            netname = exp["netname"] or "(unknown)"
                            orgname = exp["org"] or "(unknown)"
                            by_netname[f"{list_name}:{netname}"] += 1
                            by_org[f"{list_name}:{orgname}"] += 1
                else:
                    chosen = entry.published
                nets.append(chosen)
                entry_lists[entry.key].append(list_name)
        else:
            for entry in members:
                nets.append(entry.published)
                entry_lists[entry.key].append(list_name)
        collapsed = collapse(widen_ipv4(nets))
        collapsed, _dropped = remove_overlapping(collapsed, allow_nets)
        collapsed = collapse(widen_ipv4(collapsed))
        list_nets[list_name] = collapsed

    for list_name, nets in list_nets.items():
        if not nets:
            raise SystemExit(
                f"list {list_name} has 0 prefixes; refusing to publish an empty list"
            )
        if len(nets) > max_prefixes:
            raise SystemExit(
                f"list {list_name} has {len(nets)} prefixes, over the cap "
                f"of {max_prefixes}; refusing to write"
            )

    loaded = load_previous(base)
    previous = {prefix_key(k): v for k, v in loaded.items()}
    previous_active = {k for k, v in previous.items() if v.get("lists")}
    entries: dict[str, Entry] = {}

    def valid_first(key: str) -> str:
        prev = previous.get(key, {})
        first = prev.get("first_seen")
        if isinstance(first, str):
            try:
                date.fromisoformat(first)
                return first
            except ValueError:
                pass
        return today_iso

    for key, entry in by_key.items():
        if key not in entry_lists:
            continue
        expanded_prefix, reason = entry_expanded.get(
            key, (str(entry.published), "as published")
        )
        rec = Entry(
            prefix=key,
            sources=sorted(entry.sources),
            classifications=dict(sorted(entry.classifications.items())),
            lists=sorted(entry_lists[key]),
            expanded_prefix=expanded_prefix,
            reason=reason,
            first_seen=valid_first(key),
            last_seen=today_iso,
        )
        exp_rec = entry_expansion.get(key)
        if exp_rec is not None:
            rec["expansion"] = exp_rec
        domains = oa_cdn_domains.get(entry.key)
        if domains:
            rec["domains"] = domains
        entries[key] = rec

    for raw_ip, domains in oa_cdn_domains.items():
        try:
            cdn_key = str(ip_network(ip_address(raw_ip)))
        except ValueError:
            continue
        if cdn_key in entries:
            entries[cdn_key].setdefault("domains", domains)
            continue
        prev = previous.get(cdn_key, {})
        first = prev.get("first_seen")
        first_seen = first if isinstance(first, str) else today_iso
        entries[cdn_key] = Entry(
            prefix=cdn_key,
            sources=[],
            classifications={},
            lists=[],
            expanded_prefix=cdn_key,
            reason="offensive.agency CDN host: IP shared, domains only",
            domains=domains,
            first_seen=first_seen,
            last_seen=today_iso,
        )

    cutoff = today - timedelta(days=retention)
    for key, prev in previous.items():
        if key in entries:
            continue
        last = prev.get("last_seen")
        keep = True
        if isinstance(last, str):
            try:
                keep = date.fromisoformat(last) >= cutoff
            except ValueError:
                keep = False
        if keep:
            record = Entry()
            for field_name in (
                "prefix",
                "sources",
                "classifications",
                "lists",
                "expanded_prefix",
                "reason",
                "expansion",
                "domains",
                "first_seen",
                "last_seen",
            ):
                if field_name in prev:
                    record[field_name] = prev[field_name]
            record["lists"] = []
            record.setdefault("prefix", key)
            entries[key] = record

    added = sorted(set(entry_lists) - set(previous))
    removed = sorted(previous_active - set(entry_lists))

    # --- User-Agent lists ---------------------------------------------------
    ua_allowlists: dict[str, list[str]] = {}
    for list_name, ulc in cfg.ua_lists.items():
        pats = read_data_lines(base / ulc.allowlist) if ulc.allowlist else []
        allow = list(pats)
        if list_name == "ua-offensive":
            allow = [*allow, *GENERIC_UA_MARKERS]
        ua_allowlists[list_name] = allow

    ua_list_patterns: dict[str, list[str]] = {}
    ua_entry_lists: dict[str, list[str]] = defaultdict(list)
    guard_lower = sorted({g.lower() for g in crawler_guard if g})
    guard_dropped = 0
    for list_name, ulc in cfg.ua_lists.items():
        picked: list[str] = []
        for pat in sorted(ua_collected):
            entry = ua_collected[pat]
            if not ua_list_includes(entry, ulc, source_types):
                continue
            if ulc.allowlist and ua_allowlist_matches(pat, ua_allowlists[list_name]):
                continue
            if list_name == "ua-offensive" and is_generic_client(pat):
                continue
            if list_name == "ua-offensive" and not _is_specific_pattern(pat):
                continue
            if (
                list_name == "ua-offensive"
                and guard_lower
                and _hits_crawler_guard(pat, guard_lower)
            ):
                guard_dropped += 1
                continue
            picked.append(pat)
            ua_entry_lists[pat].append(list_name)
        ua_list_patterns[list_name] = picked

    if guard_dropped:
        print(
            f"crawler guard: dropped {guard_dropped} pattern(s) matching legitimate crawlers"
        )
    ua_previous = load_previous(base, "ua-entries.json")
    ua_previous_active = {k for k, v in ua_previous.items() if v.get("lists")}

    def ua_valid_first(key: str) -> str:
        prev = ua_previous.get(key, {})
        first = prev.get("first_seen")
        if isinstance(first, str):
            try:
                date.fromisoformat(first)
                return first
            except ValueError:
                pass
        return today_iso

    ua_entries: dict[str, UaEntry] = {}
    for pat, entry in ua_collected.items():
        if pat not in ua_entry_lists:
            continue
        tool = ""
        for src in sorted(entry.tools):
            if entry.tools[src]:
                tool = entry.tools[src]
                break
        classification = ""
        for src in sorted(entry.classifications):
            if entry.classifications[src]:
                classification = entry.classifications[src]
                break
        ua_entries[pat] = UaEntry(
            pattern=pat,
            sources=sorted(entry.sources),
            tool=tool,
            classification=classification,
            lists=sorted(ua_entry_lists[pat]),
            first_seen=ua_valid_first(pat),
            last_seen=today_iso,
        )
    for key, prev in ua_previous.items():
        if key in ua_entries:
            continue
        last = prev.get("last_seen")
        keep = True
        if isinstance(last, str):
            try:
                keep = date.fromisoformat(last) >= cutoff
            except ValueError:
                keep = False
        if keep:
            record = UaEntry()
            for field_name in (
                "pattern",
                "sources",
                "tool",
                "classification",
                "lists",
                "first_seen",
                "last_seen",
            ):
                if field_name in prev:
                    record[field_name] = prev[field_name]
            record["lists"] = []
            record.setdefault("pattern", key)
            ua_entries[key] = record

    ua_added = sorted(set(ua_entry_lists) - set(ua_previous))
    ua_removed = sorted(ua_previous_active - set(ua_entry_lists))

    # --- SSH client-version lists ---------------------------------------
    ssh_list_patterns: dict[str, list[str]] = {}
    ssh_entry_lists: dict[str, list[str]] = defaultdict(list)
    for list_name, ulc in cfg.ssh_lists.items():
        picked: list[str] = []
        for pat in sorted(ssh_collected):
            entry = ssh_collected[pat]
            if not ua_list_includes(entry, ulc, source_types):
                continue
            picked.append(pat)
            ssh_entry_lists[pat].append(list_name)
        ssh_list_patterns[list_name] = picked

    ssh_previous = load_previous(base, "ssh-entries.json")
    ssh_previous_active = {k for k, v in ssh_previous.items() if v.get("lists")}

    def ssh_valid_first(key: str) -> str:
        prev = ssh_previous.get(key, {})
        first = prev.get("first_seen")
        if isinstance(first, str):
            try:
                date.fromisoformat(first)
                return first
            except ValueError:
                pass
        return today_iso

    ssh_entries: dict[str, UaEntry] = {}
    for pat, entry in ssh_collected.items():
        if pat not in ssh_entry_lists:
            continue
        tool = ""
        for src in sorted(entry.tools):
            if entry.tools[src]:
                tool = entry.tools[src]
                break
        classification = ""
        for src in sorted(entry.classifications):
            if entry.classifications[src]:
                classification = entry.classifications[src]
                break
        ssh_entries[pat] = UaEntry(
            pattern=pat,
            sources=sorted(entry.sources),
            tool=tool,
            classification=classification,
            lists=sorted(ssh_entry_lists[pat]),
            first_seen=ssh_valid_first(pat),
            last_seen=today_iso,
        )
    for key, prev in ssh_previous.items():
        if key in ssh_entries:
            continue
        last = prev.get("last_seen")
        keep = True
        if isinstance(last, str):
            try:
                keep = date.fromisoformat(last) >= cutoff
            except ValueError:
                keep = False
        if keep:
            record = UaEntry()
            for field_name in (
                "pattern",
                "sources",
                "tool",
                "classification",
                "lists",
                "first_seen",
                "last_seen",
            ):
                if field_name in prev:
                    record[field_name] = prev[field_name]
            record["lists"] = []
            record.setdefault("pattern", key)
            ssh_entries[key] = record

    ssh_added = sorted(set(ssh_entry_lists) - set(ssh_previous))
    ssh_removed = sorted(ssh_previous_active - set(ssh_entry_lists))

    ssh_by_source: Counter[str] = Counter()
    ssh_by_classification: Counter[str] = Counter()
    for entry in ssh_entries.values():
        if not entry.get("lists"):
            continue
        for src in entry.get("sources", []):
            ssh_by_source[src] += 1
        cls1 = entry.get("classification", "")
        if cls1:
            ssh_by_classification[cls1] += 1

    by_source: Counter[str] = Counter()
    by_classification: Counter[str] = Counter()
    for entry in entries.values():
        if not entry.get("lists"):
            continue
        for src in entry.get("sources", []):
            by_source[src] += 1
        for src, cls in entry.get("classifications", {}).items():
            if cls:
                by_classification[f"{src}:{cls}"] += 1
    by_list = {name: len(list_nets[name]) for name in cfg.lists}
    expansion_fp: dict[str, dict] = {}
    if fp_corpus:
        for _ln in cfg.lists:
            _h, _r = fp_rate(list_nets[_ln], fp_corpus)
            expansion_fp[_ln] = {"hits": _h, "rate": round(_r, 6)}
    ua_by_source: Counter[str] = Counter()
    ua_by_classification: Counter[str] = Counter()
    for entry in ua_entries.values():
        if not entry.get("lists"):
            continue
        for src in entry.get("sources", []):
            ua_by_source[src] += 1
        cls = entry.get("classification", "")
        if cls:
            for src in entry.get("sources", []):
                ua_by_classification[f"{src}:{cls}"] += 1

    # Empty UA/SSH lists must fail too: an empty regex renders "(?i:)",
    # which matches every User-Agent, and an empty SSH list silently
    # disables banner blocking. The IP lists above already refuse this.
    for list_name, pats in ua_list_patterns.items():
        if not pats:
            raise SystemExit(
                f"list {list_name} has 0 patterns; refusing to publish an empty list"
            )
        if len(pats) > max_prefixes:
            raise SystemExit(
                f"list {list_name} has {len(pats)} patterns, over the cap "
                f"of {max_prefixes}; refusing to write"
            )
    for list_name, pats in ssh_list_patterns.items():
        if not pats:
            raise SystemExit(
                f"list {list_name} has 0 patterns; refusing to publish an empty list"
            )
        if len(pats) > max_prefixes:
            raise SystemExit(
                f"list {list_name} has {len(pats)} patterns, over the cap "
                f"of {max_prefixes}; refusing to write"
            )

    stats = {
        "generated": today_iso,
        "lists": {name: {"prefixes": count} for name, count in by_list.items()},
        "by_source": dict(sorted(by_source.items())),
        "by_classification": dict(sorted(by_classification.items())),
        "added": added,
        "removed": removed,
        "added_count": len(added),
        "removed_count": len(removed),
        "total_active": sum(1 for e in entries.values() if e.get("lists")),
        "ua_lists": {
            name: {"patterns": len(pats)} for name, pats in ua_list_patterns.items()
        },
        "ua_by_source": dict(sorted(ua_by_source.items())),
        "ua_by_classification": dict(sorted(ua_by_classification.items())),
        "ua_added": ua_added,
        "ua_removed": ua_removed,
        "ua_added_count": len(ua_added),
        "ua_removed_count": len(ua_removed),
        "ua_total_active": sum(1 for e in ua_entries.values() if e.get("lists")),
        "ssh_lists": {
            name: {"patterns": len(pats)} for name, pats in ssh_list_patterns.items()
        },
        "ssh_by_source": dict(sorted(ssh_by_source.items())),
        "ssh_by_classification": dict(sorted(ssh_by_classification.items())),
        "ssh_added": ssh_added,
        "ssh_removed": ssh_removed,
        "ssh_added_count": len(ssh_added),
        "ssh_removed_count": len(ssh_removed),
        "ssh_total_active": sum(1 for e in ssh_entries.values() if e.get("lists")),
        "external": dict(sorted(external_stats.items())),
        "sources": dict(sorted(fp_stats.items())),
        "expansion_fp": expansion_fp,
        "fp_corpus": len(fp_corpus),
        "fp_threshold": FP_CORPUS_MAX_RATE,
        "offensive_agency": oa_stats,
        "list_labels": {
            name: {
                "prefixes": len(nets),
                "ipv4": sum(1 for n in nets if n.version == 4),
                "ipv6": sum(1 for n in nets if n.version == 6),
            }
            for name, nets in label_nets.items()
        },
        "rdap": {
            "cache_entries": len(rdap_cache) if lookup is not None else 0,
            "fetched": lookup.fetched if lookup is not None else 0,
            "cache_hits": lookup.hits if lookup is not None else 0,
            "budget_exhausted": lookup.budget_exhausted if lookup is not None else 0,
            "timed_out": lookup.timed_out if lookup is not None else 0,
            "budget": rdap_budget,
            "max_seconds": rdap_max_seconds,
            "cache_days": rdap_cache_days,
        },
        "expansion": {
            name: {
                "expanded_routes": expansion_stats.get(name, 0),
                "extra_addresses": expansion_extra.get(name, 0),
            }
            for name in cfg.lists
        },
        "by_netname": dict(sorted(by_netname.items())),
        "by_org": dict(sorted(by_org.items())),
    }

    def header_contributors(names: set[str]) -> list[tuple[str, str]]:
        """(source, attribution) pairs for every named contributor.

        Sources not in ``cfg.sources`` (an ``[external.*]`` entry or a
        stale name from a previous run) resolve through ``cfg.external``
        or to no attribution, never a silent omission.
        """
        pairs: list[tuple[str, str]] = []
        for src in sorted(names):
            sc = cfg.sources.get(src)
            if sc is not None:
                pairs.append((src, sc.attribution))
            elif src in cfg.external:
                pairs.append((src, cfg.external[src].attribution))
            else:
                pairs.append((src, ""))
        return pairs

    ip_list_sources: dict[str, set[str]] = defaultdict(set)
    for key, names in entry_lists.items():
        src_entry = by_key.get(key)
        if src_entry is None:
            continue
        for ln in names:
            ip_list_sources[ln].update(src_entry.sources)

    for list_name, lc in cfg.lists.items():
        nets = list_nets[list_name]
        header = list_header("IP", header_contributors(ip_list_sources[list_name]))
        if "txt" in lc.formats:
            (base / f"{list_name}.txt").write_text(
                header + "".join(f"{n}\n" for n in nets), encoding="utf-8"
            )
        if "nft" in lc.formats:
            set_name = lc.nft_set or list_name.replace("-", "_")
            (base / f"{list_name}.nft").write_text(
                render_nft(set_name, nets, header), encoding="utf-8"
            )
    if label_nets:
        lh = list_header(
            "IP (list labels)",
            header_contributors(label_sources),
        )
        (base / "list-labels.nft").write_text(
            render_nft_labeled(label_nets, lh), encoding="utf-8"
        )
        (base / "list-labels.txt").write_text(
            lh
            + "".join(
                f"# {cname}\n" + "".join(f"{n}\n" for n in nets)
                for cname, nets in label_nets.items()
            ),
            encoding="utf-8",
        )
    (base / "entries.json").write_text(
        json.dumps(entries, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    if lookup is not None:
        save_rdap_cache(base, rdap_cache)
        save_bootstrap_cache(base, lookup.bootstrap_cache)
    ua_list_sources: dict[str, set[str]] = defaultdict(set)
    for pat, names in ua_entry_lists.items():
        collected_entry = ua_collected.get(pat)
        if collected_entry is None:
            continue
        for ln in names:
            ua_list_sources[ln].update(collected_entry.sources)

    for list_name, ulc in cfg.ua_lists.items():
        pats = ua_list_patterns[list_name]
        header = list_header(
            "User-Agent", header_contributors(ua_list_sources[list_name])
        )
        if "txt" in ulc.formats:
            (base / f"{list_name}.txt").write_text(
                header + "".join(f"{p}\n" for p in pats), encoding="utf-8"
            )
        if "nginx" in ulc.formats:
            set_name = (
                "bad_ua"
                if list_name == "ua-offensive"
                else "bad_ua_" + list_name.replace("-", "_")
            )
            (base / f"{list_name}.nginx").write_text(
                render_nginx(pats, set_name, header), encoding="utf-8"
            )
        if "regex" in ulc.formats:
            (base / f"{list_name}.regex").write_text(
                render_regex(pats, header), encoding="utf-8"
            )
    if cfg.ua_lists:
        (base / "ua-entries.json").write_text(
            json.dumps(ua_entries, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    ssh_list_sources: dict[str, set[str]] = defaultdict(set)
    for pat, names in ssh_entry_lists.items():
        collected_entry = ssh_collected.get(pat)
        if collected_entry is None:
            continue
        for ln in names:
            ssh_list_sources[ln].update(collected_entry.sources)

    for list_name, ulc in cfg.ssh_lists.items():
        pats = ssh_list_patterns[list_name]
        header = list_header(
            "SSH client-version", header_contributors(ssh_list_sources[list_name])
        )
        if "txt" in ulc.formats:
            (base / f"{list_name}.txt").write_text(
                header + "".join(f"{pp}\n" for pp in pats), encoding="utf-8"
            )
    if cfg.ssh_lists:
        (base / "ssh-entries.json").write_text(
            json.dumps(ssh_entries, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    (base / "stats.json").write_text(
        json.dumps(stats, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    for list_name, nets in list_nets.items():
        print(f"{list_name}: {len(nets)} prefixes")
    print(f"added: {len(added)} removed: {len(removed)}")
    if lookup is not None:
        print(
            f"RDAP cache: {len(rdap_cache)} entries "
            f"(fetched {lookup.fetched} this run, {lookup.hits} cache hits, "
            f"{lookup.budget_exhausted} over budget, {lookup.timed_out} timed out)"
        )
    for list_name in cfg.lists:
        if expansion_stats.get(list_name):
            print(
                f"{list_name}: {expansion_stats[list_name]} expanded "
                f"routes (+{expansion_extra[list_name]} addresses)"
            )
    for list_name, pats in ua_list_patterns.items():
        print(f"{list_name}: {len(pats)} patterns")
    if cfg.ua_lists:
        print(f"ua added: {len(ua_added)} removed: {len(ua_removed)}")
    if cfg.ssh_lists:
        print(f"ssh added: {len(ssh_added)} removed: {len(ssh_removed)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
