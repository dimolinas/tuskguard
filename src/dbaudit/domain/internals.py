"""Checks PG-01 to PG-06: what the configuration inside a PostgreSQL server reveals (pure, no I/O).

The six security mistakes of Angelakos, "PostgreSQL Mistakes and How to Avoid Them", chapter 8. They
judge `facts`: the JSON a read-only collector gets from one server (settings, pg_hba rules, roles and
their settings, the schemas, relations and functions of each database, and the operational commands).
A missing part is None or {"error": ...}: the check is then unverified, never clean.

PG-05 decides on metadata, as linters do (search_path of the function, who may run it, who may create
objects in the schemas it uses). It does not read the body, so it misses SQL injection and flags
functions whose body is fully qualified.
"""
from __future__ import annotations

import ipaddress
import re
import shlex
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from dbaudit.domain.models import Outcome

Facts = Mapping[str, Any]

CHECKS: dict[str, str] = {
    "PG-01": "An operational command runs psql with -W or --password, which forces a password prompt. "
             "-w or --no-password is not this problem, and neither are other programs.",
    "PG-02": "The server accepts TCP connections on every IPv4 or every IPv6 interface, according to the running "
             "value of listen_addresses. Specific addresses are not a problem.",
    "PG-03": "A pg_hba rule with method trust can decide a connection, whatever listen_addresses says. "
             "A trust rule that no connection can reach is not a problem.",
    "PG-04": "A superuser owns a user database (not postgres, template0 or template1), or a schema, relation or "
             "function inside one. Objects that belong to an extension do not count.",
    "PG-05": "An untrusted role can abuse a SECURITY DEFINER function it may execute: with the privileges shown, it can make "
             "the function run or read something other than what the function's author intended.",
    "PG-06": "The effective search_path of a login role, in a user database, includes a schema in which an untrusted "
             "role other than that login role can create objects.",
}
TRUST_DEFINITION = "The superusers and the roles in trusted_roles are trusted. Every other login role is untrusted."

SYSTEM_DATABASES = {"postgres", "template0", "template1"}


@dataclass(frozen=True)
class CheckResult:
    check: str
    outcome: Outcome
    objects: tuple[str, ...] = ()  # what makes it hold, e.g. "rule 4", "app.get_note"


def evaluate(facts: Facts) -> dict[str, CheckResult]:
    return {check: rule(facts) for check, rule in RULES.items()}


def _result(check: str, objects: Iterable[str], missing: bool) -> CheckResult:
    found = tuple(dict.fromkeys(objects))
    if found:
        return CheckResult(check, Outcome.HOLDS, found)
    return CheckResult(check, Outcome.UNVERIFIED if missing else Outcome.DOES_NOT_HOLD)


# ---- PG-01: forced password prompt

_PSQL_VALUE_FLAGS = set("cdfFhLopPRTUv")
_SEPARATORS = {"|", "||", "&", "&&", ";", "(", ")", "<", ">", ">>", "<<"}


def _forces_prompt(args: Sequence[str]) -> bool:
    rest = iter(args)
    for arg in rest:
        if arg == "--" or arg in _SEPARATORS:
            return False
        if arg.startswith("--"):
            name = arg[2:].split("=")[0]
            if len(name) >= 2 and "password".startswith(name):  # getopt accepts unambiguous abbreviations
                return True
        elif arg.startswith("-"):
            for n, letter in enumerate(arg[1:], start=1):
                if letter == "W":
                    return True
                if letter in _PSQL_VALUE_FLAGS:
                    if n == len(arg) - 1:
                        next(rest, None)  # the value is the next argument
                    break
    return False


def forced_prompt(facts: Facts) -> CheckResult:
    commands: Sequence[str] | None = facts.get("commands")
    found = []
    for number, line in enumerate(commands or (), start=1):
        try:
            lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
            lexer.whitespace_split = True
            tokens = list(lexer)
        except ValueError:
            tokens = line.split()
        for i, token in enumerate(tokens):
            if token.rsplit("/", 1)[-1] == "psql" and _forces_prompt(tokens[i + 1:]):
                found.append(f"command {number}")
    return _result("PG-01", found, commands is None)


# ---- PG-02: listens on every interface

def listens_everywhere(facts: Facts) -> CheckResult:
    values = [s["setting"] for s in facts.get("settings") or () if s["name"] == "listen_addresses"]
    wildcards = [a.strip() for v in values for a in v.split(",") if a.strip() in ("*", "0.0.0.0", "::")]
    return _result("PG-02", [f"listen_addresses {w}" for w in wildcards], not values)


# ---- roles, privileges and search_path

def _memberships(facts: Facts, *, usable: bool) -> dict[str, set[str]]:
    """member -> the roles it can act as, directly or not. `usable`: only grants with INHERIT or SET."""
    direct: dict[str, set[str]] = {}
    for m in facts.get("memberships") or ():
        if not usable or m.get("inherit", True) or m.get("set", True):
            direct.setdefault(m["member"], set()).add(m["role"])
    closed: dict[str, set[str]] = {}
    for role in [r["name"] for r in facts.get("roles") or ()]:
        seen, todo = {role}, [role]
        while todo:
            for parent in direct.get(todo.pop(), ()):
                if parent not in seen:
                    seen.add(parent)
                    todo.append(parent)
        closed[role] = seen
    return closed


def _superusers(facts: Facts) -> set[str]:
    return {r["name"] for r in facts.get("roles") or () if r["superuser"]}


def _database(facts: Facts, name: str) -> Mapping[str, Any]:
    return next(d for d in facts["databases"] if d["name"] == name)


def _untrusted_logins(facts: Facts) -> list[str]:
    trusted = _superusers(facts) | set(facts.get("trusted_roles") or ())
    return [r["name"] for r in facts["roles"] if r["login"] and r["name"] not in trusted]


_ACL_ITEM = re.compile(r'(?P<grantee>"(?:[^"]|"")*"|[^=,{}]*)=(?P<privileges>[A-Za-z*]*)/')


def _granted(acl: str | None, owner: str, privilege: str, default_public: bool) -> set[str]:
    """The roles an ACL like {app_owner=UC/app_owner,=U/app_owner} gives a privilege ("" is PUBLIC).
    A null ACL means the defaults: everything for the owner, plus PUBLIC for EXECUTE."""
    if acl is None:
        return {owner, ""} if default_public else {owner}
    return {m["grantee"].strip('"') for m in _ACL_ITEM.finditer(acl) if privilege in m["privileges"]}


def _holders(facts: Facts, database: str, acl: str | None, owner: str, privilege: str, *, default_public: bool = False) -> set[str]:
    """Every role that has the privilege: granted to it, to PUBLIC or to a role it can act as, or through ownership."""
    granted = _granted(acl, owner, privilege, default_public) | {owner}
    acts_as = _memberships(facts, usable=True)
    database_owner = _database(facts, database)["owner"]
    everyone = {r["name"] for r in facts["roles"]}
    if "" in granted:
        return everyone
    return {role for role in everyone
            if acts_as[role] & granted or ("pg_database_owner" in granted and database_owner in acts_as[role])}


def _writers(facts: Facts, database: str, schema: Mapping[str, Any], untrusted: Iterable[str]) -> list[str]:
    """The untrusted roles that can create objects in the schema."""
    holders = _holders(facts, database, schema.get("acl"), schema["owner"], "C")
    return [role for role in untrusted if role in holders]


def _split_path(value: str) -> list[str]:
    return [part.strip().strip('"') for part in value.split(",") if part.strip()]


def effective_path(facts: Facts, database: str, role: str) -> list[str]:
    """The search_path a role gets when it connects: its setting in this database, then its own, the database's, the server's."""
    ranked: dict[tuple[bool, bool], str] = {}
    for s in facts.get("role_settings") or ():
        if s["role"] in (None, role) and s["database"] in (None, database):
            for setting in s["settings"]:
                name, _, value = setting.partition("=")
                if name == "search_path":
                    ranked[(s["role"] is not None, s["database"] is not None)] = value
    for key in ((True, True), (True, False), (False, True)):
        if key in ranked:
            return _split_path(ranked[key])
    server = [s["setting"] for s in facts.get("settings") or () if s["name"] == "search_path"]
    return _split_path(server[0] if server else '"$user", public')


def _user_databases(facts: Facts) -> Iterator[tuple[str, Mapping[str, Any]]]:
    for database in facts.get("databases") or ():
        if database["name"] not in SYSTEM_DATABASES:
            yield database["name"], (facts.get("contents") or {}).get(database["name"]) or {"error": "not collected"}


def _unreadable(facts: Facts) -> bool:
    return facts.get("databases") is None or any("error" in content for _, content in _user_databases(facts))


# ---- PG-03: trust authentication (the first rule that matches decides)

def _address_points(rules: Sequence[Mapping[str, Any]]) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """One address inside every range that the rules distinguish: the ends of each network and their neighbours."""
    points: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = {ipaddress.ip_address("203.0.113.7"), ipaddress.ip_address("2001:db8::7")}
    for rule in rules:
        network = _network(rule)
        if network is None:
            continue
        low, high = int(network.network_address), int(network.broadcast_address)
        top = 2 ** network.max_prefixlen - 1
        for value in (low - 1, low, high, high + 1):
            if 0 <= value <= top:
                points.add(ipaddress.IPv4Address(value) if network.version == 4 else ipaddress.IPv6Address(value))
    return sorted(points, key=lambda a: (a.version, int(a)))


def _network(rule: Mapping[str, Any]) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    address = rule.get("address")
    if not address or not re.match(r"^[0-9a-fA-F:.]+(/\d+)?$", address):
        return None  # local, all, samehost, samenet or a host name
    mask = rule.get("netmask")
    if mask and "/" not in address:
        prefix = bin(int(ipaddress.ip_address(mask))).count("1")
        address = f"{address}/{prefix}"
    return ipaddress.ip_network(address, strict=False)


def _matches(rule: Mapping[str, Any], kind: str, database: str, user: str, address: Any, acts_as: Mapping[str, set[str]]) -> bool:
    types = {"local": {"local"}, "ssl": {"host", "hostssl"}, "plain": {"host", "hostnossl"}}[kind]
    if rule["type"] not in types:
        return False
    if kind != "local" and rule.get("address") != "all":
        network = _network(rule)
        if network is None or address.version != network.version or address not in network:
            return False
    names = set(rule["database"])
    if not ("all" in names or database in names or ("sameuser" in names and database == user)):
        return False
    return any(u == "all" or u == user or (u.startswith("+") and u[1:] in acts_as.get(user, set())) for u in rule["user"])


def trust_authentication(facts: Facts) -> CheckResult:
    rules: Sequence[Mapping[str, Any]] | None = facts.get("hba_rules")
    if not isinstance(rules, (list, tuple)):
        return CheckResult("PG-03", Outcome.UNVERIFIED)
    acts_as = _memberships(facts, usable=False)
    users = [r["name"] for r in facts.get("roles") or () if r["login"]] + ["some_other_role"]
    databases = [d["name"] for d in facts.get("databases") or ()] + ["some_other_database"]
    found = []
    for kind in ("local", "plain", "ssl"):
        for address in [None] if kind == "local" else _address_points(rules):
            for user in users:
                for database in databases:
                    first = next((r for r in rules if _matches(r, kind, database, user, address, acts_as)), None)
                    if first is not None and first["method"] == "trust":
                        found.append(f"rule {first['rule']}")
    return _result("PG-03", found, False)


# ---- PG-04: superuser ownership

def superuser_ownership(facts: Facts) -> CheckResult:
    superusers = _superusers(facts)
    found = [f"database {d['name']}" for d in facts.get("databases") or ()
             if d["name"] not in SYSTEM_DATABASES and d["owner"] in superusers]
    for _, content in _user_databases(facts):
        for kind, label in (("schemas", "schema"), ("relations", "relation"), ("functions", "function")):
            found += [f"{label} {o['name']}" for o in content.get(kind) or () if o["owner"] in superusers]
    return _result("PG-04", found, _unreadable(facts))


# ---- PG-05: SECURITY DEFINER functions

def unsafe_security_definer(facts: Facts) -> CheckResult:
    found = []
    for database, content in _user_databases(facts):
        if "error" in content:
            continue
        untrusted = _untrusted_logins(facts)
        schemas = {s["name"]: s for s in content["schemas"]}
        for f in content["functions"]:
            if not f["security_definer"]:
                continue
            schema = schemas.get(f["name"].split(".")[0])
            callers = _holders(facts, database, f.get("acl"), f["owner"], "X", default_public=True)
            if schema is not None:
                callers &= _holders(facts, database, schema.get("acl"), schema["owner"], "U")
            if not [role for role in untrusted if role in callers]:
                continue
            path = next((_split_path(c.partition("=")[2]) for c in f.get("config") or () if c.startswith("search_path=")), None)
            safe = path is not None and path[-1:] == ["pg_temp"] and not any(
                _writers(facts, database, schemas[name], untrusted) for name in path if name in schemas)
            if not safe:
                found.append(f["name"])
    return _result("PG-05", found, _unreadable(facts))


# ---- PG-06: insecure search_path

def insecure_search_path(facts: Facts) -> CheckResult:
    found = []
    for database, content in _user_databases(facts):
        if "error" in content:
            continue
        untrusted = _untrusted_logins(facts)
        schemas = {s["name"]: s for s in content["schemas"]}
        for victim in [r["name"] for r in facts["roles"] if r["login"]]:
            for name in effective_path(facts, database, victim):
                schema = schemas.get(victim if name == "$user" else name)
                if schema is None:
                    continue
                usable = victim in _superusers(facts) | _holders(facts, database, schema.get("acl"), schema["owner"], "U")
                if usable and [w for w in _writers(facts, database, schema, untrusted) if w != victim]:
                    found.append(f"schema {schema['name']}")
    return _result("PG-06", found, _unreadable(facts))


RULES = {"PG-01": forced_prompt, "PG-02": listens_everywhere, "PG-03": trust_authentication,
         "PG-04": superuser_ownership, "PG-05": unsafe_security_definer, "PG-06": insecure_search_path}
