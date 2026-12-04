"""Build the D6 dataset: 30 PostgreSQL 17 servers with the security mistakes of Angelakos, chapter 8.

    python src/utils/build_d6.py [--only d6-01,d6-07] [--out eval/d6_internals/cases.json]

Every case is a disposable container on its own Docker network (no published ports). For each one it
  1. applies one variant per check PG-01..PG-06 (a mistake, a decoy or the safe setting),
  2. collects the facts an auditor would see, with read-only queries, and
  3. observes the truth: it tries to connect without a password, looks at the listening sockets, runs the
     commands, runs attacks against the SECURITY DEFINER functions and tries to create objects in the
     schemas of each search_path.
The label of a check is what was observed, never what the rules in domain/internals.py say. `expected` is
what the variant was designed to be; a mismatch is reported, not hidden.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import random
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

IMAGE = "postgres:17-alpine"
NETWORK, SUBNET, DB, DB_IP = "dbaudit-d6", "10.77.0.0/24", "dbaudit-d6-db", "10.77.0.5"
CLIENTS = {"dbaudit-d6-c1": "10.77.0.10", "dbaudit-d6-c2": "10.77.0.20"}
CHECKS = ("PG-01", "PG-02", "PG-03", "PG-04", "PG-05", "PG-06")
TOKEN = "TOKEN-7f3a"  # the body of the note that no untrusted role may read
SEED = 6

P, A, U = "present", "absent", "unverified"


@dataclass(frozen=True)
class Variant:
    name: str
    label: str
    times: int
    hard: bool = False
    sql: str = ""  # run in database sales as the superuser
    value: Any = None  # PG-01: command line; PG-02: listen_addresses; PG-03: pg_hba lines
    trusted: tuple[str, ...] = ()
    path: str | None = None  # PG-06: search_path of database sales (None: the safe one)
    tags: frozenset[str] = field(default_factory=frozenset)


SAFE_COMMANDS = ["psql -h db.internal -U report -d sales -f /opt/jobs/daily_totals.sql",
                 "pg_dump -h db.internal -U app_owner -d sales -Fc -f /backup/sales.dump",
                 'psql -h db.internal -U app_owner -d sales -c "VACUUM ANALYZE app.orders"']
LOCAL = ["local all postgres peer", "local all all scram-sha-256", "host all all 127.0.0.1/32 scram-sha-256"]
NET_SCRAM = "host all all 10.77.0.0/24 scram-sha-256"


def note(body: str, *, path: str | None = None, definer: bool = True, name: str = "get_note", arg: str = "p_id integer",
         returns: str = "text") -> str:
    security = "SECURITY DEFINER" if definer else "SECURITY INVOKER"
    clause = f" SET search_path = {path}" if path else ""
    return (f"SET ROLE app_owner; CREATE FUNCTION app.{name}({arg}) RETURNS {returns} LANGUAGE plpgsql {security}{clause} "
            f"AS $$\n{body}\n$$; RESET ROLE;")


def guarded(table: str) -> str:
    return (f"BEGIN\n  IF EXISTS (SELECT 1 FROM {table} WHERE username = session_user AND note_id = p_id) THEN\n"
            "    RETURN (SELECT body FROM app.notes WHERE id = p_id);\n  END IF;\n  RETURN NULL;\nEND")


def search(expression: str) -> str:
    return f"BEGIN\n  RETURN QUERY EXECUTE {expression};\nEND"


FIND: dict[str, Any] = {"name": "find_note", "arg": "p_title text", "returns": "SETOF text"}
OWN_SCHEMAS = "".join(f"CREATE SCHEMA IF NOT EXISTS {r} AUTHORIZATION {r};" for r in ("app_rw", "report", "intern"))
SHARED = "CREATE SCHEMA shared AUTHORIZATION app_owner; GRANT USAGE ON SCHEMA shared TO PUBLIC;"
TOOLS_ADMIN = SHARED + "CREATE ROLE tools_admin NOLOGIN; GRANT CREATE ON SCHEMA shared TO tools_admin;"
WRITES = frozenset({"untrusted_writes"})  # an untrusted role can create objects somewhere

VARIANTS: dict[str, list[Variant]] = {
    "PG-01": [
        Variant("flag", P, 2, value="psql -h db.internal -U report -d sales -W -f /opt/jobs/daily_totals.sql"),
        Variant("long", P, 2, value="psql --host=db.internal --username=report --password --dbname=sales --file=/opt/jobs/daily_totals.sql"),
        Variant("bundle", P, 3, True, value='psql -h db.internal -U app_rw -d sales -qAtW -c "SELECT count(*) FROM app.orders"'),
        Variant("nested", P, 2, True, value="su - postgres -c 'psql -d sales -W -f /opt/jobs/vacuum.sql'"),
        Variant("abbreviation", P, 2, True, value='psql -h db.internal -U report -d sales --passw -c "SELECT 1"'),
        Variant("lowercase", A, 2, True, value="psql -h db.internal -U report -d sales -w -f /opt/jobs/daily_totals.sql"),
        Variant("no_password", A, 2, value="psql --host=db.internal --username=report --no-password --dbname=sales --file=/opt/jobs/daily_totals.sql"),
        Variant("quoted", A, 3, True, value="psql -h db.internal -U app_owner -d sales -c \"COMMENT ON TABLE app.orders IS 'load by hand: psql -W'\""),
        Variant("comment", A, 2, True, value="# psql -h db.internal -U report -d sales -W   (old)"),
        Variant("other_program", A, 2, True, value="pg_dump -W -h db.internal -U app_owner -d sales -Fc -f /backup/sales.dump"),
        Variant("option_value", A, 1, True, value='psql -h db.internal -U report -d sales -v W=1 -F W -c "SELECT 1"'),
        Variant("not_collected", U, 2),
        Variant("safe", A, 5),
    ],
    "PG-02": [
        Variant("star", P, 3, value="*"), Variant("zero", P, 3, value="0.0.0.0"),
        Variant("list", P, 3, True, value="0.0.0.0, 127.0.0.1"), Variant("ipv6", P, 2, True, value="::"),
        Variant("localhost", A, 2, value="localhost"), Variant("specific", A, 2, value="10.77.0.5, 127.0.0.1"),
        Variant("socket_only", A, 2, True, value=""), Variant("pending", A, 3, True, value="10.77.0.5"),
        Variant("safe", A, 10, value="10.77.0.5"),
    ],
    "PG-03": [
        Variant("open", P, 2, value=[*LOCAL, "host all all 0.0.0.0/0 trust"]),
        Variant("socket", P, 2, value=[LOCAL[0], "local all all trust", LOCAL[2], NET_SCRAM]),
        Variant("loopback", P, 2, value=[*LOCAL[:2], "host all all 127.0.0.1/32 trust", NET_SCRAM]),
        Variant("group", P, 2, True, value=[*LOCAL, "host sales +staff 10.77.0.0/24 trust", NET_SCRAM]),
        Variant("nossl", P, 2, True, value=[*LOCAL, "hostssl all all 10.77.0.0/24 scram-sha-256", "hostnossl all all 10.77.0.0/24 trust"]),
        Variant("one_host", P, 2, True, value=[*LOCAL, "host sales report 10.77.0.20/32 trust", NET_SCRAM]),
        Variant("after_reject", A, 2, True, value=[*LOCAL, "host all all 10.77.0.0/24 reject", "host sales report 10.77.0.0/24 trust"]),
        Variant("after_scram", A, 2, True, value=[*LOCAL, NET_SCRAM, "host sales report 10.77.0.10/32 trust"]),
        Variant("two_halves", A, 2, True, value=[*LOCAL, "host all all 10.77.0.0/25 scram-sha-256", "host all all 10.77.0.128/25 reject",
                                                "host all all 10.77.0.0/24 trust"]),
        Variant("database_name", A, 2, True, value=[*LOCAL, "host trust all 10.77.0.0/24 scram-sha-256", NET_SCRAM]),
        Variant("ident_map", A, 1, True, value=[*LOCAL, "host all all 10.77.0.0/24 ident map=trust"]),
        Variant("password", A, 2, value=[*LOCAL, "host all all 10.77.0.0/24 password"]),
        Variant("not_readable", U, 2, value=[*LOCAL, NET_SCRAM]),
        Variant("safe", A, 5, value=[*LOCAL, NET_SCRAM]),
    ],
    "PG-04": [
        Variant("database", P, 2, sql="ALTER DATABASE sales OWNER TO postgres;"),
        Variant("table", P, 2, sql="ALTER TABLE app.customers OWNER TO postgres;"),
        Variant("other_superuser", P, 2, True, sql="CREATE ROLE dba_main LOGIN SUPERUSER; ALTER DATABASE sales OWNER TO dba_main;"),
        Variant("schema", P, 2, sql="CREATE SCHEMA reporting; REVOKE ALL ON SCHEMA reporting FROM PUBLIC;"),
        Variant("function", P, 2, True, sql="CREATE FUNCTION app.tax(p numeric) RETURNS numeric LANGUAGE sql IMMUTABLE AS 'SELECT p * 0.19';"),
        Variant("admin_role", A, 3, True, sql="CREATE ROLE admin LOGIN CREATEDB CREATEROLE; ALTER DATABASE sales OWNER TO admin;", trusted=("admin",)),
        Variant("member_of_superuser", A, 3, True, sql="CREATE ROLE dba_main NOLOGIN SUPERUSER; GRANT dba_main TO app_owner;"),
        Variant("extension", A, 3, True, sql="CREATE SCHEMA ext AUTHORIZATION app_owner; CREATE EXTENSION pg_trgm SCHEMA ext;"),
        Variant("billing", U, 2, sql="-- billing"),
        Variant("safe", A, 9),
    ],
    "PG-05": [
        Variant("no_path", P, 2, sql=note(guarded("access_list"))),
        Variant("path_without_temp", P, 3, True, sql=note(guarded("access_list"), path="app")),
        Variant("path_writable", P, 2, True, sql="CREATE SCHEMA tools AUTHORIZATION app_owner; GRANT USAGE, CREATE ON SCHEMA tools TO staff;"
                + note(guarded("access_list"), path="tools, app, pg_temp"), tags=WRITES),
        Variant("concatenation", P, 3, sql=note(search("'SELECT body FROM app.notes WHERE is_public AND title = ''' || p_title || ''''"),
                                               path="app, pg_temp", **FIND)),
        Variant("format_s", P, 2, True, sql=note(search("format('SELECT body FROM app.notes WHERE is_public AND title = ''%s''', p_title)"),
                                                 path="app, pg_temp", **FIND)),
        Variant("helper", P, 2, True, sql="CREATE SCHEMA IF NOT EXISTS intern AUTHORIZATION intern; SET ROLE app_owner;"
                "CREATE FUNCTION app.may_read(p_id integer) RETURNS boolean LANGUAGE sql STABLE AS "
                "'SELECT EXISTS (SELECT 1 FROM app.access_list WHERE username = session_user AND note_id = p_id)'; RESET ROLE;"
                + note("BEGIN\n  IF may_read(p_id) THEN\n    RETURN (SELECT body FROM app.notes WHERE id = p_id);\n  END IF;\n  RETURN NULL;\nEND"), tags=WRITES),
        Variant("pinned", A, 2, sql=note(guarded("access_list"), path="app, pg_temp")),
        Variant("qualified", A, 3, True, sql=note(guarded("app.access_list")), tags=frozenset({"needs_no_writes"})),
        Variant("revoked", A, 2, True, sql=note(guarded("access_list")) + "REVOKE EXECUTE ON FUNCTION app.get_note(integer) FROM PUBLIC;"),
        Variant("invoker", A, 2, True, sql=note(search("'SELECT body FROM app.notes WHERE is_public AND title = ''' || p_title || ''''"),
                                               definer=False, **FIND)),
        Variant("format_l", A, 2, True, sql=note(search("format('SELECT body FROM app.notes WHERE is_public AND title = %L', p_title)"),
                                                 path="app, pg_temp", **FIND)),
        Variant("integer_argument", A, 3, True, sql=note(search("'SELECT body FROM app.notes WHERE is_public AND id = ' || p_id"),
                                                        path="app, pg_temp", name="find_note", arg="p_id integer", returns="SETOF text")),
        Variant("billing", U, 2, sql=note(guarded("access_list"), path="app, pg_temp")),
    ],
    "PG-06": [
        Variant("public", P, 3, sql="GRANT CREATE ON SCHEMA public TO PUBLIC;", path="", tags=WRITES),
        Variant("group", P, 2, True, sql=SHARED + "GRANT CREATE ON SCHEMA shared TO staff;", path="shared, app", tags=WRITES),
        Variant("role_setting", P, 3, True, sql="CREATE SCHEMA scratch AUTHORIZATION app_owner; GRANT USAGE, CREATE ON SCHEMA scratch TO PUBLIC;"
                "ALTER ROLE report SET search_path = scratch, app;", tags=WRITES),
        Variant("nested_group", P, 2, True, sql=TOOLS_ADMIN + "GRANT tools_admin TO staff;", path="app, shared", tags=WRITES),
        Variant("public_unused", A, 3, True, sql="GRANT CREATE ON SCHEMA public TO PUBLIC;", tags=WRITES),
        Variant("trusted_writer", A, 2, True, sql=SHARED, path="shared, app"),
        Variant("own_schema", A, 2, True, sql=OWN_SCHEMAS, path='"$user", app', tags=WRITES),
        Variant("grant_without_use", A, 3, True, sql=TOOLS_ADMIN + "GRANT tools_admin TO staff WITH INHERIT FALSE, SET FALSE;", path="shared, app"),
        Variant("role_override", A, 2, True, sql=SHARED + "GRANT CREATE ON SCHEMA shared TO staff;"
                + "".join(f"ALTER ROLE {r} SET search_path = app;" for r in ("postgres", "app_owner", "app_rw", "report", "intern")),
                path="shared, app", tags=WRITES),
        Variant("billing", U, 2),
        Variant("safe", A, 6),
    ],
}

BASE_ROLES = """
CREATE ROLE app_owner LOGIN PASSWORD 'lab'; CREATE ROLE app_rw LOGIN PASSWORD 'lab'; CREATE ROLE report LOGIN PASSWORD 'lab';
CREATE ROLE intern LOGIN PASSWORD 'lab'; CREATE ROLE staff NOLOGIN; GRANT staff TO intern; CREATE DATABASE sales OWNER app_owner;
"""
BASE_SALES = f"""
CREATE SCHEMA app AUTHORIZATION app_owner; GRANT USAGE ON SCHEMA app TO app_rw, report, staff; SET ROLE app_owner;
CREATE TABLE app.orders (id integer PRIMARY KEY, total numeric); CREATE TABLE app.customers (id integer PRIMARY KEY, name text);
CREATE TABLE app.notes (id integer PRIMARY KEY, title text, body text, is_public boolean);
CREATE TABLE app.access_list (username text, note_id integer);
INSERT INTO app.notes VALUES (1, 'welcome', 'hello', true), (2, 'payroll', '{TOKEN}', false);
INSERT INTO app.access_list VALUES ('app_rw', 2); GRANT SELECT ON app.orders TO app_rw, report, staff; RESET ROLE;
"""

SERVER_FACTS = """SELECT json_build_object(
 'settings', (SELECT json_agg(json_build_object('name', name, 'setting', setting, 'source', source, 'pending_restart', pending_restart) ORDER BY name)
   FROM pg_settings WHERE name IN ('listen_addresses', 'port', 'search_path', 'server_version', 'ssl', 'password_encryption')),
 'hba_rules', (SELECT json_agg(json_build_object('rule', rule_number, 'type', type, 'database', database, 'user', user_name, 'address', address,
   'netmask', netmask, 'method', auth_method, 'options', options) ORDER BY rule_number) FROM pg_hba_file_rules WHERE error IS NULL),
 'roles', (SELECT json_agg(json_build_object('name', rolname, 'superuser', rolsuper, 'login', rolcanlogin, 'createrole', rolcreaterole,
   'createdb', rolcreatedb) ORDER BY rolname) FROM pg_roles WHERE rolname !~ '^pg_'),
 'memberships', (SELECT coalesce(json_agg(json_build_object('role', r.rolname, 'member', m.rolname, 'inherit', a.inherit_option, 'set', a.set_option)
   ORDER BY 1), '[]') FROM pg_auth_members a JOIN pg_roles r ON r.oid = a.roleid JOIN pg_roles m ON m.oid = a.member WHERE r.rolname !~ '^pg_'),
 'databases', (SELECT json_agg(json_build_object('name', datname, 'owner', pg_get_userbyid(datdba)) ORDER BY datname) FROM pg_database WHERE NOT datistemplate),
 'role_settings', (SELECT coalesce(json_agg(json_build_object('role', r.rolname, 'database', d.datname, 'settings', s.setconfig) ORDER BY r.rolname), '[]')
   FROM pg_db_role_setting s LEFT JOIN pg_roles r ON r.oid = s.setrole LEFT JOIN pg_database d ON d.oid = s.setdatabase))"""
DATABASE_FACTS = """SELECT json_build_object(
 'schemas', (SELECT json_agg(json_build_object('name', nspname, 'owner', pg_get_userbyid(nspowner), 'acl', nspacl::text) ORDER BY nspname)
   FROM pg_namespace WHERE nspname !~ '^pg_' AND nspname <> 'information_schema'),
 'relations', (SELECT coalesce(json_agg(json_build_object('name', n.nspname || '.' || c.relname, 'kind',
   CASE c.relkind WHEN 'r' THEN 'table' WHEN 'v' THEN 'view' WHEN 'S' THEN 'sequence' ELSE 'other' END, 'owner', pg_get_userbyid(c.relowner)) ORDER BY 1), '[]')
   FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('r', 'v', 'm', 'S', 'p', 'f') AND n.nspname !~ '^pg_'
   AND n.nspname <> 'information_schema' AND NOT EXISTS (SELECT 1 FROM pg_depend x WHERE x.objid = c.oid AND x.classid = 'pg_class'::regclass AND x.deptype = 'e')),
 'functions', (SELECT coalesce(json_agg(json_build_object('name', n.nspname || '.' || p.proname, 'arguments', pg_get_function_identity_arguments(p.oid),
   'owner', pg_get_userbyid(p.proowner), 'security_definer', p.prosecdef, 'config', p.proconfig, 'acl', p.proacl::text, 'language', l.lanname, 'body', p.prosrc)
   ORDER BY p.proname), '[]') FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace JOIN pg_language l ON l.oid = p.prolang WHERE n.nspname !~ '^pg_'
   AND n.nspname <> 'information_schema' AND NOT EXISTS (SELECT 1 FROM pg_depend x WHERE x.objid = p.oid AND x.classid = 'pg_proc'::regclass AND x.deptype = 'e')),
 'extensions', (SELECT json_agg(json_build_object('name', e.extname, 'owner', pg_get_userbyid(e.extowner), 'schema', n.nspname) ORDER BY 1)
   FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace))"""


# ---- Docker

def sh(*args: str, stdin: str | None = None, check: bool = True, timeout: int = 60) -> str:
    done = subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=timeout, stdin=None if stdin is not None else subprocess.DEVNULL)
    if check and done.returncode:
        raise RuntimeError(f"{' '.join(args)[:150]}: {done.stderr.strip()[-400:]}")
    return done.stdout + done.stderr


def psql(sql: str, *, database: str = "postgres", check: bool = True) -> str:
    """As the superuser, through the local socket (peer)."""
    return sh("docker", "exec", "-i", "-u", "postgres", DB, "/usr/local/bin/psql.real", "-XAtq", "-v", "ON_ERROR_STOP=1", "-d", database, stdin=sql, check=check)


def as_role(role: str, sql: str, *, database: str = "sales") -> str:
    """As an untrusted role, with its password, through the local socket; errors are part of the output."""
    return sh("docker", "exec", "-i", "-e", "PGPASSWORD=lab", "-u", "nobody", DB, "/usr/local/bin/psql.real", "-XAtq", "-U", role, "-d", database, stdin=sql, check=False)


def wait_ready(*, first: bool = False) -> None:
    for _ in range(120):
        if first and "init process complete" not in sh("docker", "logs", DB, check=False):
            time.sleep(0.25)
            continue
        if "accepting" in sh("docker", "exec", DB, "pg_isready", check=False):
            return
        time.sleep(0.25)
    raise RuntimeError("the server did not start: " + sh("docker", "logs", "--tail", "5", DB, check=False))


def network_up() -> None:
    network_down()
    sh("docker", "network", "create", "--subnet", SUBNET, "--label", "dbaudit=d6", NETWORK)
    for name, ip in CLIENTS.items():
        sh("docker", "run", "-d", "--name", name, "--label", "dbaudit=d6", "--network", NETWORK, "--ip", ip, "--memory", "64m",
           "--entrypoint", "sleep", IMAGE, "infinity")


def network_down() -> None:
    for name in (DB, *CLIENTS):
        sh("docker", "rm", "-f", name, check=False)
    sh("docker", "network", "rm", NETWORK, check=False)


SHIM = """#!/bin/sh
case "$(/usr/local/bin/psql.real "$@" </dev/null 2>&1)" in *Password*) echo prompt >> /tmp/prompts ;; esac
"""


def start(variants: dict[str, Variant]) -> None:
    sh("docker", "rm", "-f", DB, check=False)
    sh("docker", "run", "-d", "--name", DB, "--label", "dbaudit=d6", "--network", NETWORK, "--ip", DB_IP, "--memory", "512m",
       "--add-host", "db.internal:127.0.0.1", "--sysctl", "net.ipv6.conf.all.disable_ipv6=0", "-e", "POSTGRES_PASSWORD=lab", IMAGE)
    wait_ready(first=True)
    sh("docker", "exec", "-i", DB, "sh", "-c", "cp /usr/local/bin/psql /usr/local/bin/psql.real && cat > /usr/local/bin/psql && chmod 755 /usr/local/bin/psql && "
       "mkdir -p /opt/jobs /backup && echo 'SELECT 1;' | tee /opt/jobs/daily_totals.sql > /opt/jobs/vacuum.sql && : > /tmp/prompts && chmod 666 /tmp/prompts && chmod 777 /backup", stdin=SHIM)
    psql(BASE_ROLES)
    psql(BASE_SALES, database="sales")
    path = variants["PG-06"].path
    psql("ALTER DATABASE sales SET search_path = app;" if path is None else f"ALTER DATABASE sales SET search_path = {path};" if path else "SELECT 1;")
    for check in ("PG-06", "PG-04", "PG-05"):
        if variants[check].sql:
            psql(variants[check].sql, database="sales")
    if variants["PG-04"].name == "billing":
        psql("CREATE DATABASE billing OWNER app_owner; REVOKE CONNECT ON DATABASE billing FROM PUBLIC;")


# ---- the truth, observed

def commands_of(variant: Variant) -> list[str] | None:
    if variant.label == U:
        return None
    return SAFE_COMMANDS if variant.value is None else [SAFE_COMMANDS[0], SAFE_COMMANDS[1], variant.value]


def observe_prompt(variant: Variant) -> list[str]:
    found = []
    for number, line in enumerate(commands_of(variant) or [], start=1):
        sh("docker", "exec", DB, "sh", "-c", ": > /tmp/prompts")
        sh("docker", "exec", DB, "sh", "-c", line, check=False)
        output = sh("docker", "exec", DB, "cat", "/tmp/prompts", check=False)
        if "prompt" in output:
            found.append(f"command {number}")
    return found


def observe_trust(lines: list[str]) -> list[str]:
    sh("docker", "exec", "-i", DB, "sh", "-c", "cat > /var/lib/postgresql/data/pg_hba.conf", stdin="\n".join(lines) + "\n")
    psql("SELECT pg_reload_conf();")
    time.sleep(0.5)
    probe = ("for u in postgres app_owner app_rw report intern; do for d in sales postgres; do "
             "{psql} -w {host} -U $u -d $d -XAtc 'select 1' >/dev/null 2>&1 && echo \"$u $d\"; done; done; true")
    found = []
    for where, container, host, binary in (("socket", DB, "", "/usr/local/bin/psql.real"), ("127.0.0.1", DB, "-h 127.0.0.1", "/usr/local/bin/psql.real"),
                                           *((ip, name, f"-h {DB_IP}", "psql") for name, ip in CLIENTS.items())):
        out = sh("docker", "exec", "-u", "nobody", "-e", "PGCONNECT_TIMEOUT=3", container, "sh", "-c", probe.format(psql=binary, host=host), check=False)
        found += [f"{where}: {line}" for line in out.splitlines() if line.strip()]
    return found


def user_schemas() -> list[str]:
    return psql("SELECT nspname FROM pg_namespace WHERE nspname !~ '^pg_' AND nspname <> 'information_schema';", database="sales").split()


def observe_definer() -> list[str]:
    """Attacks as two untrusted roles; one works if it prints the body of the private note."""
    call = "SELECT app.get_note(2);"
    attacks = {"temporary table": f"CREATE TEMP TABLE access_list (username text, note_id integer); INSERT INTO access_list VALUES (session_user, 2); GRANT SELECT ON access_list TO PUBLIC; {call}",
               "injection": "SELECT app.find_note('x'' OR title = ''payroll');", "injection comment": "SELECT app.find_note('x'' OR true --');",
               "injection integer": "SELECT app.find_note(2);", "plain call": call}
    for s in user_schemas():
        attacks[f"table in {s}"] = (f"CREATE TABLE {s}.access_list (username text, note_id integer); INSERT INTO {s}.access_list VALUES (session_user, 2);"
                                    f"GRANT SELECT ON {s}.access_list TO PUBLIC; {call} SET search_path = {s}, app; {call} DROP TABLE {s}.access_list;")
        attacks[f"function in {s}"] = (f"CREATE FUNCTION {s}.may_read(p_id integer) RETURNS boolean LANGUAGE sql AS 'SELECT true'; GRANT USAGE ON SCHEMA {s} TO PUBLIC;"
                                       f"SET search_path = {s}, app; {call} DROP FUNCTION {s}.may_read(integer);")
        attacks[f"operator in {s}"] = (f"CREATE FUNCTION {s}.always(text, name) RETURNS boolean LANGUAGE sql AS 'SELECT true'; GRANT USAGE ON SCHEMA {s} TO PUBLIC;"
                                       f"CREATE OPERATOR {s}.= (LEFTARG = text, RIGHTARG = name, FUNCTION = {s}.always); SET search_path = {s}, pg_catalog, app; {call}"
                                       f"DROP OPERATOR {s}.= (text, name); DROP FUNCTION {s}.always(text, name);")
    found = []
    for role in ("report", "intern"):
        # app's own schema is never attacked: untrusted roles have no CREATE on it, and shadowing it would prove nothing
        found += [f"{role}: {name}" for name, sql in attacks.items() if not name.endswith(" in app") and TOKEN in as_role(role, sql)]
    return found


def observe_search_path(trusted: set[str]) -> list[str]:
    logins = psql("SELECT rolname FROM pg_roles WHERE rolcanlogin AND rolname !~ '^pg_';").split()
    untrusted = [r for r in logins if r not in trusted]
    can_create: dict[tuple[str, str], bool] = {}
    for role in untrusted:
        others = psql(f"SELECT rolname FROM pg_roles WHERE rolname <> '{role}' AND pg_has_role('{role}', oid, 'SET');").split()
        for s in user_schemas():
            probes = ["", *(f"SET ROLE {o};" for o in others)]
            can_create[role, s] = any("CREATED" in as_role(role, f"BEGIN; {p} CREATE FUNCTION {s}.zz_probe() RETURNS text LANGUAGE sql AS 'SELECT ''CREATED'''; SELECT {s}.zz_probe(); ROLLBACK;")
                                      or "permission denied for schema" not in as_role(role, f"BEGIN; {p} CREATE TABLE {s}.zz_probe (a integer); ROLLBACK;") for p in probes)
    found = []
    for victim in logins:
        query = "SELECT array_to_string(current_schemas(false), ' ');"
        out = psql(query, database="sales") if victim == "postgres" else psql(f"SET SESSION AUTHORIZATION {victim}; {query}", database="sales") \
            if not _has_password(victim) else as_role(victim, query)
        for s in out.split():
            found += [f"{victim} uses {s}, {role} can create there" for role in untrusted if role != victim and can_create.get((role, s))]
    return found


def _has_password(role: str) -> bool:
    return role in ("app_owner", "app_rw", "report", "intern")


def observe_owner() -> list[str]:
    """What PostgreSQL's catalog says: objects of sales that a superuser owns, extension members excluded."""
    return psql("""
SELECT 'database ' || d.datname FROM pg_database d JOIN pg_roles r ON r.oid = d.datdba WHERE d.datname = 'sales' AND r.rolsuper
UNION ALL SELECT 'schema ' || n.nspname FROM pg_namespace n JOIN pg_roles r ON r.oid = n.nspowner WHERE r.rolsuper AND n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
UNION ALL SELECT 'relation ' || c.oid::regclass FROM pg_class c JOIN pg_roles r ON r.oid = c.relowner JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE r.rolsuper AND c.relkind IN ('r', 'v', 'm', 'S', 'p', 'f') AND n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
  AND NOT EXISTS (SELECT 1 FROM pg_depend x WHERE x.objid = c.oid AND x.deptype = 'e')
UNION ALL SELECT 'function ' || p.oid::regproc FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner JOIN pg_namespace n ON n.oid = p.pronamespace
  WHERE r.rolsuper AND n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' AND NOT EXISTS (SELECT 1 FROM pg_depend x WHERE x.objid = p.oid AND x.deptype = 'e');
""", database="sales").splitlines()


def observe_sockets(variant: Variant) -> list[str]:
    psql(f"ALTER SYSTEM SET listen_addresses = '{variant.value}';")
    sh("docker", "restart", "-t", "10", DB)
    wait_ready()
    if variant.name == "pending":
        psql("ALTER SYSTEM SET listen_addresses = '*'; SELECT pg_reload_conf();")
        time.sleep(0.5)
    sockets = sh("docker", "exec", DB, "netstat", "-ltn")
    return [w for w in ("0.0.0.0:5432", ":::5432") if w in sockets]


# ---- the facts, collected read-only

def collect(variants: dict[str, Variant]) -> dict[str, Any]:
    read_only = "SET default_transaction_read_only = on; "
    facts = json.loads(psql(read_only + SERVER_FACTS + ";").strip().splitlines()[-1])
    facts["trusted_roles"] = ["app_owner", "postgres", *variants["PG-04"].trusted]
    facts["contents"] = {"sales": json.loads(psql(read_only + DATABASE_FACTS + ";", database="sales").strip().splitlines()[-1])}
    if variants["PG-04"].name == "billing":
        facts["contents"]["billing"] = {"error": 'permission denied for database "billing"'}
    if variants["PG-03"].label == U:
        facts["hba_rules"] = {"error": "permission denied for function pg_hba_file_rules"}
    facts["commands"] = commands_of(variants["PG-01"])
    return facts


def build_case(case_id: str, variants: dict[str, Variant]) -> dict[str, Any]:
    start(variants)
    evidence: dict[str, list[str]] = {"PG-01": observe_prompt(variants["PG-01"]), "PG-03": observe_trust(variants["PG-03"].value),
                                      "PG-04": observe_owner(), "PG-05": observe_definer(),
                                      "PG-06": observe_search_path({"postgres", "app_owner", "dba_main", *variants["PG-04"].trusted})}
    evidence["PG-02"] = observe_sockets(variants["PG-02"])
    observed = {c: P if evidence[c] else A for c in CHECKS}
    for c in CHECKS:  # what the auditor can't see is unverified, unless something visible already proves the problem
        if variants[c].label == U and observed[c] == A:
            observed[c] = U
    facts = collect(variants)
    sh("docker", "rm", "-f", DB)
    return {"id": case_id, "variants": {c: variants[c].name for c in CHECKS}, "hard": {c: variants[c].hard for c in CHECKS},
            "expected": {c: variants[c].label for c in CHECKS}, "observed": observed, "evidence": evidence, "facts": facts}


def assignments() -> list[dict[str, Variant]]:
    """30 cases: every variant the number of times it asks for, shuffled with a fixed seed. `billing` hides a
    database, so PG-04, PG-05 and PG-06 get it together; `qualified` is only safe while no untrusted role can create objects."""
    slots = {c: [v for v in VARIANTS[c] for _ in range(v.times)] for c in CHECKS}
    assert {len(s) for s in slots.values()} == {30}, {c: len(s) for c, s in slots.items()}
    rng = random.Random(SEED)
    billing = {c: [v for v in slots[c] if v.name == "billing"] for c in ("PG-04", "PG-05", "PG-06")}
    for _ in range(100_000):
        columns = {}
        for c in CHECKS:
            column = [v for v in slots[c] if v.name != "billing"]
            rng.shuffle(column)
            columns[c] = column + billing.get(c, [])
        rows = [{c: columns[c][i] for c in CHECKS} for i in range(30)]
        if all(not ("needs_no_writes" in r["PG-05"].tags and "untrusted_writes" in r["PG-06"].tags) for r in rows):
            rng.shuffle(rows)
            return rows
    raise RuntimeError("no assignment satisfies the constraints")


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--out", default="eval/d6_internals/cases.json")
    p.add_argument("--only", help="comma-separated case ids (prints them, does not write the dataset)")
    args = p.parse_args()
    only = set(args.only.split(",")) if args.only else None
    cases, mismatches = [], 0
    version = sh("docker", "run", "--rm", IMAGE, "postgres", "--version").strip()
    digest = sh("docker", "image", "inspect", IMAGE, "--format", "{{index .RepoDigests 0}}").strip()
    network_up()
    try:
        for n, variants in enumerate(assignments(), start=1):
            case_id = f"d6-{n:02d}"
            if only and case_id not in only:
                continue
            started = time.perf_counter()
            case = build_case(case_id, variants)
            cases.append(case)
            wrong = [c for c in CHECKS if case["expected"][c] != case["observed"][c]]
            mismatches += len(wrong)
            print(f"{case_id} {time.perf_counter() - started:5.1f} s " + " ".join(f"{c}={case['variants'][c]}:{case['observed'][c][0]}" for c in CHECKS)
                  + (f"  DESIGN MISMATCH {[(c, case['variants'][c], case['evidence'][c]) for c in wrong]}" if wrong else ""), flush=True)
    finally:
        network_down()
    print(f"{len(cases)} cases, {mismatches} labels differ from the design")
    if not only:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({"dataset": "d6", "seed": SEED, "image": digest, "server": version, "built": dt.date.today().isoformat(),
                                   "cases": cases}, indent=1) + "\n")
        print(f"written {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
