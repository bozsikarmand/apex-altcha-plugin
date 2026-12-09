"""Assemble the plug-in import file and the test package from src/.

plugin/item_type_plugin_dev_armands_altcha.sql  plug-in export, importable in APEX 24.2 or later
tests/altcha_core.sql                           the plug-in's core PL/SQL as package ALTCHA_CORE

Usage: python3 scripts/build.py
"""

from __future__ import annotations

import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
VERSION = "1.0.0"
PLUGIN_NAME = "DEV.ARMANDS.ALTCHA"
ID = 72_118_400_000_000  # fixed IDs keep re-imports idempotent

ATTRIBUTES = [
    # scope, seq, static_id, prompt, type, required, default, extra, help
    ("APPLICATION", 1, "secret_expression", "HMAC Secret (PL/SQL Expression)", "PLSQL EXPRESSION", True, None,
     {"p_examples": "my_secrets_pkg.get('ALTCHA')"},
     "PL/SQL expression that returns the HMAC secret used to sign challenges, at least 16 characters. "
     "Keep it out of the application export, for example in a table or a database vault. "
     "Changing it invalidates every challenge in flight."),
    ("COMPONENT", 1, "max_number", "Difficulty (Maximum Number)", "INTEGER", True, "100000",
     {"p_min_value": 1000, "p_max_value": 10000000},
     "Upper bound of the number the browser searches for. The expected work is half of it: "
     "the default takes a few hundred milliseconds on a laptop; test on the slowest devices you support."),
    ("COMPONENT", 2, "expiry_seconds", "Challenge Expiry", "INTEGER", True, "600",
     {"p_min_value": 30, "p_max_value": 86400, "p_unit": "seconds"},
     "How long a challenge stays valid after it was issued."),
    ("COMPONENT", 3, "auto_start", "Solve on Page Load", "CHECKBOX", False, "Y", {},
     "When on, the challenge is solved as soon as the page loads, so the user usually finds it "
     "already verified. When off, the user starts it by clicking the box."),
    ("COMPONENT", 4, "replay_protection", "Replay Protection", "CHECKBOX", False, "Y", {},
     "When on, each solution is accepted once: its signature is stored in table ALTCHA_USED "
     "(install/altcha_used.sql) until the challenge expires."),
]

PLUGIN_HELP = (
    "Privacy-friendly proof-of-work CAPTCHA (ALTCHA). The browser solves a SHA-256 puzzle "
    "issued and signed by the database; the item's validation checks the proof of work, the "
    "HMAC signature, the expiry and single use. No third-party service, no cookies, no tracking."
)


def q(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def join_lines(text: str) -> str:
    """wwv_flow_string.join(wwv_flow_t_varchar2(...)) as in APEX exports."""
    lines = text.rstrip("\n").split("\n")
    return "wwv_flow_string.join(wwv_flow_t_varchar2(\n" + "\n,".join(q(line) for line in lines) + "))"


def file_block(file_id: int, name: str, mime: str, data: bytes) -> str:
    hexs = data.hex().upper()
    chunks = [hexs[i : i + 400] for i in range(0, len(hexs), 400)]
    rows = "\n".join(f"wwv_flow_imp.g_varchar2_table({i + 1}) := {q(c)};" for i, c in enumerate(chunks))
    return f"""begin
wwv_flow_imp.g_varchar2_table := wwv_flow_imp.empty_varchar2_table;
{rows}
end;
/
begin
wwv_flow_imp_shared.create_plugin_file(
 p_id=>wwv_flow_imp.id({file_id})
,p_plugin_id=>wwv_flow_imp.id({ID})
,p_file_name=>{q(name)}
,p_mime_type=>{q(mime)}
,p_file_charset=>'utf-8'
,p_file_content=>wwv_flow_imp.varchar2_to_blob(wwv_flow_imp.g_varchar2_table)
);
end;
/
"""


def attribute_block(i: int, a: tuple) -> str:
    scope, seq, static_id, prompt, typ, required, default, extra, help_text = a
    parts = [
        f"p_id=>wwv_flow_imp.id({ID + 10 + i})",
        f"p_plugin_id=>wwv_flow_imp.id({ID})",
        f"p_attribute_scope=>{q(scope)}",
        f"p_attribute_sequence=>{seq}",
        f"p_display_sequence=>{seq * 10}",
        f"p_static_id=>{q(static_id)}",
        f"p_prompt=>{q(prompt)}",
        f"p_attribute_type=>{q(typ)}",
        f"p_is_required=>{'true' if required else 'false'}",
    ]
    if default is not None:
        parts.append(f"p_default_value=>{q(default)}")
    for k, v in extra.items():
        parts.append(f"{k}=>{v if isinstance(v, int) else q(v)}")
    parts += ["p_is_translatable=>false", f"p_help_text=>{q(help_text)}"]
    return "begin\nwwv_flow_imp_shared.create_plugin_attribute(\n " + "\n,".join(parts) + "\n);\nend;\n/\n"


def files_version() -> int:
    """Changes with the static files, so browsers fetch new copies after an upgrade."""
    h = hashlib.sha256((SRC / "altcha.js").read_bytes() + (SRC / "altcha.css").read_bytes())
    return int(h.hexdigest()[:7], 16)


def plugin_file() -> str:
    plsql = (SRC / "altcha_plugin.plsql").read_text(encoding="utf-8")
    out = [
        "prompt --application/set_environment\n"
        "set define off verify off feedback off\n"
        "whenever sqlerror exit sql.sqlcode rollback\n"
        "--------------------------------------------------------------------------------\n"
        f"-- ALTCHA proof-of-work item plug-in {VERSION} ({PLUGIN_NAME})\n"
        "-- https://github.com/bozsikarmand/apex-altcha-plugin\n"
        "-- Import: Shared Components > Plug-ins > Import, or run this file in SQLcl after\n"
        "-- apex_application_install.set_workspace / set_application_id.\n"
        "-- Requires Oracle APEX 24.2 or later.\n"
        "--------------------------------------------------------------------------------\n"
        "begin\n"
        "wwv_flow_imp.import_begin (\n"
        " p_version_yyyy_mm_dd=>'2024.11.30'\n"
        ",p_release=>'24.2.0'\n"
        ",p_default_workspace_id=>0\n"
        ",p_default_application_id=>100\n"
        ",p_default_id_offset=>0\n"
        ",p_default_owner=>'APEX_PUBLIC_USER'\n"
        ");\n"
        "end;\n/\n",
        "prompt --application/shared_components/plugins/item_type/dev_armands_altcha\n",
        "begin\nwwv_flow_imp_shared.create_plugin(\n"
        f" p_id=>wwv_flow_imp.id({ID})\n"
        ",p_plugin_type=>'ITEM TYPE'\n"
        f",p_name=>{q(PLUGIN_NAME)}\n"
        ",p_display_name=>'ALTCHA Proof-of-Work'\n"
        ",p_supported_component_types=>'APEX_APPLICATION_PAGE_ITEMS'\n"
        f",p_plsql_code=>{join_lines(plsql)}\n"
        ",p_api_version=>3\n"
        ",p_render_function=>'render'\n"
        ",p_ajax_function=>'ajax'\n"
        ",p_validation_function=>'validation'\n"
        ",p_standard_attributes=>'VISIBLE:FORM_ELEMENT:SESSION_STATE'\n"
        ",p_substitute_attributes=>true\n"
        ",p_subscribe_plugin_settings=>true\n"
        f",p_help_text=>{q(PLUGIN_HELP)}\n"
        f",p_version_identifier=>{q(VERSION)}\n"
        ",p_about_url=>'https://github.com/bozsikarmand/apex-altcha-plugin'\n"
        f",p_files_version=>{files_version()}\n"
        ");\nend;\n/\n",
    ]
    out += [attribute_block(i, a) for i, a in enumerate(ATTRIBUTES)]
    out.append(file_block(ID + 1, "altcha.js", "text/javascript", (SRC / "altcha.js").read_bytes()))
    out.append(file_block(ID + 2, "altcha.css", "text/css", (SRC / "altcha.css").read_bytes()))
    out.append(
        "prompt --application/end_environment\n"
        "begin\n"
        "wwv_flow_imp.import_end(p_auto_install_sup_obj => nvl(wwv_flow_application_install.get_auto_install_sup_obj, false));\n"
        "commit;\n"
        "end;\n/\n"
        "set verify on feedback on define on\n"
        "prompt  ...done\n"
    )
    return "".join(out)


def test_package() -> str:
    plsql = (SRC / "altcha_plugin.plsql").read_text(encoding="utf-8")
    # the callbacks need a running APEX page; the test package keeps the core
    core = plsql[: plsql.index("-- Plug-in callbacks")].rsplit("\n", 2)[0]
    return (
        "-- Generated by scripts/build.py from src/altcha_plugin.plsql: the plug-in's\n"
        "-- crypto and verification code as a package, so it can be tested in SQL.\n"
        "create or replace package altcha_core as\n"
        "    function sha256_hex (p_text in varchar2) return varchar2;\n"
        "    function hmac_sha256_hex (p_text in varchar2, p_key in varchar2) return varchar2;\n"
        "    function create_challenge_json (p_secret in varchar2, p_max_number in number,"
        " p_expiry_secs in number) return varchar2;\n"
        "    function verify_reason (p_payload_b64 in varchar2, p_secret in varchar2,"
        " p_check_replay in boolean) return varchar2;\n"
        "end altcha_core;\n/\n"
        "create or replace package body altcha_core as\n"
        f"{core}\n"
        "end altcha_core;\n/\n"
        "show errors package body altcha_core\n"
    )


APEXLANG = {  # static_id -> (apexlangName, APEXlang type)
    "secret_expression": ("hmacSecretPlSqlExpression", "plsqlExpressionReturningVarchar2"),
    "max_number": ("difficultyMaximumNumber", "integer"),
    "expiry_seconds": ("challengeExpiry", "integer"),
    "auto_start": ("solveOnPageLoad", "yesNo"),
    "replay_protection": ("replayProtection", "yesNo"),
}


def apexlang_attribute(a: tuple) -> str:
    scope, seq, static_id, prompt, _typ, required, default, extra, help_text = a
    name, typ = APEXLANG[static_id]
    out = [f"customAttribute {static_id} (", f"    apexlangName: {name}", f"    attribute: {seq}",
           f"    name: {prompt}"]
    if scope == "APPLICATION":
        out.append("    scope: app")
    out.append(f"    type: {typ}")
    if required:
        out += ["    validation {", "        required: true", "    }"]
    out += ["    appearance {", f"        sequence: {seq * 10}", "    }"]
    if "p_unit" in extra:
        out += ["    builder {", f"        unit: {extra['p_unit']}", "    }"]
    if default is not None:
        value = {"Y": "true", "N": "false"}.get(default, default) if typ == "yesNo" else default
        out += ["    default {", f"        value: {value}", "    }"]
    out += ["    help {", f"        helpText: {help_text}", "    }"]
    if "p_examples" in extra:
        out += ["    examples {", f"        examples: {extra['p_examples']}", "    }"]
    return "\n".join(out + [")"]) + "\n"


def write_apexlang(target: Path) -> None:
    """The plug-in as an APEXlang split-export folder (APEX 26.2), same layout as `apex export`."""
    plsql = (SRC / "altcha_plugin.plsql").read_text(encoding="utf-8").rstrip("\n")
    code = "\n".join(" " * 12 + line for line in plsql.split("\n"))
    plugin = f"""plugin altchaProofOfWork (
    name: ALTCHA Proof-of-Work
    staticId: {PLUGIN_NAME}
    type: item
    component {{
        supports: pageItems
        standardAttributes: [
            visibleWidget
            standardFormElement
            sessionStateChangeable
        ]
    }}
    source {{
        plsqlCode:
            ```plsql
{code}
            ```
    }}
    callbacks {{
        renderProcedureName: render
        ajaxProcedureName: ajax
        validationProcedureName: validation
    }}
    information {{
        version: {VERSION}
        aboutUrl: https://github.com/bozsikarmand/apex-altcha-plugin
        helpText: {PLUGIN_HELP}
    }}
)

"""
    (target / "static-files").mkdir(parents=True, exist_ok=True)
    (target / "plugin.apx").write_text(plugin, encoding="utf-8")
    attrs = sorted(ATTRIBUTES, key=lambda a: a[2])
    (target / "custom-attributes.apx").write_text("\n".join(apexlang_attribute(a) for a in attrs) + "\n",
                                                 encoding="utf-8")
    (target / "static-files.apx").write_text(
        "file altcha.css (\n    mimeType: text/css\n    charSet: utf-8\n)\n\n"
        "file altcha.js (\n    mimeType: text/javascript\n    charSet: utf-8\n)\n\n", encoding="utf-8")
    for f in ("altcha.js", "altcha.css"):
        (target / "static-files" / f).write_bytes((SRC / f).read_bytes())


def main() -> None:
    out = ROOT / "plugin/item_type_plugin_dev_armands_altcha.sql"
    out.parent.mkdir(exist_ok=True)
    out.write_text(plugin_file(), encoding="utf-8")
    write_apexlang(ROOT / "plugin/apexlang/altchaProofOfWork")
    (ROOT / "tests/altcha_core.sql").write_text(test_package(), encoding="utf-8")
    print(out.relative_to(ROOT), out.stat().st_size, "bytes")


if __name__ == "__main__":
    main()
