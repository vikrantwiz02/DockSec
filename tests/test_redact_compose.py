"""Redaction of Compose files, where one value can span lines or share a line."""

import random
from unittest.mock import patch

import pytest
from ruamel.yaml import YAML

from docksec import cli
from docksec.redact import REDACTED, redact_content
from docksec.redact_compose import redact_compose_content

SECRET = "zQ7xHunter"
SERVICE = "services:\n  api:\n    image: nginx:1.27\n"
ENV = SERVICE + "    environment:\n"

LEAKS = {
    # Several values on one line.
    "flow mapping": SERVICE + "    environment: {DB_PASSWORD: zQ7xHunter}\n",
    "flow mapping, second key": SERVICE + "    environment: {A: b, DB_PASSWORD: zQ7xHunter, C: d}\n",
    "flow mapping, quoted": SERVICE + "    environment: {\"DB_PASSWORD\": \"a, zQ7xHunter\"}\n",
    "flow mapping, JSON": SERVICE + "    environment: {\"DB_PASSWORD\":\"zQ7xHunter\"}\n",
    "flow mapping, several lines": SERVICE + "    environment: {\n      A: b, DB_PASSWORD: zQ7xHunter,\n      C: d}\n",
    "flow mapping, value on next line": SERVICE + "    environment: {DB_PASSWORD:\n      zQ7xHunter}\n",
    "flow mapping, default value": SERVICE + "    environment: {DB_PASSWORD: '${P:-zQ7xHunter}'}\n",
    "flow mapping, build args": SERVICE + "    build: {context: ., args: {NPM_TOKEN: zQ7xHunter}}\n",
    "flow mapping, merged": "x-env: &env {DB_PASSWORD: zQ7xHunter}\n" + ENV + "      <<: *env\n",
    "flow mapping, duplicate key": SERVICE + "    environment: {DB_PASSWORD: a, DB_PASSWORD: zQ7xHunter}\n",
    "flow mapping, whole file": "services: {api: {image: a, environment: {API_KEY: zQ7xHunter}}}\n",
    "flow list": SERVICE + "    environment: [A=b, DB_PASSWORD=a zQ7xHunter, C=d]\n",
    "flow list, quoted": SERVICE + "    environment: [\"DB_PASSWORD=a zQ7xHunter\", 'C=d']\n",
    # One value on several lines.
    "literal": ENV + "      DB_PASSWORD: |\n        zQ7xHunter\n",
    "literal, blank line": ENV + "      DB_PASSWORD: |\n        a\n\n        zQ7xHunter\n",
    "literal, indentation and comment": ENV + "      DB_PASSWORD: |2+ # a\n          zQ7xHunter\n",
    "literal, CRLF": (ENV + "      DB_PASSWORD: |\n        zQ7xHunter\n").replace("\n", "\r\n"),
    "literal, no newline at the end": ENV + "      DB_PASSWORD: |\n        zQ7xHunter",
    "folded": ENV + "      DB_PASSWORD: >-\n        a\n        zQ7xHunter\n",
    "next line": ENV + "      DB_PASSWORD:\n        zQ7xHunter\n",
    "plain": ENV + "      DB_PASSWORD: a\n        zQ7xHunter\n",
    "double quoted": ENV + "      DB_PASSWORD: \"a\n        zQ7xHunter\"\n",
    "single quoted": ENV + "      DB_PASSWORD: 'a\n        zQ7xHunter'\n",
    "list item, plain": ENV + "      - DB_PASSWORD=a\n        zQ7xHunter\n",
    "list item, quoted": ENV + "      - \"DB_PASSWORD=a\n        zQ7xHunter\"\n",
    "list item, literal": ENV + "      - |\n        DB_PASSWORD=a\n        zQ7xHunter\n",
    "list item, folded": ENV + "      - >-\n        DB_PASSWORD=a\n        zQ7xHunter\n",
    "list under a secret key": "x-app:\n  API_KEYS:\n    - a\n    - zQ7xHunter\n",
    "URL": ENV + "      URL: \"postgres://u:zQ7xHunter\\\n        a@db/app\"\n",
    "command": SERVICE + "    command: >-\n      redis-server\n      --requirepass\n      zQ7xHunter\n",
    "command, flow list": SERVICE + "    command: [redis-server, --requirepass, zQ7xHunter]\n",
    "command, two lines per item": SERVICE + "    command:\n      - --requirepass\n      - a\n        zQ7xHunter\n",
    "folded, secret on its own line": SERVICE + "    command: >\n      echo\n      password: zQ7xHunter\n",
    "folded, both kinds": SERVICE + "    command: >\n      a --token\n      b\n      password: zQ7xHunter\n",
    "quoted, secret on its own line": SERVICE + "    command: \"echo\n      password: zQ7xHunter\"\n",
    "folded, shell continuation": SERVICE + "    command: >\n      app \\\n      --token \\\n      zQ7xHunter\n",
    "quoted, colon": SERVICE + "    command: [\"password: zQ7xHunter\"]\n",
    "quoted, escaped hash": SERVICE + "    command: \"app --token \\x23zQ7xHunter\"\n",
    "quoted, words joined": SERVICE + "    command: \"app\\\n      --token zQ7xHunter\"\n",
    "quoted, escaped line break": SERVICE + "    command: \"app --token 'a\\nzQ7xHunter'\"\n",
    "private key over several items": "a: ['-----BEGIN PRIVATE KEY-----', zQ7xHunter, '-----END PRIVATE KEY-----']\n",
    "hash inside quotes of a plain item": ENV + "      - DB_PASSWORD=\"a #zQ7xHunter\"\n",
    "hash inside quotes of a plain command": SERVICE + "    command: app --token \"a #zQ7xHunter\"\n",
    "colon inside a plain item": ENV + "      - DB_PASSWORD=zQ7xHunter b: zQ7xHunter\n",
    "alias of a password that looks like an assignment": ENV + "      PASSWORD: &p zQ7xHuntertoken=a\n    command: [*p]\n",
    "private key over several comments": "# -----BEGIN PRIVATE KEY-----\n\n# zQ7xHunter\n# -----END PRIVATE KEY-----\na: b\n",
    "private key with escaped line breaks": "a: \"-----BEGIN PRIVATE KEY-----\\nzQ7xHunter\\n-----END PRIVATE KEY-----\"\n",
    "hash after a variable in a plain item": ENV + "      - DB_PASSWORD=\"${P} #zQ7xHunter\"\n",
    "hash after a variable in a plain command": SERVICE + "    command: app --token \"${P} #zQ7xHunter\"\n",
    "escaped quote and hash in a plain item": ENV + "      - DB_PASSWORD=\"a\\\" #zQ7xHunter\"\n",
    "colon inside the key of a plain item": ENV + "      - DB_PASSWORD=a zQ7xHunter: b\n",
    "script that is also YAML": SERVICE + "    command: |\n      docker login -p \"a: zQ7xHunter\" registry\n",
    "script that is also YAML, with two secrets": SERVICE + "    command: |\n      TOKEN: a\n      docker login -p \"a: zQ7xHunter\" b\n",
    "nested list under a secret key": "x-app:\n  API_KEYS: [a, [b, [zQ7xHunter]]]\n",
    # The key or the value is written in another way.
    "anchor name": "x-a: &PASSWORD=zQ7xHunter b\n",
    "explicit key": ENV + "      ? DB_PASSWORD\n      : zQ7xHunter\n",
    "escaped key": ENV + "      \"DB\\x5FPASSWORD\": zQ7xHunter\n",
    "tag": ENV + "      DB_PASSWORD: !!str zQ7xHunter\n",
    "Compose tag": SERVICE + "    environment: !override\n      DB_PASSWORD: |\n        zQ7xHunter\n",
    "anchor": ENV + "      DB_PASSWORD: &pw\n        zQ7xHunter\n",
    "alias": "x-value: &pw zQ7xHunter\n" + ENV + "      DB_PASSWORD: *pw\n",
    "alias of a literal": "x-value: &pw |\n  zQ7xHunter\n" + ENV + "      DB_PASSWORD: *pw\n",
    # Somewhere else in the file.
    "second document": ENV + "      A: b\n---\nservices: {a: {environment: {DB_PASSWORD: zQ7xHunter}}}\n",
    "after a byte order mark": "\ufeff" + SERVICE + "    environment: {DB_PASSWORD: zQ7xHunter}\n",
    "after an emoji": "x-a: \U0001F600\n" + SERVICE + "    environment: {DB_PASSWORD: zQ7xHunter}\n",
    "config, YAML": SERVICE + "configs:\n  c:\n    content: |\n      password: |\n        zQ7xHunter\n",
    "config, JSON": SERVICE + "configs:\n  c:\n    content: |\n      {\"a\": 1, \"password\": \"zQ7xHunter\"}\n",
    "config, quoted": SERVICE + "configs:\n  c:\n    content: \"a: b\\npassword: zQ7xHunter\\n\"\n",
    "comment": ENV + "      A: b\n      # DB_PASSWORD: zQ7xHunter\n",
    "comment, list item": ENV + "      A: b\n      # - DB_PASSWORD=a zQ7xHunter\n",
    "comment, several lines": ENV + "      A: b\n      # DB_PASSWORD: |\n      #   zQ7xHunter\n",
    "comment, flow mapping": ENV + "      A: b\n#    environment: {A: b, DB_PASSWORD: zQ7xHunter}\n",
    "comment after a value": ENV + "      A: b # DB_PASSWORD: zQ7xHunter\n",
    "comment after a comma": SERVICE + "    environment: {A: b,#DB_PASSWORD: zQ7xHunter\n      C: d}\n",
    "comment after a literal header": ENV + "      A: | # DB_PASSWORD: zQ7xHunter\n        b\n",
}


@pytest.mark.parametrize("text", LEAKS.values(), ids=LEAKS.keys())
def test_secret_is_masked_however_it_is_written(text):
    redacted, count = redact_compose_content(text)

    assert SECRET not in redacted
    assert REDACTED in redacted
    assert count >= 1
    # Findings name a line, so the lines after a masked value must not move.
    assert redacted.count("\n") == text.count("\n")


def test_only_the_secret_is_masked():
    text = (
        "services:\n"
        "  api:\n"
        "    image: nginx:1.27 # DB_PASSWORD is set below\n"
        "    environment: {USER: bob, DB_PASSWORD: \"a, b\", MODE: 'x y'}\n"
        "    command: [app, --token, abc, --port, '80']\n"
        "    build:\n"
        "      args:\n"
        "        NPM_TOKEN: |\n"
        "          first\n"
        "          second\n"
        "        PLAIN: |\n"
        "          kept\n"
        "    # a comment\n"
        "    ports: [\"80:80\"]\n"
    )
    assert redact_compose_content(text) == (
        "services:\n"
        "  api:\n"
        "    image: nginx:1.27 # DB_PASSWORD is set below\n"
        f"    environment: {{USER: bob, DB_PASSWORD: {REDACTED}, MODE: 'x y'}}\n"
        f"    command: [app, --token, {REDACTED}, --port, '80']\n"
        "    build:\n"
        "      args:\n"
        f"        NPM_TOKEN: {REDACTED}\n"
        "\n"
        "\n"
        "        PLAIN: |\n"
        "          kept\n"
        "    # a comment\n"
        "    ports: [\"80:80\"]\n",
        3,
    )


@pytest.mark.parametrize("text", [
    # Names of secrets and paths to them are not secret.
    "services:\n  api:\n    secrets: [db_password, api_token]\n" +
    "secrets:\n  db_password: {file: ./db.txt}\n  api_token:\n    environment: API_TOKEN\n",
    "services:\n  api:\n    secrets:\n      - source: db_password\n        target: pw\n",
    "services:\n  api:\n    build: {context: ., secrets: [npm_token]}\n",
    # A service or a network can have a name that looks like a secret.
    "services:\n  auth:\n    image: nginx\n    ports: ['80:80']\n" +
    "  web:\n    depends_on: {auth: {condition: service_healthy}}\n    networks: [auth]\n",
    # References and empty values hold no secret.
    "services:\n  api:\n    environment: {DB_PASSWORD: '${DB_PASSWORD}', API_KEY: '', TOKEN: }\n",
    "services:\n  api:\n    environment: [DB_PASSWORD, 'API_KEY=${API_KEY}', TOKEN=]\n",
    "services:\n  api:\n    command: [app, --token, '${TOKEN}', --password, --verbose]\n",
    # Nothing is rewritten when nothing is masked.
    "a: \"x\\\n  y\"\nb: >-\n  c\n  d\n\n\n# e\nf: 'it''s'\n",
    "",
    "# only a comment\n",
])
def test_text_without_a_secret_is_not_changed(text):
    assert redact_compose_content(text) == (text, 0)


def test_every_document_is_masked():
    text = "".join(f"---\npassword: zQ7xHunter{number}\n" for number in range(200))
    redacted, count = redact_compose_content(text)
    assert SECRET not in redacted
    assert count == 200


def test_comment_after_a_literal_header_is_kept():
    text = "a:\n  DB_PASSWORD: | # keep\n    x\n  API_KEY: >- # TOKEN=abc\n    x\nb: c\n"
    assert redact_compose_content(text) == (
        f"a:\n  DB_PASSWORD: {REDACTED} # keep\n\n  API_KEY: {REDACTED} # TOKEN={REDACTED}\n\nb: c\n", 3
    )


def test_script_keeps_its_lines():
    text = "a:\n  command: |\n    set -e\n    app --token \\\n      abc --port 80\n    echo done\n"
    assert redact_compose_content(text) == (text.replace("abc", REDACTED), 1)


def test_folded_command_keeps_what_is_not_secret():
    text = "a:\n  command: >-\n    app --token abc\n    --port 80\n  b: \"x --token abc\\\n    y\"\n"
    assert redact_compose_content(text) == (text.replace("abc", REDACTED, 1).replace(
        "\"x --token abc\\\n    y\"", f"{REDACTED}\n"), 2)


def test_quotes_are_kept():
    text = "a: ['it''s --token abc', \"API_KEY=abc d\", 'TOKEN=abc']\n"
    assert redact_compose_content(text) == (
        f"a: ['it''s --token {REDACTED}', \"API_KEY={REDACTED}\", 'TOKEN={REDACTED}']\n", 3
    )


@pytest.mark.parametrize("password", ["abc'def", "abc \"def\""])
def test_comment_after_a_password_with_quotes_is_kept(password):
    assert redact_compose_content(f"PASSWORD: {password} # keep\n") == (f"PASSWORD: {REDACTED} # keep\n", 1)


def test_other_line_breaks():
    for line_break in ("\r\n", "\r"):
        text = "a: |\n  password: zQ7xHunter\nDB_PASSWORD: |\n  zQ7xHunter\nb: c\n".replace("\n", line_break)
        redacted, count = redact_compose_content(text)
        assert redacted == f"a: |\n  password: {REDACTED}\nDB_PASSWORD: {REDACTED}\n\nb: c\n"
        assert count == 2


def test_list_used_by_many_secret_keys_is_read_once():
    text = "x: &p [" + "a," * 300 + "a]\nitems:\n" + "- password: *p\n" * 300
    with patch("docksec.redact_compose._is_placeholder", return_value=False) as check:
        _, count = redact_compose_content(text)
    assert count == 301
    assert check.call_count == 301


def test_value_that_contains_itself_does_not_loop():
    redacted, count = redact_compose_content("a: &a\n  b: *a\n  c: [*a]\n  DB_PASSWORD: x y\n")
    assert redacted == f"a: &a\n  b: *a\n  c: [*a]\n  DB_PASSWORD: {REDACTED}\n"
    assert count == 1


def test_alias_used_twice_is_counted_once():
    text = "x-v: &v zQ7xHunter\na: {DB_PASSWORD: *v, API_KEY: *v}\n"
    assert redact_compose_content(text) == (
        f"x-v: &v {REDACTED}\na: {{DB_PASSWORD: *v, API_KEY: *v}}\n", 1
    )


@pytest.mark.parametrize("text", [
    "services:\n  api: {environment: {DB_PASSWORD: zQ7xHunter}\n",
    "a: b: DB_PASSWORD zQ7xHunter\n",
    "a: \"DB_PASSWORD zQ7xHunter\n",
])
def test_invalid_yaml_is_refused_without_quoting_it(text):
    with pytest.raises(ValueError) as error:
        redact_compose_content(text)
    assert SECRET not in str(error.value)
    assert error.value.__cause__ is None and error.value.__suppress_context__


def _scalar(rng, value, flow):
    """Write value in a random YAML style, as the text and whether it ends a line."""
    words = value.split(" ")
    gap = lambda: rng.choice([" ", " ", "\n          "])  # noqa: E731
    style = rng.choice("pds" if flow else "pdslf")
    if style == "p":
        return words[0] + "".join(gap() + w for w in words[1:])
    if style in "ds":
        quote = '"' if style == "d" else "'"
        return quote + words[0] + "".join(gap() + w for w in words[1:]) + quote
    header = {"l": "|", "f": ">"}[style] + rng.choice(["", "-", "+", " # note"])
    return header + "".join("\n          " + w for w in words)


@pytest.mark.parametrize("seed", range(300))
def test_random_files_leak_no_secret_and_keep_the_rest(seed):
    rng = random.Random(seed)
    services, secrets, kept = [], [], []
    for number in range(rng.randint(1, 4)):
        entries = []
        as_list, flow = rng.random() < 0.4, rng.random() < 0.5
        for index in range(rng.randint(1, 5)):
            secret = rng.random() < 0.5
            value = " ".join(
                f"{'hid' if secret else 'pub'}{number}x{index}x{part}" for part in range(rng.randint(1, 3))
            )
            (secrets if secret else kept).extend(value.split(" "))
            key = rng.choice(["DB_PASSWORD", "API_KEY", "AUTH_TOKEN"] if secret else ["MODE", "NAME"]) + str(index)
            if as_list:
                entries.append(_scalar(rng, f"{key}={value}", flow))
            else:
                entries.append(f"{key}: {_scalar(rng, value, flow)}")
        opening, closing = "[]" if as_list else "{}"
        if flow:
            text = f"    environment: {opening}{', '.join(entries)}{closing}\n"
        else:
            text = "    environment:\n" + "".join(
                f"      {'- ' if as_list else ''}{entry}\n" for entry in entries
            )
        services.append(f"  s{number}:\n    image: app{number}\n{text}")
    source = "services:\n" + "".join(services)
    YAML(typ="safe", pure=True).load(source)  # The generator writes valid files.

    redacted, count = redact_compose_content(source)

    assert [part for part in secrets if part in redacted] == []
    assert [part for part in kept if part not in redacted] == []
    assert redacted.count("\n") == source.count("\n")
    assert count == len({part.rsplit("x", 1)[0] for part in secrets})


class TestCommandLine:
    """What leaves the machine when the AI pass runs on a Compose file."""

    def _run(self, tmp_path, text, *options, correlation=None):
        compose = tmp_path / "compose.yaml"
        compose.write_text(text, encoding="utf-8")
        skipped = {"skipped": True, "success": True, "output": ""}
        scan = {
            "json_data": [], "scan_mode": "compose", "severity_counts": {},
            "dockerfile_scan": skipped, "image_scan": skipped,
        }
        argv = ["docksec", "--compose", str(compose), "--no-epss", "--no-kev", "--output-dir", str(tmp_path), *options]
        with (
            patch("sys.argv", argv),
            # The command sets these. Put them back for the other tests.
            patch("docksec.output._console", None),
            patch.dict("docksec.output._state"),
            patch.dict("os.environ"),
            patch("docksec.docker_scanner.DockerSecurityScanner._check_tools", return_value=[]),
            patch("docksec.compose_scanner.ComposeOrchestrator") as orchestrator,
            patch(
                "docksec.cli._run_ai_correlation", side_effect=correlation, return_value=(None, True)
            ) as model,
        ):
            orchestrator.return_value.run_full_scan.return_value = scan
            code = cli._main_impl(cli._AuditState())
        return code, model

    def test_secret_is_masked_before_the_model_sees_the_file(self, tmp_path):
        code, model = self._run(tmp_path, LEAKS["flow mapping"])
        assert code == 0
        sent = model.call_args.args[1]
        assert SECRET not in sent and REDACTED in sent

    def test_no_redact_sends_the_file_as_it_is(self, tmp_path):
        _, model = self._run(tmp_path, LEAKS["flow mapping"], "--no-redact")
        assert model.call_args.args[1] == LEAKS["flow mapping"]

    @pytest.mark.parametrize("text, called", [
        ("services:\n  api: {environment: {DB_PASSWORD: zQ7xHunter}\n", False),
        (LEAKS["flow mapping"], True),
    ], ids=["invalid YAML", "valid YAML"])
    def test_file_that_cannot_be_masked_is_not_sent(self, tmp_path, capsys, text, called):
        # The AI step itself is real here, and only the provider is replaced.
        with patch("docksec.utils.get_llm", side_effect=RuntimeError("no provider")) as provider:
            code, _ = self._run(tmp_path, text, correlation=cli._run_ai_correlation)
        assert provider.called is called
        assert code == 3
        shown = capsys.readouterr()
        assert ("AI analysis skipped" in shown.out) is not called
        assert "AI analysis did not run" in shown.out
        assert SECRET not in shown.out + shown.err


def test_masks_everything_that_the_line_based_redaction_masks():
    text = (
        ENV
        + "      DB_PASSWORD: aaa111 # note\n"
        + "      \"API_KEY\": \"bbb222\"\n"
        + "      URL: postgres://user:ccc333@db/app\n"
        + "      OTHER: AKIAABCDEFGHIJKLMNOP\n"
        + "    command: \"curl -u bob:ddd444 -H 'Authorization: Bearer eee555' http://a\"\n"
        + "    entrypoint:\n      - --requirepass\n      - fff666\n"
        + "    labels:\n      - \"app.token=ggg777 hhh888\"\n"
    )
    secrets = ["aaa111", "bbb222", "ccc333", "AKIA", "ddd444", "eee555", "fff666", "ggg777", "hhh888"]
    by_line, line_count = redact_content(text)
    redacted, count = redact_compose_content(text)
    assert [s for s in secrets if s in by_line] == []
    assert [s for s in secrets if s in redacted] == []
    assert count == line_count
