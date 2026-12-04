"""Tests for identity() and load_identity_rules() from the T1 v2 card in docs/TASKS.md."""

import random
import re
from pathlib import Path

from locard.config import config_path
from locard.events import Exec
from locard.reader import replay
from locard.tree import identity, load_identity_rules

SAFE_IDENTITY_RE = re.compile(r"^[A-Za-z0-9._+:-]{1,64}$")


# --- v1 rows kept under v2 (1–14, 16–24 in v1 test_identity.py) ---


def test_plain_binary():
    assert identity("/usr/bin/git", ("git", "status")) == "git"


def test_version_stripped():
    assert identity("/usr/bin/python3.12", ("python3", "-m", "pytest", "-q")) == "python3:pytest"


def test_script_name_no_extension():
    assert identity("/usr/bin/python3.12", ("python3", "/home/dev/x.py")) == "python3:x"


def test_node_script():
    assert identity("/usr/bin/node", ("node", "/usr/local/bin/claude")) == "node:claude"


def test_inline_code():
    assert identity("/usr/bin/python3", ("python3", "-c", "print(1)")) == "python3"


def test_shell_with_script():
    assert identity("/usr/bin/bash", ("bash", "deploy.sh")) == "bash:deploy"


def test_shell_with_c():
    assert identity("/usr/bin/bash", ("bash", "-c", "ls")) == "bash"


def test_repl():
    assert identity("/usr/bin/python3", ("python3",)) == "python3"


def test_interpreter_flags_before_script():
    assert identity("/usr/bin/python3", ("python3", "-u", "x.py")) == "python3:x"


def test_flag_that_takes_argument():
    assert identity("/usr/bin/python3", ("python3", "-W", "ignore", "x.py")) == "python3:x"


def test_env_is_its_own_exec():
    assert identity("/usr/bin/env", ("env", "node", "/usr/local/bin/claude")) == "env"


def test_perl_is_an_interpreter():
    assert identity("/usr/bin/perl", ("perl", "x.pl")) == "perl:x"


def test_awk_is_not_an_interpreter():
    assert identity("/usr/bin/awk", ("awk", "-f", "x.awk")) == "awk"


def test_empty_argv():
    assert identity("/usr/bin/git", ()) == "git"


def test_python_keeps_major_version():
    assert identity("/usr/bin/python2.7", ("python2.7", "x.py")) == "python2:x"


def test_other_interpreters_drop_version():
    assert identity("/usr/bin/node20", ("node20", "app.js")) == "node:app"


def test_argv0_is_ignored():
    assert identity("/usr/bin/python3", ("fake", "x.py")) == "python3:x"


def test_only_last_suffix_stripped():
    assert identity("/usr/bin/python3", ("python3", "run.server.py")) == "python3:run.server"


def test_module_name_kept_whole():
    assert identity("/usr/bin/python3", ("python3", "-m", "http.server")) == "python3:http.server"


def test_node_inline_code():
    assert identity("/usr/bin/node", ("node", "-e", "console.log(1)")) == "node"


def test_flag_equals_value_is_one_argument():
    assert identity("/usr/bin/node", ("node", "--require=dotenv/config", "app.js")) == "node:app"


def test_attached_flag_value():
    assert identity("/usr/bin/python3", ("python3", "-Wignore", "x.py")) == "python3:x"


def test_double_dash_ends_options():
    assert identity("/usr/bin/python3", ("python3", "--", "x.py")) == "python3:x"


# --- T1 v2 tests ---


def test_shebang_run_directly():
    assert identity("/usr/bin/python3.12", ("python3", "./py_env.py", "arg1")) == "python3:py_env"


def test_bundled_shell_inline_code():
    assert identity("/usr/bin/bash", ("bash", "-lc", "npm test")) == "bash"


def test_command_text_never_leaks():
    assert (
        identity("/usr/bin/bash", ("bash", "-lc", "curl -H 'Authorization: Bearer sk-test' https://x"))
        == "bash"
    )


def test_sh_ec():
    assert identity("/usr/bin/sh", ("sh", "-ec", "make build")) == "sh"


def test_bundled_module():
    assert identity("/usr/bin/python3", ("python3", "-um", "http.server")) == "python3:http.server"


def test_attached_module():
    assert identity("/usr/bin/python3", ("python3", "-mhttp.server")) == "python3:http.server"


def test_bundled_python_inline():
    assert identity("/usr/bin/python3", ("python3", "-uc", "print(1)")) == "python3"


def test_attached_inline_code():
    assert identity("/usr/bin/python3", ("python3", "-cprint(1)", "arg1")) == "python3"


def test_node_import_flag():
    assert identity("/usr/bin/node", ("node", "--import", "tsx", "src/index.ts")) == "node:index"


def test_node_loader_relative_path():
    assert identity("/usr/bin/node", ("node", "--loader", "ts-node/esm", "server.ts")) == "node:server"


def test_node_env_file_not_a_script():
    assert identity("/usr/bin/node", ("node", "--env-file", ".env", "server.js")) == "node:server"


def test_node_print_and_pe():
    assert identity("/usr/bin/node", ("node", "--print", "1+1")) == "node"
    assert identity("/usr/bin/node", ("node", "-pe", "process.version")) == "node"


def test_node_eval_equals():
    assert identity("/usr/bin/node", ("node", "--eval=console.log(1)", "arg1")) == "node"


def test_bun_run():
    assert identity("/usr/bin/bun", ("bun", "run", "server.ts")) == "bun:server"


def test_deno_run():
    assert identity("/usr/bin/deno", ("deno", "run", "--allow-read", "server.ts")) == "deno:server"


def test_deno_eval():
    assert identity("/usr/bin/deno", ("deno", "eval", "console.log(1)")) == "deno"


def test_perl_pe():
    assert identity("/usr/bin/perl", ("perl", "-pe", "s/a/b/", "f.txt")) == "perl"


def test_ruby_ne():
    assert identity("/usr/bin/ruby", ("ruby", "-ne", "puts $_", "f.txt")) == "ruby"


def test_include_dirs():
    assert identity("/usr/bin/perl", ("perl", "-I", "lib", "x.pl")) == "perl:x"
    assert identity("/usr/bin/ruby", ("ruby", "-I", "lib", "x.rb")) == "ruby:x"
    assert identity("/usr/bin/ruby", ("ruby", "-r", "json", "x.rb")) == "ruby:x"


def test_shell_plus_option():
    assert identity("/usr/bin/bash", ("bash", "+x", "deploy.sh")) == "bash:deploy"


def test_dot_and_stdin():
    assert identity("/usr/bin/python3", ("python3", ".")) == "python3"
    assert identity("/usr/bin/python3", ("python3", "-", "a")) == "python3"
    assert identity("/usr/bin/python3", ("python3", "")) == "python3"


def test_unsafe_name_falls_back():
    assert identity("/usr/bin/python3", ("python3", "./naïve name;rm.py")) == "python3"


def test_long_name_falls_back():
    assert identity("/usr/bin/python3", ("python3", f"{'a' * 200}.py")) == "python3"


def test_value_flag_takes_rest_of_bundle():
    assert identity("/usr/bin/python3", ("python3", "-Wmodule", "x.py")) == "python3:x"
    assert identity("/usr/bin/python3", ("python3", "-Ximporttime", "x.py")) == "python3:x"


def test_lone_dash_ends_scan():
    assert identity("/usr/bin/python3", ("python3", "-", "x.py")) == "python3"


def test_unsafe_plain_binary_is_unknown():
    assert identity("/usr/bin/my tool", ("my tool",)) == "unknown"


def test_value_flags_perl_ruby():
    assert identity("/usr/bin/perl", ("perl", "-MTime::HiRes", "x.pl")) == "perl:x"
    assert identity("/usr/bin/ruby", ("ruby", "-rprofile", "x.rb")) == "ruby:x"


def test_value_flag_text_never_leaks():
    assert identity("/usr/bin/python3", ("python3", "-Wignore::m_sk-secret-1234", "x.py")) == "python3:x"
    assert identity("/usr/bin/python3", ("python3", "-Wignore::m", "sk-secret-1234")) == "python3"


def test_empty_or_dot_target_is_bare():
    assert identity("/usr/bin/python3", ("python3", "./")) == "python3"
    assert identity("/usr/bin/python3", ("python3", "/")) == "python3"
    assert identity("/usr/bin/python3", ("python3", "../")) == "python3"
    assert identity("/usr/bin/python3", ("python3", "--", ".")) == "python3"
    assert identity("/usr/bin/python3", ("python3", "-m", "")) == "python3"


def test_module_name_validated():
    assert identity("/usr/bin/python3", ("python3", "-m", "-c")) == "python3"
    assert identity("/usr/bin/python3", ("python3", "-m", "a:b:c")) == "python3"


def test_stdin_dash_any_interpreter():
    assert identity("/usr/bin/node", ("node", "-", "./config.json")) == "node"
    assert identity("/usr/bin/python3", ("python3", "-", "/tmp/secret_input.py")) == "python3"


def test_shell_s_reads_stdin():
    assert identity("/usr/bin/bash", ("bash", "-s", "deploy.sh")) == "bash"
    assert identity("/usr/bin/bash", ("bash", "-s", "--", "sk-secret-token")) == "bash"


def test_deno_eval_with_args():
    assert identity("/usr/bin/deno", ("deno", "eval", "console.log(1)", "x.ts")) == "deno"
    assert identity("/usr/bin/deno", ("deno", "eval", "./setup.ts")) == "deno"


def test_double_dash_needs_a_script():
    assert identity("/usr/bin/bash", ("bash", "--", "-c", "echo secret")) == "bash"
    assert identity("/usr/bin/python3", ("python3", "--", "sk-secret-token-1234")) == "python3"


def test_versioned_install_named_by_folder():
    assert identity("/home/agent/.local/share/claude/versions/2.1.325", ("claude", "-p", "x")) == "claude"


def test_version_name_outside_versions_folder():
    assert identity("/opt/tools/2.1.325", ("x",)) == "2.1.325"


def test_multicall_binary_appends_argv0():
    assert identity("/home/agent/.local/share/claude/versions/2.1.325", ("rg", "--files")) == "claude:rg"


def test_argv0_ignored_for_ordinary_binary():
    assert identity("/usr/bin/git", ("rg", "x")) == "git"


def test_multicall_argv0_must_be_safe():
    assert identity("/home/agent/.local/share/claude/versions/2.1.325", ("rg; curl x", "--files")) == "claude"


def test_plain_binary_dot_is_unknown():
    assert identity("/usr/bin/..", ()) == "unknown"


def test_dotfile_matching_extension_is_bare():
    assert identity("/usr/bin/python3", ("python3", "./.py")) == "python3"
    assert identity("/usr/bin/python3", ("python3", "/tmp/..py")) == "python3"


def test_plain_binary_with_colon_is_unknown():
    assert identity("/tmp/node:claude", ("node:claude",)) == "unknown"


def _random_token(rng: random.Random) -> str:
    prefixes = ("", "./", "../", "~/", "/tmp/", "-", "--", "--eval=", "-m", "-c")
    suffixes = ("", ".py", ".js", ".ts", ".sh", ".pl", ".rb", ".env", ".txt")
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789._-+:/ ;'\"$()ïé\n\t"
    core = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 80)))
    return rng.choice(prefixes) + core + rng.choice(suffixes)


def test_output_always_safe():
    fixed_inputs = (
        ("/usr/bin/git", ("git", "status")),
        ("/usr/bin/python3.12", ("python3", "-m", "pytest", "-q")),
        ("/usr/bin/python3.12", ("python3", "/home/dev/x.py")),
        ("/usr/bin/node", ("node", "/usr/local/bin/claude")),
        ("/usr/bin/python3", ("python3", "-c", "print(1)")),
        ("/usr/bin/bash", ("bash", "deploy.sh")),
        ("/usr/bin/bash", ("bash", "-c", "ls")),
        ("/usr/bin/python3", ("python3",)),
        ("/usr/bin/python3", ("python3", "-u", "x.py")),
        ("/usr/bin/python3", ("python3", "-W", "ignore", "x.py")),
        ("/usr/bin/env", ("env", "node", "/usr/local/bin/claude")),
        ("/usr/bin/perl", ("perl", "x.pl")),
        ("/usr/bin/awk", ("awk", "-f", "x.awk")),
        ("/usr/bin/git", ()),
        ("/usr/bin/python2.7", ("python2.7", "x.py")),
        ("/usr/bin/node20", ("node20", "app.js")),
        ("/usr/bin/python3", ("fake", "x.py")),
        ("/usr/bin/python3", ("python3", "run.server.py")),
        ("/usr/bin/python3", ("python3", "-m", "http.server")),
        ("/usr/bin/node", ("node", "-e", "console.log(1)")),
        ("/usr/bin/node", ("node", "--require=dotenv/config", "app.js")),
        ("/usr/bin/python3", ("python3", "-Wignore", "x.py")),
        ("/usr/bin/python3", ("python3", "--", "x.py")),
        ("/usr/bin/python3.12", ("python3", "./py_env.py", "arg1")),
        ("/usr/bin/bash", ("bash", "-lc", "npm test")),
        ("/usr/bin/bash", ("bash", "-lc", "curl -H 'Authorization: Bearer sk-test' https://x")),
        ("/usr/bin/sh", ("sh", "-ec", "make build")),
        ("/usr/bin/python3", ("python3", "-um", "http.server")),
        ("/usr/bin/python3", ("python3", "-mhttp.server")),
        ("/usr/bin/python3", ("python3", "-uc", "print(1)")),
        ("/usr/bin/python3", ("python3", "-cprint(1)", "arg1")),
        ("/usr/bin/node", ("node", "--import", "tsx", "src/index.ts")),
        ("/usr/bin/node", ("node", "--loader", "ts-node/esm", "server.ts")),
        ("/usr/bin/node", ("node", "--env-file", ".env", "server.js")),
        ("/usr/bin/node", ("node", "--print", "1+1")),
        ("/usr/bin/node", ("node", "-pe", "process.version")),
        ("/usr/bin/node", ("node", "--eval=console.log(1)", "arg1")),
        ("/usr/bin/bun", ("bun", "run", "server.ts")),
        ("/usr/bin/deno", ("deno", "run", "--allow-read", "server.ts")),
        ("/usr/bin/deno", ("deno", "eval", "console.log(1)")),
        ("/usr/bin/perl", ("perl", "-pe", "s/a/b/", "f.txt")),
        ("/usr/bin/ruby", ("ruby", "-ne", "puts $_", "f.txt")),
        ("/usr/bin/perl", ("perl", "-I", "lib", "x.pl")),
        ("/usr/bin/ruby", ("ruby", "-I", "lib", "x.rb")),
        ("/usr/bin/ruby", ("ruby", "-r", "json", "x.rb")),
        ("/usr/bin/bash", ("bash", "+x", "deploy.sh")),
        ("/usr/bin/python3", ("python3", ".")),
        ("/usr/bin/python3", ("python3", "-", "a")),
        ("/usr/bin/python3", ("python3", "")),
        ("/usr/bin/python3", ("python3", "./naïve name;rm.py")),
        ("/usr/bin/python3", ("python3", f"{'a' * 200}.py")),
        ("/usr/bin/python3", ("python3", "-Wmodule", "x.py")),
        ("/usr/bin/python3", ("python3", "-Ximporttime", "x.py")),
        ("/usr/bin/python3", ("python3", "-", "x.py")),
        ("/usr/bin/my tool", ("my tool",)),
        ("/usr/bin/perl", ("perl", "-MTime::HiRes", "x.pl")),
        ("/usr/bin/ruby", ("ruby", "-rprofile", "x.rb")),
        ("/usr/bin/python3", ("python3", "-Wignore::m_sk-secret-1234", "x.py")),
        ("/usr/bin/python3", ("python3", "-Wignore::m", "sk-secret-1234")),
        ("/usr/bin/python3", ("python3", "./")),
        ("/usr/bin/python3", ("python3", "/")),
        ("/usr/bin/python3", ("python3", "../")),
        ("/usr/bin/python3", ("python3", "--", ".")),
        ("/usr/bin/python3", ("python3", "-m", "")),
        ("/usr/bin/python3", ("python3", "-m", "-c")),
        ("/usr/bin/python3", ("python3", "-m", "a:b:c")),
        ("/usr/bin/node", ("node", "-", "./config.json")),
        ("/usr/bin/python3", ("python3", "-", "/tmp/secret_input.py")),
        ("/usr/bin/bash", ("bash", "-s", "deploy.sh")),
        ("/usr/bin/bash", ("bash", "-s", "--", "sk-secret-token")),
        ("/usr/bin/deno", ("deno", "eval", "console.log(1)", "x.ts")),
        ("/usr/bin/deno", ("deno", "eval", "./setup.ts")),
        ("/usr/bin/bash", ("bash", "--", "-c", "echo secret")),
        ("/usr/bin/python3", ("python3", "--", "sk-secret-token-1234")),
        ("/home/agent/.local/share/claude/versions/2.1.325", ("claude", "-p", "x")),
        ("/opt/tools/2.1.325", ("x",)),
        ("/home/agent/.local/share/claude/versions/2.1.325", ("rg", "--files")),
        ("/usr/bin/git", ("rg", "x")),
        ("/home/agent/.local/share/claude/versions/2.1.325", ("rg; curl x", "--files")),
        ("/usr/bin/..", ()),
        ("/usr/bin/python3", ("python3", "./.py")),
        ("/usr/bin/python3", ("python3", "/tmp/..py")),
        ("/tmp/node:claude", ("node:claude",)),
        ("/usr/bin/bash", ("bash", "--rcfile", "/tmp/rc", "-c", "ls")),
    )
    for pathname, argv in fixed_inputs:
        out = identity(pathname, argv)
        assert SAFE_IDENTITY_RE.fullmatch(out), f"unsafe output {out!r} for {(pathname, argv)!r}"

    rng = random.Random(42)
    pathnames = (
        "/usr/bin/python3",
        "/usr/bin/python3.12",
        "/usr/bin/node",
        "/usr/bin/bash",
        "/usr/bin/sh",
        "/usr/bin/perl",
        "/usr/bin/ruby",
        "/usr/bin/bun",
        "/usr/bin/deno",
        "/usr/bin/git",
        "/usr/bin/env",
    )
    for _ in range(200):
        pathname = rng.choice(pathnames)
        argv = tuple(_random_token(rng) for _ in range(rng.randint(0, 6)))
        out = identity(pathname, argv)
        assert SAFE_IDENTITY_RE.fullmatch(out), f"unsafe output {out!r} for {(pathname, argv)!r}"


def test_rules_come_from_data(tmp_path):
    rules_path = tmp_path / "identity.toml"
    rules_path.write_text(
        '[interpreter.lua]\n'
        'names = ["lua"]\n'
        'suffixes = [".lua"]\n'
        'inline_flags = ["-e"]\n'
    )
    rules = load_identity_rules(rules_path)
    assert identity("/usr/bin/lua", ("lua", "x.lua"), rules=rules) == "lua:x"
    assert identity("/usr/bin/lua", ("lua", "-e", "print(1)"), rules=rules) == "lua"


def test_known_limitation_rcfile():
    assert identity("/usr/bin/bash", ("bash", "--rcfile", "/tmp/rc", "-c", "ls")) == "bash:rc"


# --- P12: long flags that take a value ---

NODE = "/usr/bin/node"
P12_FLAGS = (
    "--require", "--import", "--experimental-loader", "--loader",
    "--conditions", "--preload", "--config", "--import-map",
)


# P12 item 1
def test_node_require_value_is_not_the_script():
    assert identity(NODE, ("node", "--require", "/opt/hook.js", "/opt/x/claude")) == "node:claude"


# P12 item 2
def test_node_import_value_is_not_the_script():
    assert identity(NODE, ("node", "--import", "./instrument.mjs", "/opt/x/claude")) == "node:claude"


# P12 item 3
def test_node_loader_flags_value_is_not_the_script():
    argv = ("node", "--experimental-loader", "./loader.mjs", "/opt/x/claude")
    assert identity(NODE, argv) == "node:claude"
    assert identity(NODE, ("node", "--loader", "./loader.mjs", "/opt/x/claude")) == "node:claude"


# P12 item 4
def test_node_import_then_bare_name_is_bare_interpreter():
    assert identity(NODE, ("node", "--import", "./h.mjs", "claude")) == "node"


# P12 item 5
def test_node_import_equals_form_still_one_argument():
    assert identity(NODE, ("node", "--import=./h.mjs", "/opt/x/claude")) == "node:claude"


# P12 item 6
def test_node_unlisted_long_flag_is_unchanged():
    assert identity(NODE, ("node", "--max-old-space-size=4096", "/opt/x/claude.js")) == "node:claude"
    assert identity(NODE, ("node", "--max-old-space-size", "4096", "/opt/x/claude.js")) == "node:claude"


# P12 item 7
def test_node_value_flag_as_last_argument_is_bare():
    assert identity(NODE, ("node", "--require")) == "node"


# P12 item 8
def test_node_value_flag_takes_double_dash_as_its_value():
    assert identity(NODE, ("node", "--import", "--", "/opt/x/claude.js")) == "node:claude"


# P12 item 9
def test_node_inline_and_short_value_flags_unchanged():
    assert identity(NODE, ("node", "--eval=console.log(1)", "/opt/x/claude.js")) == "node"
    assert identity(NODE, ("node", "-r", "dotenv/config", "/opt/x/claude.js")) == "node:claude"


# P12 item 10
def test_custom_rules_long_value_flags_from_data(tmp_path):
    base = '[interpreter.x]\nnames = ["x"]\nsuffixes = [".js"]\n'
    with_key = tmp_path / "with.toml"
    with_key.write_text(base + 'long_value_flags = ["--hook"]\n')
    without_key = tmp_path / "without.toml"
    without_key.write_text(base)
    argv = ("x", "--hook", "./a.js", "./b.js")
    assert identity("/usr/bin/x", argv, rules=load_identity_rules(with_key)) == "x:b"
    assert identity("/usr/bin/x", argv, rules=load_identity_rules(without_key)) == "x:a"


# P12 item 11
def test_shipped_rules_list_node_long_value_flags():
    rules = load_identity_rules(config_path("identity.toml"))
    node = next(r for r in rules.interpreters if "node" in r.names)
    assert node.long_value_flags
    assert all(flag.startswith("--") for flag in node.long_value_flags)


# P12 item 12
def test_committed_samples_use_no_listed_long_value_flag():
    # If this fails, a sample uses a flag the card now skips: report it, do not edit.
    samples = Path(__file__).resolve().parents[2] / "eval" / "edr" / "samples"
    paths = sorted(samples.glob("*.ndjson"))
    assert paths
    for path in paths:
        for event in replay(path):
            if isinstance(event, Exec):
                assert not set(P12_FLAGS) & set(event.argv), (path.name, event.argv)
