"""
A small bash layer over the command engine.

The engine answers one simple command at a time, but attackers chain them:
`cd /tmp; wget x && chmod +x y`, `cat /etc/passwd | wc -l`, `echo $HOME`. Handing
those to a model is slow and it gets the arithmetic wrong, so this runs them for
real against the session's fake filesystem: operators, pipes, redirects,
expansions, and the text tools people pipe into.

Anything it can't answer exactly raises _NeedsModel, and the whole command goes
to the model as before. Being wrong costs more than being slow.
"""

import ast
import base64
import datetime
import fnmatch
import hashlib
import operator
import random
import re
import shlex

from . import command_engine as engine
from . import patterns

# Control-flow keywords. Interpreting scripts is out of scope.
_SCRIPT_WORDS = {"if", "for", "while", "until", "case", "function", "select", "{", "("}

_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_WRITABLE_ROOTS = ("/tmp", "/var/tmp", "/dev/shm")


# Text a single command may produce or store. Without a limit, `cat f f > g` a few
# dozen times over fills the host's memory.
_MAX_TEXT = 2_000_000


class _NeedsModel(Exception):
    pass


class _Exit(Exception):
    """The attacker typed exit. Carries the status."""


class _LiveSink(list):
    """Output that reaches the terminal as it happens, so `ls; sleep 5; ls` pauses."""

    def __init__(self, tty):
        super().__init__()
        self.tty = tty

    def append(self, item):
        self.tty.write(item[1])

    def extend(self, items):
        for item in items:
            self.append(item)


def handles(command, vfs):
    """True if this needs more than the engine's single-command handling."""
    words = command.split()
    if not words:
        return False
    first = words[0]
    if (first in TOOLS or first in vfs.aliases or "/" in first
            or _ASSIGNMENT.match(first) or first in _SCRIPT_WORDS):
        return True
    quote = None
    for ch in command:
        if quote:
            if ch == quote:
                quote = None
        elif ch == "'":
            quote = ch
        elif ch in ";|&<>$`*?":
            return True
    return False


def run(command, vfs):
    """Run a command line. Returns the engine's Result type."""
    sink, intel, leaving = _LiveSink(vfs.tty) if vfs.tty else [], {}, False
    try:
        _run_list(command, vfs, sink, intel)
    except _Exit:
        leaving = True
    except (_NeedsModel, ValueError, IndexError, RecursionError):
        return engine.Result(tier=engine.Tier.LLM, needs_llm=True, intel=_noted(intel, vfs))
    output = "".join(text for _, text in sink).rstrip("\n")
    return engine.Result(output, engine.Tier.COMPUTED, intel=_noted(intel, vfs), exit=leaving)


def _noted(intel, vfs):
    """Everything worth logging from this command, including what the tools noted."""
    intel.update(vfs.intel)
    vfs.intel = {}
    return intel or None


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

def _split_top(text, separators):
    """Split on separators outside quotes and $(...). Returns [(op, piece)]."""
    pieces, current, op = [], [], None
    quote, depth, i = None, 0, 0
    while i < len(text):
        ch = text[i]
        if quote:
            current.append(ch)
            if ch == "\\" and quote == '"' and i + 1 < len(text):
                i += 1
                current.append(text[i])
            elif ch == quote:
                quote = None
            i += 1
            continue
        if ch in "'\"`":
            quote = ch
        elif ch == "\\" and i + 1 < len(text):
            current.append(ch)
            i += 1
            ch = text[i]
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "#" and depth == 0 and (i == 0 or text[i - 1].isspace()):
            break
        elif depth == 0:
            sep = next((s for s in separators if text.startswith(s, i)), None)
            # The & in 2>&1 and &> is a redirect, not a background job.
            if sep == "&" and (text[i - 1:i] == ">" or text[i + 1:i + 2] == ">"):
                sep = None
            if sep:
                pieces.append((op, "".join(current)))
                current, op = [], sep
                i += len(sep)
                continue
        current.append(ch)
        i += 1
    if quote:
        raise ValueError("unbalanced quote")
    pieces.append((op, "".join(current)))
    return pieces


def _closing(text, start, opener="(", closer=")"):
    """Index of the bracket that closes the one before `start`."""
    depth, quote = 1, None
    for i in range(start, len(text)):
        ch = text[i]
        if quote:
            quote = None if ch == quote else quote
        elif ch in "'\"":
            quote = ch
        elif ch == opener:
            depth += 1
        elif ch == closer:
            depth -= 1
            if depth == 0:
                return i
    raise ValueError("unbalanced bracket")


def _variable(name, vfs):
    if name == "?":
        return str(vfs.status)
    if name == "$":
        return "2417"
    if name == "0":
        return "-bash"
    if name == "#":
        return "0"
    if name == "PWD":
        return vfs.cwd
    if name == "RANDOM":
        return str(random.randint(0, 32767))
    return vfs.env.get(name, "")


def _expand_dollar(text, i, vfs, sink, intel):
    """Expand the $ at text[i]. Returns (value, index after it)."""
    if text.startswith("$((", i):
        end = _closing(text, i + 3)
        expression = re.sub(r"\$?([A-Za-z_]\w*)",
                            lambda m: _variable(m.group(1), vfs) or "0", text[i + 3:end])
        return str(_arithmetic(expression)), end + 2
    if text.startswith("$(", i):
        end = _closing(text, i + 2)
        return _substitute(text[i + 2:end], vfs, sink, intel), end + 1
    if text.startswith("${", i):
        end = text.index("}", i)
        name, _, default = text[i + 2:end].partition(":-")
        return _variable(name, vfs) or default, end + 1
    match = re.compile(r"[A-Za-z_]\w*|[?$#0-9]").match(text, i + 1)
    if not match:
        return "$", i + 1
    return _variable(match.group(0), vfs), match.end()


def _substitute(inner, vfs, sink, intel):
    captured = []
    outer, vfs.stdout_live = vfs.stdout_live, False
    try:
        _run_list(inner, vfs, captured, intel)
    except _Exit as leaving:
        vfs.status = leaving.args[0]        # only the subshell ends
    finally:
        vfs.stdout_live = outer
    sink.extend(item for item in captured if item[0] == "err")
    return "".join(text for stream, text in captured if stream == "out").rstrip("\n")


_BINARY_OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
               ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod}


def _wrap(number):
    """bash integers are 64-bit. Python's would grow until they stalled the host."""
    return (number + 2**63) % 2**64 - 2**63


def _arithmetic(expression):
    """Integer arithmetic. Parsed, never eval'd: this text comes from an attacker."""
    def walk(node):
        if isinstance(node, ast.Constant) and isinstance(node.value, int):
            return node.value
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            return -walk(node.operand)
        if isinstance(node, ast.BinOp) and type(node.op) in _BINARY_OPS:
            return _wrap(_BINARY_OPS[type(node.op)](walk(node.left), walk(node.right)))
        raise _NeedsModel
    try:
        tree = ast.parse(expression.replace("/", "//").strip() or "0", mode="eval")
        return walk(tree.body)
    except (SyntaxError, ZeroDivisionError):
        raise _NeedsModel from None


def _glob(word, vfs):
    directory, _, pattern = word.rpartition("/")
    base = engine._resolve(directory or ("/" if word.startswith("/") else "."), vfs.cwd, vfs.home)
    names = [n for n in engine.names_in(base, vfs)
             if fnmatch.fnmatch(n, pattern) and (pattern.startswith(".") or not n.startswith("."))]
    prefix = directory + "/" if "/" in word else ""
    return [prefix + n for n in sorted(names)] or [word]


def _parse_stage(text, vfs, sink, intel):
    """Expand one pipeline stage into (argv, redirects)."""
    argv, redirects = [], []
    word, glob, pending = None, False, None
    i = 0

    def flush():
        nonlocal word, glob, pending
        if word is None:
            return
        if pending:
            redirects.append((pending, word))
            pending = None
        elif glob:
            argv.extend(_glob(word, vfs))
        else:
            argv.append(word)
        word, glob = None, False

    while i < len(text):
        ch = text[i]
        if ch.isspace():
            flush()
            i += 1
        elif ch == "'":
            end = text.index("'", i + 1)
            word = (word or "") + text[i + 1:end]
            i = end + 1
        elif ch == '"':
            word = word or ""
            i += 1
            while text[i] != '"':
                if text[i] == "\\" and text[i + 1] in '"$`\\':
                    word += text[i + 1]
                    i += 2
                elif text[i] == "$":
                    value, i = _expand_dollar(text, i, vfs, sink, intel)
                    word += value
                else:
                    word += text[i]
                    i += 1
            i += 1
        elif ch == "\\":
            word = (word or "") + text[i + 1:i + 2]
            i += 2
        elif ch == "`":
            end = text.index("`", i + 1)
            word = (word or "") + _substitute(text[i + 1:end], vfs, sink, intel)
            i = end + 1
        elif ch == "$":
            value, i = _expand_dollar(text, i, vfs, sink, intel)
            # An unquoted expansion splits into separate words.
            parts = value.split()
            if len(parts) > 1:
                word = (word or "") + parts[0]
                flush()
                argv.extend(parts[1:-1])
                word = parts[-1]
            elif parts:
                word = (word or "") + parts[0]
        elif ch in "<>" or (ch in "12&" and word is None and text[i + 1:i + 2] == ">"):
            flush()
            match = re.compile(r"(\d|&)?(>>|>&\d|>|<)").match(text, i)
            fd, op = match.group(1), match.group(2)
            i = match.end()
            if op.startswith(">&"):
                redirects.append(("2>&1", ""))
            else:
                pending = (fd or "") + op
        else:
            if ch in "*?[":
                glob = True
            if ch == "~" and word is None and text[i + 1:i + 2] in ("", "/", " "):
                word = vfs.home
            else:
                word = (word or "") + ch
            i += 1
    flush()
    return argv, redirects


# ---------------------------------------------------------------------------
# Execution
# ---------------------------------------------------------------------------

def _is_script(pieces):
    """Loops, tests and functions only make sense to the model as a whole."""
    return any(piece.split()[:1] and (piece.split()[0] in _SCRIPT_WORDS or "()" in piece)
               for _, piece in pieces)


def _run_list(text, vfs, sink, intel):
    pieces = _split_top(text, ("&&", "||", ";", "&", "\n"))
    # Earlier commands in the line have already printed, so only the one that
    # needs the model goes to it.
    separately = (isinstance(sink, _LiveSink) and not _is_script(pieces)
                  and sum(bool(piece.strip()) for _, piece in pieces) > 1)
    for index, (op, piece) in enumerate(pieces):
        if not piece.strip():
            continue
        if (op == "&&" and vfs.status != 0) or (op == "||" and vfs.status == 0):
            continue
        if index + 1 < len(pieces) and pieces[index + 1][0] == "&":
            _run_in_background(piece, vfs, sink, intel)
            continue
        try:
            _run_pipeline(piece, vfs, sink, intel)
        except (_NeedsModel, ValueError, IndexError, RecursionError):
            if not separately:
                raise
            vfs.tty.ask_model(piece.strip())
            vfs.status = 0


def _run_in_background(text, vfs, sink, intel):
    """`cmd &` returns straight away, so nothing in it may wait or read the keyboard."""
    tty, vfs.tty = vfs.tty, None
    try:
        if tty:
            sink.append(("err", f"[1] {random.randint(3400, 9900)}\n"))
        _run_pipeline(text, vfs, sink, intel)
    except (_Exit, _NeedsModel, ValueError, IndexError):
        pass                # a job that needs the model just runs, saying nothing
    finally:
        vfs.tty = tty


def _run_pipeline(text, vfs, sink, intel):
    outer = vfs.stdout_live, vfs.stderr_live
    try:
        _run_stages(text, vfs, sink, intel, outer)
    finally:
        vfs.stdout_live, vfs.stderr_live = outer


def _next_program(stages, index):
    words = stages[index + 1].split() if index + 1 < len(stages) else []
    return words[0] if words else ""


def _run_stages(text, vfs, sink, intel, outer):
    stages = [piece for _, piece in _split_top(text, ("|",))]
    stdin = ""
    out = ""
    for index, stage in enumerate(stages):
        argv, redirects = _parse_stage(stage, vfs, sink, intel)
        if argv and argv[0] in _SCRIPT_WORDS:
            raise _NeedsModel
        for mode, target in redirects:
            if mode == "<":
                stdin, error = _read(target, "bash", vfs)
                if error:
                    sink.append(("err", error))
                    vfs.status = 1
                    return
        last = index == len(stages) - 1
        modes = [mode for mode, _ in redirects]
        to_file = any(mode in (">", ">>", "1>", "1>>") or mode.startswith("&") for mode in modes)
        vfs.stdout_live = outer[0] and last and not to_file
        vfs.stderr_live = outer[1] and not any(
            mode.startswith("&") or (mode == "2>&1" and not vfs.stdout_live)
            or (mode.startswith("2") and mode != "2>&1") for mode in modes)
        vfs.piped_into = _next_program(stages, index)
        out, err, status = _run_stage(argv, stdin, vfs, intel)
        if len(out) > _MAX_TEXT:
            out = out[:_MAX_TEXT]
        out, err, status = _apply_redirects(redirects, out, err, status, vfs)
        sink.append(("err", err))
        vfs.status = status
        if index < len(stages) - 1:
            # ls prints one name per line when it isn't writing to a terminal.
            if argv and argv[0] == "ls" and not any("l" in a for a in argv[1:] if a.startswith("-")):
                out = out.replace("  ", "\n")
            stdin, out = out, ""
    sink.append(("out", out))


def _run_stage(argv, stdin, vfs, intel):
    if not argv:
        return "", "", 0
    assignments = 0
    while assignments < len(argv) and _ASSIGNMENT.match(argv[assignments]):
        assignments += 1
    if assignments == len(argv):
        for item in argv:
            name, _, value = item.partition("=")
            vfs.env[name] = value
        return "", "", 0

    name, args = argv[assignments], argv[assignments + 1:]
    if name in vfs.aliases:
        expanded = vfs.aliases[name].split() + args
        return _run_stage(expanded, stdin, _AliasGuard(vfs, name), intel)
    tool = TOOLS.get(name)
    if tool:
        return tool(args, stdin, vfs)
    if "/" in name:
        return _run_file(name, vfs, intel)

    result = engine._handle_simple(shlex.join(argv[assignments:]), vfs)
    if result.needs_llm:
        raise _NeedsModel
    if result.intel:
        intel.update(result.intel)
    text = result.output
    if text and not text.endswith("\x1b[H"):       # clear leaves the cursor at the top
        text += "\n"
    if result.tier == engine.Tier.NOT_FOUND:
        return "", text, 127
    # The engine returns one string; errors still have to reach stderr.
    if text.startswith(f"{name}: "):
        return "", text, 2 if name == "ls" else 1
    return text, "", 0


class _AliasGuard:
    """Stops `alias ls='ls -l'` from expanding forever."""

    def __init__(self, vfs, name):
        self._vfs, self._name = vfs, name

    def __getattr__(self, attribute):
        if attribute == "aliases":
            return {k: v for k, v in self._vfs.aliases.items() if k != self._name}
        return getattr(self._vfs, attribute)

    def __setattr__(self, attribute, value):
        if attribute.startswith("_"):
            object.__setattr__(self, attribute, value)
        else:
            setattr(self._vfs, attribute, value)


def _script(content, vfs, intel):
    """Run a session file's lines. Returns (stdout, stderr, status)."""
    sink = []
    outer, vfs.stdout_live = vfs.stdout_live, False
    try:
        for line in content.split("\n"):
            if line.strip() and not line.startswith("#"):
                _run_list(line, vfs, sink, intel)
    except _Exit as leaving:
        vfs.status = leaving.args[0]        # the script ends, not the login
    finally:
        vfs.stdout_live = outer
    out = "".join(text for stream, text in sink if stream == "out")
    err = "".join(text for stream, text in sink if stream == "err")
    return out, err, vfs.status


def _run_file(name, vfs, intel):
    path = engine._resolve(name, vfs.cwd, vfs.home)
    kind = engine.path_kind(path, vfs)
    if kind is None:
        return "", f"bash: {name}: No such file or directory\n", 127
    if kind == "dir":
        return "", f"bash: {name}: Is a directory\n", 126
    if not engine.metadata(path, vfs)[2] & 0o111:
        return "", f"bash: {name}: Permission denied\n", 126
    if _untouched_download(path, vfs):
        return "", "", 0
    content = engine._file_content(path, vfs)
    if content is None:
        raise _NeedsModel
    return _script(content, vfs, intel)


def _untouched_download(path, vfs):
    """
    Their own payload, which we never fetched. Running it silently is the only
    answer they can't tell is wrong; malware usually goes to the background anyway.
    """
    if path not in vfs.downloads or path in vfs.invented_files:
        return False
    vfs.intel["executed_download"] = vfs.downloads[path]["url"]
    if vfs.tty:
        vfs.tty.sleep(random.uniform(0.3, 1.2))
    return True


def _apply_redirects(redirects, out, err, status, vfs):
    for mode, target in redirects:
        if mode == "2>&1":
            out, err = out + err, ""
        elif mode.startswith("2"):
            if target != "/dev/null":
                error = _write(target, err, mode.endswith(">>"), vfs)
                if error:
                    return out, error, 1
            err = ""
        elif mode.startswith("&"):
            combined = out + err
            out, err = "", ""
            if target != "/dev/null":
                _write(target, combined, mode.endswith(">>"), vfs)
        elif mode in (">", ">>", "1>", "1>>"):
            if target != "/dev/null":
                error = _write(target, out, mode.endswith(">>"), vfs)
                if error:
                    return "", err + error, 1
            out = ""
    return out, err, status


def _can_write(path, vfs):
    return (path in vfs.created_files or path in vfs.created_dirs or
            any(path == r or path.startswith(r + "/") for r in (*_WRITABLE_ROOTS, vfs.home)))


def _parent(path):
    return "/".join(path.split("/")[:-1]) or "/"


def _create(path, vfs, directory=False):
    if path in vfs.deleted_files:
        vfs.deleted_files[:] = [p for p in vfs.deleted_files if p != path]
        if not directory:
            vfs.invented_files[path] = ""       # a new file, not the old one back
    if path not in vfs.created_files:
        vfs.created_files.append(path)
    if directory and path not in vfs.created_dirs:
        vfs.created_dirs.append(path)


def _remove(path, vfs):
    vfs.deleted_files.append(path)
    prefix = path + "/"
    vfs.created_files[:] = [p for p in vfs.created_files
                            if p != path and not p.startswith(prefix)]
    vfs.created_dirs[:] = [p for p in vfs.created_dirs
                           if p != path and not p.startswith(prefix)]
    for stored in list(vfs.invented_files):
        if stored == path or stored.startswith(prefix):
            del vfs.invented_files[stored]
    for stored in list(vfs.downloads):
        if stored == path or stored.startswith(prefix):
            del vfs.downloads[stored]
    vfs.modes.pop(path, None)


def _write(name, text, append, vfs):
    """Write to a session file. Returns an error line, or "" on success."""
    path = engine._resolve(name, vfs.cwd, vfs.home)
    if engine.path_kind(_parent(path), vfs) != "dir":
        return f"bash: {name}: No such file or directory\n"
    if engine.path_kind(path, vfs) == "dir":
        return f"bash: {name}: Is a directory\n"
    if not _can_write(path, vfs):
        return f"bash: {name}: Permission denied\n"
    existing = (engine._file_content(path, vfs) or "") if append else ""
    if len(existing) + len(text) > _MAX_TEXT:
        return f"bash: {name}: No space left on device\n"
    _create(path, vfs)
    vfs.invented_files[path] = existing + text
    vfs.downloads.pop(path, None)
    return ""


def _read(name, tool, vfs):
    """A file's text. Returns (content, error); an unknown file goes to the model."""
    path = engine._resolve(name, vfs.cwd, vfs.home)
    kind = engine.path_kind(path, vfs)
    if path == "/etc/shadow":
        return None, f"{tool}: {name}: Permission denied\n"
    if kind is None:
        return None, f"{tool}: {name}: No such file or directory\n"
    if kind == "dir":
        return None, f"{tool}: {name}: Is a directory\n"
    content = engine._file_content(path, vfs)
    if content is None:
        raise _NeedsModel
    return content, None


def complete(text, vfs):
    """
    Tab completion for the text before the cursor. Returns where the word being
    completed starts, and everything it could become; folders end in a slash.
    """
    start = max(text.rfind(c) for c in " |;&<>") + 1
    word, before = text[start:], text[:start].rstrip()
    if (not before or before[-1] in "|;&") and "/" not in word:
        programs = engine.KNOWN_BINARIES | set(TOOLS) | set(vfs.aliases)
        return start, sorted(p for p in programs if p.startswith(word)) if word else []
    folder, slash, partial = word.rpartition("/")
    path = engine._resolve(folder or ("/" if slash else "."), vfs.cwd, vfs.home)
    if engine.path_kind(path, vfs) != "dir":
        return start, []
    matches = []
    for name in engine.names_in(path, vfs):
        if not name.startswith(partial) or (name.startswith(".") and not partial.startswith(".")):
            continue
        is_dir = engine.path_kind(f"{path.rstrip('/')}/{name}", vfs) == "dir"
        matches.append(folder + slash + name + ("/" if is_dir else ""))
    return start, matches


def _options(args):
    flags = [a for a in args if a.startswith("-") and a != "-"]
    return flags, [a for a in args if not a.startswith("-") or a == "-"]


def _inputs(files, stdin, tool, vfs):
    """Concatenate the named files, or stdin if none. Returns (text, errors)."""
    if not files:
        return stdin, ""
    texts, errors = [], ""
    for name in files:
        if name == "-":
            texts.append(stdin)
            continue
        content, error = _read(name, tool, vfs)
        if error:
            errors += error
        else:
            texts.append(content if content.endswith("\n") or not content else content + "\n")
    return "".join(texts), errors


# ---------------------------------------------------------------------------
# Tools. Each takes (args, stdin, vfs) and returns (stdout, stderr, status).
# ---------------------------------------------------------------------------

def _unescape(text):
    return (text.replace("\\n", "\n").replace("\\t", "\t").replace("\\\\", "\\")
            .replace("\\r", "\r"))


def _echo(args, stdin, vfs):
    newline, escapes = True, False
    while args and re.fullmatch(r"-[neE]+", args[0]):
        newline = newline and "n" not in args[0]
        escapes = escapes or "e" in args[0]
        args = args[1:]
    text = " ".join(args)
    return (_unescape(text) if escapes else text) + ("\n" if newline else ""), "", 0


def _printf(args, stdin, vfs):
    if not args:
        return "", "printf: usage: printf [-v var] format [arguments]\n", 2
    template, values = _unescape(args[0]), list(args[1:])
    specs = len(re.findall(r"%[-0-9.]*[sdxc]", template))
    if any(int(width) > 10000 for width in re.findall(r"\d+", " ".join(
            re.findall(r"%[-0-9.]*[sdxc]", template)))):
        raise _NeedsModel
    output = ""
    while True:
        chunk, used = values[:specs], 0

        def fill(match):
            nonlocal used
            if match.group(0) == "%%":
                return "%"
            value = chunk[used] if used < len(chunk) else ""
            used += 1
            spec = match.group(0)
            if spec[-1] in "dx":
                return spec % int(value or 0)
            return spec % value

        output += re.sub(r"%%|%[-0-9.]*[sdxc]", fill, template)
        values = values[specs:]
        if not values or not specs:
            return output, "", 0


def _expr(args, stdin, vfs):
    if len(args) == 3 and args[1] in ("+", "-", "*", "/", "%"):
        try:
            value = _arithmetic(f"{int(args[0])} {args[1]} {int(args[2])}")
        except ValueError:
            return "", "expr: non-integer argument\n", 2
        return f"{value}\n", "", 0 if value else 1
    raise _NeedsModel


def _seq(args, stdin, vfs):
    numbers = [int(a) for a in args]
    if len(numbers) == 1:
        first, step, last = 1, 1, numbers[0]
    elif len(numbers) == 2:
        first, step, last = numbers[0], 1, numbers[1]
    elif len(numbers) == 3:
        first, step, last = numbers
    else:
        return "", "seq: missing operand\n", 1
    if step == 0 or abs(last - first) // abs(step) > 100000:
        raise _NeedsModel
    return "".join(f"{n}\n" for n in range(first, last + (1 if step > 0 else -1), step)), "", 0


def _wc(args, stdin, vfs):
    flags, files = _options(args)
    text, errors = _inputs(files, stdin, "wc", vfs)
    counts = {"l": text.count("\n"), "w": len(text.split()), "c": len(text.encode())}
    picked = "".join(f[1:] for f in flags) or "lwc"
    values = [counts[k] for k in "lwc" if k in picked]
    label = f" {files[0]}" if files else ""
    if errors and not text:
        return "", errors, 1
    if len(values) == 1:
        return f"{values[0]}{label}\n", errors, 0
    return " ".join(f"{v:7d}" for v in values) + f"{label}\n", errors, 0


def _head_tail(tool):
    def run_tool(args, stdin, vfs):
        count, files, i = 10, [], 0
        while i < len(args):
            if args[i] == "-n":
                count = int(args[i + 1])
                i += 1
            elif re.fullmatch(r"-n?\d+", args[i]):
                count = int(args[i].lstrip("-n"))
            else:
                files.append(args[i])
            i += 1
        text, errors = _inputs(files, stdin, tool, vfs)
        lines = text.splitlines(True)
        kept = lines[:count] if tool == "head" else lines[-count:] if count else []
        return "".join(kept), errors, 1 if errors else 0
    return run_tool


def _cat(args, stdin, vfs):
    flags, files = _options(args)
    if flags:
        raise _NeedsModel
    text, errors = _inputs(files, stdin, "cat", vfs)
    return text, errors, 1 if errors else 0


def _grep(args, stdin, vfs):
    flags, words = _options(args)
    letters = "".join(f[1:] for f in flags if not f.startswith("--"))
    if not words or "r" in letters.lower() or set(letters) - set("ivcnE"):
        raise _NeedsModel
    pattern, files = words[0], words[1:]
    text, errors = _inputs(files, stdin, "grep", vfs)
    lines = text.splitlines()
    try:
        regex = patterns.compile_for(pattern, lines, "E" in letters, "i" in letters)
    except patterns.BadPattern as problem:
        return "", f"grep: {problem}\n", 2
    except patterns.TooExpensive:
        raise _NeedsModel from None
    hits = [(n, line) for n, line in enumerate(lines, 1)
            if bool(regex.search(line)) != ("v" in letters)]
    status = 2 if errors else 0 if hits else 1
    if "c" in letters:
        return f"{len(hits)}\n", errors, status
    if "n" in letters:
        return "".join(f"{n}:{line}\n" for n, line in hits), errors, status
    return "".join(f"{line}\n" for _, line in hits), errors, status


def _tr_set(spec):
    spec = _unescape(spec)
    return re.sub(r"(.)-(.)", lambda m: "".join(
        chr(c) for c in range(ord(m.group(1)), ord(m.group(2)) + 1)), spec)


def _tr(args, stdin, vfs):
    flags, sets = _options(args)
    if "-d" in flags and sets:
        return "".join(c for c in stdin if c not in _tr_set(sets[0])), "", 0
    if flags or len(sets) != 2:
        raise _NeedsModel
    source, target = _tr_set(sets[0]), _tr_set(sets[1])
    target += target[-1] * (len(source) - len(target))
    return stdin.translate(str.maketrans(source, target[:len(source)])), "", 0


def _rev(args, stdin, vfs):
    text, errors = _inputs(args, stdin, "rev", vfs)
    return "".join(line[::-1] + "\n" for line in text.splitlines()), errors, 0


def _cut(args, stdin, vfs):
    delimiter, fields, columns, files, i = "\t", None, None, [], 0
    while i < len(args):
        arg = args[i]
        if arg.startswith("-c"):
            columns = arg[2:] or args[i + 1]
            i += 0 if arg[2:] else 1
        elif arg.startswith("-d"):
            delimiter = arg[2:] or args[i + 1]
            i += 0 if arg[2:] else 1
        elif arg.startswith("-f"):
            fields = arg[2:] or args[i + 1]
            i += 0 if arg[2:] else 1
        elif arg.startswith("-"):
            raise _NeedsModel
        else:
            files.append(arg)
        i += 1
    if columns:
        first, dash, last = columns.partition("-")
        start = int(first or 1) - 1
        stop = (int(last) if last else None) if dash else start + 1
        text, errors = _inputs(files, stdin, "cut", vfs)
        return "".join(line[start:stop] + "\n" for line in text.splitlines()), errors, 0
    if fields is None:
        return "", "cut: you must specify a list of bytes, characters, or fields\n", 1
    wanted = [int(f) for f in fields.split(",")]
    text, errors = _inputs(files, stdin, "cut", vfs)
    lines = []
    for line in text.splitlines():
        parts = line.split(delimiter)
        lines.append(delimiter.join(parts[f - 1] for f in wanted if f <= len(parts))
                     if len(parts) > 1 else line)
    return "".join(line + "\n" for line in lines), errors, 0


def _sort(args, stdin, vfs):
    flags, files = _options(args)
    letters = "".join(f[1:] for f in flags)
    if set(letters) - set("rnu"):
        raise _NeedsModel
    text, errors = _inputs(files, stdin, "sort", vfs)
    lines = text.splitlines()
    if "u" in letters:
        lines = list(dict.fromkeys(lines))

    def number(line):
        match = re.match(r"\s*(-?\d+)", line)
        return int(match.group(1)) if match else 0

    lines.sort(key=number if "n" in letters else None, reverse="r" in letters)
    return "".join(line + "\n" for line in lines), errors, 0


def _uniq(args, stdin, vfs):
    flags, files = _options(args)
    if flags and flags != ["-c"]:
        raise _NeedsModel
    text, errors = _inputs(files, stdin, "uniq", vfs)
    groups = []
    for line in text.splitlines():
        if groups and groups[-1][0] == line:
            groups[-1][1] += 1
        else:
            groups.append([line, 1])
    if flags:
        return "".join(f"{count:7d} {line}\n" for line, count in groups), errors, 0
    return "".join(f"{line}\n" for line, _ in groups), errors, 0


def _awk(args, stdin, vfs):
    """Only `{print ...}` of fields, which is nearly all that gets piped to awk."""
    separator, rest = None, list(args)
    if rest and rest[0].startswith("-F"):
        separator = rest[0][2:] or rest[1]
        rest = rest[1:] if rest[0][2:] else rest[2:]
    match = re.fullmatch(r"\s*\{\s*print\s*([$\w\s,]*)\}\s*", rest[0]) if rest else None
    if not match:
        raise _NeedsModel
    text, errors = _inputs(rest[1:], stdin, "awk", vfs)
    picks = [p.strip() for p in match.group(1).split(",") if p.strip()]
    if not all(re.fullmatch(r"\$(\d+|NF)|NF", p) for p in picks):
        raise _NeedsModel
    lines = []
    for line in text.splitlines():
        fields = line.split(separator)

        def value(pick):
            if pick == "NF":
                return str(len(fields))
            if pick == "$NF":
                return fields[-1] if fields else ""
            index = int(pick[1:])
            if index == 0:
                return line
            return fields[index - 1] if index <= len(fields) else ""

        lines.append(" ".join(value(p) for p in picks) if picks else line)
    return "".join(line + "\n" for line in lines), errors, 0


def _base64(args, stdin, vfs):
    flags, files = _options(args)
    text, errors = _inputs(files, stdin, "base64", vfs)
    if "-d" in flags or "--decode" in flags:
        try:
            return base64.b64decode(text).decode("utf-8", "replace"), errors, 0
        except ValueError:
            return "", "base64: invalid input\n", 1
    encoded = base64.b64encode(text.encode()).decode()
    wrapped = "\n".join(encoded[i:i + 76] for i in range(0, len(encoded), 76))
    return wrapped + "\n" if wrapped else "", errors, 0


def _digest(name):
    def run_tool(args, stdin, vfs):
        _, files = _options(args)
        lines, errors = "", ""
        for item in files or ["-"]:
            if item == "-":
                text = stdin
            else:
                text, error = _read(item, name + "sum", vfs)
                if error:
                    errors += error
                    continue
            lines += f"{hashlib.new(name, text.encode()).hexdigest()}  {item}\n"
        return lines, errors, 1 if errors else 0
    return run_tool


def _tee(args, stdin, vfs):
    flags, files = _options(args)
    errors = "".join(_write(f, stdin, "-a" in flags, vfs) for f in files)
    return stdin, errors, 1 if errors else 0


def _exit(args, stdin, vfs):
    if args and not re.fullmatch(r"-?\d+", args[0]):
        raise _Exit(2)
    raise _Exit(int(args[0]) % 256 if args else vfs.status)


def _true(args, stdin, vfs):
    return "", "", 0


def _false(args, stdin, vfs):
    return "", "", 1


def _cd(args, stdin, vfs):
    args = [a for a in args if a != "--"]
    if len(args) > 1:
        return "", "bash: cd: too many arguments\n", 1
    if not args:
        vfs.env["OLDPWD"], vfs.cwd = vfs.cwd, vfs.home
        return "", "", 0
    if args[0] == "-":
        vfs.env["OLDPWD"], vfs.cwd = vfs.cwd, vfs.env.get("OLDPWD", vfs.cwd)
        return vfs.cwd + "\n", "", 0
    path = engine._resolve(args[0], vfs.cwd, vfs.home)
    kind = engine.path_kind(path, vfs)
    if kind is None:
        return "", f"bash: cd: {args[0]}: No such file or directory\n", 1
    if kind == "file":
        return "", f"bash: cd: {args[0]}: Not a directory\n", 1
    if path == "/root":
        return "", f"bash: cd: {args[0]}: Permission denied\n", 1
    vfs.env["OLDPWD"], vfs.cwd = vfs.cwd, path
    return "", "", 0


def _touch(args, stdin, vfs):
    flags, names = _options(args)
    if not names:
        return "", "touch: missing file operand\n", 1
    errors = ""
    for name in names:
        path = engine._resolve(name, vfs.cwd, vfs.home)
        if engine.path_kind(_parent(path), vfs) != "dir":
            errors += f"touch: cannot touch '{name}': No such file or directory\n"
        elif not _can_write(path, vfs):
            errors += f"touch: cannot touch '{name}': Permission denied\n"
        elif engine.path_kind(path, vfs) is None:
            _create(path, vfs)
    return "", errors, 1 if errors else 0


def _mkdir(args, stdin, vfs):
    flags, names = _options(args)
    parents = any("p" in f for f in flags)
    if not names:
        return "", "mkdir: missing operand\n", 1
    errors = ""
    for name in names:
        path = engine._resolve(name, vfs.cwd, vfs.home)
        if engine.path_kind(path, vfs) is not None:
            if not parents:
                errors += f"mkdir: cannot create directory ‘{name}’: File exists\n"
            continue
        if not _can_write(path, vfs):
            errors += f"mkdir: cannot create directory ‘{name}’: Permission denied\n"
        elif engine.path_kind(_parent(path), vfs) != "dir":
            if not parents:
                errors += f"mkdir: cannot create directory ‘{name}’: No such file or directory\n"
                continue
            ancestors = []
            current = _parent(path)
            while engine.path_kind(current, vfs) is None:
                ancestors.append(current)
                current = _parent(current)
            for ancestor in reversed(ancestors):
                _create(ancestor, vfs, directory=True)
            _create(path, vfs, directory=True)
        else:
            _create(path, vfs, directory=True)
    return "", errors, 1 if errors else 0


def _rmdir(args, stdin, vfs):
    _, names = _options(args)
    if not names:
        return "", "rmdir: missing operand\n", 1
    errors = ""
    for name in names:
        path = engine._resolve(name, vfs.cwd, vfs.home)
        kind = engine.path_kind(path, vfs)
        if kind is None:
            errors += f"rmdir: failed to remove '{name}': No such file or directory\n"
        elif kind != "dir":
            errors += f"rmdir: failed to remove '{name}': Not a directory\n"
        elif not _can_write(path, vfs):
            errors += f"rmdir: failed to remove '{name}': Permission denied\n"
        elif engine.names_in(path, vfs):
            errors += f"rmdir: failed to remove '{name}': Directory not empty\n"
        else:
            _remove(path, vfs)
    return "", errors, 1 if errors else 0


def _rm(args, stdin, vfs):
    flags, names = _options(args)
    letters = "".join(f[1:] for f in flags if not f.startswith("--"))
    if not names and "f" not in letters:
        return "", "rm: missing operand\n", 1
    errors = ""
    for name in names:
        path = engine._resolve(name, vfs.cwd, vfs.home)
        kind = engine.path_kind(path, vfs)
        if kind is None:
            if "f" not in letters:
                errors += f"rm: cannot remove '{name}': No such file or directory\n"
        elif kind == "dir" and not set(letters) & set("rR"):
            errors += f"rm: cannot remove '{name}': Is a directory\n"
        elif not _can_write(path, vfs):
            errors += f"rm: cannot remove '{name}': Permission denied\n"
        else:
            _remove(path, vfs)
            if "v" in letters:
                return f"removed '{name}'\n", errors, 0
    return "", errors, 1 if errors else 0


def _copy(tool, move):
    def run_tool(args, stdin, vfs):
        flags, names = _options(args)
        if len(names) < 2:
            return "", f"{tool}: missing destination file operand after '{names[0] if names else ''}'\n", 1
        target = engine._resolve(names[-1], vfs.cwd, vfs.home)
        into_dir = engine.path_kind(target, vfs) == "dir"
        verb = "cannot stat"
        errors = ""
        for name in names[:-1]:
            source = engine._resolve(name, vfs.cwd, vfs.home)
            kind = engine.path_kind(source, vfs)
            destination = f"{target}/{source.split('/')[-1]}" if into_dir else target
            if kind is None:
                errors += f"{tool}: {verb} '{name}': No such file or directory\n"
            elif kind == "dir" and not move and not any("r" in f.lower() or "a" in f for f in flags):
                errors += f"{tool}: -r not specified; omitting directory '{name}'\n"
            elif not _can_write(destination, vfs) or (move and not _can_write(source, vfs)):
                errors += (f"{tool}: cannot create regular file '{names[-1]}': Permission denied\n"
                           if not move else
                           f"{tool}: cannot move '{name}' to '{names[-1]}': Permission denied\n")
            else:
                content = engine._file_content(source, vfs)
                _create(destination, vfs, directory=kind == "dir")
                if content is not None and kind != "dir":
                    vfs.invented_files[destination] = content
                if source in vfs.downloads:
                    vfs.downloads[destination] = dict(vfs.downloads[source])
                    if content is None:
                        vfs.invented_files.pop(destination, None)
                if source in vfs.modes:
                    vfs.modes[destination] = vfs.modes[source]
                if move:
                    _remove(source, vfs)
        return "", errors, 1 if errors else 0
    return run_tool


def _export(args, stdin, vfs):
    if not args or args[0] == "-p":
        return "".join(f'declare -x {k}="{v}"\n' for k, v in sorted(vfs.env.items())), "", 0
    for item in args:
        if "=" in item:
            name, _, value = item.partition("=")
            vfs.env[name] = value
    return "", "", 0


def _unset(args, stdin, vfs):
    for name in args:
        vfs.env.pop(name, None)
    return "", "", 0


def _size_text(size):
    return f"{size / 1024:.1f}K" if size < 1048576 else f"{size / 1048576:.1f}M"


def _stat(args, stdin, vfs):
    _, names = _options(args)
    if not names:
        return "", "stat: missing operand\n", 1
    blocks, errors = [], ""
    stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S.000000000 +0000")
    for name in names:
        path = engine._resolve(name, vfs.cwd, vfs.home)
        kind = engine.path_kind(path, vfs)
        if kind is None:
            errors += f"stat: cannot statx '{name}': No such file or directory\n"
            continue
        ftype, size, mode, uid, gid = engine.metadata(path, vfs)
        label = {"dir": "directory", "link": "symbolic link"}.get(
            kind, "regular file" if size else "regular empty file")
        permissions = f"{mode & 0o7777:04o}/{engine._mode_string(mode, ftype)}"
        owner = engine.owner_name(uid, vfs)
        group = engine.owner_name(gid, vfs)
        blocks.append(
            f"  File: {name}\n"
            f"  Size: {size:<10d}\tBlocks: {(size + 4095) // 4096 * 8:<10d} IO Block: 4096   {label}\n"
            f"Device: 801h/2049d\tInode: {1300000 + sum(map(ord, path)):<11d} Links: 1\n"
            f"Access: ({permissions})  Uid: ({uid:5d}/{owner:>8})   Gid: ({gid:5d}/{group:>8})\n"
            f"Access: {stamp}\nModify: {stamp}\nChange: {stamp}\n Birth: -\n")
    return "".join(blocks), errors, 1 if errors else 0


def _file(args, stdin, vfs):
    _, names = _options(args)
    if not names:
        return "", "Usage: file [OPTION...] FILE...\n", 1
    lines = ""
    for name in names:
        path = engine._resolve(name, vfs.cwd, vfs.home)
        kind = engine.path_kind(path, vfs)
        content = engine._file_content(path, vfs) if kind == "file" else None
        if kind is None:
            lines += f"{name}: cannot open `{name}' (No such file or directory)\n"
        elif kind == "dir":
            lines += f"{name}: directory\n"
        elif kind == "link":
            lines += f"{name}: symbolic link\n"
        elif content == "":
            lines += f"{name}: empty\n"
        elif path in vfs.downloads and not vfs.downloads[path]["binary"]:
            lines += f"{name}: Bourne-Again shell script, ASCII text executable\n"
        elif content is None:
            lines += f"{name}: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, stripped\n"
        elif content.startswith("#!"):
            lines += f"{name}: Bourne-Again shell script, ASCII text executable\n"
        elif name.endswith((".c", ".h")):
            lines += f"{name}: C source, ASCII text\n"
        elif name.endswith(".py"):
            lines += f"{name}: Python script, ASCII text executable\n"
        else:
            lines += f"{name}: ASCII text\n"
    return lines, "", 0


def _tree_size(path, vfs):
    """Disk use in KiB, in 4K blocks the way du counts it."""
    kind = engine.path_kind(path, vfs)
    size = engine.metadata(path, vfs)[1] if kind else 0
    total = (size + 4095) // 4096 * 4
    if kind == "dir":
        total = 4 + sum(_tree_size(f"{path.rstrip('/')}/{n}", vfs)
                        for n in engine.names_in(path, vfs))
    return total


def _du(args, stdin, vfs):
    flags, names = _options(args)
    letters = "".join(f[1:] for f in flags)
    errors, lines = "", ""
    for name in names or ["."]:
        path = engine._resolve(name, vfs.cwd, vfs.home)
        if engine.path_kind(path, vfs) is None:
            errors += f"du: cannot access '{name}': No such file or directory\n"
            continue
        total = _tree_size(path, vfs)
        lines += (f"{_size_text(total * 1024)}\t{name}\n" if "h" in letters else f"{total}\t{name}\n")
    return lines, errors, 1 if errors else 0


def _sed(args, stdin, vfs):
    quiet = in_place = False
    words = []
    for arg in args:
        if arg in ("-n", "--quiet"):
            quiet = True
        elif arg == "-i":
            in_place = True
        elif arg.startswith("-"):
            raise _NeedsModel
        else:
            words.append(arg)
    if not words:
        return "", "Usage: sed [OPTION]... {script-only-if-no-other-script} [input-file]...\n", 1
    script, files = words[0], words[1:]
    text, errors = _inputs(files, stdin, "sed", vfs)
    if errors:
        return "", errors.replace("sed: ", "sed: can't read ", 1), 2
    lines = text.splitlines()
    swap = re.fullmatch(r"s/((?:[^/\\]|\\.)*)/((?:[^/\\]|\\.)*)/(g?)", script)
    line_op = re.fullmatch(r"(\d+)(?:,(\d+))?([pd])", script)
    if swap:
        pattern, replacement, every = swap.groups()
        try:
            regex = patterns.compile_for(pattern.replace("\\/", "/"), lines)
        except patterns.BadPattern as problem:
            return "", f"sed: -e expression #1, char {len(script)}: {problem}\n", 1
        except patterns.TooExpensive:
            raise _NeedsModel from None
        highest = max([int(n) for n in re.findall(r"\\([1-9])", replacement)], default=0)
        if highest > regex.groups:
            return "", (f"sed: -e expression #1, char {len(script)}: invalid reference "
                        f"\\{highest} on `s' command's RHS\n"), 1

        def fill(match):
            return re.sub(r"\\(.)|&", lambda part: match.group(0) if part.group(0) == "&"
                          else (match.group(int(part.group(1))) or "") if part.group(1) in "123456789"
                          else {"n": "\n", "t": "\t"}.get(part.group(1), part.group(1)), replacement)

        lines = [regex.sub(fill, line, count=0 if every else 1) for line in lines]
    elif line_op:
        first = int(line_op.group(1))
        last = int(line_op.group(2) or first)
        inside = [first <= n <= last for n in range(1, len(lines) + 1)]
        if line_op.group(3) == "d":
            lines = [line for line, hit in zip(lines, inside) if not hit]
        elif quiet:
            lines = [line for line, hit in zip(lines, inside) if hit]
        else:
            lines = [item for line, hit in zip(lines, inside)
                     for item in ([line, line] if hit else [line])]
    else:
        raise _NeedsModel
    result = "".join(line + "\n" for line in lines)
    if in_place and files:
        return "", _write(files[0], result, False, vfs), 0
    return result, "", 0


def _nl(args, stdin, vfs):
    _, files = _options(args)
    text, errors = _inputs(files, stdin, "nl", vfs)
    count, lines = 0, ""
    for line in text.splitlines():
        if line.strip():
            count += 1
            lines += f"{count:6d}\t{line}\n"
        else:
            lines += "       \n"
    return lines, errors, 1 if errors else 0


def _find(args, stdin, vfs):
    roots = []
    while args and not args[0].startswith("-"):
        roots.append(args[0])
        args = args[1:]
    tests, depth, i = [], None, 0
    while i < len(args):
        option = args[i]
        value = args[i + 1] if i + 1 < len(args) else None
        if option == "-name" and value is not None:
            tests.append(lambda path, kind, mode, v=value: fnmatch.fnmatchcase(path.split("/")[-1] or "/", v))
        elif option == "-iname" and value is not None:
            tests.append(lambda path, kind, mode, v=value: fnmatch.fnmatch(
                (path.split("/")[-1] or "/").lower(), v.lower()))
        elif option == "-type" and value in ("f", "d"):
            wanted = "file" if value == "f" else "dir"
            tests.append(lambda path, kind, mode, w=wanted: kind == w)
        elif option == "-perm" and value in ("-4000", "/4000", "-u=s", "-2000", "/2000", "-g=s"):
            bit = 0o2000 if value.endswith("2000") or value == "-g=s" else 0o4000
            tests.append(lambda path, kind, mode, b=bit: mode & b)
        elif option == "-maxdepth" and value is not None:
            depth = int(value)
        else:
            raise _NeedsModel
        i += 2

    lines, errors = [], ""
    for root in roots or ["."]:
        start = engine._resolve(root, vfs.cwd, vfs.home)
        if engine.path_kind(start, vfs) is None:
            errors += f"find: ‘{root}’: No such file or directory\n"
            continue
        stack = [(start, root, 0)]
        while stack:
            path, shown, level = stack.pop()
            kind = engine.path_kind(path, vfs)
            mode = engine.metadata(path, vfs)[2]
            if all(test(path, kind, mode) for test in tests):
                lines.append(shown)
            if kind == "dir" and (depth is None or level < depth):
                for name in sorted(engine.names_in(path, vfs), reverse=True):
                    child = f"{path.rstrip('/')}/{name}"
                    stack.append((child, f"{shown.rstrip('/')}/{name}", level + 1))
    return "".join(line + "\n" for line in lines), errors, 1 if errors else 0


def _chmod(args, stdin, vfs):
    words = [a for a in args if not re.fullmatch(r"-[RvcCf]+", a)]
    if len(words) < 2:
        after = f" after ‘{words[0]}’" if words else ""
        return "", f"chmod: missing operand{after}\nTry 'chmod --help' for more information.\n", 1
    change, names = words[0], words[1:]
    errors = ""
    for name in names:
        path = engine._resolve(name, vfs.cwd, vfs.home)
        if engine.path_kind(path, vfs) is None:
            errors += f"chmod: cannot access '{name}': No such file or directory\n"
            continue
        if not _can_write(path, vfs):
            errors += f"chmod: changing permissions of '{name}': Operation not permitted\n"
            continue
        mode = engine.metadata(path, vfs)[2]
        if re.fullmatch(r"[0-7]{3,4}", change):
            vfs.modes[path] = (mode & ~0o7777) | int(change, 8)
            continue
        symbolic = re.fullmatch(r"([ugoa]*)([+-])([rwx]+)", change)
        if not symbolic:
            return "", f"chmod: invalid mode: '{change}'\n", 1
        who, sign, what = symbolic.groups()
        who = who.replace("a", "ugo") or "ugo"
        bits = 0
        for person in who:
            shift = {"u": 6, "g": 3, "o": 0}[person]
            for letter in what:
                bits |= {"r": 4, "w": 2, "x": 1}[letter] << shift
        vfs.modes[path] = mode | bits if sign == "+" else mode & ~bits
    return "", errors, 1 if errors else 0


def _ln(args, stdin, vfs):
    flags, names = _options(args)
    if len(names) != 2:
        return "", "ln: missing file operand\n", 1
    target = engine._resolve(names[0], vfs.cwd, vfs.home)
    link = engine._resolve(names[1], vfs.cwd, vfs.home)
    if engine.path_kind(link, vfs) is not None and "-sf" not in flags:
        return "", f"ln: failed to create symbolic link '{names[1]}': File exists\n", 1
    if not _can_write(link, vfs):
        return "", f"ln: failed to create symbolic link '{names[1]}': Permission denied\n", 1
    _create(link, vfs)
    content = engine._file_content(target, vfs)
    if content is not None:
        vfs.invented_files[link] = content
    return "", "", 0


def _printenv(args, stdin, vfs):
    values = dict(vfs.env, PWD=vfs.cwd)
    if not args:
        return "".join(f"{k}={v}\n" for k, v in values.items()), "", 0
    found = [values[a] for a in args if a in values]
    return "".join(f"{v}\n" for v in found), "", 0 if len(found) == len(args) else 1


def _alias(args, stdin, vfs):
    if not args:
        return "".join(f"alias {k}='{v}'\n" for k, v in sorted(vfs.aliases.items())), "", 0
    lines, status = "", 0
    for item in args:
        name, sign, value = item.partition("=")
        if sign:
            vfs.aliases[name] = value
        elif name in vfs.aliases:
            lines += f"alias {name}='{vfs.aliases[name]}'\n"
        else:
            lines += f"bash: alias: {name}: not found\n"
            status = 1
    return lines, "", status


def _unalias(args, stdin, vfs):
    for name in args:
        vfs.aliases.pop(name, None)
    return "", "", 0


def _tar(args, stdin, vfs):
    """Creating an archive only needs the file to appear; reading one needs the model."""
    match = re.fullmatch(r"-?c[a-z]*f[a-z]*", args[0]) if args else None
    if not match or len(args) < 3:
        raise _NeedsModel
    missing = [n for n in args[2:] if engine.path_kind(engine._resolve(n, vfs.cwd, vfs.home), vfs) is None]
    if missing:
        return "", "".join(f"tar: {n}: Cannot stat: No such file or directory\n" for n in missing), 2
    return "", _write(args[1], "", False, vfs), 0


def _gcc(args, stdin, vfs):
    output, sources, i = "a.out", [], 0
    while i < len(args):
        if args[i] == "-o" and i + 1 < len(args):
            output = args[i + 1]
            i += 1
        elif not args[i].startswith("-"):
            sources.append(args[i])
        elif args[i] in ("--version", "-v"):
            raise _NeedsModel
        i += 1
    if not sources:
        return "", "gcc: fatal error: no input files\ncompilation terminated.\n", 1
    for name in sources:
        if engine.path_kind(engine._resolve(name, vfs.cwd, vfs.home), vfs) is None:
            return "", (f"gcc: error: {name}: No such file or directory\n"
                        "gcc: fatal error: no input files\ncompilation terminated.\n"), 1
    error = _write(output, "", False, vfs)
    if error:
        return "", error, 1
    vfs.modes[engine._resolve(output, vfs.cwd, vfs.home)] = 0o100755
    return "", "", 0


def _python(tool):
    def run_tool(args, stdin, vfs):
        if args and args[0] in ("-V", "--version"):
            return "Python 3.10.12\n", "", 0
        if not args or args[0].startswith("-"):
            raise _NeedsModel
        path = engine._resolve(args[0], vfs.cwd, vfs.home)
        kind = engine.path_kind(path, vfs)
        if kind is None:
            return "", f"{tool}: can't open file '{path}': [Errno 2] No such file or directory\n", 2
        if kind == "dir":
            return "", f"/usr/bin/{tool}: can't find '__main__' module in '{path}'\n", 1
        if engine._file_content(path, vfs) == "" or _untouched_download(path, vfs):
            return "", "", 0
        raise _NeedsModel    # the model sees the file's contents
    return run_tool


def _source(args, stdin, vfs):
    if not args:
        return "", "bash: source: filename argument required\n", 2
    content, error = _read(args[0], "bash", vfs)
    if error:
        return "", error, 1
    return _script(content, vfs, {})


def _interpreter(args, stdin, vfs):
    """`curl x | sh` runs nothing here. A named file runs like any other script."""
    if not args:
        return "", "", 0
    if args[0].startswith("-"):
        raise _NeedsModel
    if _untouched_download(engine._resolve(args[0], vfs.cwd, vfs.home), vfs):
        return "", "", 0
    content, error = _read(args[0], "bash", vfs)
    if error:
        return "", error, 127
    return _script(content, vfs, {})


TOOLS = {
    "echo": _echo, "printf": _printf, "expr": _expr, "seq": _seq, "wc": _wc,
    "head": _head_tail("head"), "tail": _head_tail("tail"), "cat": _cat, "grep": _grep,
    "tr": _tr, "rev": _rev, "cut": _cut, "sort": _sort, "uniq": _uniq, "awk": _awk,
    "base64": _base64, "md5sum": _digest("md5"), "sha1sum": _digest("sha1"),
    "sha256sum": _digest("sha256"), "tee": _tee, "true": _true, "false": _false, ":": _true,
    "cd": _cd, "touch": _touch, "mkdir": _mkdir, "rmdir": _rmdir, "rm": _rm,
    "cp": _copy("cp", move=False), "mv": _copy("mv", move=True),
    "export": _export, "unset": _unset, "sh": _interpreter, "bash": _interpreter,
    "stat": _stat, "file": _file, "du": _du, "sed": _sed, "nl": _nl, "find": _find,
    "chmod": _chmod, "ln": _ln, "alias": _alias, "unalias": _unalias, "tar": _tar,
    "gcc": _gcc, "cc": _gcc, "python": _python("python"), "python3": _python("python3"),
    "source": _source, ".": _source, "printenv": _printenv, "exit": _exit, "logout": _exit,
}

# Imported last: these tools use the helpers above.
from . import interactive  # noqa: E402
TOOLS.update(interactive.TOOLS)
