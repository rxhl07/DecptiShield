"""
nano and vim, working on the session's fake files.

Small but real: an attacker can open a file, change it, save it, and see the
change with cat. What they save is logged, because a script or key being written
by hand is worth reading.
"""

import re

from . import command_engine as engine
from . import shell

def _printable(ch):
    return len(ch) == 1 and (ch >= " " and ch != "\x7f" or ch == "\t")


def _shown(line):
    """A line as it appears on screen: tabs widened, control characters made visible."""
    out = ""
    for ch in line:
        if ch == "\t":
            out += " " * (8 - len(out) % 8)
        elif ch < " " or ch == "\x7f":
            out += "^" + chr(ord(ch) ^ 64)
        else:
            out += ch
    return out


class _Screen:
    """A full-screen display that only sends the rows that changed."""

    def __init__(self, tty):
        self.tty = tty
        self.rows = []
        self.size = None
        tty.write("\x1b[?1049h", log=False)

    def draw(self, rows, cursor):
        size = (self.tty.cols, self.tty.rows)
        out = "\x1b[?25l"
        if size != self.size:
            self.size, self.rows = size, []
            out += "\x1b[2J"
        for index, row in enumerate(rows):
            if index >= len(self.rows) or self.rows[index] != row:
                out += f"\x1b[{index + 1};1H\x1b[0m{row}\x1b[0m\x1b[K"
        self.rows = rows
        self.tty.write(out + f"\x1b[{cursor[0] + 1};{cursor[1] + 1}H\x1b[?25h", log=False)

    def close(self):
        self.tty.write("\x1b[?1049l", log=False)
        self.tty.at_line_start = True


class _Buffer:
    """The text being edited, and where its cursor is."""

    def __init__(self, name, vfs):
        self.name, self.vfs = name, vfs
        self.lines, self.y, self.x = [""], 0, 0
        self.top = 0
        self.changed = False
        self.problem = None         # why the file could not be read
        self.exists = False
        self.saved = None
        if name:
            self._load()

    def _load(self):
        vfs = self.vfs
        path = engine._resolve(self.name, vfs.cwd, vfs.home)
        kind = engine.path_kind(path, vfs)
        if path == "/etc/shadow":
            self.problem = "Permission denied"
        elif kind == "dir":
            self.problem = "Is a directory"
        elif kind is not None:
            self.exists = True
            text = engine._file_content(path, vfs)
            if text is None:        # the model writes it once, unseen, then it stays that way
                vfs.tty.ask_model(f"cat {self.name}", show=False)
                text = engine._file_content(path, vfs) or ""
            self.lines = text[:-1].split("\n") if text.endswith("\n") else text.split("\n")

    @property
    def writable(self):
        if not self.name:
            return True
        return shell._can_write(engine._resolve(self.name, self.vfs.cwd, self.vfs.home), self.vfs)

    @property
    def line(self):
        return self.lines[self.y]

    @property
    def size(self):
        return sum(len(line.encode()) + 1 for line in self.lines) if self.lines != [""] else 0

    def save(self, name):
        """Returns an error message, or "" once written."""
        text = "\n".join(self.lines) + "\n" if self.lines != [""] else ""
        error = shell._write(name, text, False, self.vfs)
        if error:
            return error.strip().split(": ")[-1]
        self.name, self.changed, self.exists = name, False, True
        self.saved = text
        self.vfs.intel["edited_file"] = {
            "path": engine._resolve(name, self.vfs.cwd, self.vfs.home), "content": text[:2000]}
        return ""

    def move(self, y, x=None):
        self.y = max(0, min(len(self.lines) - 1, y))
        self.x = max(0, min(len(self.line), self.x if x is None else x))

    def insert(self, text):
        self.lines[self.y] = self.line[:self.x] + text + self.line[self.x:]
        self.x += len(text)
        self.changed = True

    def split(self):
        head, tail = self.line[:self.x], self.line[self.x:]
        self.lines[self.y:self.y + 1] = [head, tail]
        self.y, self.x, self.changed = self.y + 1, 0, True

    def backspace(self):
        if self.x:
            self.lines[self.y] = self.line[:self.x - 1] + self.line[self.x:]
            self.x -= 1
            self.changed = True
        elif self.y:
            joined = self.lines.pop(self.y)
            self.y -= 1
            self.x = len(self.line)
            self.lines[self.y] += joined
            self.changed = True

    def delete(self):
        if self.x < len(self.line):
            self.lines[self.y] = self.line[:self.x] + self.line[self.x + 1:]
            self.changed = True
        elif self.y + 1 < len(self.lines):
            self.lines[self.y] += self.lines.pop(self.y + 1)
            self.changed = True

    def navigate(self, key, page):
        """The keys both editors share. True if it was one of them."""
        if key == "UP":
            self.move(self.y - 1)
        elif key == "DOWN":
            self.move(self.y + 1)
        elif key == "LEFT":
            if self.x:
                self.x -= 1
            elif self.y:
                self.move(self.y - 1, 10**9)
        elif key == "RIGHT":
            if self.x < len(self.line):
                self.x += 1
            elif self.y + 1 < len(self.lines):
                self.move(self.y + 1, 0)
        elif key == "HOME":
            self.x = 0
        elif key == "END":
            self.x = len(self.line)
        elif key == "PGUP":
            self.move(self.y - page)
        elif key == "PGDN":
            self.move(self.y + page)
        else:
            return False
        return True

    def find(self, word):
        """Move to the next match, wrapping round. False if there is none."""
        for step in range(len(self.lines) + 1):
            y = (self.y + step) % len(self.lines)
            at = self.lines[y].find(word, self.x + 1 if step == 0 else 0)
            if at >= 0:
                self.y, self.x = y, at
                return True
        return False

    def window(self, height, cols, marker=""):
        """The visible rows, plus the cursor's place among them."""
        self.top = max(0, min(self.top, self.y))
        if self.y >= self.top + height:
            self.top = self.y - height + 1
        column = len(_shown(self.line[:self.x]))
        shift = 0 if column < cols - 1 else column - cols // 2
        rows = []
        for index in range(self.top, self.top + height):
            if index < len(self.lines):
                start = shift if index == self.y else 0
                rows.append(_shown(self.lines[index])[start:start + cols - 1])
            else:
                rows.append(marker)
        return rows, (self.y - self.top, column - shift)


def _finish(program, buffer):
    """One line for the dashboard: the redraws themselves would be unreadable."""
    name = buffer.name or "an unnamed buffer"
    if buffer.saved is None:
        note = f"[opened {name} in {program}, nothing saved]\n"
    else:
        note = f"[saved {name} in {program}]\n{buffer.saved[:4000]}"
    buffer.vfs.tty.log(note)
    return ""


# ---------------------------------------------------------------------------
# nano
# ---------------------------------------------------------------------------

_NANO_HELP = (
    (("^G", "Help"), ("^O", "Write Out"), ("^W", "Where Is"), ("^K", "Cut"), ("^T", "Execute"), ("^C", "Location")),
    (("^X", "Exit"), ("^R", "Read File"), ("^\\", "Replace"), ("^U", "Paste"), ("^J", "Justify"), ("^/", "Go To Line")),
)


def _reverse(text):
    return f"\x1b[7m{text}\x1b[0m"


def nano(name, vfs, parser):
    """Runs until the attacker leaves it. Returns text for stderr."""
    tty = vfs.tty
    tty.raw = True
    screen = None
    try:
        buffer = _Buffer(name, vfs)
        screen = _Screen(tty)
        _Nano(buffer, tty, screen, parser).run()
    finally:
        tty.raw = False
        if screen:
            screen.close()
    return _finish("nano", buffer)


class _Nano:
    def __init__(self, buffer, tty, screen, parser):
        self.buffer, self.tty, self.screen, self.parser = buffer, tty, screen, parser
        self.cut, self.joining = [], False
        self.searched = ""
        count = len(buffer.lines)
        if buffer.problem == "Is a directory":
            self.message = f"[ {buffer.name} is a directory ]"
            buffer.name = None
        elif buffer.problem:
            self.message = f"[ Error reading {buffer.name}: {buffer.problem} ]"
        elif buffer.exists:
            self.message = f"[ Read {count} line{'' if count == 1 else 's'} ]"
            if not buffer.writable:
                self.message = f"[ File '{buffer.name}' is unwritable ]"
        else:
            self.message = "[ New File ]" if buffer.name else ""

    def key(self):
        return self.tty.read_key(self.parser)

    def draw(self, question=None, answer="", choices=()):
        cols, height = self.tty.cols, max(1, self.tty.rows - 5)
        body, cursor = self.buffer.window(height, cols)
        title = "  GNU nano 6.2"
        name = self.buffer.name or "New Buffer"
        flag = "Modified" if self.buffer.changed else ""
        middle = max(len(title) + 2, (cols - len(name)) // 2)
        bar = (title.ljust(middle) + name)[:cols - len(flag) - 2].ljust(cols - len(flag) - 2) + flag + "  "
        rows = [_reverse(bar[:cols]), ""] + body
        if question is not None:
            text = (question + answer)[-(cols - 1):]
            rows.append(_reverse(text.ljust(cols)[:cols]))
            for row in (choices or (("^G Help", ""), ("^C Cancel", ""))):
                rows.append("  ".join(row)[:cols - 1])
            self.screen.draw(rows, (len(body) + 2, min(len(text), cols - 1)))
            return
        rows.append(" " * max(0, (cols - len(self.message)) // 2) + _reverse(self.message[:cols])
                    if self.message else "")
        width = max(12, cols // 6)
        for line in _NANO_HELP:
            row = ""
            for keys, label in line[:max(1, cols // width)]:
                row += _reverse(keys) + f" {label}"[:width - len(keys)].ljust(width - len(keys))
            rows.append(row)
        self.screen.draw(rows, (cursor[0] + 2, cursor[1]))

    def ask(self, question, answer=""):
        """A one-line prompt at the bottom. Returns None if cancelled."""
        while True:
            self.draw(question, answer)
            key = self.key()
            if key in ("\r", "\n"):
                return answer
            if key in ("\x03", "ESC"):
                self.message = "[ Cancelled ]"
                return None
            if key in ("\x7f", "\x08"):
                answer = answer[:-1]
            elif key == "\x15":
                answer = ""
            elif _printable(key) and key != "\t":
                answer += key

    def write_out(self):
        """True once saved."""
        name = self.ask("File Name to Write: ", self.buffer.name or "")
        if not name:
            self.message = "[ Cancelled ]"
            return False
        error = self.buffer.save(name)
        count = len(self.buffer.lines)
        self.message = (f"[ Error writing {name}: {error} ]" if error else
                        f"[ Wrote {count} line{'' if count == 1 else 's'} ]")
        return not error

    def leave(self):
        """True if nano should close."""
        if not self.buffer.changed:
            return True
        while True:
            self.draw("Save modified buffer?  ", choices=((" Y Yes",), (" N No           ^C Cancel",)))
            key = self.key().lower()
            if key == "y":
                return self.write_out()
            if key == "n":
                return True
            if key in ("\x03", "esc"):
                self.message = "[ Cancelled ]"
                return False

    def run(self):
        buffer = self.buffer
        while True:
            self.draw()
            key = self.key()
            self.message = ""
            cutting, self.joining = self.joining, False
            if key == "\x18":
                if self.leave():
                    return
            elif key in ("\x0f", "\x13"):
                if key == "\x13" and buffer.name:
                    error = buffer.save(buffer.name)
                    self.message = f"[ Error writing {buffer.name}: {error} ]" if error else \
                        f"[ Wrote {len(buffer.lines)} lines ]"
                else:
                    self.write_out()
            elif key == "\x0b":
                self.cut = (self.cut if cutting else []) + [buffer.line]
                self.joining = True
                if len(buffer.lines) > 1:
                    buffer.lines.pop(buffer.y)
                else:
                    buffer.lines[0] = ""
                buffer.changed = True
                buffer.move(buffer.y, 0)
            elif key == "\x15":
                if self.cut:
                    buffer.lines[buffer.y:buffer.y] = self.cut
                    buffer.changed = True
                    buffer.move(buffer.y + len(self.cut), 0)
            elif key == "\x17":
                word = self.ask(f"Search{f' [{self.searched}]' if self.searched else ''}: ")
                if word is not None:
                    self.searched = word or self.searched
                    if self.searched and not buffer.find(self.searched):
                        self.message = f"[ \"{self.searched}\" not found ]"
            elif key == "\x03":
                total = len(buffer.lines)
                self.message = (f"[ line {buffer.y + 1}/{total} ({100 * (buffer.y + 1) // total}%), "
                                f"col {buffer.x + 1}/{len(buffer.line) + 1} ]")
            elif key == "\x1f":
                number = self.ask("Enter line number, column number: ")
                if number and number.split(",")[0].strip().isdigit():
                    buffer.move(int(number.split(",")[0]) - 1, 0)
            elif key in ("\x01", "\x05"):
                buffer.navigate("HOME" if key == "\x01" else "END", 0)
            elif key in ("\r", "\n"):
                buffer.split()
            elif key in ("\x7f", "\x08"):
                buffer.backspace()
            elif key in ("DEL", "\x04"):
                buffer.delete()
            elif buffer.navigate(key, max(1, self.tty.rows - 7)):
                pass
            elif _printable(key):
                buffer.insert(key)


# ---------------------------------------------------------------------------
# vim
# ---------------------------------------------------------------------------

def vim(name, vfs, parser):
    tty = vfs.tty
    tty.raw = True
    screen = None
    try:
        buffer = _Buffer(name, vfs)
        screen = _Screen(tty)
        _Vim(buffer, tty, screen, parser).run()
    finally:
        tty.raw = False
        if screen:
            screen.close()
    return _finish("vim", buffer)


class _Vim:
    def __init__(self, buffer, tty, screen, parser):
        self.buffer, self.tty, self.screen, self.parser = buffer, tty, screen, parser
        self.inserting = False
        self.yanked, self.undo = [], []
        self.pattern = ""
        self.numbers = False
        self.count, self.pending = "", ""
        if buffer.problem == "Is a directory":
            self.message = f'"{buffer.name}" is a directory'
            buffer.name = None
        elif buffer.problem:
            self.message = f'"{buffer.name}" [Permission Denied]'
        elif buffer.exists:
            flag = "" if buffer.writable else "[readonly] "
            self.message = f'"{buffer.name}" {flag}{len(buffer.lines)}L, {buffer.size}B'
        else:
            self.message = f'"{buffer.name}" [New]' if buffer.name else ""

    def key(self):
        return self.tty.read_key(self.parser)

    def draw(self, command=None):
        buffer, cols = self.buffer, self.tty.cols
        height = max(1, self.tty.rows - 1)
        gutter = 4 if self.numbers else 0
        body, cursor = buffer.window(height, cols - gutter, "\x1b[94m~")
        if self.numbers:
            body = [f"\x1b[33m{buffer.top + i + 1:3d} \x1b[0m{row}" if buffer.top + i < len(buffer.lines)
                    else row for i, row in enumerate(body)]
        if command is not None:
            self.screen.draw(body + [command[-(cols - 1):]], (height, min(len(command), cols - 1)))
            return
        left = "\x1b[1m-- INSERT --\x1b[0m" if self.inserting else self.message
        length = 12 if self.inserting else len(left)
        total = len(buffer.lines)
        place = "All" if total <= height else "Top" if buffer.top == 0 else \
            "Bot" if buffer.top + height >= total else f"{100 * buffer.top // (total - height)}%"
        where = "0-1" if not buffer.line else str(buffer.x + 1)
        ruler = f"{buffer.y + 1},{where}".ljust(14) + place
        if length + 20 > cols:
            left, length = left[:max(0, cols - 20)], min(length, max(0, cols - 20))
        status = left + " " * max(1, cols - 18 - length) + ruler if cols >= 40 else left
        self.screen.draw(body + [status], (cursor[0], cursor[1] + gutter))

    def remember(self):
        self.undo.append((list(self.buffer.lines), self.buffer.y, self.buffer.x))
        del self.undo[:-100]

    def run(self):
        while True:
            self.draw()
            key = self.key()
            if self.inserting:
                self.insert_key(key)
            elif self.normal_key(key):
                return

    def insert_key(self, key):
        buffer = self.buffer
        if key in ("ESC", "\x03"):
            self.inserting, self.message = False, ""
            buffer.x = max(0, buffer.x - 1)
        elif key in ("\r", "\n"):
            buffer.split()
        elif key in ("\x7f", "\x08"):
            buffer.backspace()
        elif key == "DEL":
            buffer.delete()
        elif buffer.navigate(key, max(1, self.tty.rows - 3)):
            pass
        elif _printable(key):
            buffer.insert(key)

    def normal_key(self, key):
        """Returns True when vim should close."""
        buffer = self.buffer
        if key.isdigit() and len(key) == 1 and (key != "0" or self.count):
            self.count = (self.count + key)[:5]
            return False
        count, self.count = int(self.count or 1), ""
        counted = count
        combo, self.pending = self.pending + key, ""
        if len(combo) == 1 and combo in "dygZcr":
            self.pending, self.count = combo, str(count) if count > 1 else ""
            return False

        if combo == ":":
            return self.command_line(":")
        if combo in ("/", "?"):
            return self.command_line("/")
        if combo == "ZZ":
            return self.execute("x")
        if combo == "ZQ":
            return True
        if combo == "\x03":
            self.message = "Type  :qa  and press <Enter> to exit Vim"
            return False
        self.message = ""

        if combo in "iaIAoOs" and len(combo) == 1:
            self.remember()
            if combo == "a" and buffer.line:
                buffer.x += 1
            elif combo == "I":
                buffer.x = len(buffer.line) - len(buffer.line.lstrip())
            elif combo == "A":
                buffer.x = len(buffer.line)
            elif combo == "s" and buffer.line:
                buffer.delete()
            elif combo in "oO":
                at = buffer.y + (combo == "o")
                buffer.lines.insert(at, "")
                buffer.y, buffer.x, buffer.changed = at, 0, True
            self.inserting = True
        elif combo in ("x", "DEL") and buffer.line:
            self.remember()
            buffer.lines[buffer.y] = buffer.line[:buffer.x] + buffer.line[buffer.x + count:]
            buffer.changed = True
        elif combo in ("dd", "yy", "cc"):
            self.yanked = buffer.lines[buffer.y:buffer.y + count]
            if combo != "yy":
                self.remember()
                buffer.lines[buffer.y:buffer.y + count] = [""] if combo == "cc" else []
                buffer.lines = buffer.lines or [""]
                buffer.changed = True
                buffer.move(buffer.y, 0)
                self.inserting = combo == "cc"
        elif combo in ("dw", "cw") and buffer.line:
            self.remember()
            word = re.compile(r"\w+\s*|\W+?(?=\w|$)" if combo == "dw" else r"\w+|\W+?(?=\w|$)")
            match = word.match(buffer.line, buffer.x)
            buffer.lines[buffer.y] = buffer.line[:buffer.x] + buffer.line[match.end() if match else buffer.x + 1:]
            buffer.changed = True
            self.inserting = combo == "cw"
        elif combo in ("D", "d$", "C"):
            self.remember()
            buffer.lines[buffer.y] = buffer.line[:buffer.x]
            buffer.changed = True
            self.inserting = combo == "C"
        elif combo in ("dG", "cG"):
            self.remember()
            buffer.lines[buffer.y:] = [""] if buffer.y == 0 else []
            buffer.changed = True
            buffer.move(buffer.y, 0)
        elif combo[0] == "r" and len(combo) == 2 and _printable(combo[1]) and buffer.line:
            self.remember()
            buffer.lines[buffer.y] = buffer.line[:buffer.x] + combo[1] + buffer.line[buffer.x + 1:]
            buffer.changed = True
        elif combo in ("p", "P") and self.yanked:
            self.remember()
            at = buffer.y + (combo == "p")
            buffer.lines[at:at] = self.yanked
            buffer.changed = True
            buffer.move(at, 0)
        elif combo == "u":
            if self.undo:
                buffer.lines, buffer.y, buffer.x = self.undo.pop()
                buffer.changed = True
            else:
                self.message = "Already at oldest change"
        elif combo == "gg":
            buffer.move(counted - 1, 0)
        elif combo == "G":
            buffer.move(counted - 1 if counted > 1 else len(buffer.lines) - 1, 0)
        elif combo in ("j", "DOWN", "\r"):
            buffer.move(buffer.y + count)
        elif combo in ("k", "UP"):
            buffer.move(buffer.y - count)
        elif combo in ("h", "LEFT", "\x7f"):
            buffer.x = max(0, buffer.x - count)
        elif combo in ("l", "RIGHT", " "):
            buffer.x += count
        elif combo in ("0", "HOME"):
            buffer.x = 0
        elif combo == "^":
            buffer.x = len(buffer.line) - len(buffer.line.lstrip())
        elif combo in ("$", "END"):
            buffer.x = len(buffer.line)
        elif combo in ("w", "b"):
            starts = [m.start() for m in re.finditer(r"\w+|[^\w\s]+", buffer.line)]
            ahead = [s for s in starts if s > buffer.x]
            behind = [s for s in starts if s < buffer.x]
            if combo == "w":
                buffer.x = ahead[0] if ahead else 0 if buffer.y + 1 < len(buffer.lines) else len(buffer.line)
                buffer.y += 0 if ahead or buffer.y + 1 >= len(buffer.lines) else 1
            elif behind:
                buffer.x = behind[-1]
            elif buffer.y:
                buffer.move(buffer.y - 1, 10**9)
        elif combo == "n" and self.pattern:
            self.search(self.pattern)
        else:
            buffer.navigate(combo, max(1, self.tty.rows - 3))
        if not self.inserting:
            buffer.move(buffer.y)
            buffer.x = min(buffer.x, max(0, len(buffer.line) - 1))
        return False

    def search(self, pattern):
        self.pattern = pattern
        self.message = "/" + pattern
        if not self.buffer.find(pattern):
            self.message = f"E486: Pattern not found: {pattern}"

    def command_line(self, prefix):
        typed = ""
        while True:
            self.draw(prefix + typed)
            key = self.key()
            if key in ("\r", "\n"):
                break
            if key in ("ESC", "\x03") or (key in ("\x7f", "\x08") and not typed):
                self.message = ""
                return False
            if key in ("\x7f", "\x08"):
                typed = typed[:-1]
            elif _printable(key) and key != "\t":
                typed += key
        self.message = ""
        if prefix == "/":
            if typed or self.pattern:
                self.search(typed or self.pattern)
            return False
        return self.execute(typed.strip())

    def execute(self, typed):
        """An ex command. Returns True when vim should close."""
        buffer = self.buffer
        if not typed:
            return False
        if typed.isdigit() or typed == "$":
            buffer.move(len(buffer.lines) - 1 if typed == "$" else int(typed) - 1, 0)
            return False
        if typed in ("set number", "set nu", "set nonumber", "set nonu"):
            self.numbers = "no" not in typed[3:6]
            return False
        if typed.startswith(("set ", "syntax ", "noh")):
            return False
        match = re.fullmatch(r"(wqa?|xa?|wa?|qa?|quit|write)(!?)(?:\s+(.+))?", typed)
        if not match:
            self.message = f"E492: Not an editor command: {typed}"
            return False
        verb, force, name = match.groups()
        verb = {"quit": "q", "write": "w"}.get(verb, verb).rstrip("a")
        if verb == "w" or verb == "wq" or (verb == "x" and buffer.changed):
            target = name or buffer.name
            if not target:
                self.message = "E32: No file name"
                return False
            if buffer.exists and not buffer.writable and not force and not name:
                self.message = "E45: 'readonly' option is set (add ! to override)"
                return False
            existed = buffer.exists
            error = buffer.save(target)
            if error:
                self.message = f"\"{target}\" E212: Can't open file for writing"
                return False
            self.message = f'"{target}"{"" if existed else " [New]"} {len(buffer.lines)}L, {buffer.size}B written'
        if verb == "w":
            return False
        if verb == "q" and buffer.changed and not force:
            self.message = "E37: No write since last change (add ! to override)"
            return False
        return True
