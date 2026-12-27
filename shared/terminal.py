"""
The attacker's terminal: reading keys, editing the command line, and what a
running command may do to the screen.

Commands run on a worker thread so they can wait -- for a download, for `sleep`,
for a password -- without holding up anyone else. The thread only touches the
terminal through a Tty.
"""

import queue
import threading


class Interrupted(BaseException):
    """Ctrl+C, or the attacker disconnected. Not an Exception, so nothing swallows it."""


class Tty:
    """What a running command sees. Subclasses decide where the text goes."""

    interactive = False         # can commands read keys and draw full-screen?

    def __init__(self, cols=80, rows=24):
        self.cols, self.rows = cols, rows
        self.raw = False        # True while a program reads keys itself, Ctrl+C included
        self.at_line_start = True
        self.cancelled = threading.Event()
        self.closed = False
        self._log, self._logged = [], 0

    def send(self, text):
        raise NotImplementedError

    def ask_model(self, command):
        raise NotImplementedError

    def next_char(self, timeout):
        """One typed character, or None if nothing arrived in time."""
        raise NotImplementedError

    def write(self, text, log=True):
        """Show text. log=False is for redraws the dashboard shouldn't record."""
        if not text:
            return
        self.send(text.replace("\r\n", "\n").replace("\n", "\r\n"))
        self.at_line_start = text.endswith(("\n", "\x1b[H"))
        if log:
            self.log(text)

    def log(self, text):
        """Record text for the dashboard only."""
        if self._logged < 20000:
            self._log.append(text[:20000])
            self._logged += len(text)

    @property
    def transcript(self):
        return "".join(self._log).strip("\n")

    def interrupt(self):
        self.cancelled.set()

    def close(self):
        self.closed = True
        self.cancelled.set()

    def sleep(self, seconds):
        if self.cancelled.wait(max(0, seconds)):
            raise Interrupted

    def read_key(self, parser):
        """Wait for a key. Returns a character or a name such as "UP"."""
        while True:
            if self.cancelled.is_set():
                raise Interrupted
            if parser.ready:
                return parser.ready.pop(0)
            char = self.next_char(0.05 if parser.pending else 0.2)
            parser.ready.extend(parser.flush() if char is None else parser.feed(char))

    def read_secret(self, prompt, parser):
        """A password prompt: nothing typed is shown."""
        self.write(prompt)
        self.at_line_start = False
        self.raw, typed = True, ""
        try:
            while True:
                key = self.read_key(parser)
                if key in ("\r", "\n"):
                    self.write("\n")
                    return typed
                if key in ("\x03", "\x04"):
                    raise Interrupted
                if key in ("\x7f", "\x08"):
                    typed = typed[:-1]
                elif key == "\x15":
                    typed = ""
                elif len(key) == 1 and key >= " " and len(typed) < 256:
                    typed += key
        finally:
            self.raw = False


class KeyParser:
    """Turns the byte sequences a terminal sends for arrows and so on into names."""

    _FINAL = {"A": "UP", "B": "DOWN", "C": "RIGHT", "D": "LEFT", "H": "HOME", "F": "END"}
    _NUMBERED = {"1": "HOME", "7": "HOME", "4": "END", "8": "END", "3": "DEL",
                 "5": "PGUP", "6": "PGDN"}

    def __init__(self):
        self.pending = ""
        self.ready = []         # keys parsed but not yet read by a program

    def feed(self, char):
        """Returns the keys completed by this character."""
        if not self.pending:
            if char == "\x1b":
                self.pending = char
                return []
            return [char]
        self.pending += char
        if len(self.pending) == 2:
            if char in "[O":
                return []
            self.pending = ""
            if char == "\x1b":
                self.pending = char
                return ["ESC"]
            return ["ESC", char]
        if self.pending[1] == "[" and not "@" <= char <= "~":
            if len(self.pending) > 16:
                self.pending = ""
            return []
        body, self.pending = self.pending[2:-1], ""
        if char == "~":
            name = self._NUMBERED.get(body)
        else:
            name = self._FINAL.get(char)
        return [name] if name else []

    def flush(self):
        """Nothing followed an Escape, so it was the Escape key."""
        lone, self.pending = self.pending == "\x1b", ""
        return ["ESC"] if lone else []


class LineEditor:
    """The command line, with the keys readline gives bash."""

    MAX_LENGTH = 4096

    def __init__(self, write, complete, history):
        self._write = write
        self._complete = complete       # text before the cursor -> (word start, matches)
        self._history = history
        self.cols = 80
        self._prompt = ""
        self._reset()

    def _reset(self):
        self.text, self.pos = "", 0
        self._row = 0                   # cursor's row, counted from the prompt
        self._entry = len(self._history)
        self._draft = ""
        self._last_key = ""

    def start(self, prompt):
        self._prompt = prompt
        self._reset()
        self._write(prompt)

    def _redraw(self):
        """Repaint from the prompt down; the line may have wrapped."""
        cols = max(self.cols, 1)
        out = f"\x1b[{self._row}A" if self._row else ""
        out += "\r\x1b[J" + self._prompt + self.text
        end = len(self._prompt) + len(self.text)
        if end % cols == 0:
            out += "\r\n"               # the terminal holds the cursor at the margin
        row, col = divmod(len(self._prompt) + self.pos, cols)
        if end // cols > row:
            out += f"\x1b[{end // cols - row}A"
        out += "\r" + (f"\x1b[{col}C" if col else "")
        self._row = row
        self._write(out)

    def _set(self, text, pos=None):
        self.text = text
        self.pos = len(text) if pos is None else pos
        self._redraw()

    def _move(self, pos):
        pos = max(0, min(len(self.text), pos))
        if pos != self.pos:
            self.pos = pos
            self._redraw()

    def _finish(self):
        if self.pos != len(self.text):
            self._move(len(self.text))
        self._write("\r\n")

    def key(self, key):
        """Handle one key. Returns ("line", text), ("eof", "") or None."""
        previous, self._last_key = self._last_key, key
        if key in ("\r", "\n"):
            if key == "\n" and previous == "\r":
                return None             # one Enter, sent as \r\n
            self._finish()
            return "line", self.text
        if key == "\x03":
            self._write("^C\r\n")
            self.start(self._prompt)
        elif key == "\x04":
            if not self.text:
                return "eof", ""
            if self.pos < len(self.text):
                self._set(self.text[:self.pos] + self.text[self.pos + 1:], self.pos)
        elif key in ("\x7f", "\x08"):
            if self.pos == len(self.text) > 0 and (len(self._prompt) + self.pos) % self.cols:
                self.text, self.pos = self.text[:-1], self.pos - 1
                self._write("\b \b")
            elif self.pos:
                self._set(self.text[:self.pos - 1] + self.text[self.pos:], self.pos - 1)
        elif key == "DEL":
            if self.pos < len(self.text):
                self._set(self.text[:self.pos] + self.text[self.pos + 1:], self.pos)
        elif key in ("LEFT", "\x02"):
            self._move(self.pos - 1)
        elif key in ("RIGHT", "\x06"):
            self._move(self.pos + 1)
        elif key in ("HOME", "\x01"):
            self._move(0)
        elif key in ("END", "\x05"):
            self._move(len(self.text))
        elif key == "\x15":
            self._set(self.text[self.pos:], 0)
        elif key == "\x0b":
            self._set(self.text[:self.pos])
        elif key == "\x17":
            left = self.text[:self.pos].rstrip()
            left = left[:left.rfind(" ") + 1]
            self._set(left + self.text[self.pos:], len(left))
        elif key == "\x0c":
            self._write("\x1b[H\x1b[2J")
            self._row = 0
            self._redraw()
        elif key in ("UP", "\x10"):
            self._recall(self._entry - 1)
        elif key in ("DOWN", "\x0e"):
            self._recall(self._entry + 1)
        elif key == "\t":
            self._tab(previous == "\t")
        elif len(key) == 1 and key >= " " and len(self.text) < self.MAX_LENGTH:
            self._insert(key)
        return None

    def _insert(self, text):
        at_end = self.pos == len(self.text)
        self.text = self.text[:self.pos] + text + self.text[self.pos:]
        self.pos += len(text)
        # Plain echo when nothing has to move, which is nearly always.
        used = (len(self._prompt) + self.pos - len(text)) % self.cols
        if at_end and used + len(text) < self.cols:
            self._write(text)
        else:
            self._redraw()

    def _recall(self, entry):
        if not 0 <= entry <= len(self._history):
            return
        if self._entry == len(self._history):
            self._draft = self.text
        self._entry = entry
        self._set(self._draft if entry == len(self._history) else self._history[entry])

    def _tab(self, again):
        start, matches = self._complete(self.text[:self.pos])
        if not matches:
            self._write("\a")
            return
        typed = self.text[start:self.pos]
        common = matches[0]
        for match in matches:
            while not match.startswith(common):
                common = common[:-1]
        if len(matches) == 1 and not common.endswith("/"):
            common += " "
        if len(common) > len(typed):
            self._insert(common[len(typed):])
        elif again:
            names = [m.rstrip("/").split("/")[-1] + ("/" if m.endswith("/") else "")
                     for m in matches[:200]]
            width = max(map(len, names)) + 2
            per_row = max(1, self.cols // width)
            rows = ["".join(f"{n:{width}}" for n in names[i:i + per_row]).rstrip()
                    for i in range(0, len(names), per_row)]
            self._write("\r\n" + "\r\n".join(rows) + "\r\n")
            self._row = 0
            self._redraw()
        else:
            self._write("\a")
