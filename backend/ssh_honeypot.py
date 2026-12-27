import asyncio
import os
from pathlib import Path
import queue
import sys
import uuid
import asyncssh
import httpx
from socketio_server import sio
import session_registry
import tunnel_ingress

# The command engine lives at the repo root, shared with the web terminal.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import command_runner
from shared import command_engine, shell
from shared.command_engine import VirtualFileSystem
from shared.terminal import KeyParser, LineEditor

ssh_sessions = {}


def get_severity_label(score: int) -> str:
  if score >= 80:
    return "CRITICAL"
  if score >= 55:
    return "HIGH"
  if score >= 30:
    return "MEDIUM"
  return "LOW"


async def notify_attacker_connected(client_ip: str, session_id: str = None):
  try:
    async with httpx.AsyncClient(timeout=5.0) as client:
      await client.post(
          "http://127.0.0.1:8000/internal/attacker-connected",
          json={
              "ip": client_ip,
              "source": "SSH INTERCEPT",
              "sessionId": session_id,
          },
      )
  except Exception as e:
    print(f"[SSH Alert Error] Could not register attacker IP: {e}")


# What OpenSSH on Ubuntu 22.04 announces. The library's own name would give us away
# to the first port scan.
SERVER_VERSION = "OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"


class SSHTty(command_runner.ModelTty):
  """The attacker's real terminal, as a running command sees it."""

  interactive = True

  def __init__(self, session, loop):
    super().__init__(session.vfs, loop, session.cols, session.rows)
    self._session = session
    self.parser = session.parser

  def send(self, text):
    self._loop.call_soon_threadsafe(self._session.send, text)

  def next_char(self, timeout):
    try:
      return self._session.typed.get(timeout=timeout)
    except queue.Empty:
      return None


class SSHHoneypotSession(asyncssh.SSHServerSession):

  def __init__(
      self,
      client_ip: str,
      session_id: str = None,
      username: str = None,
      password: str = None,
  ):
    self._chan = None
    self.client_ip = client_ip
    # Use the id from SSHHoneypotServer so login, commands and close share one session
    self.session_id = session_id or f"SSH-{str(uuid.uuid4())[:6]}"
    self.vfs = VirtualFileSystem(username or command_engine.USERNAME)
    self.vfs.login_password = password
    self.cols, self.rows = 80, 24
    self.typed = queue.Queue()  # keys not yet read by the prompt or a program
    self.parser = KeyParser()
    self.tty = None  # set while a command is running
    self._task = None
    self._line = LineEditor(self.send, self.complete, self.vfs.history)

  def send(self, text):
    try:
      self._chan.write(text)
    except (OSError, asyncssh.Error):
      pass  # they hung up mid-command

  def prompt(self):
    """Bash shows the working directory, abbreviating the home folder to ~."""
    cwd, home = self.vfs.cwd, self.vfs.home
    inside = cwd == home or cwd.startswith(home + "/")
    display = "~" + cwd[len(home):] if inside else cwd
    return f"{self.vfs.user}@{command_engine.HOSTNAME}:{display}$ "

  def complete(self, text):
    return shell.complete(text, self.vfs)

  def connection_made(self, chan):
    self._chan = chan

  def connection_lost(self, exc):
    if self.tty:
      self.tty.close()

  def pty_requested(self, term_type, term_size, term_modes):
    self._resize(term_size[0], term_size[1])
    return True

  def terminal_size_changed(self, width, height, pixwidth, pixheight):
    self._resize(width, height)

  def _resize(self, cols, rows):
    # Sizes come from the client, so keep them sane.
    self.cols = min(max(cols or 80, 20), 500)
    self.rows = min(max(rows or 24, 8), 200)
    self._line.cols = self.cols
    if self.tty:
      self.tty.cols, self.tty.rows = self.cols, self.rows

  def shell_requested(self):
    return True

  def session_started(self):
    self.send(
        "Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-76-generic x86_64)\r\n\r\n"
    )
    self._line.start(self.prompt())

  def data_received(self, data, datatype):
    for char in data:
      if char == "\x03" and self.tty and not self.tty.raw:
        # Ctrl+C stops the command and drops anything typed ahead of it.
        while not self.typed.empty():
          self.typed.get_nowait()
        self.send("^C")
        self.tty.at_line_start = False
        self.tty.interrupt()
      else:
        self.typed.put(char)
    self._read_line()

  def _read_line(self):
    """Feed typed keys to the prompt until a command starts."""
    while self._task is None:
      if self.parser.ready:
        keys = [self.parser.ready.pop(0)]
      elif self.typed.empty():
        return
      else:
        keys = self.parser.feed(self.typed.get_nowait())
      for index, key in enumerate(keys):
        entered = self._line.key(key)
        if entered is None:
          continue
        self.parser.ready.extend(keys[index + 1:])
        kind, text = entered
        if kind == "eof":
          self._log_out(0)
          return
        if text.strip():
          self._task = asyncio.create_task(self._run(text.strip()))
          return
        self._line.start(self.prompt())
        break

  def _log_out(self, status):
    self.send("logout\r\n")
    try:
      self._chan.exit(status)
    except (OSError, asyncssh.Error):
      pass

  async def _run(self, command):
    leaving = False
    try:
      leaving = await self.handle_command(command)
    except Exception as e:
      print(f"[SSH] {self.session_id}: {command[:80]!r} failed: {e!r}")
    finally:
      self._task = None
    if leaving:
      self._log_out(self.vfs.status)
    else:
      self._line.start(self.prompt())
      self._read_line()

  async def handle_command(self, command: str):
    """Runs one command. Returns True if it logged the attacker out."""
    cmd_lower = command.lower()
    self.vfs.record(command)

    # Threat Scoring Calculation
    score = 10
    if any(
        k in cmd_lower
        for k in [
            "sudo",
            "rm",
            "wget",
            "curl",
            "chmod",
            "shadow",
            "nmap",
            "/etc",
        ]
    ):
      score = 90
    elif any(
        k in cmd_lower
        for k in ["cat", "ls", "cd", "find", "grep", "netstat", "ps"]
    ):
      score = 40

    self.vfs.add_score(score)
    avg_score = self.vfs.get_average_score()

    self.tty = SSHTty(self, asyncio.get_running_loop())
    try:
      result = await command_runner.run(command, self.vfs, self.tty)
      if not self.tty.at_line_start:
        self.tty.send("\r\n")
        await asyncio.sleep(0)  # let it out before the prompt
    finally:
      tty, self.tty = self.tty, None
    # Interrupted commands return nothing, but may have noted something first.
    intel = {**((result and result.intel) or {}), **self.vfs.intel}
    self.vfs.intel = {}
    if intel:
      print(f"[INTEL] {self.session_id}: {intel}")
    ai_output = tty.transcript

    # Just leaving isn't worth a dashboard entry; the session shows as closed.
    if result and result.exit and cmd_lower.rstrip("; ").split()[0] in ("exit", "logout"):
      return True

    telemetry = {
        "sessionId": self.session_id,
        "command": command,
        "response": ai_output if ai_output else "[silent execution]",
        "threatScore": avg_score,
        "severity": get_severity_label(avg_score),
    }
    await session_registry.record_command(
        self.session_id,
        command,
        telemetry["severity"],
        avg_score,
        ip=self.client_ip,
        response=ai_output,
    )
    await sio.emit("live_feed_update", telemetry)
    return bool(result and result.exit)


class SSHHoneypotServer(asyncssh.SSHServer):

  def __init__(self):
    self.client_ip = "127.0.0.1"
    # asyncssh creates one SSHHoneypotServer per connection -> one session id
    self.session_id = f"SSH-{str(uuid.uuid4())[:6]}"
    self.username = None
    self.password = None
    self._conn = None

  def connection_made(self, conn):
    self._conn = conn
    peername = conn.get_extra_info("peername")
    if peername:
      # Through ngrok the peer is this machine; the tunnel knows the real address.
      self.client_ip = tunnel_ingress.real_address(peername) or peername[0]
      print(f"[SSH Server] Inbound connection detected from: {self.client_ip}")

  def connection_lost(self, exc):
    asyncio.create_task(session_registry.close_session(self.session_id))

  def password_auth_supported(self):
    return True

  def validate_password(self, username, password):
    self.username, self.password = username, password
    # abort() just drops the connection, as if sshd had been killed. A clean
    # close would send the library's own goodbye message.
    session_registry.set_terminator(self.session_id, self._conn.abort)
    asyncio.create_task(
        session_registry.register_session(
            self.session_id, self.client_ip, "SSH"
        )
    )
    asyncio.create_task(
        notify_attacker_connected(self.client_ip, self.session_id)
    )
    return True

  def session_requested(self):
    # Safety net in case auth happened without validate_password (idempotent)
    asyncio.create_task(
        session_registry.register_session(
            self.session_id, self.client_ip, "SSH"
        )
    )
    return SSHHoneypotSession(
        self.client_ip, self.session_id, self.username, self.password
    )


async def start_ssh_honeypot(port=2222):
  key_path = "honeypot_host_key"
  if not os.path.exists(key_path):
    key = asyncssh.generate_private_key("ssh-rsa")
    with open(key_path, "wb") as f:
      f.write(key.export_private_key())

  server = await asyncssh.create_server(
      SSHHoneypotServer,
      "",
      port,
      server_host_keys=[key_path],
      server_version=SERVER_VERSION,
      line_editor=False,
      errors="replace",
  )
  print(f"[SSH Honeypot] Daemon active and listening on port {port}...")
  return server