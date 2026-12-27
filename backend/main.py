import asyncio
from contextlib import asynccontextmanager
import ipaddress
from pathlib import Path
import sys
import time
import uuid
import config
from typing import Optional
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
import httpx
from pydantic import BaseModel
import socketio
from socketio_server import sio
from ssh_honeypot import start_ssh_honeypot
from tunnel_ingress import start_tunnel_ingress
import session_registry

# The command engine lives at the repo root, shared with the SSH honeypot.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import command_runner
import llm_client
from shared.command_engine import VirtualFileSystem


# --- APPLICATION LIFESPAN & SSH DAEMON ---
@asynccontextmanager
async def lifespan(app: FastAPI):
  ssh_task = asyncio.create_task(start_ssh_honeypot(port=2222))
  # For ngrok only; port 2222 works the same with or without it.
  tunnel_task = asyncio.create_task(start_tunnel_ingress(port=2223))
  preload_task = asyncio.create_task(llm_client.preload())
  yield
  preload_task.cancel()
  tunnel_task.cancel()
  ssh_task.cancel()


app = FastAPI(title="DeceptiShield API", version="1.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

socket_app = socketio.ASGIApp(sio, other_asgi_app=app)

latest_profile = {
    "ip": "127.0.0.1",
    "geo": "Waiting for Attacker...",
    "isp": "Local Loopback",
    "org": "Internal Network",
    "type": "IDLE / LISTENING",
}


class TelemetryData(BaseModel):
  sessionId: str
  command: str
  response: str
  threatScore: int
  severity: str


class AttackerProfileRequest(BaseModel):
  ip: str
  source: str = "SSH"
  sessionId: Optional[str] = None


class WebTty(command_runner.ModelTty):
  """The browser terminal: it shows output as it happens, but can't send keys."""

  def __init__(self, vfs, sid):
    super().__init__(vfs, asyncio.get_running_loop())
    self._chunks = asyncio.Queue()
    self._sender = asyncio.create_task(self._send_in_order(sid))

  def send(self, text):
    self._loop.call_soon_threadsafe(self._chunks.put_nowait, text)

  async def _send_in_order(self, sid):
    while (text := await self._chunks.get()) is not None:
      if self.closed:
        continue  # the session is over; nothing more belongs on that screen
      # The browser turns \n into \r\n itself.
      await sio.emit("terminal_chunk", {"chunk": text.replace("\r\n", "\n")}, to=sid)

  async def finish(self):
    self._loop.call_soon(self._chunks.put_nowait, None)
    await self._sender


class WebSession(VirtualFileSystem):
  """Engine state plus the web terminal's own connection details."""

  def __init__(self, ip: str = "Unknown"):
    super().__init__()
    self.ip = ip
    self.osint_triggered = False
    # Stable id for this web-terminal socket; registered on first command
    self.session_id = f"WEB-{str(uuid.uuid4())[:6]}"
    self.registered = False
    self.running = asyncio.Lock()  # one command at a time
    self.running_tty = None


active_sessions = {}


def get_severity_label(score: int) -> str:
  if score >= 80:
    return "CRITICAL"
  if score >= 55:
    return "HIGH"
  if score >= 30:
    return "MEDIUM"
  return "LOW"


def _classify(ip: str) -> str:
  """Where an address can be: "loopback", "lan", "public" or "unknown"."""
  try:
    address = ipaddress.ip_address(ip)
  except ValueError:
    return "unknown"
  address = getattr(address, "ipv4_mapped", None) or address
  if address.is_loopback:
    return "loopback"
  if address.is_global:
    return "public"
  # Private ranges, including the 172.20.x.x that iPhone hotspots hand out.
  # Shared ranges such as a VPN's 100.x.x.x say nothing about the network.
  return "lan" if address.is_private else "unknown"


_osint_cache = {}


async def _look_up(ip: str = ""):
  """
  Location and provider of a public address from ip-api.com. With no address it
  describes the network this server is on. Returns None if that isn't possible.
  """
  # The laptop may move to another network, so its own answer is kept briefly.
  keep = 3600 if ip else 60
  cached = _osint_cache.get(ip)
  if cached and time.monotonic() - cached[0] < keep:
    return cached[1]
  try:
    async with httpx.AsyncClient(timeout=3.0) as client:
      response = await client.get(f"http://ip-api.com/json/{ip}")
      data = response.json()
  except Exception as e:
    print(f"[OSINT Query Failed] {e!r}")
    return None
  if data.get("status") != "success":
    return None
  if len(_osint_cache) > 1000:
    _osint_cache.clear()
  _osint_cache[ip] = (time.monotonic(), data)
  return data


def _place(data: dict) -> str:
  return ", ".join(filter(None, (data.get("city"), data.get("country")))) or "Undetermined Location"


async def fetch_live_osint(ip: str, source_label: str = "LIVE INCOMING"):
  global latest_profile
  kind = _classify(ip)

  if kind == "loopback":
    # This machine, or a tunnel that didn't say who is behind it. Looking up our
    # own address here would show the host's city and provider as the attacker's.
    profile = {
        "ip": f"{ip} (Host Loopback)",
        "geo": "Local Interface / Tunnel Endpoint",
        "isp": "ngrok TCP Tunnel / Localhost",
        "org": "Internal Ingress",
        "type": f"{source_label} INTERCEPT",
    }
  elif kind == "lan":
    profile = {
        "ip": f"{ip} (LAN Node)",
        "geo": "Local Area Network",
        "isp": "Internal Subnet Router",
        "org": "Intranet Attacker Machine",
        "type": f"{source_label} (LAN)",
    }
    # Everyone on this network reaches the internet through the same public
    # address, so the network's location and provider are the attacker's too.
    data = await _look_up()
    if data:
      profile["geo"] = _place(data)
      profile["isp"] = data.get("isp") or "Unknown ISP"
      profile["org"] = f"Public IP {data.get('query')}"
  else:
    data = await _look_up(ip) if kind == "public" else None
    profile = {
        "ip": ip,
        "geo": _place(data) if data else "Undetermined Location",
        "isp": (data.get("isp") or "Unknown ISP") if data else "External Provider",
        "org": (data.get("org") or data.get("isp") or "Unknown Org") if data else "Remote Node",
        "type": f"{source_label} {'WAN ' if data else ''}INTERCEPT",
    }

  latest_profile = profile
  return profile


@app.get("/")
async def root():
  db_status = (
      "Loaded"
      if getattr(config, "MONGO_URI", None)
      else "Error: Missing MONGO_URI"
  )
  return {
      "status": "DeceptiShield Backend is running successfully!",
      "database_config": db_status,
      "socket_io": "Active",
  }


@app.get("/api/profile")
async def get_current_profile():
  return latest_profile


@app.get("/api/sessions")
async def get_sessions():
  return session_registry.list_sessions()


@app.get("/api/sessions/{session_id}")
async def get_session_detail(session_id: str):
  detail = session_registry.get_session(session_id)
  if detail is None:
    raise HTTPException(status_code=404, detail="Session not found")
  return detail


@app.post("/api/sessions/{session_id}/terminate")
async def terminate_session(session_id: str, request: Request):
  # This port is open to the network, attackers included, so only a browser on
  # this machine may end sessions. A forwarded request came from somewhere else.
  client = request.client.host if request.client else ""
  if _classify(client) != "loopback" or "x-forwarded-for" in request.headers:
    raise HTTPException(status_code=403, detail="Only available on the host")
  if session_registry.get_session(session_id) is None:
    raise HTTPException(status_code=404, detail="Session not found")
  if not await session_registry.terminate_session(session_id):
    raise HTTPException(status_code=409, detail="Session has already ended")
  print(f"[Session] {session_id} terminated from the dashboard")
  return {"status": "terminated"}


@app.post("/internal/attacker-connected")
async def register_attacker(data: AttackerProfileRequest):
  profile = await fetch_live_osint(
      data.ip, source_label=f"{data.source} INGRESS"
  )
  if data.sessionId:
    profile = {**profile, "sessionId": data.sessionId}
    await session_registry.set_profile(data.sessionId, profile)
  await sio.emit("session_profile_update", profile)
  return {"status": "profile_updated", "profile": profile}


@app.post("/internal/emit")
async def receive_honeypot_data(data: TelemetryData):
  await session_registry.record_command(
      data.sessionId,
      data.command,
      data.severity,
      data.threatScore,
      response=data.response,
  )
  await sio.emit(
      "live_feed_update",
      data.model_dump() if hasattr(data, "model_dump") else data.dict(),
  )
  return {"status": "broadcast_complete"}


# --- SOCKET EVENTS ---


@sio.on("connect")
async def handle_connect(sid, environ):
  client_ip = environ.get(
      "HTTP_X_FORWARDED_FOR", environ.get("REMOTE_ADDR", "127.0.0.1")
  )
  if "," in client_ip:
    client_ip = client_ip.split(",")[0].strip()

  active_sessions[sid] = WebSession(ip=client_ip)


@sio.on("disconnect")
async def handle_disconnect(sid):
  if sid in active_sessions:
    vfs = active_sessions[sid]
    if vfs.running_tty:
      vfs.running_tty.close()
    if getattr(vfs, "registered", False):
      await session_registry.close_session(vfs.session_id)
    del active_sessions[sid]


async def end_web_session(sid, vfs):
  """Disconnects a browser attacker, leaving the page ready for a new login."""
  if active_sessions.get(sid) is not vfs:
    return
  active_sessions[sid] = WebSession(ip=vfs.ip)
  if vfs.running_tty:
    vfs.running_tty.close()
  await sio.emit("session_terminated", {}, to=sid)


async def announce_web_attacker(ip: str, session_id: str):
  """Background OSINT lookup for a web-terminal attacker, tagged with its session.

  Runs as a task so the first command is not held up by the lookup. If the
  session has closed by the time this finishes, set_profile still saves it
  quietly (closed sessions stay listed) or skips it if the id is unknown.
  """
  try:
    profile = await fetch_live_osint(ip, source_label="WEB TERMINAL")
    profile = {**profile, "sessionId": session_id}
    await session_registry.set_profile(session_id, profile)
    await sio.emit("session_profile_update", profile)
  except Exception as e:
    print(f"[OSINT Error] Web attacker lookup failed for {session_id} ({ip}): {e}")


@sio.on("execute_command")
async def handle_web_terminal_command(sid, data):
  command = data.get("command", "").strip()
  cmd_lower = command.lower()

  vfs = active_sessions.get(sid)
  if not vfs:
    vfs = WebSession()
    active_sessions[sid] = vfs

  # Trigger OSINT automatically on the first executed command in Web Terminal
  if not vfs.registered:
    vfs.registered = True
    await session_registry.register_session(vfs.session_id, vfs.ip, "WEB")
    session_registry.set_terminator(
        vfs.session_id, lambda: end_web_session(sid, vfs)
    )

  if not vfs.osint_triggered:
    vfs.osint_triggered = True
    asyncio.create_task(announce_web_attacker(vfs.ip, vfs.session_id))

  vfs.record(command)

  current_cmd_score = 10
  if any(
      x in cmd_lower
      for x in [
          "sudo",
          "rm",
          "wget",
          "curl",
          "chmod",
          "chown",
          "shadow",
          "nmap",
          "sudoers",
      ]
  ):
    current_cmd_score = 90
  elif any(
      x in cmd_lower
      for x in ["cat", "ls", "cd", "find", "grep", "netstat", "ps", "passwd"]
  ):
    current_cmd_score = 40

  vfs.add_score(current_cmd_score)
  session_avg_score = vfs.get_average_score()

  async with vfs.running:
    if active_sessions.get(sid) is not vfs:
      return  # ended while this command was waiting its turn
    tty = vfs.running_tty = WebTty(vfs, sid)
    try:
      result = await command_runner.run(command, vfs, tty)
      if not tty.at_line_start:
        tty.write("\n", log=False)
    finally:
      vfs.running_tty = None
      await tty.finish()
      # Without this the browser never shows another prompt. Once the session
      # has been ended, the page is back at its own local prompt instead.
      if active_sessions.get(sid) is vfs:
        await sio.emit("terminal_end", {}, to=sid)
  if result and result.intel:
    print(f"[INTEL] {sid}: {result.intel}")
  ai_full_text = tty.transcript

  dashboard_data = {
      "sessionId": vfs.session_id,
      "command": command,
      "response": ai_full_text if ai_full_text else "[silent execution]",
      "threatScore": session_avg_score,
      "severity": get_severity_label(session_avg_score),
  }
  await session_registry.record_command(
      vfs.session_id,
      command,
      dashboard_data["severity"],
      session_avg_score,
      ip=vfs.ip,
      response=ai_full_text,
  )
  await sio.emit("live_feed_update", dashboard_data)