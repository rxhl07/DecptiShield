"""
A second way in, for attackers who come through ngrok.

Through a tunnel every connection arrives from this machine, so the honeypot
can't see who is at the other end. ngrok can put the real address in front of
each connection (the PROXY protocol). This listens on its own port, reads that
address, and passes everything else to the normal honeypot untouched:

    ngrok tcp 2223 --proxy-proto=2

The port only accepts connections from this machine: the header is trusted, so
anyone who could reach it directly could claim any address.
"""

import asyncio
import ipaddress
import socket
import struct

V2_SIGNATURE = b"\r\n\r\n\x00\r\nQUIT\n"
HEADER_TIMEOUT = 5.0

# Local port of our connection to the honeypot -> the attacker's real address.
_origins = {}


def real_address(peername):
  """The attacker's address behind this connection, or None if it isn't ours."""
  try:
    if ipaddress.ip_address(peername[0]).is_loopback:
      return _origins.get(peername[1])
  except ValueError:
    pass
  return None


def _valid(text):
  try:
    return str(ipaddress.ip_address(text))
  except ValueError:
    return None


async def _read_header(reader):
  """
  Returns (address or None, bytes that belong to the SSH connection).
  A connection without a header still works; it just has no address.
  """
  start = await reader.read(1)
  while start and (V2_SIGNATURE.startswith(start) or b"PROXY ".startswith(start)):
    if start == V2_SIGNATURE:
      command, family, length = struct.unpack("!BBH", await reader.readexactly(4))
      body = await reader.readexactly(length)
      if command & 0x0F == 1 and family >> 4 == 1 and length >= 12:
        return _valid(socket.inet_ntop(socket.AF_INET, body[:4])), b""
      if command & 0x0F == 1 and family >> 4 == 2 and length >= 36:
        return _valid(socket.inet_ntop(socket.AF_INET6, body[:16])), b""
      return None, b""
    if start == b"PROXY ":
      line = b""
      while not line.endswith(b"\r\n") and len(line) < 107:
        line += await reader.readexactly(1)
      words = line.decode("ascii", "replace").split()
      return (_valid(words[1]) if len(words) >= 2 else None), b""
    more = await reader.read(1)
    if not more:
      break
    start += more
  return None, start


async def _pump(reader, writer):
  while data := await reader.read(65536):
    writer.write(data)
    await writer.drain()


async def _handle(reader, writer, honeypot_port):
  port, upstream = None, None
  try:
    try:
      address, first = await asyncio.wait_for(_read_header(reader), HEADER_TIMEOUT)
    except asyncio.TimeoutError:
      address, first = None, b""  # some clients wait for the server to speak first
    if address:
      print(f"[Tunnel] Attacker's real address: {address}")
    else:
      print("[Tunnel] No address from the tunnel. Was ngrok started with --proxy-proto?")

    # Bind first, so the honeypot can look the address up the moment we connect.
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setblocking(False)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    if address:
      _origins[port] = address
    try:
      await asyncio.get_running_loop().sock_connect(sock, ("127.0.0.1", honeypot_port))
    except OSError:
      sock.close()
      raise
    up_reader, upstream = await asyncio.open_connection(sock=sock)
    if first:
      upstream.write(first)

    # Either side hanging up ends both.
    pumps = [
        asyncio.create_task(_pump(reader, upstream)),
        asyncio.create_task(_pump(up_reader, writer)),
    ]
    await asyncio.wait(pumps, return_when=asyncio.FIRST_COMPLETED)
    for pump in pumps:
      pump.cancel()
    await asyncio.gather(*pumps, return_exceptions=True)
  except (OSError, asyncio.IncompleteReadError):
    pass  # they hung up
  finally:
    _origins.pop(port, None)
    for side in (upstream, writer):
      if side:
        side.close()


async def start_tunnel_ingress(port=2223, honeypot_port=2222):
  """Never raises: the honeypot must run whether or not this can."""

  async def handle(reader, writer):
    await _handle(reader, writer, honeypot_port)

  servers = []
  for host in ("127.0.0.1", "::1"):  # ngrok may use either for "localhost"
    try:
      servers.append(await asyncio.start_server(handle, host, port))
    except OSError as e:
      if host == "127.0.0.1":
        print(f"[Tunnel] Port {port} unavailable, ngrok addresses won't be shown: {e}")
  if servers:
    print(f"[Tunnel] Ready for ngrok on port {port} (ngrok tcp {port} --proxy-proto=2)")
  return servers
