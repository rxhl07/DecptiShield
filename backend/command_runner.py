"""Runs one attacker command, for both the SSH honeypot and the web terminal."""

import asyncio
import concurrent.futures
from pathlib import Path
import sys
import threading
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import llm_client
from shared import command_engine
from shared.terminal import Interrupted, Tty


class ModelTty(Tty):
  """A terminal whose commands can ask the model for output."""

  def __init__(self, vfs, loop, cols=80, rows=24):
    super().__init__(cols, rows)
    self._vfs = vfs
    self._loop = loop

  def ask_model(self, command, show=True):
    """Called from the worker thread. Streams the reply; show=False hides it."""
    future = asyncio.run_coroutine_threadsafe(self._stream(command, show), self._loop)
    while True:
      try:
        return future.result(0.1)
      except concurrent.futures.TimeoutError:
        if future.done():
          raise
        if self.cancelled.is_set():
          future.cancel()
          raise Interrupted from None

  async def _stream(self, command, show):
    # The model code re-runs commands on the event loop, where nothing may wait.
    self._vfs.tty = None
    try:
      async for line in llm_client.stream_reply(command, self._vfs):
        if self.cancelled.is_set():
          return
        if show:
          self.write(line + "\n")
    finally:
      self._vfs.tty = self


async def run(command, vfs, tty):
  """
  Runs a command on its own thread, writing to `tty` as it goes. Returns the
  engine's Result, or None if it was interrupted. Never raises: whatever goes
  wrong, the attacker gets their prompt back.
  """
  loop = asyncio.get_running_loop()
  finished = loop.create_future()

  def work():
    result = None
    vfs.tty, vfs.stdout_live, vfs.stderr_live = tty, True, True
    try:
      result = command_engine.handle_command(command, vfs)
      if result.needs_llm:
        tty.ask_model(command)
      elif result.output:
        ends_line = result.output.endswith("\x1b[H")   # clear
        tty.write(result.output + ("" if ends_line else "\n"))
    except Interrupted:
      vfs.status = 130
    except Exception:
      print(f"[Runner] {command[:80]!r} failed")
      traceback.print_exc()
    finally:
      vfs.tty = None
    try:
      loop.call_soon_threadsafe(finished.set_result, result)
    except RuntimeError:
      pass  # the backend is shutting down

  threading.Thread(target=work, daemon=True, name="attacker-command").start()
  return await finished
