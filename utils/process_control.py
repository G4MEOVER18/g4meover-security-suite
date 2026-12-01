"""Bounded process monitoring; no shell and no forced GUI thread termination."""
from __future__ import annotations

import os
import queue
import subprocess
import threading
import time


def stream_process(args, timeout, *, cancelled=None, cwd=None):
    """Yield (kind, value) events. Deadline is independent of stdout activity."""
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    cancelled = cancelled or (lambda: False)
    if cancelled():
        yield "cancelled", None
        return
    proc = subprocess.Popen(
        args, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, encoding="utf-8", errors="replace",
        creationflags=0x08000000 if os.name == "nt" else 0,
    )
    deadline = time.monotonic() + timeout
    events = queue.Queue(maxsize=256)
    stopped = threading.Event()
    eof = threading.Event()

    def read():
        try:
            with proc.stdout:
                while not stopped.is_set():
                    line = proc.stdout.readline(65536)
                    if not line:
                        break
                    while not stopped.is_set():
                        try:
                            events.put(line.rstrip("\n"), timeout=0.05)
                            break
                        except queue.Full:
                            continue
        finally:
            eof.set()

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    outcome = None
    try:
        while True:
            if cancelled():
                outcome = ("cancelled", None)
                break
            if time.monotonic() >= deadline:
                outcome = ("timeout", None)
                break
            if eof.is_set() and events.empty() and proc.poll() is not None:
                outcome = ("exit", proc.returncode)
                break
            try:
                yield "line", events.get(timeout=min(0.05, max(0.001, deadline - time.monotonic())))
            except queue.Empty:
                continue
    finally:
        stopped.set()
        if proc.poll() is None:
            proc.kill()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            outcome = ("cleanup-error", None)
        reader.join(timeout=0.2)
    if outcome is not None:
        yield outcome
