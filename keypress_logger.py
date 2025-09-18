#!/usr/bin/env python3
"""
advanced_keypress_logger_with_consent.py

Consent-first keypress logger (GUI). Logs keys only while the app window is focused
and after explicit consent via the "Provide Consent" button.

Usage:
    python advanced_keypress_logger_with_consent.py

Notes:
 - Logs are JSON lines (one JSON object per line) in ./logs/
 - Optional encryption requires 'cryptography' (install with pip).
 - Use only with explicit informed consent.
"""

from __future__ import annotations
import json
import os
import threading
from datetime import datetime
from pathlib import Path
from typing import Optional, Dict, Any

try:
    import tkinter as tk
    from tkinter import messagebox, filedialog, simpledialog
except Exception as e:
    raise RuntimeError("tkinter is required. On some OS you may need to install it separately.") from e

import logging
from logging.handlers import RotatingFileHandler

# Optional encryption dependency
try:
    from cryptography.fernet import Fernet, InvalidToken
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.backends import default_backend
    import base64

    CRYPTO_AVAILABLE = True
except Exception:
    CRYPTO_AVAILABLE = False

# Defaults
LOG_DIR = Path.cwd() / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)
ROTATE_BYTES = 1_000_000
BACKUP_COUNT = 3
UNIX_FILE_MODE = 0o600


# -------------------------
# Utilities
# -------------------------
def _now_iso() -> str:
    return datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def _safe_chmod(path: Path) -> None:
    try:
        if os.name == "posix":
            path.chmod(UNIX_FILE_MODE)
    except Exception:
        pass


def _derive_fernet_key(password: str, salt: bytes) -> bytes:
    """Derive a Fernet key from password (returns url-safe base64)."""
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=150_000, backend=default_backend())
    key = kdf.derive(password.encode("utf-8"))
    return base64.urlsafe_b64encode(key)


def _session_log_path(session_name: str) -> Path:
    safe = "".join(ch for ch in session_name if ch.isalnum() or ch in ("-", "_")).strip()[:32] or "session"
    ts = datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    return LOG_DIR / f"{safe}_{ts}.log"


# -------------------------
# Logging backend
# -------------------------
class JSONLineFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = record.msg if isinstance(record.msg, dict) else {"message": record.getMessage()}
        meta = {"time": _now_iso(), "level": record.levelname, "thread": record.threadName}
        combined = {**meta, **payload}
        return json.dumps(combined, ensure_ascii=False)


class LoggerBackend:
    def __init__(self, path: Path):
        self.path = path
        self.logger = logging.getLogger(f"keypress.{path.name}")
        self.logger.setLevel(logging.INFO)
        # prevent duplicate handlers
        for h in list(self.logger.handlers):
            self.logger.removeHandler(h)
            try:
                h.close()
            except Exception:
                pass
        handler = RotatingFileHandler(str(path), maxBytes=ROTATE_BYTES, backupCount=BACKUP_COUNT, encoding="utf-8")
        handler.setFormatter(JSONLineFormatter())
        self.logger.addHandler(handler)
        _safe_chmod(path)

    def log(self, payload: Dict[str, Any]) -> None:
        # `info` with a dict -> Formatter will handle JSON
        self.logger.info(payload)

    def close(self) -> None:
        for h in list(self.logger.handlers):
            self.logger.removeHandler(h)
            try:
                h.close()
            except Exception:
                pass


# -------------------------
# GUI app
# -------------------------
class KeypressLoggerApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Advanced Consensual Keypress Logger")
        self.backend: Optional[LoggerBackend] = None
        self.logging_active = False
        self.consent_given = False

        self.session_var = tk.StringVar(value="my_session")
        self.logfile_var = tk.StringVar(value=str(LOG_DIR / "session.log"))
        self.status_var = tk.StringVar(value="Idle. Provide consent to enable Start Session.")

        # optional encryption fields
        self.encryption_enabled = False
        self._fernet: Optional[Fernet] = None
        self._salt: Optional[bytes] = None

        self._build_ui()
        root.bind_all("<Key>", self._on_key, add="+")

    def _build_ui(self) -> None:
        frm = tk.Frame(self.root)
        frm.pack(fill="x", padx=8, pady=8)

        tk.Label(frm, text="Advanced Consensual Keypress Logger", font=("Segoe UI", 14, "bold")).pack(anchor="w")
        tk.Label(frm, text="Only use with explicit informed consent. Logging occurs only while this window is focused.",
                 fg="red").pack(anchor="w", pady=(0, 6))

        row = tk.Frame(self.root)
        row.pack(fill="x", padx=8)
        tk.Label(row, text="Session name:").pack(side="left")
        tk.Entry(row, textvariable=self.session_var, width=26).pack(side="left", padx=(6, 12))
        tk.Label(row, text="Log file:").pack(side="left")
        tk.Entry(row, textvariable=self.logfile_var, width=40).pack(side="left", padx=(6, 6))
        tk.Button(row, text="Choose...", command=self._choose_logfile).pack(side="left")

        btn_row = tk.Frame(self.root)
        btn_row.pack(fill="x", padx=8, pady=(8, 6))
        self.consent_btn = tk.Button(btn_row, text="Provide Consent", command=self._provide_consent, bg="#1976d2", fg="white")
        self.consent_btn.pack(side="left", padx=(0, 8))
        self.start_btn = tk.Button(btn_row, text="Start Session", command=self._start_session, state="disabled", bg="#2e7d32", fg="white")
        self.start_btn.pack(side="left")
        self.stop_btn = tk.Button(btn_row, text="Stop Session", command=self._stop_session, state="disabled", bg="#c62828", fg="white")
        self.stop_btn.pack(side="left", padx=(8, 0))
        tk.Button(btn_row, text="Export CSV", command=self._export_csv).pack(side="left", padx=8)
        tk.Button(btn_row, text="Clear View", command=self._clear_view).pack(side="right")

        tk.Label(self.root, textvariable=self.status_var, anchor="w").pack(fill="x", padx=8)

        self.text = tk.Text(self.root, height=18, width=100, wrap="none")
        self.text.pack(padx=8, pady=(6, 8))
        self.text.configure(state="disabled")

    # UI helpers
    def _append(self, s: str) -> None:
        self.text.configure(state="normal")
        self.text.insert("end", s)
        self.text.see("end")
        self.text.configure(state="disabled")

    def _choose_logfile(self) -> None:
        p = filedialog.asksaveasfilename(title="Choose log file", defaultextension=".log",
                                         initialdir=str(LOG_DIR),
                                         filetypes=[("Log files", "*.log *.jsonl *.txt"), ("All files", "*.*")])
        if p:
            self.logfile_var.set(p)

    # Consent flow
    def _provide_consent(self) -> None:
        res = messagebox.askyesno("Consent required",
                                  "This app will record keystrokes only while its window is focused.\n"
                                  "Do you confirm you have informed consent to record keystrokes for this session?")
        if res:
            self.consent_given = True
            self.consent_btn.configure(state="disabled")
            self.start_btn.configure(state="normal")
            self.status_var.set("Consent recorded. You may now start a session.")
            self._append(f"[{_now_iso()}] Consent provided by user\n")
        else:
            self.status_var.set("Consent not given. Cannot start session.")
            messagebox.showinfo("Consent needed", "You must provide consent to start logging.")

    # Session control
    def _start_session(self) -> None:
        if not self.consent_given:
            messagebox.showwarning("Consent required", "Please provide consent before starting a session.")
            return
        session = self.session_var.get().strip() or "session"
        target = Path(self.logfile_var.get()).expanduser()
        # if user kept default path, produce timestamped path
        if not target.exists() and (str(target).endswith("session.log") or target.name == ""):
            target = _session_log_path(session)
        else:
            # ensure directory exists
            target.parent.mkdir(parents=True, exist_ok=True)
        self.backend = LoggerBackend(target)
        self.logging_active = True
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.status_var.set(f"Logging active → {target.name} (window must be focused)")
        self._append(f"[{_now_iso()}] Session started: {session}\nLog: {target}\n")

    def _stop_session(self) -> None:
        if not self.logging_active:
            return
        self.logging_active = False
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.status_var.set("Session stopped. Logs flushed.")
        self._append(f"[{_now_iso()}] Session stopped\n")
        backend = self.backend
        self.backend = None
        if backend:
            # finalize in thread to avoid UI freeze
            t = threading.Thread(target=self._finalize_backend, args=(backend,))
            t.start()

    def _finalize_backend(self, backend: LoggerBackend) -> None:
        backend.close()
        self._append(f"[{_now_iso()}] Log written: {backend.path.name}\n")

    # UI extras
    def _clear_view(self) -> None:
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.configure(state="disabled")

    def _export_csv(self) -> None:
        # export last created log file or let user select
        p = filedialog.askopenfilename(title="Select log file (JSONL) to export", initialdir=str(LOG_DIR))
        if not p:
            return
        out = filedialog.asksaveasfilename(title="Save CSV as", defaultextension=".csv", filetypes=[("CSV", "*.csv")])
        if not out:
            return
        try:
            import csv
            with open(p, "r", encoding="utf-8") as rf:
                lines = [json.loads(l) for l in rf if l.strip()]
            # flatten payload if present
            keys = ["time", "event_time", "keysym", "char", "window"]
            with open(out, "w", newline="", encoding="utf-8") as wf:
                writer = csv.writer(wf)
                writer.writerow(keys)
                for r in lines:
                    payload = r.get("payload", {})
                    writer.writerow([r.get("time"), payload.get("event_time"), payload.get("keysym"), payload.get("char"), payload.get("window")])
            messagebox.showinfo("Export complete", f"CSV saved to {out}")
        except Exception as ex:
            messagebox.showerror("Export error", f"Failed to export: {ex}")

    # Key event handler
    def _on_key(self, event: tk.Event) -> None:
        # only log if active and window is focused
        if not self.logging_active:
            return
        if self.root.focus_displayof() is None:
            return
        ev_time = _now_iso()
        keysym = getattr(event, "keysym", "")
        ch = getattr(event, "char", "")
        printable = ch if ch and ch.isprintable() else ""
        payload = {"payload": {"event_time": ev_time, "keysym": keysym, "char": printable, "window": self.root.title()}}
        if self.backend:
            try:
                self.backend.log(payload)
            except Exception:
                pass
        self._append(f"{ev_time}\tkeysym={keysym}\tchar={repr(printable)}\n")


# -------------------------
# Entry point
# -------------------------
def main() -> None:
    root = tk.Tk()
    app = KeypressLoggerApp(root)
    # show a gentle reminder (not consent action itself)
    messagebox.showinfo("Important", "This tool records keystrokes only while its window is focused and only after you click 'Provide Consent'.")
    root.mainloop()


if __name__ == "__main__":
    main()
