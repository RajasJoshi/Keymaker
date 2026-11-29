#!/usr/bin/env python3
"""keymaker-gui: a basic technician GUI for Keymaker (docs/CONFIGURATOR.md §10).

Runs `keymaker --json` for each gateway and draws its events. It has no
protocol, crypto or Bluetooth code of its own: the gateway only ever talks to
the keymaker binary. The label and the Wi-Fi password go to keymaker's stdin
and nowhere else (never arguments, environment or logs).

    keymaker-gui [--batch] [--sim PORT ...] [--keymaker PATH]

One gateway per run by default; --batch (or the switch on the start page)
sets up one gateway after another with a running tally.

JobDriver (no GTK) turns keymaker's JSON events into calls on a small UI
interface; the GTK window implements it, and tests/gui/run_gui_driver.py
implements it with a scripted fake, so the logic is tested without a display.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import sys
from collections.abc import Callable

APP_ID = "com.example.Keymaker"
SECURITY_CHOICES = ["automatic", "wpa2", "wpa3", "wpa2/wpa3", "open"]


def signal_word(signal: int) -> str:
    if signal >= 70:
        return "strong"
    return "fair" if signal >= 40 else "weak"


def find_keymaker(requested: str) -> str:
    """The keymaker binary: as given, else from PATH, else a build next to this
    script (running the GUI straight from a checkout: build/release/cli/keymaker)."""
    if requested != "keymaker" or shutil.which("keymaker"):
        return requested
    for preset in ("release", "asan-ubsan"):
        built = pathlib.Path(__file__).resolve().parents[1] / "build" / preset / "cli" / "keymaker"
        if built.is_file():
            return str(built)
    return requested


def build_command(keymaker: str, ssid: str, security: str, country: str, sim_ports: list[int]) -> list[str]:
    """keymaker's command line for one job. Never carries a secret."""
    cmd = [keymaker, "--json"]
    if ssid:
        cmd += ["--ssid", ssid]
    if security and security != "automatic":
        cmd += ["--security", security]
    if country:
        cmd += ["--country", country.upper()]
    for port in sim_ports:
        cmd += ["--sim", str(port)]
    return cmd


class JobDriver:
    """One `keymaker --json` job: event lines in, UI calls and answer lines out.

    `ui` provides progress(kind, event), ask_network(networks, reply),
    ask_password(ssid, reply), ask_retry(event, reply), finished(event) and
    log(text). `send` writes one answer object to keymaker's stdin.
    """

    def __init__(self, ui, send: Callable[[dict], None], label: str) -> None:
        self.ui = ui
        self._send = send
        self._label: str | None = label
        self.result: dict | None = None

    def answer(self, obj: dict) -> None:
        self._send({"v": 1, **obj})

    def feed_line(self, line: str) -> None:
        line = line.strip()
        if not line:
            return
        try:
            ev = json.loads(line)
        except ValueError:
            self.ui.log(line)  # a plain keymaker message (stderr is merged)
            return
        if not isinstance(ev, dict) or ev.get("v") != 1:
            self.ui.log(line)
            return
        kind = ev.get("event")
        if kind == "need_label":
            label, self._label = self._label, None  # sent once, then forgotten
            self.answer({"answer": "label", "label": label} if label else {"answer": "stop"})
        elif kind in ("scanning", "found", "authenticating", "authenticated", "network_seen", "connecting",
                      "reconnecting", "wifi_failed"):
            self.ui.progress(kind, ev)
        elif kind == "choose_network":
            self.ui.ask_network(ev.get("networks", []), self._reply_network)
        elif kind == "need_password":
            self.ui.ask_password(ev.get("ssid", ""), self._reply_password)
        elif kind == "need_retry":
            self.ui.ask_retry(ev, self._reply_retry)
        elif kind in ("succeeded", "failed"):
            self.result = ev
            self.ui.finished(ev)
        else:
            self.ui.log(line)

    def process_exited(self, status: int, cancelled: bool = False) -> None:
        """keymaker ended; report a failure if it never said how the job went."""
        if self.result is not None:
            return
        if cancelled:
            ev = {"event": "failed", "code": "cancelled", "message": "Cancelled."}
        else:
            ev = {"event": "failed", "code": "keymaker_exited",
                  "message": f"keymaker stopped unexpectedly (exit {status})."}
        self.result = ev
        self.ui.finished(ev)

    def _reply_network(self, ssid: str | None) -> None:
        self.answer({"answer": "network", "ssid": ssid} if ssid else {"answer": "cancel"})

    def _reply_password(self, psk: str | None) -> None:
        self.answer({"answer": "password", "psk": psk} if psk is not None else {"answer": "cancel"})

    def _reply_retry(self, again: bool) -> None:
        self.answer({"answer": "retry", "retry": bool(again)})


# ---------------------------------------------------------------- GTK window

CSS = """
.title { font-size: 20pt; font-weight: bold; }
.big { font-size: 40pt; }
.ok { color: #1a7f37; }
.bad { color: #c62828; }
.step { font-size: 13pt; }
"""


def load_gtk():
    """GTK 4 through PyGObject, imported only here so JobDriver needs no GTK."""
    import gi  # noqa: PLC0415

    gi.require_version("Gtk", "4.0")
    gi.require_version("Gdk", "4.0")
    from gi.repository import Gdk, Gio, GLib, Gtk  # noqa: PLC0415

    return Gdk, Gio, GLib, Gtk


def run_gtk(args: argparse.Namespace, Gdk, Gio, GLib, Gtk) -> int:  # noqa: N803 (module names)

    def label(text: str = "", css: str | None = None, wrap: bool = True, xalign: float = 0.0) -> Gtk.Label:
        w = Gtk.Label(label=text, xalign=xalign, wrap=wrap)
        if css:
            for c in css.split():
                w.add_css_class(c)
        return w

    def page() -> Gtk.Box:
        b = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        for side in ("top", "bottom", "start", "end"):
            getattr(b, f"set_margin_{side}")(24)
        return b

    def buttons(*items: tuple[str, Callable[[], None], bool]) -> Gtk.Box:
        row = Gtk.Box(spacing=10, halign=Gtk.Align.END)
        for text, cb, primary in items:
            btn = Gtk.Button(label=text)
            if primary:
                btn.add_css_class("suggested-action")
            btn.connect("clicked", lambda _b, f=cb: f())
            row.append(btn)
        return row

    class Window(Gtk.ApplicationWindow):
        STEPS = [("scanning", "found", "Looking for the gateway"),
                 ("authenticating", "authenticated", "Checking it is a genuine Teton gateway"),
                 ("connecting", None, "Joining the Wi-Fi network")]

        def __init__(self, app: Gtk.Application) -> None:
            super().__init__(application=app, title="Keymaker")
            self.set_default_size(560, 520)
            self.set_icon_name("keymaker")
            self.online = 0
            self.failed = 0
            self.no_receipt = 0  # online, but keymaker could not save the receipt (receipt_error)
            self.proc = None
            self.driver: JobDriver | None = None
            self.stack = Gtk.Stack(transition_type=Gtk.StackTransitionType.CROSSFADE)
            self.set_child(self.stack)
            self._build_start()
            self._build_working()
            self._build_choose()
            self._build_password()
            self._build_retry()
            self._build_result()
            self.connect("close-request", self._on_close)
            self.show_start()

        # ------------------------------------------------------------ pages
        def _build_start(self) -> None:
            p = page()
            self.start_title = label("", "title")
            p.append(self.start_title)
            # One gateway (the default) or a batch: one gateway after another with a tally.
            mode = Gtk.Box(spacing=0, halign=Gtk.Align.START)
            mode.add_css_class("linked")
            self.single_button = Gtk.ToggleButton(label="One gateway")
            self.batch_button = Gtk.ToggleButton(label="Several gateways (batch)", group=self.single_button)
            (self.batch_button if args.batch else self.single_button).set_active(True)
            for b in (self.single_button, self.batch_button):
                b.connect("toggled", lambda _b: self._mode_changed())
                mode.append(b)
            p.append(mode)
            grid = Gtk.Grid(row_spacing=8, column_spacing=12)
            self.ssid = Gtk.Entry(placeholder_text="empty: choose from what the gateway sees", hexpand=True)
            self.security = Gtk.DropDown.new_from_strings(SECURITY_CHOICES)
            self.country = Gtk.Entry(placeholder_text="e.g. IN (optional)", max_length=2)
            for row, (text, widget) in enumerate((("Wi-Fi network", self.ssid), ("Security", self.security),
                                                  ("Country", self.country))):
                grid.attach(label(text, wrap=False), 0, row, 1, 1)
                grid.attach(widget, 1, row, 1, 1)
            p.append(grid)
            p.append(label("Scan the gateway label, or type ID and code (3F9A2C 12345-67890):"))
            self.label_entry = Gtk.PasswordEntry(show_peek_icon=True, hexpand=True)
            self.label_entry.set_property("placeholder-text", "label")
            self.label_entry.connect("activate", lambda _e: self.start_job())  # scanners end with Enter
            p.append(self.label_entry)
            self.start_note = label("", "bad")
            p.append(self.start_note)
            p.append(buttons(("Start", self.start_job, True)))
            self.tally = label("")
            p.append(self.tally)
            self.stack.add_named(p, "start")

        def _build_working(self) -> None:
            p = page()
            self.working_title = label("", "title")
            p.append(self.working_title)
            self.step_labels = []
            for _start, _done, text in self.STEPS:
                w = label("○  " + text, "step")
                self.step_labels.append(w)
                p.append(w)
            self.spinner = Gtk.Spinner()
            p.append(self.spinner)
            self.status = label("")
            p.append(self.status)
            p.append(buttons(("Cancel", self.cancel_job, False)))
            self.stack.add_named(p, "working")

        def _build_choose(self) -> None:
            p = page()
            p.append(label("Which network should the gateway join?", "title"))
            self.network_list = Gtk.ListBox(selection_mode=Gtk.SelectionMode.SINGLE)
            self.network_list.connect("row-activated", lambda _l, _r: self._choose_done(True))
            scroll = Gtk.ScrolledWindow(vexpand=True, child=self.network_list)
            p.append(scroll)
            p.append(buttons(("Cancel", lambda: self._choose_done(False), False),
                             ("Join", lambda: self._choose_done(True), True)))
            self.stack.add_named(p, "choose")

        def _build_password(self) -> None:
            p = page()
            self.password_title = label("", "title")
            p.append(self.password_title)
            self.password_entry = Gtk.PasswordEntry(show_peek_icon=True, hexpand=True)
            self.password_entry.connect("activate", lambda _e: self._password_done(True))
            p.append(self.password_entry)
            p.append(buttons(("Cancel", lambda: self._password_done(False), False),
                             ("Connect", lambda: self._password_done(True), True)))
            self.stack.add_named(p, "password")

        def _build_retry(self) -> None:
            p = page()
            p.append(label("The gateway could not join", "title"))
            self.retry_text = label("")
            p.append(self.retry_text)
            p.append(buttons(("Stop", lambda: self._retry_done(False), False),
                             ("Try again", lambda: self._retry_done(True), True)))
            self.stack.add_named(p, "retry")

        def _build_result(self) -> None:
            p = page()
            self.result_mark = label("", "big", xalign=0.5)
            p.append(self.result_mark)
            self.result_title = label("", "title", xalign=0.5)
            p.append(self.result_title)
            self.result_text = label("")
            self.result_text.set_selectable(True)
            p.append(self.result_text)
            self.result_tally = label("")
            p.append(self.result_tally)
            # Which buttons show depends on the mode and the outcome (finished()).
            row = Gtk.Box(spacing=10, halign=Gtk.Align.END)
            self.close_button = Gtk.Button(label="Close")
            self.close_button.connect("clicked", lambda _b: self.close())
            self.again_button = Gtk.Button(label="Try again")
            self.again_button.connect("clicked", lambda _b: self.show_start())
            self.next_button = Gtk.Button(label="Next gateway")
            self.next_button.connect("clicked", lambda _b: self.show_start())
            for b in (self.close_button, self.again_button, self.next_button):
                row.append(b)
            p.append(row)
            self.stack.add_named(p, "result")

        # ------------------------------------------------------------ flow
        def _tally_text(self) -> str:
            text = f"This session: {self.online} online, {self.failed} failed"
            if self.no_receipt:
                text += f", {self.no_receipt} online without a saved receipt"
            return text + "."

        @property
        def batch(self) -> bool:
            return self.batch_button.get_active()

        def _mode_changed(self) -> None:
            self.start_title.set_text("Set up Teton gateways, one after another" if self.batch
                                      else "Set up a Teton gateway")
            done = self.online + self.failed + self.no_receipt
            self.tally.set_text(self._tally_text() if self.batch and done else "")

        def show_start(self) -> None:
            self._mode_changed()
            self.start_note.set_text("")
            self.stack.set_visible_child_name("start")
            self.label_entry.grab_focus()

        def start_job(self) -> None:
            text = self.label_entry.get_text().strip()
            if not text:
                self.start_note.set_text("Scan or type the gateway label first.")
                return
            self.label_entry.set_text("")  # the label holds the setup code
            security = SECURITY_CHOICES[self.security.get_selected()]
            cmd = build_command(args.keymaker, self.ssid.get_text().strip(), security,
                                self.country.get_text().strip(), args.sim)
            try:
                self.proc = Gio.Subprocess.new(cmd, Gio.SubprocessFlags.STDIN_PIPE | Gio.SubprocessFlags.STDOUT_PIPE
                                               | Gio.SubprocessFlags.STDERR_MERGE)
            except GLib.Error as e:
                self.finished({"event": "failed", "code": "no_keymaker",
                               "message": f"Cannot start {args.keymaker}: {e.message}"})
                return
            self.cancelled = False
            self.eof = False
            self.exit_status: int | None = None
            self.stdin = self.proc.get_stdin_pipe()
            self.reader = Gio.DataInputStream.new(self.proc.get_stdout_pipe())
            self.driver = JobDriver(self, self._send, text)
            del text
            self.working_title.set_text("Setting up the gateway")
            for (_s, _d, step), w in zip(self.STEPS, self.step_labels, strict=True):
                w.set_text("○  " + step)
            self.status.set_text("")
            self.spinner.start()
            self.stack.set_visible_child_name("working")
            self._read_next()
            self.proc.wait_async(None, self._on_exit)

        def cancel_job(self) -> None:
            if self.proc is not None:
                self.cancelled = True
                self.proc.force_exit()

        def _send(self, obj: dict) -> None:
            if self.proc is None:
                return
            try:
                self.stdin.write_all((json.dumps(obj) + "\n").encode(), None)
                self.stdin.flush(None)
            except GLib.Error:
                pass  # keymaker already ended; _on_exit reports it

        def _read_next(self) -> None:
            self.reader.read_line_async(GLib.PRIORITY_DEFAULT, None, self._on_line)

        def _on_line(self, stream, res) -> None:
            try:
                line, _length = stream.read_line_finish_utf8(res)
            except GLib.Error:
                line = None
            if line is None:
                self.eof = True
                self._maybe_ended()
                return
            if self.driver is not None:
                self.driver.feed_line(line)
            self._read_next()

        def _on_exit(self, proc, res) -> None:
            try:
                proc.wait_finish(res)
            except GLib.Error:
                pass
            self.exit_status = proc.get_exit_status() if proc.get_if_exited() else -1
            self._maybe_ended()

        def _maybe_ended(self) -> None:
            if self.eof and self.exit_status is not None and self.driver is not None:
                driver, self.driver, self.proc = self.driver, None, None
                driver.process_exited(self.exit_status, self.cancelled)

        def _on_close(self, _w) -> bool:
            self.cancel_job()
            return False

        # ------------------------------------------------------------ the UI interface JobDriver calls
        def log(self, text: str) -> None:
            self.status.set_text(text)

        def progress(self, kind: str, ev: dict) -> None:
            for i, (start, done, text) in enumerate(self.STEPS):
                if kind == start:
                    extra = f" ({ev['ssid']})" if kind == "connecting" and ev.get("ssid") else ""
                    self.step_labels[i].set_text("●  " + text + extra + " …")
                    for j in range(i):
                        self.step_labels[j].set_text("✔  " + self.STEPS[j][2])
                elif kind == done:
                    self.step_labels[i].set_text("✔  " + text)
            if kind == "found":
                self.working_title.set_text(f"Setting up Teton-{ev.get('device_id', '')}")
            elif kind == "network_seen":
                self.status.set_text(f"The gateway can see {ev.get('ssid')} "
                                     f"({signal_word(int(ev.get('signal', 0)))} signal).")
            elif kind == "reconnecting":
                self.status.set_text("The connection dropped before the gateway confirmed. Reconnecting …")
            elif kind == "wifi_failed":
                self.status.set_text(ev.get("message", ""))
            self.stack.set_visible_child_name("working")

        def ask_network(self, networks: list, reply: Callable[[str | None], None]) -> None:
            self._network_reply = reply
            while (row := self.network_list.get_row_at_index(0)) is not None:
                self.network_list.remove(row)
            self._networks = [n.get("ssid", "") for n in networks]
            for n in networks:
                text = f"{n.get('ssid', '')}    ({signal_word(int(n.get('signal', 0)))}, {n.get('security', '?')})"
                self.network_list.append(label(text, "step"))
            if networks:
                self.network_list.select_row(self.network_list.get_row_at_index(0))
            self.stack.set_visible_child_name("choose")

        def _choose_done(self, ok: bool) -> None:
            row = self.network_list.get_selected_row()
            ssid = self._networks[row.get_index()] if ok and row is not None else None
            self.stack.set_visible_child_name("working")
            self._network_reply(ssid)

        def ask_password(self, ssid: str, reply: Callable[[str | None], None]) -> None:
            self._password_reply = reply
            self.password_title.set_text(f"Wi-Fi password for {ssid}")
            self.password_entry.set_text("")
            self.stack.set_visible_child_name("password")
            self.password_entry.grab_focus()

        def _password_done(self, ok: bool) -> None:
            psk = self.password_entry.get_text() if ok else None
            self.password_entry.set_text("")  # never keep it in the widget
            self.stack.set_visible_child_name("working")
            self._password_reply(psk)
            del psk

        def ask_retry(self, ev: dict, reply: Callable[[bool], None]) -> None:
            self._retry_reply = reply
            self.retry_text.set_text(ev.get("message", "The gateway could not join the network."))
            self.stack.set_visible_child_name("retry")

        def _retry_done(self, again: bool) -> None:
            self.stack.set_visible_child_name("working")
            self._retry_reply(again)

        def finished(self, ev: dict) -> None:
            self.spinner.stop()
            for cls in ("ok", "bad"):
                self.result_mark.remove_css_class(cls)
            if ev.get("event") == "succeeded" and ev.get("receipt_error"):
                # The gateway is online, but the handover has no proof: say so, never a plain ✔.
                self.no_receipt += 1
                self.result_mark.set_text("⚠")
                self.result_mark.add_css_class("bad")
                self.result_title.set_text(f"Teton-{ev.get('device_id', '')} is online, but no receipt was saved")
                self.result_text.set_text(f"Network: {ev.get('ssid', '')}\nIP address: {ev.get('ip', '?')}\n"
                                          f"Receipt not saved: {ev['receipt_error']}")
            elif ev.get("event") == "succeeded":
                self.online += 1
                self.result_mark.set_text("✔")
                self.result_mark.add_css_class("ok")
                dev = ev.get("device_id", "")
                if ev.get("confirmed", True):
                    self.result_title.set_text(f"Teton-{dev} is online")
                    note = ""
                else:
                    self.result_title.set_text(f"Teton-{dev} joined")
                    note = ("\nIts confirmation was lost, but it stopped advertising, "
                            "so it most likely finished setup.")
                self.result_text.set_text(f"Network: {ev.get('ssid', '')}\nIP address: {ev.get('ip', '?')}\n"
                                          f"Receipt: {ev.get('receipt') or 'not saved'}{note}")
            else:
                self.failed += 1
                self.result_mark.set_text("✘")
                self.result_mark.add_css_class("bad")
                self.result_title.set_text("Not set up")
                self.result_text.set_text(ev.get("message", ev.get("code", "")))
            failed = ev.get("event") != "succeeded"  # an online gateway without a receipt is not retried
            self.result_tally.set_text(self._tally_text() if self.batch else "")
            # Batch: Next gateway (or Done). One gateway: Close, plus Try again after a failure.
            self.next_button.set_visible(self.batch)
            self.again_button.set_visible(not self.batch and failed)
            self.close_button.set_label("Done" if self.batch else "Close")
            primary = self.next_button if self.batch else (self.again_button if failed else self.close_button)
            for b in (self.close_button, self.again_button, self.next_button):
                if b is primary:
                    b.add_css_class("suggested-action")
                else:
                    b.remove_css_class("suggested-action")
            self.stack.set_visible_child_name("result")
            primary.grab_focus()  # Enter (or a scanner's Enter) acts
            self.result_text.select_region(0, 0)  # selectable (to copy the receipt path), but not pre-selected

    def on_activate(app: Gtk.Application) -> None:
        css = Gtk.CssProvider()
        if hasattr(css, "load_from_string"):
            css.load_from_string(CSS)
        else:  # GTK < 4.12
            css.load_from_data(CSS.encode(), -1)
        Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), css,
                                                  Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        Window(app).present()

    app = Gtk.Application(application_id=APP_ID)
    app.connect("activate", on_activate)
    return app.run([sys.argv[0]])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="keymaker-gui", description="Set up Teton gateways (runs keymaker --json).")
    ap.add_argument("--sim", type=int, action="append", default=[], metavar="PORT",
                    help="use simulated gateways on these localhost ports instead of Bluetooth")
    ap.add_argument("--batch", action="store_true",
                    help="start in batch mode: one gateway after another (default: one gateway)")
    ap.add_argument("--keymaker", default="keymaker",
                    help="the keymaker binary to run (default: from PATH, else build/release/cli/keymaker)")
    args = ap.parse_args(argv)
    args.keymaker = find_keymaker(args.keymaker)
    try:
        gtk = load_gtk()
    except (ImportError, ValueError) as e:  # ValueError: gi has no GTK 4 typelib
        print(f"keymaker-gui needs GTK 4 for Python ({e}).\n"
              "  Debian / Raspberry Pi OS / Ubuntu: sudo apt install python3-gi gir1.2-gtk-4.0\n"
              "  Arch: sudo pacman -S python-gobject gtk4", file=sys.stderr)
        return 2
    return run_gtk(args, *gtk)


if __name__ == "__main__":
    sys.exit(main())
