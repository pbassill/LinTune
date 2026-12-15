# SPDX-License-Identifier: Apache-2.0
"""The LinTune desktop companion: a small window and a tray icon.

It shows that the computer is managed and healthy, says when a restart is
needed and lets the person choose the moment within the limit, and offers
the applications the organisation makes available here. It holds no
privilege and speaks only to the companion service on this computer.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timedelta, timezone

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk  # noqa: E402

from . import APP_ID, VERSION, client  # noqa: E402
from .cli import parser  # noqa: E402
from .schedule import restart_choices, when  # noqa: E402
from .tray import Tray  # noqa: E402

POLL_SECONDS = 60
WINDOW_POLL_SECONDS = 20
STYLES = {"system": "Follow the system", "light": "Light", "dark": "Dark", "terminal": "Terminal (VT100)"}

# The VT100 look: green on black, in a fixed-width face, with square edges.
TERMINAL_CSS = """
@define-color accent_color #33ff33;
@define-color accent_bg_color #1f9f1f;
@define-color accent_fg_color #000000;
@define-color destructive_color #ff5f5f;
@define-color destructive_bg_color #9f1f1f;
@define-color destructive_fg_color #000000;
@define-color error_color #ff5f5f;
@define-color warning_color #ffd75f;
@define-color success_color #33ff33;
@define-color window_bg_color #000000;
@define-color window_fg_color #33ff33;
@define-color view_bg_color #000000;
@define-color view_fg_color #33ff33;
@define-color headerbar_bg_color #000000;
@define-color headerbar_fg_color #33ff33;
@define-color headerbar_border_color #1f9f1f;
@define-color card_bg_color #000000;
@define-color card_fg_color #33ff33;
@define-color popover_bg_color #000000;
@define-color popover_fg_color #33ff33;
@define-color dialog_bg_color #000000;
@define-color dialog_fg_color #33ff33;
@define-color borders #1f9f1f;
window, popover, dialog, label, button, row, entry {
  font-family: "DejaVu Sans Mono", "Ubuntu Mono", monospace;
}
window, window.background, headerbar, scrolledwindow, viewport, preferencespage, list, row,
popover > contents, popover > arrow, statuspage, toolbarview, .view {
  background-color: #000000;
  color: #33ff33;
}
.dim-label, .description, row .subtitle {
  color: #1fbf1f;
}
.boxed-list, button, .card, popover > contents, row.combo {
  border-radius: 0;
}
.boxed-list, .card {
  box-shadow: none;
  border: 1px solid #1f9f1f;
}
button {
  box-shadow: none;
  border: 1px solid #33ff33;
  background: #000000;
}
button.suggested-action {
  background: #1f9f1f;
  color: #000000;
}
button.destructive-action {
  background: #000000;
  color: #ff5f5f;
  border-color: #ff5f5f;
}
"""


def settings_path() -> str:
    return os.path.join(GLib.get_user_config_dir(), "lintune-companion", "settings.json")


def load_style() -> str:
    try:
        with open(settings_path(), encoding="utf-8") as f:
            style = json.load(f).get("style", "system")
    except (OSError, ValueError, AttributeError):
        return "system"
    return style if style in STYLES else "system"


def save_style(style: str) -> None:
    path = settings_path()
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"style": style}, f)
    os.replace(tmp, path)


def now() -> datetime:
    return datetime.now(timezone.utc)


class Window(Adw.ApplicationWindow):
    def __init__(self, app: "Companion"):
        super().__init__(application=app, title="LinTune", default_width=580, default_height=660)
        self.app = app
        self.timer = 0
        view = Adw.ToolbarView()
        header = Adw.HeaderBar()
        self.stack = Adw.ViewStack()
        switcher = Adw.ViewSwitcher(stack=self.stack, policy=Adw.ViewSwitcherPolicy.WIDE)
        header.set_title_widget(switcher)
        menu = Gio.Menu()
        styles = Gio.Menu()
        for key, label in STYLES.items():
            styles.append(label, f"app.style::{key}")
        menu.append_section("Style", styles)
        about = Gio.Menu()
        about.append("Refresh", "app.refresh")
        about.append("About LinTune", "app.about")
        menu.append_section(None, about)
        header.pack_end(Gtk.MenuButton(icon_name="open-menu-symbolic", menu_model=menu, tooltip_text="Menu"))
        view.add_top_bar(header)
        self.toasts = Adw.ToastOverlay(child=self.stack)
        view.set_content(self.toasts)
        self.set_content(view)

        self.overview = Gtk.Stack(hexpand=True, vexpand=True)
        self.apps = Gtk.Stack(hexpand=True, vexpand=True)
        self.stack.add_titled_with_icon(self.overview, "overview", "This computer", "computer-symbolic")
        self.stack.add_titled_with_icon(self.apps, "apps", "Applications", "system-software-install-symbolic")
        self.connect("map", lambda *_: self.start_polling())
        self.connect("unmap", lambda *_: self.stop_polling())

    # --- refreshing ---

    def start_polling(self) -> None:
        self.refresh()
        if not self.timer:
            self.timer = GLib.timeout_add_seconds(WINDOW_POLL_SECONDS, self._tick)

    def stop_polling(self) -> None:
        if self.timer:
            GLib.source_remove(self.timer)
            self.timer = 0

    def _tick(self) -> bool:
        self.refresh()
        return True

    def refresh(self) -> None:
        try:
            st = client.status()
        except client.CompanionError as e:
            self._show(self.overview, self._trouble(str(e)))
            self._show(self.apps, self._trouble(str(e)))
            return
        self.app.observe(st)
        self._show(self.overview, self._overview(st))
        try:
            self._show(self.apps, self._applications(client.applications()))
        except client.CompanionError as e:
            self._show(self.apps, self._trouble(str(e)))

    @staticmethod
    def _show(stack: Gtk.Stack, child: Gtk.Widget) -> None:
        old = stack.get_visible_child()
        stack.add_child(child)
        stack.set_visible_child(child)
        if old is not None:
            stack.remove(old)

    @staticmethod
    def _trouble(message: str) -> Gtk.Widget:
        return Adw.StatusPage(icon_name="dialog-warning-symbolic", title="LinTune could not be reached",
                              description=message + "\nThis computer keeps its settings meanwhile.")

    def toast(self, text: str) -> None:
        self.toasts.add_toast(Adw.Toast(title=text, timeout=5))

    # --- this computer ---

    def _overview(self, st: dict) -> Gtk.Widget:
        page = Adw.PreferencesPage()
        group = Adw.PreferencesGroup(title="This computer")
        name = Adw.ActionRow(title=st.get("hostname") or "This computer",
                             subtitle=("Managed by LinTune for " + (st.get("tenant") or "your organisation")) if st.get("managed")
                             else "Not managed by LinTune yet")
        name.add_prefix(Gtk.Image(icon_name="computer-symbolic"))
        group.add(name)
        healthy = st.get("healthy")
        health = Adw.ActionRow(title="All is well" if healthy else "Needs attention",
                               subtitle="LinTune keeps this computer's settings and security updates in order." if healthy
                               else (st.get("note") or "LinTune cannot say how this computer is."))
        health.set_subtitle_lines(3)
        icon = Gtk.Image(icon_name="emblem-ok-symbolic" if healthy else "dialog-warning-symbolic")
        icon.add_css_class("success" if healthy else "warning")
        health.add_prefix(icon)
        group.add(health)
        checkin = client.parse_time(st.get("last_checkin"))
        if checkin:
            row = Adw.ActionRow(title="Last in touch with LinTune", subtitle=when(checkin, now()).capitalize())
            row.add_prefix(Gtk.Image(icon_name="network-transmit-receive-symbolic"))
            group.add(row)
        page.add(group)
        restart = st.get("restart")
        if restart and restart.get("needed"):
            page.add(self._restart(restart))
        return page

    def _restart(self, r: dict) -> Adw.PreferencesGroup:
        due = client.parse_time(r.get("due")) or now()
        chosen = client.parse_time(r.get("chosen"))
        group = Adw.PreferencesGroup(title="Restart needed",
                                     description="Security updates have been installed and take effect when this computer "
                                                 f"restarts, which must happen by {when(due, now())}. Choose a moment that suits you.")
        if r.get("planned"):
            row = Adw.ActionRow(title="Restarting in a few minutes", subtitle="Save your work now.")
            row.add_prefix(Gtk.Image(icon_name="system-reboot-symbolic"))
            group.add(row)
            return group
        if chosen:
            row = Adw.ActionRow(title="This computer will restart " + when(chosen, now()),
                                subtitle="You can choose another time below.")
            row.add_prefix(Gtk.Image(icon_name="alarm-symbolic"))
            group.add(row)
        choices = restart_choices(now(), due)[1:]
        if choices:
            combo = Adw.ComboRow(title="Restart", model=Gtk.StringList.new([label for label, _ in choices]))
            combo.add_prefix(Gtk.Image(icon_name="system-reboot-symbolic"))
            button = Gtk.Button(label="Choose", valign=Gtk.Align.CENTER)
            button.add_css_class("suggested-action")
            button.connect("clicked", lambda *_: self._choose(choices[combo.get_selected()][1]))
            combo.add_suffix(button)
            group.add(combo)
        now_row = Adw.ActionRow(title="Restart now", subtitle="Save your work first.")
        go = Gtk.Button(label="Restart now", valign=Gtk.Align.CENTER)
        go.add_css_class("destructive-action")
        go.connect("clicked", lambda *_: self.confirm_restart())
        now_row.add_suffix(go)
        group.add(now_row)
        return group

    def _choose(self, at) -> None:
        try:
            st = client.restart(at)
        except client.CompanionError as e:
            self.toast(str(e))
            return
        chosen = client.parse_time((st.get("restart") or {}).get("chosen"))
        self.toast(("This computer will restart " + when(chosen, now()) + ".") if chosen else "Chosen.")
        self.refresh()

    def confirm_restart(self) -> None:
        dialog = Adw.AlertDialog(heading="Restart now?",
                                 body="Save your work first: the computer restarts within a minute or two.")
        dialog.add_response("cancel", "Not yet")
        dialog.add_response("restart", "Restart now")
        dialog.set_response_appearance("restart", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_default_response("cancel")
        dialog.connect("response", lambda _d, r: self._choose("now") if r == "restart" else None)
        dialog.present(self)

    # --- applications ---

    def _applications(self, apps: list[dict]) -> Gtk.Widget:
        if not apps:
            return Adw.StatusPage(icon_name="system-software-install-symbolic", title="Nothing more to install",
                                  description="Your organisation offers no further applications on this computer. "
                                              "Ask your IT team if you need something.")
        page = Adw.PreferencesPage()
        group = Adw.PreferencesGroup(title="Applications you can install",
                                     description="Your organisation offers these on this computer. You need no administrator: "
                                                 "LinTune hears of your request at the next check-in, usually within a minute, "
                                                 "and installs it soon after.")
        for a in apps:
            subtitle = " · ".join(x for x in (a.get("publisher"), a.get("description")) if x)
            row = Adw.ActionRow(title=a["name"], subtitle=subtitle)
            row.set_subtitle_lines(2)
            if a.get("refused"):
                row.set_subtitle((subtitle + "\n" if subtitle else "") + "Not done: " + a["refused"])
                row.add_css_class("error")
            pending = a.get("pending")
            if pending:
                box = Gtk.Box(spacing=8, valign=Gtk.Align.CENTER)
                box.append(Gtk.Spinner(spinning=True))
                label = Gtk.Label(label="Waiting to install" if pending == "install" else "Waiting to remove")
                label.add_css_class("dim-label")
                box.append(label)
                row.add_suffix(box)
            else:
                installed = a.get("state") == "installed"
                button = Gtk.Button(label="Remove" if installed else "Install", valign=Gtk.Align.CENTER)
                if not installed:
                    button.add_css_class("suggested-action")
                button.connect("clicked", lambda _b, app=a, add=not installed: self._ask(app, add))
                row.add_suffix(button)
            group.add(row)
        page.add(group)
        return page

    def _ask(self, app: dict, install: bool) -> None:
        try:
            (client.install if install else client.remove)(app["id"])
        except client.CompanionError as e:
            self.toast(str(e))
            return
        self.toast(f"Asked to {'install' if install else 'remove'} {app['name']}.")
        self.refresh()


class Companion(Adw.Application):
    def __init__(self):
        super().__init__(application_id=APP_ID, flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE)
        self.window: Window | None = None
        self.tray: Tray | None = None
        self.background = False
        self.noticed: dict[str, str] = {}
        self.terminal = Gtk.CssProvider()
        self.terminal.load_from_string(TERMINAL_CSS)

    def do_startup(self) -> None:
        Adw.Application.do_startup(self)
        for name, handler in (("show", lambda *_: self.do_activate()), ("refresh", lambda *_: self.window and self.window.refresh()),
                              ("about", lambda *_: self.about()), ("restart-now", lambda *_: self.restart_now()),
                              ("quit", lambda *_: self.quit())):
            action = Gio.SimpleAction.new(name, None)
            action.connect("activate", handler)
            self.add_action(action)
        style = Gio.SimpleAction.new_stateful("style", GLib.VariantType.new("s"), GLib.Variant("s", load_style()))
        style.connect("change-state", self._style)
        self.add_action(style)
        self.apply_style(load_style())

    def do_command_line(self, command_line: Gio.ApplicationCommandLine) -> int:
        # Questions in the terminal never reach here: the launcher answers
        # them itself, so that they need no display and print where asked.
        args, _ = parser().parse_known_args(command_line.get_arguments()[1:])
        if args.background:
            if not self.background:
                self.background = True
                self.hold()
                self.tray = Tray(APP_ID, self.do_activate)
                self.tray.start()
                self.poll()
                GLib.timeout_add_seconds(POLL_SECONDS, self.poll)
            return 0
        self.do_activate()
        return 0

    def do_activate(self) -> None:
        if self.window is None:
            self.window = Window(self)
            self.window.connect("close-request", self._closed)
        self.window.present()

    def _closed(self, *_args) -> bool:
        self.window = None
        return False

    # --- style ---

    def _style(self, action: Gio.SimpleAction, value: GLib.Variant) -> None:
        action.set_state(value)
        self.apply_style(value.get_string())
        try:
            save_style(value.get_string())
        except OSError:
            pass

    def apply_style(self, style: str) -> None:
        schemes = {"system": Adw.ColorScheme.DEFAULT, "light": Adw.ColorScheme.FORCE_LIGHT,
                   "dark": Adw.ColorScheme.FORCE_DARK, "terminal": Adw.ColorScheme.FORCE_DARK}
        self.get_style_manager().set_color_scheme(schemes.get(style, Adw.ColorScheme.DEFAULT))
        screen = Gdk.Display.get_default()
        if screen is None:
            return
        if style == "terminal":
            Gtk.StyleContext.add_provider_for_display(screen, self.terminal, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        else:
            Gtk.StyleContext.remove_provider_for_display(screen, self.terminal)

    # --- watching in the background ---

    def poll(self) -> bool:
        try:
            self.observe(client.status())
        except client.CompanionError:
            if self.tray:
                self.tray.update(False, "LinTune could not be reached")
        return True

    def observe(self, st: dict) -> None:
        """Updates the tray and tells the person, once, what needs them."""
        r = st.get("restart") or {}
        needed = bool(r.get("needed"))
        due = client.parse_time(r.get("due"))
        chosen = client.parse_time(r.get("chosen"))
        if self.tray:
            if needed and due:
                tip = "Restart needed by " + when(due, now())
            elif st.get("healthy"):
                tip = "This computer is managed and healthy"
            else:
                tip = st.get("note") or "LinTune"
            self.tray.update(needed or not st.get("healthy", False), tip)
        if not needed or not due:
            return
        since = r.get("since") or ""
        if r.get("planned"):
            self.notify_once("planned", since, "Restarting in a few minutes",
                             "Save your work: this computer restarts to finish installing security updates.", buttons=False)
        elif chosen and chosen - now() <= timedelta(minutes=15):
            self.notify_once("soon", since + str(chosen), "Restarting " + when(chosen, now()),
                             "Save your work: this is the time you chose.", buttons=False)
        else:
            self.notify_once("needed", since, "Restart needed",
                             f"Security updates are installed and take effect after a restart, by {when(due, now())}. "
                             "Choose a time that suits you.")

    def notify_once(self, key: str, token: str, title: str, body: str, buttons: bool = True) -> None:
        if self.noticed.get(key) == token:
            return
        self.noticed[key] = token
        n = Gio.Notification.new(title)
        n.set_body(body)
        n.set_icon(Gio.ThemedIcon.new("system-reboot-symbolic"))
        n.set_default_action("app.show")
        if buttons:
            n.add_button("Choose a time", "app.show")
            n.add_button("Restart now", "app.restart-now")
        self.send_notification("lintune-restart", n)

    def restart_now(self) -> None:
        self.do_activate()
        if self.window:
            self.window.confirm_restart()

    def about(self) -> None:
        dialog = Adw.AboutDialog(application_name="LinTune", application_icon=APP_ID, version=VERSION,
                                 developer_name="The LinTune contributors", license_type=Gtk.License.APACHE_2_0,
                                 website="https://www.lintune.com",
                                 comments="Shows that this computer is managed and healthy, says when it needs a restart "
                                          "and lets you choose the moment, and offers the applications your organisation "
                                          "makes available here.")
        dialog.present(self.window)


def main() -> int:
    return Companion().run(sys.argv)
