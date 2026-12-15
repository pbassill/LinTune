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
import threading
from datetime import datetime, timedelta, timezone

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk  # noqa: E402

from . import APP_ID, VERSION, client, keys  # noqa: E402
from .cli import parser  # noqa: E402
from .schedule import restart_choices, when  # noqa: E402
from .support import SupportWatch  # noqa: E402
from .tray import Tray  # noqa: E402

POLL_SECONDS = 60
SUPPORT_POLL_SECONDS = 10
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
        # While the person's screen is shared, a banner says so and with whom.
        self.banner = Adw.Banner(revealed=False, button_label="Manage")
        self.banner.connect("button-clicked", lambda *_: app.manage_support())
        view.add_top_bar(self.banner)
        self.toasts = Adw.ToastOverlay(child=self.stack)
        view.set_content(self.toasts)
        self.set_content(view)

        self.overview = Gtk.Stack(hexpand=True, vexpand=True)
        self.apps = Gtk.Stack(hexpand=True, vexpand=True)
        self.help = self._help_page()
        self.stack.add_titled_with_icon(self.overview, "overview", "This computer", "computer-symbolic")
        self.stack.add_titled_with_icon(self.apps, "apps", "Applications", "system-software-install-symbolic")
        self.stack.add_titled_with_icon(self.help, "help", "Help", "help-browser-symbolic")
        # What each page was last drawn from: a page is drawn again only when
        # that changes, so that a choice half made is not swept away.
        self.drawn: dict[str, str] = {}
        self.enrolling = False
        self.restart_pick = 0
        self.connect("map", lambda *_: self.start_polling())
        self.connect("unmap", lambda *_: self.stop_polling())
        self.show_sharing(app.support.sharing)

    def show_sharing(self, sharing: dict | None) -> None:
        if not sharing:
            self.banner.set_revealed(False)
            return
        what = "see and use" if sharing.get("control") else "see"
        state = "can " + what if sharing.get("connected") else "may " + what
        self.banner.set_title(f"{sharing['admin']} {state} your screen, until {when(sharing['until'], now())}")
        self.banner.set_revealed(True)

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

    def _draw(self, key: str, data, build) -> None:
        """Builds a page again only if what it shows has changed."""
        token = json.dumps(data, sort_keys=True, default=str)
        if self.drawn.get(key) != token:
            self.drawn[key] = token
            build()

    def refresh(self) -> None:
        try:
            st = client.status()
            reqs = client.requests()
        except client.CompanionError as e:
            self.drawn.clear()
            self._show(self.overview, self._trouble(str(e)))
            self._show(self.apps, self._trouble(str(e)))
            return
        self.app.observe(st, reqs)
        self._draw("overview", [st, reqs["keys"], self.enrolling],
                   lambda: self._show(self.overview, self._overview(st, reqs)))
        self._draw("help", reqs["help"], lambda: self._requests(reqs["help"]))
        try:
            apps = client.applications()
            self._draw("apps", apps, lambda: self._show(self.apps, self._applications(apps)))
        except client.CompanionError as e:
            self.drawn.pop("apps", None)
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

    def _overview(self, st: dict, reqs: dict | None = None) -> Gtk.Widget:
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
        if st.get("managed"):
            page.add(self._security_key((reqs or {}).get("keys", []), (reqs or {}).get("portal", "")))
        return page

    # --- the security key ---

    def _security_key(self, enrolments: list[dict], portal: str) -> Adw.PreferencesGroup:
        group = Adw.PreferencesGroup(title="Security key",
                                     description="You sign in to LinTune computers with your password and a touch of your security key. "
                                                 "Enrol a new key here, then confirm it in the portal.")
        waiting = [k for k in enrolments if k.get("state") in ("sending", "pending")]
        for k in waiting:
            expires = client.parse_time(k.get("expires_at"))
            row = Adw.ActionRow(title=f"Confirm it in the portal with the code {keys.spaced(k.get('code', ''))}",
                                subtitle=(f"Sign in to {portal} " if portal else "Sign in to the LinTune portal ")
                                + "and type the code under Signing in to your computer"
                                + (f", by {when(expires, now())}." if expires else ", within two hours."))
            row.set_subtitle_lines(3)
            row.add_prefix(Gtk.Image(icon_name="dialog-password-symbolic"))
            if portal:
                go = Gtk.Button(label="Open the portal", valign=Gtk.Align.CENTER)
                go.connect("clicked", lambda *_: Gtk.UriLauncher.new(portal).launch(self, None, None, None))
                row.add_suffix(go)
            group.add(row)
        latest = enrolments[0] if enrolments else None
        if not waiting and latest and latest.get("state") in ("confirmed", "rejected", "expired"):
            words = {"confirmed": "Your new key is enrolled for signing in.",
                     "rejected": "The last key enrolled here was set aside in the portal.",
                     "expired": "The last key enrolled here was not confirmed in time; enrol it again."}
            group.add(Adw.ActionRow(title=words[latest["state"]]))
        enrol = Adw.ActionRow(title="Enrol a security key", subtitle="Plug in your key first. You touch it once, when it flashes.")
        enrol.add_prefix(Gtk.Image(icon_name="security-high-symbolic"))
        if self.enrolling:
            enrol.set_subtitle("Touch your key now: it is flashing.")
            enrol.add_suffix(Gtk.Spinner(spinning=True, valign=Gtk.Align.CENTER))
        else:
            button = Gtk.Button(label="Enrol", valign=Gtk.Align.CENTER)
            button.connect("clicked", lambda *_: self.enrol_key())
            enrol.add_suffix(button)
        group.add(enrol)
        return group

    def enrol_key(self) -> None:
        if self.enrolling:
            return
        self.enrolling = True
        self.toast("Touch your security key when it flashes.")
        self.refresh()

        def work():
            try:
                got = client.enrol_key(keys.make_credential())
                GLib.idle_add(self._enrolled, got, None)
            except (keys.EnrolmentError, client.CompanionError) as e:
                GLib.idle_add(self._enrolled, None, str(e))

        threading.Thread(target=work, daemon=True).start()

    def _enrolled(self, got: dict | None, error: str | None) -> bool:
        self.enrolling = False
        if error:
            self.toast(error)
        else:
            where = got["portal"] or "the LinTune portal"
            dialog = Adw.AlertDialog(heading="Now confirm it in the portal",
                                     body=f"Sign in to {where} and type this code under Signing in to your computer, within two hours:\n\n"
                                          f"{keys.spaced(got['code'])}\n\nUntil then the key does not count for signing in.")
            dialog.add_response("ok", "Done")
            dialog.present(self)
        self.refresh()
        return False

    # --- help ---

    def _help_page(self) -> Gtk.Widget:
        """The form stays as it is between refreshes; the list below it is redrawn."""
        self.help_page = Adw.PreferencesPage()
        form = Adw.PreferencesGroup(title="Ask for help",
                                    description="Your IT team sees your request, with this computer's name, and answers here. "
                                                "For a device you need, such as a headset or a drive, say what it is.")
        self.topics = list(keys.TOPICS.items())
        self.topic = Adw.ComboRow(title="About", model=Gtk.StringList.new([label for _, label in self.topics]))
        form.add(self.topic)
        self.message = Gtk.TextView(wrap_mode=Gtk.WrapMode.WORD_CHAR, accepts_tab=False, top_margin=8, bottom_margin=8,
                                    left_margin=10, right_margin=10)
        self.message.update_property([Gtk.AccessibleProperty.LABEL], ["What you need help with"])
        frame = Gtk.Frame(child=Gtk.ScrolledWindow(child=self.message, min_content_height=120, hscrollbar_policy=Gtk.PolicyType.NEVER),
                          margin_top=12)
        frame.add_css_class("view")
        form.add(frame)
        send = Gtk.Button(label="Send", halign=Gtk.Align.END, margin_top=12)
        send.add_css_class("suggested-action")
        send.connect("clicked", lambda *_: self._send_help())
        form.add(send)
        self.help_page.add(form)
        self.help_list: Adw.PreferencesGroup | None = None
        return self.help_page

    def _send_help(self) -> None:
        buf = self.message.get_buffer()
        text = buf.get_text(buf.get_start_iter(), buf.get_end_iter(), False)
        try:
            client.ask_for_help(self.topics[self.topic.get_selected()][0], text)
        except client.CompanionError as e:
            self.toast(str(e))
            return
        buf.set_text("")
        self.toast("Sent. Your IT team hears of it at this computer's next check-in.")
        self.refresh()

    def _requests(self, items: list[dict]) -> None:
        if self.help_list is not None:
            self.help_page.remove(self.help_list)
        self.help_list = Adw.PreferencesGroup(title="Your requests")
        if not items:
            self.help_list.set_description("You have not asked for help from this computer recently.")
        states = {"sending": "Waiting to be sent", "open": "Waiting for an answer", "answered": "Answered", "closed": "Closed",
                  "refused": "Not sent"}
        for h in items:
            asked = client.parse_time(h.get("created_at"))
            row = Adw.ExpanderRow(title=keys.TOPICS.get(h.get("topic", ""), "Request"),
                                  subtitle=(when(asked, now()).capitalize() + " · " if asked else "") + states.get(h.get("status", ""), ""))
            if h.get("status") == "answered":
                row.set_expanded(True)
            if h.get("message"):
                row.add_row(self._text_row("You asked", h["message"]))
            if h.get("reply"):
                replied = client.parse_time(h.get("replied_at"))
                who = h.get("replied_by") or "Your IT team"
                row.add_row(self._text_row(f"{who} answered" + (f", {when(replied, now())}" if replied else ""), h["reply"]))
            self.help_list.add(row)
        self.help_page.add(self.help_list)

    @staticmethod
    def _text_row(heading: str, text: str) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4, margin_top=10, margin_bottom=10, margin_start=12, margin_end=12)
        title = Gtk.Label(label=heading, xalign=0)
        title.add_css_class("caption-heading")
        body = Gtk.Label(label=text, xalign=0, wrap=True, selectable=True)
        box.append(title)
        box.append(body)
        return box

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
            # The page is drawn again as the computer checks in: keep what
            # the person has picked.
            if self.restart_pick < len(choices):
                combo.set_selected(self.restart_pick)
            combo.connect("notify::selected", lambda c, _p: setattr(self, "restart_pick", c.get_selected()))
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
        self.answers_seen: set[str] | None = None
        self.support = SupportWatch(self)
        self.support_timer = 0
        self.terminal = Gtk.CssProvider()
        self.terminal.load_from_string(TERMINAL_CSS)

    def do_startup(self) -> None:
        Adw.Application.do_startup(self)
        for name, handler in (("show", lambda *_: self.do_activate()), ("show-help", lambda *_: self.show_page("help")), ("refresh", lambda *_: self.window and self.window.refresh()),
                              ("about", lambda *_: self.about()), ("restart-now", lambda *_: self.restart_now()),
                              ("support-manage", lambda *_: self.manage_support()), ("support-end", lambda *_: self.support.end()),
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
                self.watch_support()
            return 0
        self.do_activate()
        return 0

    def do_activate(self) -> None:
        self.watch_support()
        if self.window is None:
            self.window = Window(self)
            self.window.connect("close-request", self._closed)
        self.window.present()

    def show_page(self, name: str) -> None:
        self.do_activate()
        if self.window:
            self.window.stack.set_visible_child_name(name)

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
            self.observe(client.status(), client.requests())
        except client.CompanionError:
            if self.tray:
                self.tray.update(False, "LinTune could not be reached")
        return True

    def observe(self, st: dict, reqs: dict | None = None) -> None:
        """Updates the tray and tells the person, once, what needs them."""
        if reqs is not None:
            self.observe_answers(reqs.get("help", []))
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

    def observe_answers(self, items: list[dict]) -> None:
        """Tells the person when their IT team answers. Answers already there
        when the companion starts are not announced again."""
        answered = {h["id"] + (h.get("replied_at") or "") for h in items if h.get("reply")}
        if self.answers_seen is None:
            self.answers_seen = answered
            return
        for h in items:
            token = h["id"] + (h.get("replied_at") or "")
            if h.get("reply") and token not in self.answers_seen:
                self.answers_seen.add(token)
                n = Gio.Notification.new((h.get("replied_by") or "Your IT team") + " has answered")
                n.set_body(h["reply"][:200])
                n.set_icon(Gio.ThemedIcon.new("help-browser-symbolic"))
                n.set_default_action("app.show-help")
                self.send_notification("lintune-help-" + h["id"], n)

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

    # --- support at this desktop ---

    def watch_support(self) -> None:
        if not self.support_timer:
            self.support_poll()
            self.support_timer = GLib.timeout_add_seconds(SUPPORT_POLL_SECONDS, self.support_poll)

    def support_poll(self) -> bool:
        self.support.poll()
        return True

    def do_shutdown(self) -> None:
        # Sharing never outlives the companion.
        if self.support.sharing:
            self.support.end()
        Adw.Application.do_shutdown(self)

    def support_ask(self, item: dict) -> None:
        admin = item.get("admin") or "Your IT team"
        until = client.parse_time(item.get("not_after"))
        n = Gio.Notification.new(f"{admin} asks to see your screen")
        n.set_body(item.get("reason") or "")
        n.set_icon(Gio.ThemedIcon.new("preferences-desktop-remote-desktop-symbolic"))
        n.set_priority(Gio.NotificationPriority.HIGH)
        n.set_default_action("app.show")
        self.send_notification("lintune-support", n)
        self.do_activate()
        dialog = Adw.AlertDialog(
            heading=f"Allow {admin} to see your screen?",
            body=(f"{admin}, from your IT team, asks to see your screen to help with:\n\n{item.get('reason') or ''}\n\n"
                  "They will see your screen but cannot use your mouse or keyboard unless you agree to that as well. "
                  "Nothing is shared unless you allow it, and you can end it at any moment"
                  + (f". If you allow it, it ends by itself {when(until, now())}." if until else ".")))
        dialog.add_response("refuse", "Refuse")
        dialog.add_response("allow", "Allow viewing")
        dialog.set_response_appearance("allow", Adw.ResponseAppearance.SUGGESTED)
        dialog.set_default_response("refuse")
        dialog.set_close_response("refuse")
        dialog.connect("response", lambda _d, r: self._answer_support(item, r == "allow"))
        dialog.present(self.window)

    def _answer_support(self, item: dict, allow: bool) -> None:
        if not allow:
            self.support.refuse(item)
            self.window and self.window.toast("You refused. Nothing was shared.")
            return
        self.window and self.window.toast("Switching on screen sharing…")

        def work():
            why = self.support.allow(item)
            GLib.idle_add(self._allowed, why)
        threading.Thread(target=work, daemon=True).start()

    def _allowed(self, why: str | None) -> bool:
        if why:
            self.do_activate()
            dialog = Adw.AlertDialog(heading="Your screen could not be shared", body=why + "\n\nYour IT team has been told that the session did not go ahead.")
            dialog.add_response("ok", "Close")
            dialog.present(self.window)
        else:
            self.support_changed(self.support.sharing)
        return False

    def support_changed(self, sharing: dict | None) -> None:
        if self.window:
            self.window.show_sharing(sharing)
        if self.tray and sharing:
            self.tray.update(True, f"Your screen is shared with {sharing['admin']}")

    def support_ended(self, message: str) -> None:
        if self.window:
            self.window.show_sharing(None)
            self.window.toast(message)
        n = Gio.Notification.new("Screen sharing has ended")
        n.set_body(message)
        n.set_icon(Gio.ThemedIcon.new("preferences-desktop-remote-desktop-symbolic"))
        self.send_notification("lintune-support", n)
        self.poll()

    def manage_support(self) -> None:
        sharing = self.support.sharing
        if not sharing:
            return
        self.do_activate()
        dialog = Adw.AlertDialog(heading=f"Sharing your screen with {sharing['admin']}",
                                 body=(sharing.get("reason") or "") + "\n\n"
                                 + ("They can use your mouse and keyboard." if sharing.get("control")
                                    else "They can see your screen but not use your mouse or keyboard.")
                                 + f" The session ends by itself {when(sharing['until'], now())}.")
        dialog.add_response("keep", "Keep sharing")
        if not sharing.get("control"):
            dialog.add_response("control", "Let them control")
        dialog.add_response("end", "End sharing")
        dialog.set_response_appearance("end", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_default_response("keep")
        dialog.set_close_response("keep")
        dialog.connect("response", lambda _d, r: self._manage(r))
        dialog.present(self.window)

    def _manage(self, response: str) -> None:
        if response == "end":
            self.support.end()
        elif response == "control":
            dialog = Adw.AlertDialog(heading=f"Let {self.support.sharing['admin']} use your mouse and keyboard?",
                                     body="They will be able to do anything you could on this computer, while the session lasts. "
                                          "You can end the session at any moment.")
            dialog.add_response("cancel", "Not now")
            dialog.add_response("control", "Let them control")
            dialog.set_response_appearance("control", Adw.ResponseAppearance.DESTRUCTIVE)
            dialog.set_default_response("cancel")
            dialog.set_close_response("cancel")
            dialog.connect("response", lambda _d, r: self._control() if r == "control" else None)
            dialog.present(self.window)

    def _control(self) -> None:
        why = self.support.give_control()
        if self.window:
            self.window.toast(why or "They can now use your mouse and keyboard.")
        self.support_changed(self.support.sharing)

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
