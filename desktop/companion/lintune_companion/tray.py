# SPDX-License-Identifier: Apache-2.0
"""An icon in the system tray, through the StatusNotifierItem protocol.

GTK 4 has no tray of its own. Ubuntu's desktop shows StatusNotifierItem
icons through its AppIndicator extension, so the companion offers one on
the session bus: a click opens the window. Where nothing on the desktop
watches for such icons, the companion carries on without one; it is still
in the applications grid, and its notices still arrive.
"""

from __future__ import annotations

import os

from gi.repository import Gio, GLib

WATCHER = "org.kde.StatusNotifierWatcher"
PATH = "/StatusNotifierItem"

INTERFACE = """
<node>
  <interface name="org.kde.StatusNotifierItem">
    <property name="Category" type="s" access="read"/>
    <property name="Id" type="s" access="read"/>
    <property name="Title" type="s" access="read"/>
    <property name="Status" type="s" access="read"/>
    <property name="IconName" type="s" access="read"/>
    <property name="AttentionIconName" type="s" access="read"/>
    <property name="ToolTip" type="(sa(iiay)ss)" access="read"/>
    <property name="ItemIsMenu" type="b" access="read"/>
    <property name="Menu" type="o" access="read"/>
    <method name="Activate"><arg name="x" type="i" direction="in"/><arg name="y" type="i" direction="in"/></method>
    <method name="SecondaryActivate"><arg name="x" type="i" direction="in"/><arg name="y" type="i" direction="in"/></method>
    <method name="ContextMenu"><arg name="x" type="i" direction="in"/><arg name="y" type="i" direction="in"/></method>
    <method name="Scroll"><arg name="delta" type="i" direction="in"/><arg name="orientation" type="s" direction="in"/></method>
    <signal name="NewIcon"/>
    <signal name="NewAttentionIcon"/>
    <signal name="NewStatus"><arg name="status" type="s"/></signal>
    <signal name="NewToolTip"/>
    <signal name="NewTitle"/>
  </interface>
</node>
"""


class Tray:
    """The tray icon. on_activate is called when the person clicks it."""

    def __init__(self, app_id: str, on_activate):
        self.app_id = app_id
        self.on_activate = on_activate
        self.status = "Active"
        self.tooltip = "LinTune"
        self.bus: Gio.DBusConnection | None = None
        self.name = f"org.kde.StatusNotifierItem-{os.getpid()}-1"
        self.registration = 0
        self.owner = 0

    def start(self) -> None:
        try:
            self.bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        except GLib.Error:
            return
        info = Gio.DBusNodeInfo.new_for_xml(INTERFACE).interfaces[0]
        self.registration = self.bus.register_object(PATH, info, self._call, self._get, None)
        self.owner = Gio.bus_own_name_on_connection(self.bus, self.name, Gio.BusNameOwnerFlags.NONE, self._register, None)
        # A desktop whose tray starts after us announces its watcher later.
        Gio.bus_watch_name_on_connection(self.bus, WATCHER, Gio.BusNameWatcherFlags.NONE, self._register_name, None)

    def _register_name(self, *_args) -> None:
        self._register()

    def _register(self, *_args) -> None:
        if self.bus is None:
            return
        self.bus.call(WATCHER, "/StatusNotifierWatcher", WATCHER, "RegisterStatusNotifierItem",
                      GLib.Variant("(s)", (self.name,)), None, Gio.DBusCallFlags.NONE, 2000, None, None, None)

    def _get(self, _conn, _sender, _path, _iface, prop):
        values = {
            "Category": GLib.Variant("s", "SystemServices"),
            "Id": GLib.Variant("s", "lintune-companion"),
            "Title": GLib.Variant("s", "LinTune"),
            "Status": GLib.Variant("s", self.status),
            "IconName": GLib.Variant("s", self.app_id + "-symbolic"),
            "AttentionIconName": GLib.Variant("s", self.app_id + "-attention-symbolic"),
            "ToolTip": GLib.Variant("(sa(iiay)ss)", ("", [], "LinTune", self.tooltip)),
            "ItemIsMenu": GLib.Variant("b", False),
            "Menu": GLib.Variant("o", "/NO_DBUSMENU"),
        }
        return values.get(prop)

    def _call(self, _conn, _sender, _path, _iface, method, _params, invocation):
        if method in ("Activate", "SecondaryActivate", "ContextMenu"):
            GLib.idle_add(self.on_activate)
        invocation.return_value(None)

    def update(self, attention: bool, tooltip: str) -> None:
        """Shows whether something needs the person, and says what."""
        status = "NeedsAttention" if attention else "Active"
        if self.bus is None:
            return
        if status != self.status:
            self.status = status
            self.bus.emit_signal(None, PATH, "org.kde.StatusNotifierItem", "NewStatus", GLib.Variant("(s)", (status,)))
        if tooltip != self.tooltip:
            self.tooltip = tooltip
            self.bus.emit_signal(None, PATH, "org.kde.StatusNotifierItem", "NewToolTip", None)
