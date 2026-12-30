#pragma once

#include <gio/gio.h>
#include <string_view>

namespace noctalia_home {
  enum class State { Local, Active, Locked, Unknown };

  inline State state(const char* user) {
    if (!g_file_test("/etc/homed-users.json", G_FILE_TEST_EXISTS)) {
      return State::Local;
    }
    g_autoptr(GError) error = nullptr;
    g_autoptr(GDBusConnection) bus = g_bus_get_sync(G_BUS_TYPE_SYSTEM, nullptr, &error);
    if (!bus) {
      return State::Unknown;
    }
    g_autoptr(GVariant) reply = g_dbus_connection_call_sync(
        bus, "org.freedesktop.home1", "/org/freedesktop/home1", "org.freedesktop.home1.Manager",
        "GetHomeByName", g_variant_new("(s)", user), G_VARIANT_TYPE("(usussso)"),
        G_DBUS_CALL_FLAGS_NONE, 500, nullptr, &error);
    if (!reply) {
      g_autofree char* name = g_dbus_error_get_remote_error(error);
      return g_strcmp0(name, "org.freedesktop.home1.NoSuchHome") == 0 ? State::Local : State::Unknown;
    }
    const char* value = nullptr;
    g_variant_get_child(reply, 1, "&s", &value);
    if (std::string_view(value) == "active") {
      return State::Active;
    }
    return std::string_view(value) == "locked" ? State::Locked : State::Unknown;
  }

  inline bool fingerprintAllowed(State current) {
    return current == State::Local || current == State::Active;
  }
}
