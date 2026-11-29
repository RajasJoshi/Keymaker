"""The configurator's own BlueZ pairing agent (PROTOCOL §2.5), for the Stage 3
test client: IO capability NoInputNoOutput, registered as the default agent
while a session runs, so Just Works pairing completes without a prompt.

Without it, whatever agent the desktop runs (Raspberry Pi OS registers one
with DisplayYesNo) asks the person at the screen to confirm, and pairing waits
for that click. Passkey and PIN methods are not implemented, so BlueZ gets an
error and the pairing is rejected: a static or label-derived passkey is
forbidden (PROTOCOL §2.5).

Kept apart from provision.py on purpose: dbus-fast reads D-Bus signatures from
annotations, which `from __future__ import annotations` would turn into
strings of strings. Needs python3-dbus-fast (a dependency of python3-bleak).
"""
import contextlib

AGENT_PATH = "/com/example/keymaker/agent"


def _agent_class():
    from dbus_fast.service import ServiceInterface, method

    class Agent(ServiceInterface):
        def __init__(self):
            super().__init__("org.bluez.Agent1")
            self.calls = []  # what BlueZ asked, for tests and diagnostics

        @method()
        def Release(self):
            self.calls.append("Release")

        @method()
        def RequestConfirmation(self, device: "o", passkey: "u"):  # noqa: F821 - D-Bus signatures
            self.calls.append("RequestConfirmation")  # Just Works: accept

        @method()
        def RequestAuthorization(self, device: "o"):  # noqa: F821
            self.calls.append("RequestAuthorization")

        @method()
        def AuthorizeService(self, device: "o", uuid: "s"):  # noqa: F821
            self.calls.append("AuthorizeService")

        @method()
        def Cancel(self):
            self.calls.append("Cancel")

    return Agent


@contextlib.asynccontextmanager
async def no_input_no_output(bus_type=None):
    """Register the agent as BlueZ's default for the duration of the block."""
    from dbus_fast import BusType
    from dbus_fast.aio import MessageBus

    bus = await MessageBus(bus_type=bus_type if bus_type is not None else BusType.SYSTEM).connect()
    agent = _agent_class()()
    bus.export(AGENT_PATH, agent)
    introspection = await bus.introspect("org.bluez", "/org/bluez")
    manager = bus.get_proxy_object("org.bluez", "/org/bluez", introspection).get_interface("org.bluez.AgentManager1")
    await manager.call_register_agent(AGENT_PATH, "NoInputNoOutput")
    try:
        await manager.call_request_default_agent(AGENT_PATH)
        yield agent
    finally:
        with contextlib.suppress(Exception):
            await manager.call_unregister_agent(AGENT_PATH)
        bus.disconnect()
