#!/usr/bin/env python3
"""Provision the controlled D-Bus fixture through Cua guest exec, preserving it."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time
from gi.repository import Gio, GLib

source = Path(sys.argv[1]).read_bytes()
path = Path('/tmp/workflow-dbus-fixture.py')
bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)

def owner():
    return bus.call_sync('org.freedesktop.DBus', '/org/freedesktop/DBus', 'org.freedesktop.DBus',
                         'GetConnectionUnixProcessID', GLib.Variant('(s)', ('org.workflow.EvidenceFixture',)),
                         GLib.VariantType.new('(u)'), Gio.DBusCallFlags.NONE, 3000, None).unpack()[0]
try:
    pid = owner()
except GLib.Error:
    path.write_bytes(source)
    with open('/tmp/workflow-dbus-fixture.log', 'ab') as log:
        subprocess.Popen(['python3', str(path)], stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
    for _ in range(40):
        try:
            pid = owner()
            break
        except GLib.Error:
            time.sleep(.1)
    else:
        raise RuntimeError('Controlled fixture did not become ready')
assert path.read_bytes() == source, 'Existing fixture source differs'
assert str(path).encode() in Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0'), 'Unexpected fixture process'
print(json.dumps({'pid': pid, 'fixture_sha256': hashlib.sha256(source).hexdigest()}))
