"""Explicit runtime settings shared by the controlled Linux verification scripts."""
import os
import re
import sys
from pathlib import Path
from client import ROOT


_LOCAL_SPACE_NAME = re.compile(r'^local:[A-Za-z0-9][A-Za-z0-9_-]{0,63}$', re.ASCII)
_DIRECT_SPACE_PREFIX = 'direct:127.0.0.1:'


def valid_space_name(value):
    if _LOCAL_SPACE_NAME.fullmatch(value):
        return True
    if not value.startswith(_DIRECT_SPACE_PREFIX):
        return False
    port = value[len(_DIRECT_SPACE_PREFIX):]
    if not port or not port.isascii() or not port.isdigit():
        return False
    number = int(port)
    return 1 <= number <= 65535 and str(number) == port


def linux_host():
    requested = os.environ.get('WORKFLOW_LINUX_HOST_TEST') == '1'
    if requested and sys.platform != 'linux':
        raise RuntimeError('Linux host verification must actually run on Linux')
    return requested


def space_name():
    value = os.environ.get('WORKFLOW_TEST_SPACE')
    if not value or not valid_space_name(value):
        raise RuntimeError('WORKFLOW_TEST_SPACE must name a valid local or registered loopback Space')
    return value


def space_paths(space_id, home):
    if not isinstance(space_id, str) or not _LOCAL_SPACE_NAME.fullmatch(space_id):
        raise RuntimeError('WORKFLOW_TEST_SPACE must name a local registered QEMU Space')
    name = space_id[len('local:'):]
    home = Path(home)
    return home / 'vmm' / 'qemu' / name, home / 'sandboxes' / f'{name}.json'


def service_args(binary, state, port):
    if linux_host():
        go = os.environ.get('WORKFLOW_LINUX_GO')
        cli = os.environ.get('WORKFLOW_LINUX_CUA')
        home = os.environ.get('WORKFLOW_LINUX_CUA_HOME')
        if not all((go, cli, home)):
            raise RuntimeError('WORKFLOW_LINUX_GO, WORKFLOW_LINUX_CUA and WORKFLOW_LINUX_CUA_HOME must be configured')
    else:
        go = str(ROOT / 'work/tools/go/bin/go')
        cli = str(ROOT / 'work/cua-cli/bin/cua')
        home = str(ROOT / 'work/cua-spaces')
    return [str(binary), 'serve', '--state', str(state), '--addr', f'127.0.0.1:{port}',
            '--go', go, '--cua', str(ROOT / 'work/venv/bin/cua-driver'),
            '--spaces-cua', cli, '--spaces-home', home, '--spaces-state', home + '/sandboxes']
