#!/usr/bin/env python3
"""Verify the product and real Cua desktop on a configured Linux Space.

Supply the local CLI path, guest CLI path, and guest Cua home explicitly. The
local home must contain the registration for the requested Space; the guest
home must contain the administrator-created embedded registration and sandbox
state. Retains generated
private product states and evidence in a uniquely named guest folder.
"""
import argparse
import hashlib
import json
import os
import posixpath
from pathlib import Path
import shlex
import subprocess
import tarfile
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[1]


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--space', required=True)
    parser.add_argument('--daemon', required=True)
    parser.add_argument('--host-cli', required=True, type=Path, help='Existing local Cua CLI used to transfer and execute in the Space')
    parser.add_argument('--host-cua-home', required=True, help='Local private Cua home containing the requested Space registration')
    parser.add_argument('--guest-cli', required=True, help='Existing Cua CLI path inside the guest')
    parser.add_argument('--guest-cua-home', required=True, help='Private Cua home inside the guest')
    parser.add_argument('--guest-go', required=True, help='Go executable path inside the guest')
    parser.add_argument('--binary', type=Path, help='Existing Linux arm64 binary; otherwise cross-compile the current source')
    return parser


def build_guest_command(space, guest, guest_cli, guest_cua_home, guest_go):
    q = shlex.quote
    return f'''set -eu
umask 077
mkdir -m 700 {q(guest)}
tar -xzf {q(guest+'.tar.gz')} -C {q(guest)}
rm -f {q(guest+'.tar.gz')}
cd {q(guest)}
mkdir -p work outputs
export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local
export WORKFLOW_TEST_SPACE={q(space)} WORKFLOW_LINUX_GO={q(guest_go)} WORKFLOW_LINUX_CUA={q(guest_cli)} WORKFLOW_LINUX_CUA_HOME={q(guest_cua_home)}
export PATH={q(str(Path(guest_go).parent))}:"$PATH"
CGO_ENABLED=1 go test -race -count=1 -v ./internal/spaces > outputs/spaces-race.txt 2>&1
go vet ./internal/spaces
cua-fixtures start form
export WORKFLOW_LINUX_HOST_TEST=1 WORKFLOW_TEST_BINARY="$PWD/workflow"
python3 scripts/verify_linux_recovery.py
CUA_HOME={q(guest_cua_home)} CUA_TELEMETRY=0 {q(guest_cli)} sb exec -i --embedded --state-dir {q(posixpath.join(guest_cua_home, 'sandboxes'))} {q(space)} -- python3 "$PWD/scripts/setup_linux_dbus_fixture.py" "$PWD/examples/linuxdbus/app.py"
python3 scripts/verify_linux_native.py
python3 -c 'import os,pathlib; root=pathlib.Path(os.environ["WORKFLOW_LINUX_CGROUP_ROOT"]); assert not [p for p in root.iterdir() if p.is_dir() and p.name.startswith("workflow-")], "execution cgroup leaked"'
'''


def build_local_cua_command(host_cli, host_cua_home, daemon, space, *cmd):
    return [str(host_cli), 'sb', *cmd, '--daemon', daemon], {'CUA_HOME': str(host_cua_home), 'CUA_TELEMETRY': '0'}


def main():
    args = build_parser().parse_args()
    env = dict(os.environ, CUA_HOME=str(args.host_cua_home), CUA_TELEMETRY='0')
    host_cli = str(args.host_cli)
    guest_cli = args.guest_cli
    guest_cua_home = args.guest_cua_home
    guest_go = args.guest_go
    guest = '/home/cua/workflow-host-verification-' + uuid.uuid4().hex[:12]
    report = {'space': args.space, 'guest_directory': guest, 'scope': 'controlled native Cua fixture; Linux host process lifecycle, protected UI validation, Linux saved Go execution; not browser discovery or production app certification'}
    def cua(*cmd, timeout=120):
        command, cua_env = build_local_cua_command(host_cli, args.host_cua_home, args.daemon, args.space, *cmd)
        return subprocess.run(command, env=dict(env, **cua_env), cwd=ROOT, capture_output=True, text=True, timeout=timeout)
    def execute(cmd, timeout=900):
        command, cua_env = build_local_cua_command(host_cli, args.host_cua_home, args.daemon, args.space, 'exec', args.space, '--timeout', str(timeout), '--', cmd)
        return subprocess.run(command, env=dict(env, **cua_env), cwd=ROOT, capture_output=True, text=True, timeout=timeout+30)
    observed = execute('uname -sm')
    if observed.returncode or observed.stdout.strip() != 'Linux aarch64':
        raise SystemExit('This verifier requires the measured Linux arm64 Space')
    report['platform'] = observed.stdout.strip()
    with tempfile.TemporaryDirectory(prefix='linux-host-', dir=ROOT/'work') as temp:
        temp = Path(temp)
        binary = args.binary.resolve() if args.binary else temp/'workflow'
        build_env = dict(env, GOOS='linux', GOARCH='arm64', CGO_ENABLED='0', GOMODCACHE=str(ROOT/'work/go-mod-cache'), GOPROXY='off', GOSUMDB='off')
        if not args.binary:
            subprocess.run([str(ROOT/'work/tools/go/bin/go'), 'build', '-o', str(binary), './cmd/workflow'], cwd=ROOT, env=build_env, check=True)
        report['binary_sha256'] = hashlib.sha256(binary.read_bytes()).hexdigest()
        # All copied module sources are pinned by the repository go.mod/sum;
        # guest verification is offline and modifies only the copied entries.
        dependencies = ['github.com/gofrs/flock@v0.12.1', 'github.com/gorilla/websocket@v1.5.3', 'golang.org/x/net@v0.61.0', 'golang.org/x/sys@v0.49.0', 'golang.org/x/crypto@v0.58.0']
        module = (ROOT/'go.mod').read_text()
        for i, dep in enumerate(dependencies):
            module += '\nreplace '+dep.split('@')[0]+' => ./deps/'+str(i)+'\n'
        (temp/'go.mod').write_text(module)
        def writable(info):
            info.mode |= 0o700 if info.isdir() else 0o600
            return info
        archive = temp/'payload.tar.gz'
        with tarfile.open(archive, 'w:gz') as out:
            out.add(binary, arcname='workflow')
            out.add(temp/'go.mod', arcname='go.mod')
            out.add(ROOT/'go.sum', arcname='go.sum')
            out.add(ROOT/'internal', arcname='internal')
            for i, dep in enumerate(dependencies):
                out.add(ROOT/'work/go-mod-cache'/dep, arcname='deps/'+str(i), filter=writable)
            for name in ['client.py', 'linux_verification.py', 'verify_linux_workflows.py', 'verify_linux_recovery.py', 'verify_linux_native.py', 'setup_linux_dbus_fixture.py']:
                out.add(ROOT/'scripts'/name, arcname='scripts/'+name)
            out.add(ROOT/'examples/linuxfields/workflow.go', arcname='examples/linuxfields/workflow.go')
            out.add(ROOT/'examples/linuxdbus', arcname='examples/linuxdbus')
        result = cua('cp', str(archive), args.space+':'+guest+'.tar.gz')
        if result.returncode:
            raise SystemExit(result.stderr or result.stdout)
        command = build_guest_command(args.space, guest, guest_cli, guest_cua_home, guest_go)
        delegated = ("import os,pathlib\n"
                     "root=pathlib.Path('/sys/fs/cgroup'+pathlib.Path('/proc/self/cgroup').read_text().strip().split(':',2)[2])\n"
                     "(root/'supervisor').mkdir()\n"
                     "(root/'supervisor/cgroup.procs').write_text(str(os.getpid()))\n"
                     "(root/'cgroup.subtree_control').write_text('+memory +pids')\n"
                     "os.environ['WORKFLOW_LINUX_CGROUP_ROOT']=str(root)\n"
                     "os.execv('/bin/sh',['/bin/sh','-c',"+repr(command)+"])\n")
        result = execute(shlex.join(['sudo', 'systemd-run', '--wait', '--collect', '--pipe', '--unit=workflow-desktop-'+uuid.uuid4().hex[:12], '--property=Delegate=yes', '--uid=cua', '/usr/bin/python3', '-c', delegated]))
        (ROOT/'outputs/linux-host-runtime.txt').write_text(result.stdout+result.stderr)
        report['exit_code'] = result.returncode
        for name in ['spaces-race.txt', 'linux-recovery-checks.json', 'linux-go-checks.json', 'linux-native-checks.json']:
            copied = cua('cp', args.space+':'+guest+'/outputs/'+name, str(ROOT/'outputs'/('linux-host-'+name)))
            report[name+'_retrieved'] = copied.returncode == 0
        report['passed'] = result.returncode == 0
        (ROOT/'outputs/linux-host-verification.json').write_text(json.dumps(report, indent=2)+'\n')
        print(json.dumps(report, indent=2))
        if result.returncode:
            print((result.stdout+result.stderr)[-5000:])
        raise SystemExit(result.returncode)


if __name__ == '__main__':
    main()
