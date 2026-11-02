#!/usr/bin/env python3
"""Verify browser discovery and saved Go in a configured Linux arm64 Space.

Requires caller-supplied guest paths for the Cua CLI, Go toolchain, Cua home
and standalone browser runtime. Retains private product states and evidence in
the uniquely named guest folder.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import tarfile
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--space', required=True)
    parser.add_argument('--daemon', required=True)
    parser.add_argument('--guest-cli', required=True)
    parser.add_argument('--guest-go', required=True)
    parser.add_argument('--guest-cua-home', required=True)
    parser.add_argument('--guest-browser-runtime', required=True)
    parser.add_argument('--suite',choices=['browser','hybrid'],default='browser')
    parser.add_argument('--binary', type=Path, help='Existing Linux arm64 binary; otherwise cross-compile the current source')
    args = parser.parse_args()
    suite=args.suite
    prefix='linux-browser' if suite=='browser' else 'linux-hybrid'
    env = dict(os.environ, CUA_HOME=str(ROOT / 'work/cua-spaces'), CUA_TELEMETRY='0')
    cli = str(ROOT / 'work/cua-cli/bin/cua')
    guest = '/home/cua/workflow-'+suite+'-verification-' + uuid.uuid4().hex[:12]
    report = {'suite':suite, 'space': args.space, 'guest_directory': guest, 'scope': 'Controlled Linux '+('hybrid Cua preparation, scoped-cookie HTTP and same-browser recovery' if suite=='hybrid' else 'browser discovery, cookie identity recovery and saved Go')+'; not production authentication certification'}
    def cua(*cmd, timeout=120):
        return subprocess.run([cli, 'sb', *cmd, '--daemon', args.daemon], env=env, cwd=ROOT, capture_output=True, text=True, timeout=timeout)
    def execute(cmd, timeout=900):
        return subprocess.run([cli, 'sb', 'exec', args.space, '--daemon', args.daemon, '--timeout', str(timeout), '--', cmd], env=env, cwd=ROOT, capture_output=True, text=True, timeout=timeout+30)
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
            for name in ['client.py', 'linux_verification.py', 'verify_fixture.py', 'verify_interactive_product.py', 'verify_linux_browser.py', 'verify_hybrid_product.py', 'verify_linux_hybrid.py']:
                out.add(ROOT/'scripts'/name, arcname='scripts/'+name)
            for name in ['catalog', 'brokercatalog', 'interactivecatalog', 'hybridcatalog']:
                out.add(ROOT/'examples'/name, arcname='examples/'+name)
        result = cua('cp', str(archive), args.space+':'+guest+'.tar.gz')
        if result.returncode:
            raise SystemExit(result.stderr or result.stdout)
        public_command='python3 scripts/verify_linux_browser.py' if suite=='browser' else 'python3 scripts/verify_linux_hybrid.py'
        crash_command='WORKFLOW_TEST_SPACES_CRASH=1 WORKFLOW_SPACES_BROWSER_CONFIG="$PWD/work/browser-config.json" go test -count=1 -run \'^TestSpacesBrowserRealCrashRecovery$\' -v ./internal/service > outputs/browser-crash.txt 2>&1' if suite=='browser' else ':'
        command = f'''set -eu
umask 077
mkdir -m 700 {shlex.quote(guest)}
tar -xzf {shlex.quote(guest+'.tar.gz')} -C {shlex.quote(guest)}
rm -f {shlex.quote(guest+'.tar.gz')}
cd {shlex.quote(guest)}
mkdir -p work outputs
export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local
CGO_ENABLED=1 go test -race -count=1 ./internal/linuxsandbox ./internal/linuxproc ./internal/cua ./internal/spaces ./internal/interactive ./internal/service > outputs/browser-race.txt 2>&1
CGO_ENABLED=0 go test -c -o "$PWD/work/sandbox-helper" ./internal/linuxsandbox
WORKFLOW_LINUX_SANDBOX_TEST=1 WORKFLOW_LINUX_SANDBOX_HELPER="$PWD/work/sandbox-helper" CGO_ENABLED=1 go test -race -count=1 -v ./internal/linuxsandbox > outputs/browser-sandbox-race.txt 2>&1
go vet ./internal/linuxsandbox ./internal/linuxproc ./internal/cua ./internal/spaces ./internal/interactive ./internal/service
export WORKFLOW_LINUX_HOST_TEST=1 WORKFLOW_TEST_SPACE={shlex.quote(args.space)} WORKFLOW_LINUX_CUA={shlex.quote(args.guest_cli)} WORKFLOW_LINUX_GO={shlex.quote(args.guest_go)} WORKFLOW_LINUX_CUA_HOME={shlex.quote(args.guest_cua_home)} WORKFLOW_LINUX_BROWSER_RUNTIME={shlex.quote(args.guest_browser_runtime)}
export PATH={shlex.quote(str(Path(args.guest_go).parent))}:"$PATH"
{public_command}
{crash_command}
python3 -c 'import os,pathlib; root=pathlib.Path(os.environ["WORKFLOW_LINUX_CGROUP_ROOT"]); assert not [p for p in root.iterdir() if p.is_dir() and p.name.startswith("workflow-")], "execution cgroup leaked"'
'''
        delegated = ("import os,pathlib\n"
                     "root=pathlib.Path('/sys/fs/cgroup'+pathlib.Path('/proc/self/cgroup').read_text().strip().split(':',2)[2])\n"
                     "(root/'supervisor').mkdir()\n"
                     "(root/'supervisor/cgroup.procs').write_text(str(os.getpid()))\n"
                     "(root/'cgroup.subtree_control').write_text('+memory +pids')\n"
                     "os.environ['WORKFLOW_LINUX_CGROUP_ROOT']=str(root)\n"
                     "os.execv('/bin/sh',['/bin/sh','-c',"+repr(command)+"])\n")
        result = execute(shlex.join(['sudo', 'systemd-run', '--wait', '--collect', '--pipe', '--unit=workflow-desktop-'+uuid.uuid4().hex[:12], '--property=Delegate=yes', '--uid=cua', '--setenv=DISPLAY=:1', '--setenv=DBUS_SESSION_BUS_ADDRESS=unix:path=/run/cua-desktop/bus', '--setenv=XDG_RUNTIME_DIR=/run/cua-desktop', '/usr/bin/python3', '-c', delegated]))
        (ROOT/'outputs'/(prefix+'-host-runtime.txt')).write_text(result.stdout+result.stderr)
        report['exit_code'] = result.returncode
        names=['browser-race.txt','browser-sandbox-race.txt']
        names += ['browser-crash.txt', 'spaces-browser-crash-checks.json', 'linux-browser-auth-go.json', 'linux-browser-interactive-go.json', 'linux-browser-product.json'] if suite=='browser' else ['scoped-hybrid-checks.json','linux-hybrid-product.json']
        for name in names:
            copied = cua('cp', args.space+':'+guest+'/outputs/'+name, str(ROOT/'outputs'/(('linux-host-' if suite=='browser' else 'linux-hybrid-host-')+name)))
            report[name+'_retrieved'] = copied.returncode == 0
        report['passed'] = result.returncode == 0
        (ROOT/'outputs'/(prefix+'-host-verification.json')).write_text(json.dumps(report, indent=2)+'\n')
        print(json.dumps(report, indent=2))
        if result.returncode:
            print((result.stdout+result.stderr)[-5000:])
        raise SystemExit(result.returncode)


if __name__ == '__main__':
    main()
