#!/usr/bin/env python3
"""Install the optional pinned collector without altering Cua environments."""
import pathlib,platform,subprocess,sys,venv
ROOT=pathlib.Path(__file__).resolve().parents[1]
if sys.version_info[:2]!=(3,12):raise SystemExit('The verified collector lock requires Python 3.12')
if sys.platform!='darwin' or platform.machine()!='arm64':raise SystemExit('This dependency lock is verified only on macOS arm64')
environment=ROOT/'work/mitmproxy/venv'
if not environment.exists():venv.EnvBuilder(with_pip=True).create(environment)
python=environment/'bin/python'
subprocess.run([str(python),'-m','pip','install','--disable-pip-version-check','-r',str(ROOT/'integrations/network/requirements.lock')],check=True)
subprocess.run([str(python),'-m','pip','check'],check=True)
subprocess.run([str(python),'-c','from mitmproxy.version import VERSION; assert VERSION == "12.3.0"; print("Pinned HTTP collector runtime ready:", VERSION)'],check=True)
