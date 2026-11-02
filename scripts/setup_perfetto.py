#!/usr/bin/env python3
"""Install the checksum-pinned Perfetto processor only inside this workspace."""
import hashlib, os, pathlib, platform, urllib.request
ROOT=pathlib.Path(__file__).resolve().parents[1]
URL='https://commondatastorage.googleapis.com/perfetto-luci-artifacts/v57.2/mac-arm64/trace_processor_shell'
SHA256='98a41b80e9f60da0373d64aff6455681f8c26b7c391ae5736324a5b11e3dacc2'
SIZE=12704456

def main():
 if platform.system()!='Darwin' or platform.machine()!='arm64':raise RuntimeError('Only the measured macOS arm64 processor is pinned')
 os.umask(0o077);dest=ROOT/'work/perfetto/trace_processor_shell';dest.parent.mkdir(parents=True,exist_ok=True)
 if dest.exists() and hashlib.sha256(dest.read_bytes()).hexdigest()==SHA256:print('Pinned Perfetto processor already installed');return
 with urllib.request.urlopen(URL,timeout=60) as response:data=response.read(SIZE+1)
 if len(data)!=SIZE or hashlib.sha256(data).hexdigest()!=SHA256:raise RuntimeError('Perfetto checksum/size mismatch')
 temporary=dest.with_suffix('.download');temporary.write_bytes(data);temporary.chmod(0o700);temporary.replace(dest)
 print('Installed verified Perfetto v57.2 for macOS arm64')
if __name__=='__main__':main()
