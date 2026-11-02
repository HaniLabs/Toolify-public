"""Fixed owned-emulator Android system HTTP proxy preference adapter.
This is app-dependent routing configuration, not network containment.
"""
import asyncio
import ipaddress
import re

KEYS=('http_proxy','global_http_proxy_host','global_http_proxy_port','global_http_proxy_exclusion_list','global_proxy_pac_url')


def validate(value):
    if not isinstance(value,dict) or set(value)-{'kind','address'}: raise ValueError('Invalid Android HTTP proxy configuration')
    if value.get('kind')=='direct' and value.get('address','')=='':return {'kind':'direct'}
    address=value.get('address')
    if value.get('kind')!='http' or not isinstance(address,str):raise ValueError('Invalid Android HTTP proxy configuration')
    match=re.fullmatch(r'([0-9.]+):([1-9][0-9]{0,4})',address)
    if not match:raise ValueError('Canonical IPv4 proxy address required')
    ip=ipaddress.IPv4Address(match[1]);port=int(match[2])
    if str(ip)!=match[1] or ip.is_unspecified or ip.is_multicast or str(ip)=='255.255.255.255' or not 1<=port<=65535:
        raise ValueError('Invalid Android HTTP proxy address')
    return {'kind':'http','address':address}


class ProxyGuard:
    def __init__(self,transport,config):
        self.transport=transport;self.config=validate(config)
        self.binding='direct' if self.config['kind']=='direct' else 'http://'+self.config['address']
        self.setting=':0' if self.config['kind']=='direct' else self.config['address']

    async def command(self,cmd):
        r=await self.transport.send('shell',command=cmd)
        if r.get('returncode')!=0:raise RuntimeError('Android proxy settings observation failed')
        value=r.get('stdout','').strip()
        if len(value)>512:raise RuntimeError('Android proxy setting exceeds bound')
        return value

    async def observe(self):
        return {key:await self.command('settings get global '+key) for key in KEYS}

    def matches(self,observed):
        host,port=('', '0') if self.config['kind']=='direct' else self.config['address'].split(':')
        empty=lambda v:v in ('','null')
        return (observed.get('http_proxy')==self.setting and
                (empty(observed.get('global_http_proxy_host')) if not host else observed.get('global_http_proxy_host')==host) and
                observed.get('global_http_proxy_port')==port and
                empty(observed.get('global_http_proxy_exclusion_list')) and empty(observed.get('global_proxy_pac_url')))

    async def apply(self):
        if self.matches(await self.observe()):return
        # Literal validated address or fixed :0. Android's legacy setting
        # observer installs ProxyInfo, persists canonical fields and broadcasts.
        await self.command('settings put global http_proxy '+self.setting)
        for _ in range(20):
            if self.matches(await self.observe()):return
            await asyncio.sleep(.25)
        raise RuntimeError('Android proxy preference did not converge')

    async def check(self):
        if not self.matches(await self.observe()):
            raise RuntimeError('Android proxy preference changed; start a new capture')
