#!/usr/bin/env python3
import json, os
B=os.path.dirname(os.path.abspath(__file__))
cats=json.load(open(f'{B}/domains.json'))
def gen(fmt):
    out=[{'hosts':'# Aegis AI blocklist (hosts)','dnsmasq':'# Aegis AI blocklist (dnsmasq)','pihole':'# Aegis AI blocklist (Pi-hole)','adguard':'! Aegis AI blocklist (AdGuard)'}[fmt]]
    for cat,ds in cats.items():
        out.append(('! ' if fmt=='adguard' else '# ')+f'Category: {cat}')
        for d in ds:
            out.append({'hosts':f'0.0.0.0 {d}','dnsmasq':f'address=/{d}/0.0.0.0','pihole':d,'adguard':f'||{d}^'}[fmt])
    return '\n'.join(out)+'\n'
for fmt,fn in [('hosts','hosts.txt'),('dnsmasq','dnsmasq.conf'),('pihole','pihole.txt'),('adguard','adguard.txt')]:
    open(f'{B}/{fn}','w').write(gen(fmt))
print('generated', sum(len(v) for v in cats.values()), 'domains in', len(cats), 'categories')
