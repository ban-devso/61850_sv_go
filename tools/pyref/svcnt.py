#!/usr/bin/env python3
"""Эталон детекторов формата и счётчика: DUPLICATE, SMPCNT_BACK, SMPCNT_RANGE
и проблемы формата по каждому файлу. Поток — (svID, src MAC, LanId).

Запуск: python3 tools/pyref/svcnt.py tools/pyref testdata/real

Шаг smpCnt берётся по модулю частоты: 0 — дубль, не меньше половины
модуля — шаг назад. Частота задана по имени svID, как в svgap2.py. Разрывы
по времени не учитываются: спад через секундную паузу выводится как шаг
назад, его надо сверять с svbig.py."""
import os
import struct
import sys
from collections import defaultdict

sys.path.insert(0, sys.argv[1])
from svscan import read_pcap, ber_len, tlvs  # noqa: E402

def rate_for(svid):
    if svid.startswith('AME'):
        return 4800
    if svid.startswith('svpotok'):
        return 1000
    return 4000


def scan(path):
    st = {}
    lenbad = 0
    nomis = 0
    fsize = 0
    out = []
    num = 0
    for info, ts, fr, orig in read_pcap(path):
        num += 1
        o = 12
        et = struct.unpack('>H', fr[o:o + 2])[0]
        nvl = 0
        while et in (0x8100, 0x88A8):
            o += 4
            nvl += 1
            et = struct.unpack('>H', fr[o:o + 2])[0]
        if et != 0x88BA:
            continue
        p = o + 2
        appid, svlen = struct.unpack('>HH', fr[p:p + 4])
        if svlen < 8 or svlen > len(fr) - p:
            lenbad += 1
            continue
        lan = 0
        if fr[-2:] == b'\x88\xfb':
            lan = fr[-4] >> 4
        pdul, pj, _ = ber_len(fr, p + 9)
        asdus = []
        noasdu = None
        for t, v, j in tlvs(fr, pj, pj + pdul):
            if t == 0x80:
                noasdu = int.from_bytes(v, 'big')
            if t == 0xA2:
                for t2, v2, _ in tlvs(v, 0, len(v)):
                    if t2 == 0x30:
                        asdus.append({t3: v3 for t3, v3, _ in tlvs(v2, 0, len(v2))})
        if noasdu != len(asdus):
            nomis += 1
        src = fr[6:12].hex(':')
        for a in asdus:
            if len(a.get(0x82, b'')) != 2 or len(a.get(0x83, b'')) != 4 or len(a.get(0x85, b'')) != 1:
                fsize += 1
                continue
            svid = a[0x80].decode('latin1')
            key = (svid, src, lan)
            c = int.from_bytes(a[0x82], 'big')
            r = rate_for(svid)
            s = st.setdefault(key, {'last': None, 'ts': None, 'dup': [], 'back': [], 'range': 0, 'n': 0})
            s['n'] += 1
            if c >= r:
                s['range'] += 1
            lc = s['last']
            if lc is not None and lc < r and c < r:
                step = (c - lc) % r
                if step == 0:
                    s['dup'].append((num, c, round((ts - s['ts']) * 1e6)))
                elif 2 * step >= r:
                    s['back'].append((num, lc, c))
            s['last'] = c
            s['ts'] = ts
    return st, lenbad, nomis, fsize


def main():
    root = sys.argv[2]
    files = []
    for d, _, fs in os.walk(root, followlinks=True):
        for f in fs:
            if 'pcap' in f:
                files.append(os.path.join(d, f))
    files.sort()
    tot = defaultdict(int)
    for path in files:
        st, lenbad, nomis, fsize = scan(path)
        rel = os.path.relpath(path, root)
        tot['files'] += 1
        tot['lenbad'] += lenbad
        tot['nomis'] += nomis
        tot['fsize'] += fsize
        for key, s in sorted(st.items()):
            tot['dup'] += len(s['dup'])
            tot['back'] += len(s['back'])
            tot['range'] += s['range']
            if s['dup'] or s['back'] or s['range']:
                print('%s %s src=%s lan=%x dup=%s back=%s range=%d' % (
                    rel, key[0], key[1], key[2], s['dup'], s['back'], s['range']))
        if lenbad or nomis or fsize:
            print('%s формат: lenbad=%d nomis=%d fsize=%d' % (rel, lenbad, nomis, fsize))
    print('ИТОГО', dict(tot))


main()
