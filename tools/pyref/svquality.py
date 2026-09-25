#!/usr/bin/env python3
"""Эталон группы «датасет, quality и HSR» (PLAN, этап 5).

По каждому файлу и потоку (svID, src MAC, LanId RCT): ASDU, длины seqData,
смены длины seqData без смены confRev (DATASET_SIZE_CHANGE), число ASDU
с каждым признаком quality хотя бы у одного канала и по каналам
(значимые биты 0–13 [05, 2.1]), переходы QUALITY по правилам [02, 3.4]
(validity → 1/2/3, появление test, operatorBlocked, substituted, failure,
oldData; до первого ASDU — good), кадры с тегом HSR и LSDUsize ≠ числу
байт от поля Path до конца кадра [05, 6.2] (FCS на дампах нет).

Разбор независим от Go: svscan.read_pcap, ber_len, tlvs. Вывод — JSON Lines,
строка на файл (пути относительно каталога дампов, по алфавиту).

Запуск:
    python3 tools/pyref/svquality.py testdata/real \\
        > testdata/golden/real/accept/svquality.jsonl
"""
import json
import os
import struct
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from svscan import read_pcap, ber_len, tlvs  # noqa: E402

ATTRS = ['reserved', 'invalid', 'questionable', 'overflow', 'outOfRange',
         'badReference', 'oscillatory', 'failure', 'oldData', 'inconsistent',
         'inaccurate', 'substituted', 'test', 'operatorBlocked', 'derived']
# test, operatorBlocked, source, failure, oldData [02, 3.4].
EVENT_FLAGS = 0x0800 | 0x1000 | 0x0400 | 0x0040 | 0x0080


def attrs_of(q):
    """Имена признаков quality q (значимые биты)."""
    out = []
    v = q & 3
    if v:
        out.append(ATTRS[v - 1])
    for b in range(2, 14):
        if q & (1 << b):
            out.append(ATTRS[b + 1])
    return out


def quality_event(p, q):
    v = q & 3
    if v and v != (p & 3):
        return True
    return bool(q & ~p & EVENT_FLAGS)


def lan_of(fr, pdu_end):
    """LanId RCT PRP-1 в последних 6 байтах (FCS на дампах нет)."""
    if len(fr) - 6 >= pdu_end and fr[-2:] == b'\x88\xfb':
        lan = fr[-4] >> 4
        return {0xA: 'A', 0xB: 'B'}.get(lan, 'other')
    return 'none'


def summarize(path):
    streams = {}
    for _info, _ts, fr, _orig in read_pcap(path):
        if len(fr) < 14:
            continue
        o = 12
        et = struct.unpack('>H', fr[o:o + 2])[0]
        while et in (0x8100, 0x88A8) and o + 6 <= len(fr):
            o += 4
            et = struct.unpack('>H', fr[o:o + 2])[0]
        hsr = None
        if et == 0x892F and o + 8 <= len(fr):
            w0 = struct.unpack('>H', fr[o + 2:o + 4])[0]
            hsr = (w0 >> 12, w0 & 0xFFF, len(fr) - (o + 2))
            o += 6
            et = struct.unpack('>H', fr[o:o + 2])[0]
        if et != 0x88BA:
            continue
        p = o + 2
        _appid, svlen, _r1, _r2 = struct.unpack('>HHHH', fr[p:p + 8])
        pdu_end = p + svlen
        lan = lan_of(fr, pdu_end)
        pl, pj, _ = ber_len(fr, p + 9)
        asdus = []
        for t, v, _j in tlvs(fr, pj, pj + pl):
            if t == 0xA2:
                for t2, v2, _ in tlvs(v, 0, len(v)):
                    if t2 == 0x30:
                        asdus.append(dict((t3, v3) for t3, v3, _ in tlvs(v2, 0, len(v2))))
        first = True
        for a in asdus:
            if 0x80 not in a or 0x87 not in a or len(a.get(0x83, b'')) != 4:
                continue
            svid = a[0x80].decode('latin1')
            key = (svid, fr[6:12].hex(':'), lan)
            s = streams.get(key)
            if s is None:
                s = streams[key] = {
                    'svid': svid, 'src': key[1], 'lan': lan, 'asdus': 0,
                    'seq_lens': Counter(), 'size_changes': 0, 'attrs': Counter(),
                    'channels': {}, 'quality_events': Counter(),
                    'hsr_frames': 0, 'hsr_bad': 0,
                    '_len': None, '_conf': None, '_q': [],
                }
            if first and hsr is not None:
                s['hsr_frames'] += 1
                if hsr[1] != hsr[2]:
                    s['hsr_bad'] += 1
            first = False
            seq = a[0x87]
            conf = int.from_bytes(a[0x83], 'big')
            s['asdus'] += 1
            s['seq_lens'][len(seq)] += 1
            if s['_len'] is not None and len(seq) != s['_len'] and conf == s['_conf']:
                s['size_changes'] += 1
            s['_len'], s['_conf'] = len(seq), conf
            n = len(seq) // 8
            prev = s['_q']
            if len(prev) < n:
                prev.extend([0] * (n - len(prev)))
            present = set()
            for c in range(n):
                q = int.from_bytes(seq[8 * c + 4:8 * c + 8], 'big') & 0x3FFF
                if q:
                    names = attrs_of(q)
                    present.update(names)
                    ch = s['channels'].setdefault(str(c + 1), Counter())
                    for nm in names:
                        ch[nm] += 1
                if q != prev[c] and quality_event(prev[c], q):
                    s['quality_events'][str(c + 1)] += 1
                prev[c] = q
            # Каналы сверх n в следующем ASDU начинают с good.
            del prev[n:]
            for nm in present:
                s['attrs'][nm] += 1
    out = []
    for key in sorted(streams):
        s = streams[key]
        for k in ('_len', '_conf', '_q'):
            del s[k]
        s['seq_lens'] = {str(k): v for k, v in sorted(s['seq_lens'].items())}
        s['attrs'] = dict(sorted(s['attrs'].items()))
        s['channels'] = {k: dict(sorted(v.items())) for k, v in sorted(s['channels'].items())}
        s['quality_events'] = dict(sorted(s['quality_events'].items()))
        out.append(s)
    return out


def main():
    root = sys.argv[1]
    paths = []
    for d, _dirs, files in os.walk(root, followlinks=True):
        for f in files:
            if f.endswith('.pcap'):
                paths.append(os.path.relpath(os.path.join(d, f), root))
    for rel in sorted(paths):
        print(json.dumps({'file': rel, 'streams': summarize(os.path.join(root, rel))},
                         ensure_ascii=False, sort_keys=True))


if __name__ == '__main__':
    main()
