#!/usr/bin/env python3
"""Эталон PRP по дампам: разрывы SeqNr и объединённый поток пар eth0/eth1.

Использование:
    svprp.py seq <корень дампов>     разрывы SeqNr по файлам eth*
    svprp.py seqall <корень дампов>  то же с кадрами не SV того же src MAC
    svprp.py pairs <корень дампов>   пары eth0/eth1 одного захвата

seq: для каждого (LanId, src MAC) среди кадров SV с RCT — разрывы SeqNr от
наибольшего принятого (кадр с SeqNr больше на d > 1 открывает разрыв d − 1;
опоздавший кадр внутри разрыва его сокращает; падение SeqNr больше чем на
256 — новый счёт). Отдельно: сколько пропущенных SeqNr заняты кадрами не SV
с RCT того же src MAC (supervision 0x88FB и др.), и сколько разрывов
начинается в первые 50 мс файла.

seqall: как seq, но кадры не SV с RCT (supervision 0x88FB и др.) того же
(LanId, src MAC) участвуют в счёте SeqNr наравне с SV, начиная с первого
кадра SV ключа — так считает ядро анализа.

pairs: ключ (svID, src MAC), отсчёт — (smpCnt первого ASDU серии, SeqNr).
Пара — отсчёт в обоих файлах; задержка — t(eth1) − t(eth0). Отсчёт только
в одном файле: до начала или после конца ключа в другом файле (по SeqNr)
или «в середине» — как PRP_LAN_MISSING; для середины — время от начала
файла, где отсчёта нет.
"""
import json
import os
import re
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from svscan import ber_len, read_pcap, tlvs  # noqa: E402

SPAN = 256
ARTIFACT = 0.050


def i16(x):
    x &= 0xFFFF
    return x - 0x10000 if x >= 0x8000 else x


def frames(path):
    """(номер, t, src, lan, seq, etype, [(svID, smpCnt)]) кадров с RCT A/B."""
    n = 0
    for _info, ts, fr, _orig in read_pcap(path):
        n += 1
        if len(fr) < 20 or fr[-2:] != b'\x88\xfb':
            continue
        seq, ls = struct.unpack('>HH', fr[-6:-2])
        lan = ls >> 12
        if lan not in (0xA, 0xB):
            continue
        o = 12
        et = struct.unpack('>H', fr[o:o + 2])[0]
        while et in (0x8100, 0x88A8):
            o += 4
            et = struct.unpack('>H', fr[o:o + 2])[0]
        asdus = []
        if et == 0x88BA and fr[o + 10] == 0x60:
            pdul, pj, _ = ber_len(fr, o + 11)
            for t, v, _j in tlvs(fr, pj, pj + pdul):
                if t != 0xA2:
                    continue
                for t2, v2, _ in tlvs(v, 0, len(v)):
                    if t2 == 0x30:
                        d = {t3: v3 for t3, v3, _ in tlvs(v2, 0, len(v2))}
                        asdus.append((d.get(0x80, b'?').decode('latin1'),
                                      int.from_bytes(d.get(0x82, b'\0\0'), 'big')))
        yield n, ts, fr[6:12].hex(':'), lan, seq, et, asdus


def first_ts(path):
    for _info, ts, _fr, _orig in read_pcap(path):
        return ts
    return None


def seq_gaps(path, all_rct=False):
    t0 = first_ts(path)
    st = {}
    nonsv = {}
    gaps = []

    def flush(s):
        g = s.get('gap')
        if g and g['left'] > 0:
            gaps.append(g)
        s['gap'] = None

    for n, ts, src, lan, seq, et, asdus in frames(path):
        k = (lan, src)
        if et != 0x88BA:
            nonsv.setdefault(k, set()).add(seq)
            if not all_rct or k not in st:
                continue
        s = st.get(k)
        if s is None:
            st[k] = {'max': seq, 'num': n, 'ts': ts, 'gap': None}
            continue
        d = i16(seq - s['max'])
        if d < -SPAN:
            flush(s)
            s.update(max=seq, num=n, ts=ts)
            continue
        if d <= 0:
            g = s['gap']
            if g:
                off = i16(seq - g['lo'])
                if 0 <= off < g['n']:
                    g['left'] -= 1
                    g['miss'].discard(seq)
                    if g['left'] == 0:
                        s['gap'] = None
            continue
        flush(s)
        if d > 1:
            miss = {(s['max'] + 1 + j) & 0xFFFF for j in range(d - 1)}
            s['gap'] = {'k': k, 'lo': (s['max'] + 1) & 0xFFFF, 'n': d - 1, 'left': d - 1,
                        'miss': miss, 'start': s['num'], 'end': n, 'ts0': s['ts'], 'dt': ts - s['ts']}
        s.update(max=seq, num=n, ts=ts)
    for s in st.values():
        flush(s)
    out = {'gaps': len(gaps), 'lost': sum(g['left'] for g in gaps),
           'start50': sum(1 for g in gaps if g['ts0'] - t0 < ARTIFACT),
           'nonsv_explained': 0, 'real': []}
    for g in gaps:
        if all(m in nonsv.get(g['k'], ()) for m in g['miss']):
            out['nonsv_explained'] += 1
        else:
            out['real'].append({'src': g['k'][1], 'frames': [g['start'], g['end']],
                                't_ms': round((g['ts0'] - t0) * 1e3, 3), 'lost': g['left']})
    return out


def index(path):
    """Отсчёты по ключу: {(svID, src): {(cnt, seq): (t, номер)}}, первый и последний SeqNr."""
    d = {}
    first = {}
    last = {}
    for n, ts, src, _lan, seq, et, asdus in frames(path):
        if et != 0x88BA:
            continue
        seen = set()
        for sv, cnt in asdus:
            if sv in seen:
                continue
            seen.add(sv)
            k = (sv, src)
            d.setdefault(k, {})[(cnt, seq)] = (ts, n)
            first.setdefault(k, seq)
            last[k] = seq
    return d, first, last


def pair(pa, pb):
    ia, ib = index(pa), index(pb)
    t0 = {'A': first_ts(pa), 'B': first_ts(pb)}
    delays = []
    res = {'pairs': 0, 'only': {}}
    for name, (d1, _f1, _l1), (d2, f2, l2), miss in (('A', ia, ib, 'B'), ('B', ib, ia, 'A')):
        cls = {'before': 0, 'after': 0, 'no_stream': 0, 'middle': 0}
        mid = []
        for k, samples in d1.items():
            other = d2.get(k)
            for (cnt, seq), (ts, n) in samples.items():
                if other is not None and (cnt, seq) in other:
                    if name == 'A':
                        res['pairs'] += 1
                        delays.append(other[(cnt, seq)][0] - ts)
                    continue
                if other is None:
                    cls['no_stream'] += 1
                elif i16(seq - f2[k]) < 0:
                    cls['before'] += 1
                elif i16(seq - l2[k]) > 0:
                    cls['after'] += 1
                else:
                    cls['middle'] += 1
                    mid.append({'svid': k[0], 'frame': n, 'smpcnt': cnt,
                                't_ms': round((ts - t0[miss]) * 1e3, 3)})
        mid.sort(key=lambda x: x['frame'])
        cls['middle_list'] = mid
        res['only'][name] = cls
    delays.sort()
    res['delay_us'] = [round(delays[0] * 1e6, 1), round(delays[len(delays) // 2] * 1e6, 1),
                       round(delays[-1] * 1e6, 1)] if delays else []
    return res


def main():
    what, root = sys.argv[1], sys.argv[2]
    rels = []
    for dp, _dn, fns in os.walk(root, followlinks=True):
        for fn in fns:
            if fn.endswith('.pcap'):
                rels.append(os.path.relpath(os.path.join(dp, fn), root))
    rels.sort()
    if what in ('seq', 'seqall'):
        for rel in rels:
            if os.path.basename(rel).startswith(('eth0', 'eth1')):
                r = seq_gaps(os.path.join(root, rel), all_rct=what == 'seqall')
                print(json.dumps({'file': rel, **r}, ensure_ascii=False))
    elif what == 'pairs':
        for rel in rels:
            m = re.match(r'(.*)eth0_(dump_.*)$', rel)
            if m and m.group(1) + 'eth1_' + m.group(2) in rels:
                rb = m.group(1) + 'eth1_' + m.group(2)
                r = pair(os.path.join(root, rel), os.path.join(root, rb))
                print(json.dumps({'eth0': rel, 'eth1': rb, **r}, ensure_ascii=False))


if __name__ == '__main__':
    main()
