#!/usr/bin/env python3
"""Эталонная сводка разбора дампа для приёмки декодера (PLAN, этап 1).

По каждому файлу: число записей, кадров SV, EtherType; по каждому потоку
(svID, src MAC, APPID, dst MAC, VLAN ID): кадры, ASDU, частота (max smpCnt + 1),
noASDU, каналы, теги ASDU, priority, LanId, LSDUsize, smpSynch, confRev,
Simulate. Разбор независим от Go: svscan.read_pcap, ber_len, tlvs.

Запуск:
    python3 tools/pyref/svgolden.py testdata/real testdata/golden/real
"""
import json
import os
import struct
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from svscan import read_pcap, ber_len, tlvs  # noqa: E402


def summarize(path):
    records = 0
    sv_frames = 0
    etypes = Counter()
    streams = {}
    for _info, _ts, fr, _orig in read_pcap(path):
        records += 1
        if len(fr) < 14:
            etypes['short'] += 1
            continue
        o = 12
        et = struct.unpack('>H', fr[o:o + 2])[0]
        vl = []
        while et in (0x8100, 0x88A8) and o + 6 <= len(fr):
            tci = struct.unpack('>H', fr[o + 2:o + 4])[0]
            vl.append((tci >> 13, tci & 0xFFF))
            o += 4
            et = struct.unpack('>H', fr[o:o + 2])[0]
        etypes['0x%04x' % et] += 1
        if et != 0x88BA:
            continue
        sv_frames += 1
        p = o + 2
        appid, svlen, r1, _r2 = struct.unpack('>HHHH', fr[p:p + 8])
        pdu_end = p + svlen
        pl, pj, _ = ber_len(fr, p + 9)
        noasdu = None
        asdus = []
        for t, v, _j in tlvs(fr, pj, pj + pl):
            if t == 0x80:
                noasdu = int.from_bytes(v, 'big')
            if t == 0xA2:
                for t2, v2, _ in tlvs(v, 0, len(v)):
                    if t2 == 0x30:
                        asdus.append([(t3, v3) for t3, v3, _ in tlvs(v2, 0, len(v2))])
        if not asdus:
            continue
        first = dict(asdus[0])
        svid = first.get(0x80, b'').decode('latin1')
        vid = vl[0][1] if vl else None
        key = '%s|%s|0x%04X|%s|%s' % (svid, fr[6:12].hex(':'), appid, fr[0:6].hex(':'), vid)
        s = streams.setdefault(key, {
            'svid': svid, 'src': fr[6:12].hex(':'), 'appid': appid,
            'dst': fr[0:6].hex(':'), 'vid': vid,
            'frames': 0, 'asdus': 0, 'smpcnt_max': 0,
            'noasdu': Counter(), 'channels': Counter(), 'tags': Counter(),
            'priority': Counter(), 'lan': Counter(), 'lsdu_ok': 0, 'lsdu_bad': 0,
            'smpsynch': Counter(), 'confrev': Counter(), 'simulate': 0,
            'svid_mixed': 0})
        s['frames'] += 1
        s['noasdu'][str(noasdu)] += 1
        s['priority'][str(vl[0][0]) if vl else 'none'] += 1
        if r1 & 0x8000:
            s['simulate'] += 1
        # PRP-1 в последних 6 байтах после конца PDU, затем без FCS
        lan = 'none'
        for fcs in (0, 4):
            end = len(fr) - fcs
            if end - 6 >= pdu_end and fr[end - 2:end] == b'\x88\xfb':
                ls = struct.unpack('>H', fr[end - 4:end - 2])[0]
                lan = '0x%X' % (ls >> 12)
                if (ls & 0xFFF) == end - 14 - 4 * len(vl):
                    s['lsdu_ok'] += 1
                else:
                    s['lsdu_bad'] += 1
                break
        s['lan'][lan] += 1
        for a in asdus:
            d = dict(a)
            s['asdus'] += 1
            if d.get(0x80, b'').decode('latin1') != svid:
                s['svid_mixed'] += 1
            s['tags'][' '.join('%02X' % t for t, _ in a)] += 1
            if 0x82 in d:
                s['smpcnt_max'] = max(s['smpcnt_max'], int.from_bytes(d[0x82], 'big'))
            if 0x85 in d:
                s['smpsynch'][str(int.from_bytes(d[0x85], 'big'))] += 1
            if 0x83 in d:
                s['confrev'][str(int.from_bytes(d[0x83], 'big'))] += 1
            s['channels'][str(len(d.get(0x87, b'')) // 8)] += 1
    out = []
    for key in sorted(streams):
        s = streams[key]
        s['rate'] = s.pop('smpcnt_max') + 1
        for k, v in list(s.items()):
            if isinstance(v, Counter):
                s[k] = dict(sorted(v.items()))
        out.append(s)
    return {'records': records, 'sv_frames': sv_frames,
            'ethertypes': dict(sorted(etypes.items())), 'streams': out}


def golden_name(rel):
    return rel.replace(os.sep, '__').replace(' ', '_') + '.json'


def main(src, dst):
    os.makedirs(dst, exist_ok=True)
    files = []
    for root, _dirs, names in os.walk(src, followlinks=True):
        for n in names:
            if n.endswith(('.pcap', '.pcapng')):
                files.append(os.path.relpath(os.path.join(root, n), src))
    for rel in sorted(files):
        g = summarize(os.path.join(src, rel))
        g = {'file': rel.replace(os.sep, '/'), **g}
        with open(os.path.join(dst, golden_name(rel)), 'w') as f:
            json.dump(g, f, ensure_ascii=False, indent=1, sort_keys=True)
            f.write('\n')
        print('%s: records=%d sv=%d streams=%d' % (rel, g['records'], g['sv_frames'], len(g['streams'])))
    print('files', len(files))


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
