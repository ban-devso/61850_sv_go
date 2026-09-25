#!/usr/bin/env python3
"""Эталон группы «конфигурация и идентификация» (этап 5, P1) по дампам:
VLAN_MISSING, VLAN_PRIORITY, APPID_RANGE, DST_MAC_BAD, SVID_CONFLICT,
SIMULATION, CONFREV_CHANGE, SMPSYNCH_RESERVED, MU_ASYNC.

Запуск: python3 tools/pyref/svident.py tools/pyref testdata/real [priority]

Вывод — строка JSON на файл (пути в лексическом порядке). Ключ потока —
(svID, src MAC, APPID, dst MAC, VLAN ID), источник — LanId RCT (0 — без
RCT). Поля:

  keys          — ключей потока в файле (без учёта LAN);
  priority      — число ключей по priority первого кадра ключа, кроме
                  ожидаемого (по умолчанию 4) и кадров без тега;
  vlan_missing  — потоков (ключ × LAN) без тега 802.1Q;
  appid_range   — потоков с APPID вне 0x4000–0x7FFF;
  dst_bad_e     — потоков с dst MAC не групповым (бит I/G = 0);
  dst_bad_w     — потоков с групповым dst вне 01:0c:cd:04:*;
  svid_conflict — вариантов ключа с svID, уже встреченным в файле от
                  другого src MAC, или с той же парой (svID, src) и
                  другими APPID/VLAN (ключи в порядке первого кадра);
  simulate      — кадров с битом 15 Reserved1, sim_starts — появлений
                  бита в потоке (кадр с битом после кадра без него);
  confrev       — смен confRev между соседними ASDU потока;
  reserved      — ASDU со smpSynch 3, 4, 255, reserved_starts — появлений
                  резервного значения (отличного от предыдущего ASDU);
  gm            — различных gmIdentity в ASDU со smpSynch = 2;
  synch, confrevs — встреченные значения smpSynch и confRev.
"""
import json
import os
import struct
import sys

sys.path.insert(0, sys.argv[1])
from svscan import read_pcap, ber_len, tlvs  # noqa: E402

RESERVED = (3, 4, 255)


def scan(path, want_prio):
    keys = {}          # ключ -> priority первого кадра (None без тега)
    order = []         # ключи в порядке первого кадра
    streams = {}       # (ключ, lan) -> состояние
    out = {'simulate': 0, 'sim_starts': 0, 'confrev': 0, 'reserved': 0, 'reserved_starts': 0}
    gms = set()
    synch = set()
    confrevs = set()
    for info, ts, fr, orig in read_pcap(path):
        o = 12
        et = struct.unpack('>H', fr[o:o + 2])[0]
        prio = None
        vid = None
        while et in (0x8100, 0x88A8):
            tci = struct.unpack('>H', fr[o + 2:o + 4])[0]
            if prio is None:
                prio, vid = tci >> 13, tci & 0xFFF
            o += 4
            et = struct.unpack('>H', fr[o:o + 2])[0]
        if et != 0x88BA:
            continue
        p = o + 2
        appid, svlen, res1 = struct.unpack('>HHH', fr[p:p + 6])
        if svlen < 8 or svlen > len(fr) - p:
            continue
        sim = bool(res1 & 0x8000)
        lan = fr[-4] >> 4 if fr[-2:] == b'\x88\xfb' else 0
        dst, src = fr[0:6], fr[6:12]
        pdul, pj, _ = ber_len(fr, p + 9)
        asdus = []
        for t, v, _ in tlvs(fr, pj, pj + pdul):
            if t == 0xA2:
                for t2, v2, _ in tlvs(v, 0, len(v)):
                    if t2 == 0x30:
                        asdus.append({t3: v3 for t3, v3, _ in tlvs(v2, 0, len(v2))})
        seen = set()
        for a in asdus:
            if len(a.get(0x82, b'')) != 2 or len(a.get(0x83, b'')) != 4 or len(a.get(0x85, b'')) != 1:
                continue
            svid = a[0x80].decode('latin1')
            key = (svid, src, appid, dst, vid)
            if key not in keys:
                keys[key] = prio
                order.append(key)
            s = streams.setdefault((key, lan), {'sim': False, 'cr': None, 'sy': None})
            if (key, lan) not in seen:
                seen.add((key, lan))
                if sim:
                    out['simulate'] += 1
                    if not s['sim']:
                        out['sim_starts'] += 1
                s['sim'] = sim
            cr = int.from_bytes(a[0x83], 'big')
            sy = a[0x85][0]
            synch.add(sy)
            confrevs.add(cr)
            if s['cr'] is not None and s['cr'] != cr:
                out['confrev'] += 1
            if sy in RESERVED:
                out['reserved'] += 1
                if s['sy'] != sy:
                    out['reserved_starts'] += 1
            if sy == 2 and len(a.get(0x89, b'')) == 8:
                gms.add(a[0x89])
            s['cr'], s['sy'] = cr, sy

    prio = {}
    for key in order:
        pr = keys[key]
        if pr is not None and pr != want_prio:
            prio[str(pr)] = prio.get(str(pr), 0) + 1
    conflicts = 0
    for i, k in enumerate(order):
        earlier = [o for o in order[:i] if o[0] == k[0]]
        if not earlier:
            continue
        same = [o for o in earlier if o[1] == k[1]]
        if not same:
            conflicts += 1
        elif (same[0][2], same[0][4]) != (k[2], k[4]):
            conflicts += 1
    out.update({
        'keys': len(order),
        'priority': prio,
        'vlan_missing': sum(1 for (k, _) in streams if k[4] is None),
        'appid_range': sum(1 for (k, _) in streams if not 0x4000 <= k[2] <= 0x7FFF),
        'dst_bad_e': sum(1 for (k, _) in streams if not k[3][0] & 1),
        'dst_bad_w': sum(1 for (k, _) in streams if k[3][0] & 1 and k[3][:4] != b'\x01\x0c\xcd\x04'),
        'svid_conflict': conflicts,
        'gm': len(gms),
        'synch': sorted(synch),
        'confrevs': sorted(confrevs),
    })
    return out


def main():
    root = sys.argv[2]
    want = int(sys.argv[3]) if len(sys.argv) > 3 else 4
    files = []
    for d, _, fs in os.walk(root, followlinks=True):
        for f in fs:
            if f.endswith('.pcap'):
                files.append(os.path.relpath(os.path.join(d, f), root))
    for rel in sorted(files):
        r = scan(os.path.join(root, rel), want)
        r = {'file': rel, **r}
        print(json.dumps(r, ensure_ascii=False, sort_keys=False))


main()
