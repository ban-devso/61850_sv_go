#!/usr/bin/env python3
"""Эталон TIME_JITTER с флагом «общая причина» (docs/PLAN.md, этап 5).

Использование:
    svjitter.py <корень дампов>

Поток — (svID, src MAC, LanId). Переход кадров потока prev → cur — задержка
TIME_JITTER, если dt > 0, ни у одного кадра метка не идёт назад (в файле
или в потоке), |dt − Δt_frame| ≥ max(300 мкс, Δt_frame) и переход не
событие разрыва [02, 3.4], [PLAN, уточнения п. 1, 7]:
  - без паузы (dt·частота ≤ k·noASDU с, k = 5 при noASDU = 1, иначе 3) —
    шаг smpCnt не вперёд больше 1 (иначе SMPCNT_GAP);
  - пауза — только задержка без потерь: smpCnt непрерывен, dt ≤ 10·Δt_frame
    и не PUBLISHER_PAUSE (RCT, разрыв SeqNr источника ≤ 2).
Частота — по имени svID, как в svcnt.py; Δt_frame = noASDU кадра / частота.

Окна TIME_JITTER — по 5 с от метки кадра перед первой задержкой окна.

Общая причина: задержки файла по возрастанию метки кадра после задержки;
окно открывает самая ранняя задержка a, в него входят задержки с меткой
≤ a + 10 мс. При n различных потоков в окне, n ≥ 3 и n ≥ 0,5 · активных
потоков (начались до конца a, последний кадр не раньше её начала) все
задержки окна общие, иначе необщая только a. Окно TIME_JITTER получает
флаг, если общих задержек в нём больше половины.

Вывод — по файлам с окнами TIME_JITTER: заголовок «== <файл>», строка
на окно
    <svID> <src> lan=<LanId> frame=<кадр начала> count=<задержек>
    common=<общих> flag=<0|1>
и итог
    ИТОГО окон=<n> с флагом=<m> задержек=<k> общих=<c>
"""
import os
import struct
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from svscan import ber_len, read_pcap, tlvs  # noqa: E402

JITTER_MIN = 300_000          # нс [02, 3.4]
AGGREGATE = 5_000_000_000     # нс [02, 3.4]
DELAY_MAX = 10                # Δt_frame [PLAN, уточнения п. 7]
PAUSE_SEQ_MAX = 2             # [02, 3.4 PUBLISHER_PAUSE]
COMMON_WINDOW = 10_000_000    # нс, Config.JitterCommonWindow
COMMON_SHARE = 0.5            # Config.JitterCommonShare
COMMON_MIN = 3                # Config.JitterCommonMinStreams


def rate_for(svid):
    if svid.startswith('AME'):
        return 4800
    if svid.startswith('svpotok'):
        return 1000
    return 4000


def i16(x):
    x &= 0xFFFF
    return x - 0x10000 if x >= 0x8000 else x


def scan(path):
    """Задержки файла: список (start, end, ключ, кадр prev) и края потоков."""
    st = {}
    macn = defaultdict(int)  # (LanId, src) → кадров с RCT
    notes = []
    prev_file_ts = None
    num = 0
    for info, t, fr, _orig in read_pcap(path):
        num += 1
        ts = round(t * 1e9) if info.get('ns') else round(t * 1e6) * 1000
        back = prev_file_ts is not None and ts < prev_file_ts
        prev_file_ts = ts
        rct = len(fr) >= 20 and fr[-2:] == b'\x88\xfb'
        lan, seq = 0, None
        if rct:
            seq, ls = struct.unpack('>HH', fr[-6:-2])
            lan = ls >> 12
        src = fr[6:12].hex(':')
        o = 12
        et = struct.unpack('>H', fr[o:o + 2])[0]
        while et in (0x8100, 0x88A8):
            o += 4
            et = struct.unpack('>H', fr[o:o + 2])[0]
        if rct and lan in (0xA, 0xB):
            macn[(lan, src)] += 1
        if et != 0x88BA:
            continue
        p = o + 2
        _appid, svlen = struct.unpack('>HH', fr[p:p + 4])
        if svlen < 8 or svlen > len(fr) - p:
            continue
        pdul, pj, _ = ber_len(fr, p + 9)
        series = []  # [(svID, [smpCnt…])] по порядку кадра
        for tg, v, _j in tlvs(fr, pj, pj + pdul):
            if tg != 0xA2:
                continue
            for t2, v2, _ in tlvs(v, 0, len(v)):
                if t2 != 0x30:
                    continue
                a = {t3: v3 for t3, v3, _ in tlvs(v2, 0, len(v2))}
                if len(a.get(0x82, b'')) != 2 or 0x80 not in a:
                    continue
                svid = a[0x80].decode('latin1')
                c = int.from_bytes(a[0x82], 'big')
                if series and series[-1][0] == svid:
                    series[-1][1].append(c)
                else:
                    series.append((svid, [c]))
        mn = macn[(lan, src)] if rct and lan in (0xA, 0xB) else 0
        for svid, cnts in series:
            key = (svid, src, lan)
            r = rate_for(svid)
            s = st.get(key)
            if s is None:
                st[key] = {'first': ts, 'last': ts, 'ts': ts, 'c': cnts[-1], 'back': back,
                           'num': num, 'seq': seq, 'mn': mn, 'win': None, 'wins': []}
                continue
            dt = ts - s['ts']
            cur_back = back or dt < 0
            n = len(cnts)
            fdt = n * 1_000_000_000 / r
            step = (cnts[0] - s['c']) % r
            lost = step - 1 if 2 * step < r else step - r - 1
            ok = dt > 0 and not cur_back and not s['back']
            if ok and abs(dt - fdt) >= max(JITTER_MIN, fdt):
                k = 5 if n == 1 else 3
                pause = dt * r > k * n * 1e9
                forward = step > 1 and 2 * step < r
                event = forward
                if pause:
                    has_seq = seq is not None and s['seq'] is not None and lan in (0xA, 0xB)
                    gap = i16((seq - s['seq']) - (mn - s['mn'])) if has_seq else None
                    if has_seq and gap <= PAUSE_SEQ_MAX:
                        event = True
                    elif lost != 0 or dt * r > DELAY_MAX * n * 1e9:
                        event = True
                    else:
                        event = False
                if not event:
                    notes.append([s['ts'], ts, key, s['num']])
            s.update(ts=ts, last=max(s['last'], ts), c=cnts[-1], back=cur_back, num=num, seq=seq, mn=mn)
    return notes, st


def windows(notes):
    """Окна TIME_JITTER потоков: [ключ, start, кадр, [задержки]]."""
    wins = []
    cur = {}
    for nt in notes:
        key = nt[2]
        w = cur.get(key)
        if w is None or nt[1] - w[1] >= AGGREGATE:
            w = [key, nt[0], nt[3], []]
            cur[key] = w
            wins.append(w)
        w[3].append(nt)
        nt.append(False)  # общая
    return wins


def common(notes, st):
    q = sorted(notes, key=lambda x: x[1])
    i = 0
    while i < len(q):
        a = q[i]
        k = i + 1
        while k < len(q) and q[k][1] <= a[1] + COMMON_WINDOW:
            k += 1
        n = len({x[2] for x in q[i:k]})
        active = sum(1 for s in st.values() if s['first'] < a[1] and s['last'] >= a[0])
        active = max(active, n)
        if n >= COMMON_MIN and n >= COMMON_SHARE * active:
            for x in q[i:k]:
                x[4] = True
            i = k
        else:
            i += 1


def main():
    root = sys.argv[1]
    files = []
    for d, _, fs in os.walk(root, followlinks=True):
        for f in fs:
            if f.endswith('.pcap') or f.endswith('.pcapng'):
                files.append(os.path.relpath(os.path.join(d, f), root))
    files.sort()
    for rel in files:
        notes, st = scan(os.path.join(root, rel))
        wins = windows(notes)
        common(notes, st)
        if wins:
            print('== ' + rel)
        flagged = total = 0
        for key, _start, frame, ns in sorted(wins, key=lambda w: (w[1], w[0])):
            c = sum(1 for x in ns if x[4])
            f = int(2 * c > len(ns))
            flagged += f
            total += c
            print('%s %s lan=%x frame=%d count=%d common=%d flag=%d' % (
                key[0], key[1], key[2], frame, len(ns), c, f))
        if wins:
            print('ИТОГО окон=%d с флагом=%d задержек=%d общих=%d' % (
                len(wins), flagged, len(notes), total))


main()
