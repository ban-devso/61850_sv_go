#!/usr/bin/env python3
"""Фаза smpCnt = 0 по участкам между разрывами потока и сравнение групп MU.

Эталон правила SMPCNT0_PHASE [02, 3.4] с уточнением п. 6 docs/PLAN.md:

* φ кадра = (t_кадра − smpCnt_последнего_ASDU / частота) mod 1 с по кадрам
  с smpSynch ≠ 0 (метка не назад, smpCnt < частоты); частота — max smpCnt + 1.
* Участок потока (svID, src MAC, LanId) заканчивается на разрыве: пауза
  dt > k·Δt_frame (k = 5 при noASDU = 1, 3 при noASDU ≥ 2), кроме задержки
  кадра без потерь (шаг smpCnt 1, dt ≤ 10·Δt_frame, нет RCT с разрывом SeqNr
  ≤ 2 — иначе это пауза публикации); шаг smpCnt вперёд на 2 и больше;
  шаг smpCnt назад (SMPCNT_BACK). Дубль (шаг 0) участок не разрывает.
* φ участка — нижняя медиана φ, развёрнутых около медианы первых 16 отсчётов.
* Группа — синхронные потоки файла. Интервалы между соседними границами
  участков всех потоков, на которых у ≥ 2 потоков есть участок и длина
  ≥ 1 с, сравниваются: m — нижняя медиана φ участков, размах — max − min,
  d = φ − m. E: размах > 10 мс и |d| > 5 мс; W: размах > 1 мс и |d| > 0,5 мс
  или |d| ≥ период − 20 мкс; «кратно периоду» — |d| в пределах 20 мкс от
  k·период, k ≥ 1. Симметричный раскол (отмечена ровно половина потоков,
  все по одну сторону медианы) — одно событие на файл.
* Событие потока на файл агрегирует его интервалы: число интервалов,
  наибольшая серьёзность, значения интервала с наибольшим |d|.

Вывод по файлу (φ в мкс, приведены к (−0,5 с; 0,5 с]):

    == <путь>
      seg <svID> <src MAC> <LAN> start=<кадр> end=<кадр> n=<отсчётов> phi=<мкс>
      int <кадр начала> <кадр конца> streams=<n> median=<мкс> spread=<мкс>
      ev <svID|*> sev=<E|W> mult=<0|1> split=<0|1> count=<интервалов>
         phi=<мкс> group=<мкс> d=<мкс>

Запуск: python3 tools/pyref/svphase2.py файл.pcap …
"""
import struct
import sys

sys.path.insert(0, sys.path[0])
from svscan import read_pcap, ber_len, tlvs  # noqa: E402

NS = 10 ** 9
K1, KN, DELAY_MAX, SEQ_MAX = 5, 3, 10, 2
WHOLE_TOL = 5 * 10 ** 6
WINDOW = NS
WARN, ERR, TOL = 10 ** 6, 10 ** 7, 20 * 10 ** 3
INIT_N = 16


def wrap(d):
    """Разность фаз в (−0,5 с; 0,5 с]."""
    d %= NS
    return d - NS if d > NS // 2 else d


def rct(fr, pdu_end=14):
    """(SeqNr, LanId) RCT PRP-1 в конце кадра или перед FCS, целиком после
    конца PDU pdu_end (как decode); None — нет."""
    for end in (len(fr), len(fr) - 4):
        if end - 6 >= pdu_end and fr[end - 2:end] == b'\x88\xfb':
            return struct.unpack('>H', fr[end - 6:end - 4])[0], fr[end - 4] >> 4
    return None


def parse(path):
    """Кадры SV файла: по сериям svID — (n, ts, back, key, seq, macn, cnts, synch)."""
    out = []
    macn = {}
    sv_macs = set()
    last = None
    for n, (info, ts, fr, orig) in enumerate(read_pcap(path), 1):
        if info.get('fmt') == 'pcap' and not info.get('ns'):
            t = round(ts * 1e6) * 1000
        else:
            t = round(ts * 1e9)
        back = last is not None and t < last
        last = t
        src = fr[6:12]
        o = 12
        et = struct.unpack('>H', fr[o:o + 2])[0]
        while et in (0x8100, 0x88A8):
            o += 4
            et = struct.unpack('>H', fr[o:o + 2])[0]
        if et == 0x88BA:
            r = rct(fr, o + 2 + struct.unpack('>H', fr[o + 4:o + 6])[0])
        else:
            r = rct(fr)
        lan = None
        if r is not None:
            lan = r[1]
        if et != 0x88BA:
            if r is not None and lan in (0xA, 0xB) and (src, lan) in sv_macs:
                macn[(src, lan)] = macn.get((src, lan), 0) + 1
            continue
        p = o + 2
        if fr[p + 8] != 0x60:
            continue
        pl, pj, _ = ber_len(fr, p + 9)
        series = []
        for tg, v, _ in tlvs(fr, pj, pj + pl):
            if tg != 0xA2:
                continue
            for t2, v2, _ in tlvs(v, 0, len(v)):
                a = {t3: v3 for t3, v3, _ in tlvs(v2, 0, len(v2))}
                if 0x80 not in a or 0x82 not in a:
                    continue
                sv = a[0x80].decode('latin1')
                c = int.from_bytes(a[0x82], 'big')
                sy = int.from_bytes(a.get(0x85, b'\x00'), 'big')
                if series and series[-1][0] == sv:
                    series[-1][1].append(c)
                    series[-1][2] = sy
                else:
                    series.append([sv, [c], sy])
        if not series:
            continue
        seq = mn = None
        if r is not None:
            sv_macs.add((src, lan))
            macn[(src, lan)] = macn.get((src, lan), 0) + 1
            seq, mn = r[0], macn[(src, lan)]
        for sv, cnts, sy in series:
            out.append((n, t, back, (sv, src.hex(':'), lan), seq, mn, cnts, sy))
    return out


def lan_name(lan):
    return {None: 'none', 0xA: 'A', 0xB: 'B'}.get(lan, 'other')


def segments(frames):
    """Участки φ потоков файла в порядке появления потоков."""
    by = {}
    for f in frames:
        by.setdefault(f[3], []).append(f)
    res = []
    for key, fl in by.items():
        rate = max(max(f[6]) for f in fl) + 1
        segs = []
        cur = []

        def close():
            if cur:
                segs.append(seg_of(cur))
            cur.clear()

        prev = None
        for f in fl:
            n, t, back, _, seq, mn, cnts, sy = f
            if prev is not None and t < prev[1]:
                back = True
            brk = False
            for i in range(1, len(cnts)):
                if 2 * ((cnts[i] - cnts[i - 1]) % rate) >= rate:
                    brk = True
            if prev is not None:
                brk = brk or breaks(prev, (n, t, back, key, seq, mn, cnts, sy), rate)
            if brk:
                close()
            if sy != 0 and not back and cnts[-1] < rate:
                cur.append((n, t, (t - cnts[-1] * NS // rate) % NS))
            prev = (n, t, back, key, seq, mn, cnts, sy)
        close()
        res.append((key, rate, segs))
    return res


def breaks(p, c, rate):
    """Переход p → c разрывает участок."""
    dt = c[1] - p[1]
    nas = len(c[6])
    step = (c[6][0] - p[6][-1]) % rate
    lost = step - 1 if 2 * step < rate else step - rate - 1
    timeok = dt > 0 and not c[2] and not p[2]
    k = K1 if nas == 1 else KN
    if timeok and dt * rate > k * nas * NS:
        if p[4] is not None and c[4] is not None:
            sg = (c[4] - p[4] - (c[5] - p[5])) % 65536
            if sg >= 32768:
                sg -= 65536
            if sg <= SEQ_MAX:
                return True  # PUBLISHER_PAUSE
        if lost == 0 and dt * rate <= DELAY_MAX * nas * NS:
            return False  # задержка кадра без потерь — джиттер
        return True  # WHOLE_SECOND_SKIP или STREAM_LOST
    return step != 0 and step != 1  # SMPCNT_GAP или SMPCNT_BACK


def seg_of(cur):
    """Участок: (кадр начала, кадр конца, метки, число отсчётов, φ, нс)."""
    base = cur[0][2]
    init = sorted(base + wrap(x[2] - base) for x in cur[:INIT_N])
    ref = init[(len(init) - 1) // 2] % NS
    dev = sorted(wrap(x[2] - ref) for x in cur)
    med = (ref + dev[(len(dev) - 1) // 2]) % NS
    return (cur[0][0], cur[-1][0], cur[0][1], cur[-1][1], len(cur), med)


def verdict(d, spread, rate):
    ad = abs(d)
    period = NS / rate
    kk = round(ad / period)
    mult = kk >= 1 and abs(ad - kk * period) <= TOL
    if spread > ERR and ad > ERR / 2:
        return 'E', mult
    if (spread > WARN and ad > WARN / 2) or ad >= period - TOL:
        return 'W', mult
    return None, False


def compare(streams):
    """Интервалы сравнения и события группы."""
    pts = sorted({x for _, _, segs in streams for s in segs for x in (s[2], s[3])})
    intervals = []
    events = {}
    for a, b in zip(pts, pts[1:]):
        if b - a < WINDOW:
            continue
        mem = []
        for key, rate, segs in streams:
            for s in segs:
                if s[2] <= a and s[3] >= b:
                    mem.append((key, rate, s))
        if len(mem) < 2:
            continue
        base = mem[0][2][5]
        vals = [base + wrap(s[5] - base) for _, _, s in mem]
        sv = sorted(vals)
        m = sv[(len(sv) - 1) // 2]
        spread = sv[-1] - sv[0]
        start = min(s[0] for _, _, s in mem)
        end = max(s[1] for _, _, s in mem)
        intervals.append((start, end, len(mem), m, spread))
        flagged = []
        for (key, rate, s), v in zip(mem, vals):
            sev, mult = verdict(v - m, spread, rate)
            if sev:
                flagged.append((key, sev, mult, v, v - m))
        split = (flagged and 2 * len(flagged) == len(mem)
                 and len({f[4] > 0 for f in flagged}) == 1)
        if split:
            vs = sorted(f[3] for f in flagged)
            v = vs[(len(vs) - 1) // 2]
            sev = 'E' if any(f[1] == 'E' for f in flagged) else 'W'
            add(events, '*', sev, False, True, v, m)
            continue
        for key, sev, mult, v, d in flagged:
            add(events, key, sev, mult, False, v, m)
    return intervals, events


def add(events, key, sev, mult, split, v, m):
    e = events.get(key)
    cand = (sev == 'E', abs(v - m))
    if e is None:
        events[key] = [1, sev, mult, split, v, m, cand]
        return
    e[0] += 1
    if cand > e[6]:
        e[1:] = [sev, mult, split, v, m, cand]


def us(x):
    return '%.1f' % (wrap(round(x)) / 1e3)


def run(path):
    streams = segments(parse(path))
    print('==', path)
    for (sv, src, lan), rate, segs in streams:
        for s in segs:
            print('  seg %s %s %s start=%d end=%d n=%d phi=%s' % (
                sv, src, lan_name(lan), s[0], s[1], s[4], us(s[5])))
    intervals, events = compare(streams)
    for start, end, cnt, m, spread in intervals:
        print('  int %d %d streams=%d median=%s spread=%.1f' % (start, end, cnt, us(m), spread / 1e3))
    order = [k for k, _, _ in streams]
    keys = sorted(events, key=lambda k: -1 if k == '*' else order.index(k))
    for k in keys:
        cnt, sev, mult, split, v, m, _ = events[k]
        name = '*' if k == '*' else k[0]
        print('  ev %s sev=%s mult=%d split=%d count=%d phi=%s group=%s d=%.1f' % (
            name, sev, mult, split, cnt, us(v), us(m), (v - m) / 1e3))


if __name__ == '__main__':
    for p in sys.argv[1:]:
        run(p)
