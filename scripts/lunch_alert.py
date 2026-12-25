"""AhWinGo PRO — Weekday Lunchtime (12:05 Asia/Taipei) LINE Messaging API Alert.

100% Python standard library. Zero hardcoded secrets, passwords, or stock lists.
All credentials and watchlist password are read from environment variables / GitHub Secrets.
"""

from __future__ import annotations

import base64
import concurrent.futures
import datetime as dt
import hashlib
import http.cookiejar
import json
import math
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

TW_TZ = dt.timezone(dt.timedelta(hours=8))
REPO_ROOT = Path(__file__).resolve().parent.parent
ENCRYPTED_HTML_PATH = REPO_ROOT / "ahwingo-pro.html"
STRATEGY_CONFIG_PATH = REPO_ROOT / "strategy_config.json"
LINE_PUSH_URL = "https://api.line.me/v2/bot/message/push"
DASHBOARD_URL = "https://ahwingo-star.github.io/AhWinInvestApp-release/ahwingo-pro.html"
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AhWinGoLunchAlert/1.0"


def _load_strategy_config() -> dict[str, Any]:
    if STRATEGY_CONFIG_PATH.exists():
        try:
            return json.loads(STRATEGY_CONFIG_PATH.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"Warning: failed to read {STRATEGY_CONFIG_PATH.name} ({exc})")
    return {
        "lunchWindow": {"startHour": 11, "startMinute": 30, "endHour": 13, "endMinute": 35},
        "left": {
            "peCheapPrMax": 25, "peLowPrMax": 35, "deepDipPct": 30.0, "epsTrapYoyMax": -5.0,
            "marginDropYoyMax": -2.0, "marginDropQoqMax": -3.0, "revDecelMinDrop": 8.0,
            "revShrinkQoqMax": -5.0, "instDualDumpItMax": -100, "instDualDumpQfiiMax": -100,
            "instDualDumpNetMax": -300, "instNetDumpMax": -800, "instItDumpMax": -400, "instAccumMin": 100,
        },
        "tiers": {"S": 80, "A": 65},
        "exits": {
            "rebound": {"hardStopMult": 0.94, "maxHoldDays": 5, "timeStopMinPnlPct": 3.0, "trimProfitPct": 10.0, "ma20TouchRatio": 0.99},
            "right": {"initStopMult": 0.93, "trailActivateMult": 1.10, "trailKeepMult": 0.90, "trailDrawdownPct": 10.0, "trimProfitPct": 15.0, "overheatBias20Pct": 20.0, "overheatDropPct": -2.0},
            "left": {"hardStopMult": 0.85, "peExitPr": 75, "peTrimPr": 55, "trimProfitPct": 20.0},
        },
    }


CFG = _load_strategy_config()


def tw_today_str() -> str:
    return dt.datetime.now(TW_TZ).strftime("%Y-%m-%d")


def tw_now_label() -> str:
    return dt.datetime.now(TW_TZ).strftime("%Y/%m/%d %H:%M")


def http_get_json(url: str, timeout: int = 12) -> dict[str, Any] | None:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


def check_taiwan_market_open() -> tuple[bool, str]:
    now_ts = int(dt.datetime.now(dt.timezone.utc).timestamp())
    from_ts = now_ts - 86400 * 14
    url = (
        f"https://ws.api.cnyes.com/ws/api/v1/charting/history"
        f"?resolution=D&symbol=TWS:2330:STOCK&from={now_ts}&to={from_ts}&quote=1"
    )
    res = http_get_json(url)
    if not res or res.get("statusCode") != 200 or not res.get("data", {}).get("t"):
        return False, "unknown"
    latest_ts = max(res["data"]["t"])
    latest_date = dt.datetime.fromtimestamp(latest_ts, TW_TZ).strftime("%Y-%m-%d")
    return latest_date == tw_today_str(), latest_date


def decrypt_watchlist_in_memory(password: str) -> tuple[dict[str, str], dict[str, str], list[dict[str, Any]]]:
    if not ENCRYPTED_HTML_PATH.exists():
        return {}, {}, []
    html = ENCRYPTED_HTML_PATH.read_text(encoding="utf-8")
    salt_m = re.search(r'const SALT = "([^"]+)"', html)
    ct_m = re.search(r'const CIPHERTEXT_B64 = "([^"]+)"', html)
    if not salt_m or not ct_m:
        raise ValueError("Encrypted payload markers not found in HTML")

    salt = salt_m.group(1)
    ct = base64.b64decode(ct_m.group(1))
    key = hashlib.sha256(f"{salt}:{password}".encode("utf-8")).digest()
    for _ in range(10000):
        key = hashlib.sha256(key).digest()

    ks = bytearray()
    counter = 0
    while len(ks) < len(ct):
        ks.extend(hashlib.sha256(key + counter.to_bytes(4, "big")).digest())
        counter += 1

    pt = bytes(b ^ ks[i] for i, b in enumerate(ct))
    payload = json.loads(pt.decode("utf-8"))
    js = payload.get("js", "")

    nm_m = re.search(r"const STOCK_NAME_MAP = (\{.*?\});", js, re.S)
    mm_m = re.search(r"const STOCK_MARKET_MAP = (\{.*?\});", js, re.S)
    gr_m = re.search(r"const PRESET_GROUPS_12 = (\[.*?\]);", js, re.S)
    name_map = json.loads(nm_m.group(1)) if nm_m else {}
    market_map = json.loads(mm_m.group(1)) if mm_m else {}
    groups = json.loads(gr_m.group(1)) if gr_m else []
    return name_map, market_map, groups


def fetch_index_data(cnyes_symbol: str) -> dict[str, Any] | None:
    now_ts = int(dt.datetime.now(dt.timezone.utc).timestamp())
    from_ts = now_ts - 86400 * 140
    url = (
        f"https://ws.api.cnyes.com/ws/api/v1/charting/history"
        f"?resolution=D&symbol={cnyes_symbol}&from={now_ts}&to={from_ts}&quote=1"
    )
    res = http_get_json(url)
    if not res or res.get("statusCode") != 200:
        return None
    raw = res.get("data") or {}
    q = raw.get("quote") or {}
    t_arr = raw.get("t") or []
    c_arr = raw.get("c") or []
    pairs = []
    for i in range(min(len(t_arr), len(c_arr))):
        cv = _safe_float(c_arr[i])
        if cv and cv > 0:
            pairs.append((t_arr[i], cv))
    pairs.sort(key=lambda x: x[0])
    closes = [p[1] for p in pairs]
    price = _safe_float(q.get("6")) or (closes[-1] if closes else None)
    prev = _safe_float(q.get("21")) or (closes[-2] if len(closes) >= 2 else None)
    q_chg = _safe_float(q.get("56"))
    chg = round(q_chg, 2) if q_chg is not None else (round(((price - prev) / prev) * 100.0, 2) if (price and prev and prev > 0) else None)
    if chg is None:
        return None
    return {"price": price, "changePct": chg, "closes": closes}


def fetch_index_change(cnyes_symbol: str) -> float | None:
    d = fetch_index_data(cnyes_symbol)
    return d["changePct"] if d else None


def compute_kd(highs: list[float], lows: list[float], closes: list[float]) -> dict[str, Any]:
    n = len(closes)
    k_arr = [50.0] * n
    d_arr = [50.0] * n
    prev_k = 50.0
    prev_d = 50.0
    for i in range(n):
        start = max(0, i - 8)
        h9 = max((highs[j] if highs[j] > 0 else closes[j]) for j in range(start, i + 1))
        l9 = min((lows[j] if lows[j] > 0 else closes[j]) for j in range(start, i + 1))
        rsv = ((closes[i] - l9) / (h9 - l9)) * 100.0 if h9 > l9 else 50.0
        k = (2.0 / 3.0) * prev_k + (1.0 / 3.0) * rsv
        d = (2.0 / 3.0) * prev_d + (1.0 / 3.0) * k
        k_arr[i] = k
        d_arr[i] = d
        prev_k, prev_d = k, d

    k_today = k_arr[-1] if n >= 1 else 50.0
    d_today = d_arr[-1] if n >= 1 else 50.0
    k_yest = k_arr[-2] if n >= 2 else k_today
    d_yest = d_arr[-2] if n >= 2 else d_today
    k3 = k_arr[-3] if n >= 3 else k_yest

    matches_gold = (k_yest <= d_yest) and (k_today > d_today)
    return {
        "kArr": k_arr,
        "dArr": d_arr,
        "kToday": k_today,
        "dToday": d_today,
        "matchesKdGold": matches_gold,
        "matchesKdGoldLow": matches_gold and k_today < 35.0,
        "matchesKdOversold": k_today < 20.0,
        "matchesKdLowZone": k_today < 30.0,
        "matchesKdPassivate": n >= 3 and k_today >= 80 and k_yest >= 80 and k3 >= 80,
    }


def _safe_float(val: Any) -> float | None:
    try:
        f = float(val)
        return f if math.isfinite(f) else None
    except Exception:
        return None


def _nearest_split_factor(ratio: float) -> float:
    factors = [10.0, 5.0, 4.0, 3.0, 2.5, 2.0, 1.5, 1.25, 1.2, 1.1, 1/1.1, 1/1.2, 1/1.25, 1/1.5, 1/2.0, 1/2.5, 1/3.0, 1/4.0, 1/5.0, 1/10.0]
    best = min(factors, key=lambda f: abs(ratio - f) / f)
    return best if (abs(ratio - best) / best) <= 0.08 else ratio


def adjust_corporate_actions(bars: list[dict[str, Any]]) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    if len(bars) < 2:
        return events
    for i in range(len(bars) - 1, 0, -1):
        prev_c = float(bars[i - 1]["close"])
        cur_o = float(bars[i]["open"]) if bars[i]["open"] > 0 else float(bars[i]["close"])
        if prev_c <= 0 or cur_o <= 0:
            continue
        raw_ratio = cur_o / prev_c
        if raw_ratio < 0.88 or raw_ratio > 1.12:
            factor = _nearest_split_factor(raw_ratio)
            if abs(factor - 1.0) > 0.02:
                events.append({
                    "ts": bars[i]["ts"], "date": bars[i]["date"], "rawPrevClose": round(prev_c, 2),
                    "rawOpen": round(cur_o, 2), "ratio": round(raw_ratio, 4), "factor": round(factor, 4),
                })
                for j in range(i):
                    bars[j]["open"] *= factor
                    bars[j]["high"] *= factor
                    bars[j]["low"] *= factor
                    bars[j]["close"] *= factor
                    bars[j]["vol"] /= factor
    events.reverse()
    return events


def fetch_stock_bundle(symbol: str, fallback_name: str = "") -> dict[str, Any] | None:
    now_ts = int(dt.datetime.now(dt.timezone.utc).timestamp())
    from_ts = now_ts - 86400 * 1120
    px_url = f"https://ws.api.cnyes.com/ws/api/v1/charting/history?resolution=D&symbol=TWS:{symbol}:STOCK&from={now_ts}&to={from_ts}&quote=1"
    rev_url = f"https://marketinfo.api.cnyes.com/mi/api/v1/TWS:{symbol}:STOCK/revenue"
    inv_url = f"https://marketinfo.api.cnyes.com/mi/api/v1/TWS:{symbol}:STOCK/investors"
    inc_url = f"https://marketinfo.api.cnyes.com/mi/api/v1/TWS:{symbol}:STOCK/income"
    eps_url = f"https://marketinfo.api.cnyes.com/mi/api/v1/TWS:{symbol}:STOCK/eps"

    px_res = http_get_json(px_url)
    if not px_res or px_res.get("statusCode") != 200:
        return None
    raw_px = px_res.get("data") or {}
    t_arr = raw_px.get("t") or []
    if not t_arr:
        return None

    rev_res = http_get_json(rev_url)
    inv_res = http_get_json(inv_url)
    inc_res = http_get_json(inc_url)
    eps_res = http_get_json(eps_url)

    q = raw_px.get("quote") or {}
    name = (
        str(q.get("200009", "")).strip()
        or str((rev_res or {}).get("data", {}).get("name", "")).strip()
        or str((inv_res or {}).get("data", {}).get("name", "")).strip()
        or fallback_name
        or symbol
    )

    c_arr = raw_px.get("c") or []
    o_arr = raw_px.get("o") or []
    h_arr = raw_px.get("h") or []
    l_arr = raw_px.get("l") or []
    v_arr = raw_px.get("v") or []

    bars = []
    for i, ts in enumerate(t_arr):
        c = _safe_float(c_arr[i] if i < len(c_arr) else None)
        if not c or c <= 0:
            continue
        o = _safe_float(o_arr[i] if i < len(o_arr) else None) or c
        h = _safe_float(h_arr[i] if i < len(h_arr) else None) or c
        l = _safe_float(l_arr[i] if i < len(l_arr) else None) or c
        v = _safe_float(v_arr[i] if i < len(v_arr) else None) or 0.0
        d = dt.datetime.fromtimestamp(ts, TW_TZ)
        bars.append({
            "ts": ts,
            "date": d.strftime("%Y-%m-%d"),
            "open": o,
            "high": max(h, c, o),
            "low": min(l, c, o),
            "close": c,
            "vol": max(0.0, v),
        })
    bars.sort(key=lambda x: x["ts"])
    if not bars:
        return None
    corp_actions = adjust_corporate_actions(bars)

    q_price = _safe_float(q.get("6")) or _safe_float(q.get("220026"))
    if q_price is not None and q_price <= 0:
        q_price = None
    q_prev = _safe_float(q.get("21"))
    if q_prev is not None and q_prev <= 0:
        q_prev = None
    q_chg = _safe_float(q.get("56"))

    last_bar = bars[-1]
    prev_bar = bars[-2] if len(bars) >= 2 else last_bar
    live_price = q_price or last_bar["close"]
    prev_close = q_prev or prev_bar["close"]
    change_pct = q_chg if q_chg is not None else (((live_price - prev_close) / prev_close) * 100.0 if prev_close > 0 else 0.0)

    # Revenue
    rev_rows = []
    if rev_res and rev_res.get("statusCode") == 200:
        rd = rev_res.get("data") or {}
        rt = rd.get("time") or []
        sm = (rd.get("datasets") or {}).get("saleMonth") or []
        yoy_api = (rd.get("datasets") or {}).get("yoy") or []
        for i in range(min(len(rt), len(sm))):
            val = _safe_float(sm[i])
            if not val or val <= 0:
                continue
            yv = _safe_float(yoy_api[i]) if i < len(yoy_api) else None
            rev_rows.append({"ts": rt[i], "revenue": val, "yoyApi": yv})
        rev_rows.sort(key=lambda x: x["ts"])

    # Investors
    inv_rows = []
    if inv_res and inv_res.get("statusCode") == 200:
        id_ = inv_res.get("data") or {}
        it_ts = id_.get("time") or []
        ds = id_.get("datasets") or {}
        it_a, qf_a, br_a = ds.get("it") or [], ds.get("qfii") or [], ds.get("brk") or []
        for i, ts in enumerate(it_ts):
            d_str = dt.datetime.fromtimestamp(ts, TW_TZ).strftime("%Y-%m-%d")
            inv_rows.append({
                "ts": ts,
                "date": d_str,
                "it": int(_safe_float(it_a[i]) or 0) if i < len(it_a) else 0,
                "qfii": int(_safe_float(qf_a[i]) or 0) if i < len(qf_a) else 0,
                "brk": int(_safe_float(br_a[i]) or 0) if i < len(br_a) else 0,
            })
        inv_rows.sort(key=lambda x: x["ts"])

    # Margins
    margin_qs = []
    if inc_res and inc_res.get("statusCode") == 200:
        qi = (inc_res.get("data") or {}).get("quarter") or {}
        qt = qi.get("time") or []
        qr, qg, qo, qp = qi.get("revenue") or [], qi.get("totalProfitOp") or [], qi.get("income") or [], qi.get("profit") or []
        for i in range(len(qt)):
            rev = _safe_float(qr[i]) if i < len(qr) else None
            gp = _safe_float(qg[i]) if i < len(qg) else None
            op = _safe_float(qo[i]) if i < len(qo) else None
            np_ = _safe_float(qp[i]) if i < len(qp) else None
            if rev and rev > 0 and gp is not None and op is not None and np_ is not None:
                margin_qs.append({"ts": qt[i], "gm": gp / rev, "opm": op / rev, "npm": np_ / rev})
        margin_qs.sort(key=lambda x: x["ts"])

    # EPS
    eps_qs = []
    if eps_res and eps_res.get("statusCode") == 200:
        qe = (eps_res.get("data") or {}).get("quarter") or {}
        qt = qe.get("time") or []
        qv = qe.get("eps") or []
        for i in range(min(len(qt), len(qv))):
            ts = qt[i]
            val = _safe_float(qv[i])
            eps_qs.append({"ts": ts, "effectiveTs": ts + 85 * 86400, "eps": val if val is not None else 0.0, "ttmEps": 0.0})
        eps_qs.sort(key=lambda x: x["ts"])
        # Back-adjust pre-split EPS quarters so PE, EPS YoY & PE River stay accurate (e.g. 6669 緯穎 3:1 split)
        for ca in corp_actions:
            ca_ts = ca.get("ts")
            fac = float(ca.get("factor") or 1.0)
            if ca_ts and fac > 0 and abs(fac - 1.0) > 0.02:
                for eq in eps_qs:
                    if eq["effectiveTs"] <= ca_ts:
                        eq["eps"] = eq["eps"] * fac
        for i in range(len(eps_qs)):
            eps_qs[i]["eps"] = round(eps_qs[i]["eps"], 2)
            if i >= 3:
                eps_qs[i]["ttmEps"] = round(sum(eps_qs[i - k]["eps"] for k in range(4)), 2)
            else:
                eps_qs[i]["ttmEps"] = round(eps_qs[i]["eps"] * 4.0, 2)

    latest_ttm = eps_qs[-1]["ttmEps"] if eps_qs else None
    current_pe = (live_price / latest_ttm) if (latest_ttm and latest_ttm > 0.05) else None
    eps_yoy = None
    if len(eps_qs) >= 5 and eps_qs[-5]["ttmEps"] > 0 and latest_ttm is not None:
        eps_yoy = ((latest_ttm - eps_qs[-5]["ttmEps"]) / eps_qs[-5]["ttmEps"]) * 100.0

    pe_pr = None
    pe_multiples = None
    plot_bars_3y = bars[-720:]
    if latest_ttm and latest_ttm > 0.05 and eps_qs and current_pe:
        daily_pe = []
        qp_idx = 0
        for b in plot_bars_3y:
            while qp_idx + 1 < len(eps_qs) and eps_qs[qp_idx + 1]["effectiveTs"] <= b["ts"]:
                qp_idx += 1
            ttm = eps_qs[qp_idx]["ttmEps"]
            if ttm > 0.05 and b["close"] > 0:
                pe = b["close"] / ttm
                if 0 < pe < 250:
                    daily_pe.append(pe)
        if len(daily_pe) >= 30:
            daily_pe.sort()
            raw_min = daily_pe[min(len(daily_pe) - 1, int(0.05 * (len(daily_pe) - 1)))]
            raw_max = daily_pe[min(len(daily_pe) - 1, int(0.95 * (len(daily_pe) - 1)))]
            if raw_max - raw_min < raw_min * 0.35:
                mid = (raw_max + raw_min) / 2.0
                raw_min = max(4.0, mid * 0.78)
                raw_max = mid * 1.22
            step = (raw_max - raw_min) / 5.0
            pe_multiples = [round(raw_min + step * k, 1) for k in range(6)]
            pe_pr = round((sum(1 for p in daily_pe if p <= current_pe) / len(daily_pe)) * 100)

    closes_all = [b["close"] for b in bars]
    highs_all = [b["high"] for b in bars]
    lows_all = [b["low"] for b in bars]
    kd_today = compute_kd(highs_all, lows_all, closes_all)
    high_3m = max(highs_all[-60:]) if highs_all[-60:] else live_price
    pullback_3m = ((high_3m - live_price) / high_3m) * 100.0 if high_3m > 0 else 0.0

    mom = qoq = yoy = None
    if len(rev_rows) >= 2:
        lr, pr = rev_rows[-1], rev_rows[-2]
        if pr["revenue"] > 0:
            mom = ((lr["revenue"] - pr["revenue"]) / pr["revenue"]) * 100.0
        if lr["yoyApi"] is not None:
            yoy = lr["yoyApi"]
        elif len(rev_rows) >= 13 and rev_rows[-13]["revenue"] > 0:
            yoy = ((lr["revenue"] - rev_rows[-13]["revenue"]) / rev_rows[-13]["revenue"]) * 100.0
        if len(rev_rows) >= 6:
            cq = sum(rev_rows[-1 - k]["revenue"] for k in range(3))
            pq = sum(rev_rows[-4 - k]["revenue"] for k in range(3))
            if pq > 0:
                qoq = ((cq - pq) / pq) * 100.0

    return {
        "symbol": symbol,
        "name": name,
        "livePrice": round(live_price, 2),
        "changePct": round(change_pct, 2),
        "bars": bars[-260:],
        "corpActions": corp_actions,
        "revRows": rev_rows[-24:],
        "invRows": inv_rows[-20:],
        "marginQuarters": margin_qs[-6:],
        "latestTtmEps": latest_ttm,
        "currentPe": round(current_pe, 1) if current_pe else None,
        "pePr": pe_pr,
        "peMultiples": pe_multiples,
        "epsYoy": eps_yoy,
        "kdToday": kd_today,
        "pullback3m": round(pullback_3m, 1),
        "mom": mom,
        "qoq": qoq,
        "yoy": yoy,
    }


def _tier(score: int) -> str:
    tiers = CFG.get("tiers", {})
    if score >= tiers.get("S", 80):
        return "S"
    if score >= tiers.get("A", 65):
        return "A"
    return "B"


def _top_reasons(items: list[tuple[int, str]], limit: int = 4) -> list[str]:
    pos = sorted([x for x in items if x[0] > 0], key=lambda x: -x[0])
    neg = [x for x in items if x[0] < 0]
    sel = pos[: max(1, limit - len(neg))] + neg
    return [x[1] for x in sel]


def get_intraday_vol_factor(last_bar_date: str, now_mins_tw: int | None = None) -> float:
    if not last_bar_date or last_bar_date != tw_today_str():
        return 1.0
    curve = CFG.get("intradayVolCurve") or [
        [540, 0.0], [555, 0.16], [570, 0.25], [600, 0.38], [630, 0.48],
        [660, 0.57], [690, 0.65], [720, 0.72], [750, 0.79], [780, 0.87], [800, 0.94], [810, 1.0],
    ]
    if now_mins_tw is None:
        now_tw = dt.datetime.now(TW_TZ)
        now_mins_tw = now_tw.hour * 60 + now_tw.minute
    if now_mins_tw < 540 or now_mins_tw >= 810:
        return 1.0
    if now_mins_tw <= 555:
        return 0.16
    for i in range(1, len(curve)):
        m0, f0 = curve[i - 1]
        m1, f1 = curve[i]
        if now_mins_tw <= m1:
            frac = f0 + ((now_mins_tw - m0) / (m1 - m0)) * (f1 - f0)
            return max(0.16, min(1.0, round(frac, 4)))
    return 1.0


def analyze_stock(b: dict[str, Any], bench_chg: float = 0.0, market: str = "TWSE", now_mins_tw: int | None = None) -> dict[str, Any] | None:
    bars = b["bars"]
    n = len(bars)
    if n < 61:
        return None
    closes = [x["close"] for x in bars]
    highs = [x["high"] for x in bars]
    opens = [x["open"] for x in bars]
    lows = [x["low"] for x in bars]
    vols = [x["vol"] for x in bars]

    kd_full = compute_kd(highs, lows, closes)
    k_arr = kd_full["kArr"]
    k_today = kd_full["kToday"]
    k_yest = k_arr[-2] if n >= 2 else k_today

    c_t, c_y = closes[-1], closes[-2]
    h_t, o_t, l_t = highs[-1], opens[-1], lows[-1]
    v_t, v_y = vols[-1], vols[-2]
    rng = max(0.0, h_t - l_t)
    lower_shadow = min(o_t, c_t) - l_t
    upper_shadow = h_t - max(o_t, c_t)
    body = abs(c_t - o_t)
    matches_upper_shadow_reject = rng > 0 and upper_shadow >= rng * 0.5 and c_t < o_t

    def ma(days: int, off: int = 0) -> float:
        return sum(closes[n - off - days : n - off]) / days

    ma5, ma10, ma20, ma60 = ma(5), ma(10), ma(20), ma(60)
    ma5_y, ma10_y, ma20_y, ma60_y = ma(5, 1), ma(10, 1), ma(20, 1), ma(60, 1)
    stood_t = c_t >= ma5 and c_t >= ma10 and c_t >= ma20 and c_t >= ma60
    stood_y = c_y >= ma5_y and c_y >= ma10_y and c_y >= ma20_y and c_y >= ma60_y

    matches_ma = stood_t and not stood_y
    matches_on_board = stood_t and ((c_t - ma5) / c_t) < 0.03
    vol_avg5 = sum(vols[-6:-1]) / 5.0
    intraday_vol_factor = get_intraday_vol_factor(bars[-1]["date"], now_mins_tw)
    est_vol_t = (v_t / intraday_vol_factor) if intraday_vol_factor < 1.0 else v_t
    vol_ratio = (est_vol_t / vol_avg5) if vol_avg5 > 0 else 0.0
    matches_vol = est_vol_t > v_y and est_vol_t > vol_avg5

    dist_ma20 = ((c_t - ma20) / ma20) * 100.0 if ma20 > 0 else 0.0
    room_to_ma20 = round(((ma20 - c_t) / c_t) * 100.0, 1) if c_t > 0 else 0.0
    trend_up = (ma20 >= ma20_y) or (ma60 >= ma60_y)
    matches_stabilize = (c_t >= ma5) or (c_t >= o_t and k_today >= k_yest)
    rs_diff = round(b["changePct"] - (bench_chg if math.isfinite(bench_chg) else 0.0), 2)
    bench_label = "櫃買" if market == "TPEX" else "加權"
    pb = b["pullback3m"]

    matches_support = (
        c_t < c_y and c_t >= ma20 and ma20 > ma20_y and est_vol_t > vol_avg5 * 0.7
        and l_t < ma20 and lower_shadow >= c_t * 0.004 and lower_shadow >= body * 0.5
    )
    prev20_low = min(lows[max(0, n - 21) : n - 1]) if n >= 2 else l_t
    matches_spring = (l_t < prev20_low) and (c_t > prev20_low) and (c_t >= o_t or (rng > 0 and lower_shadow >= rng * 0.35))

    matches_kd_div = False
    if n >= 26:
        if (
            min(lows[n - 5 : n]) <= min(lows[n - 25 : n - 5]) * 1.02
            and min(k_arr[n - 5 : n]) >= min(k_arr[n - 25 : n - 5]) + 6.0
            and k_today < 50 and k_today >= k_yest
        ):
            matches_kd_div = True

    matches_neg_bias = dist_ma20 <= -10.0 and (c_t >= o_t or c_t > c_y or lower_shadow >= body * 0.6)
    matches_reclaim5 = c_y < ma5_y and c_t >= ma5 and c_t >= o_t and k_today < 55
    matches_climax = vol_ratio >= 1.5 and rng > 0 and lower_shadow >= rng * 0.45 and lower_shadow >= c_t * 0.015
    is_3_down = n >= 6 and closes[-2] < closes[-3] and closes[-3] < closes[-4] and closes[-4] < closes[-5]
    matches_dryup = is_3_down and vol_ratio <= 0.85 and c_t >= c_y * 0.995 and k_today < 35

    max_prev_1y = max(closes[:-1])
    matches_sky = stood_t and c_t >= max_prev_1y
    matches_pre_sky = stood_t and c_t < max_prev_1y and c_t * 1.03 >= max_prev_1y

    matches_tomorrow = False
    if not stood_t:
        target = c_t * 1.03
        if all(target >= (sum(closes[n - (d - 1) : n]) / (d - 1)) for d in (5, 10, 20, 60)):
            matches_tomorrow = True

    matches_bo = b["mom"] is not None and b["mom"] >= 18.0
    ma_max, ma_min = max(ma5, ma10, ma20, ma60), min(ma5, ma10, ma20, ma60)
    matches_tight = ma_min > 0 and ((ma_max - ma_min) / ma_min) <= 0.03

    # Margins & Anti-Fake-Left
    mq = b["marginQuarters"]
    matches_margins_rising = False
    gm_yoy_diff = gm_qoq_diff = None
    margin_drop = False
    lc = CFG["left"]
    if mq:
        q_n = mq[-1]
        if len(mq) >= 2:
            q_p = mq[-2]
            if q_n["gm"] > q_p["gm"] and q_n["opm"] > q_p["opm"] and q_n["npm"] > q_p["npm"]:
                matches_margins_rising = True
            gm_qoq_diff = (q_n["gm"] - q_p["gm"]) * 100.0
        if len(mq) >= 5:
            gm_yoy_diff = (q_n["gm"] - mq[-5]["gm"]) * 100.0
        gm_2q_drop = len(mq) >= 3 and q_n["gm"] < mq[-2]["gm"] < mq[-3]["gm"]
        margin_drop = (gm_yoy_diff is not None and gm_yoy_diff <= lc["marginDropYoyMax"]) or gm_2q_drop or (gm_qoq_diff is not None and gm_qoq_diff <= lc["marginDropQoqMax"])

    rr = b["revRows"]
    rev_yoy3 = []
    for i in range(max(0, len(rr) - 3), len(rr)):
        yv = rr[i]["yoyApi"]
        if yv is None and i >= 12 and rr[i - 12]["revenue"] > 0:
            yv = ((rr[i]["revenue"] - rr[i - 12]["revenue"]) / rr[i - 12]["revenue"]) * 100.0
        if yv is not None and math.isfinite(yv):
            rev_yoy3.append(round(yv, 1))
    yoy_consec_drop = len(rev_yoy3) == 3 and rev_yoy3[2] < rev_yoy3[1] < rev_yoy3[0] and (rev_yoy3[0] - rev_yoy3[2] >= lc["revDecelMinDrop"])
    rev_shrink = b["qoq"] is not None and b["qoq"] < lc["revShrinkQoqMax"] and b["mom"] is not None and b["mom"] < 0
    rev_decel = yoy_consec_drop or rev_shrink

    inv = b["invRows"]
    inst20_it = sum(x["it"] for x in inv[-20:])
    inst20_qf = sum(x["qfii"] for x in inv[-20:])
    inst20_net = inst20_it + inst20_qf
    inst_dual_dump = inst20_it <= lc["instDualDumpItMax"] and inst20_qf <= lc["instDualDumpQfiiMax"] and inst20_net <= lc["instDualDumpNetMax"]
    inst_net_dump = not inst_dual_dump and inst20_net <= lc["instNetDumpMax"]
    inst_it_dump = not inst_dual_dump and not inst_net_dump and inst20_it <= lc["instItDumpMax"]
    inst_accum = inst20_it >= lc["instAccumMin"] and inst20_qf >= lc["instAccumMin"]

    inst_turn_buy = False
    ahxin_s = ahxin_m = ahxin_h = False
    if inv:
        last_inv = inv[-1]
        prev_inv = inv[-2] if len(inv) >= 2 else None
        if prev_inv and (prev_inv["it"] + prev_inv["qfii"]) < 0 and (last_inv["it"] + last_inv["qfii"]) > 0:
            inst_turn_buy = True
        elif not prev_inv and (last_inv["it"] > 0 or last_inv["qfii"] > 0):
            inst_turn_buy = True
        if len(inv) >= 3:
            min_vol = CFG.get("scoring", {}).get("right", {}).get("minVolForAhXin", 0)
            last3 = inv[-3:]
            if vol_avg5 >= min_vol and all(x["it"] > 0 for x in last3):
                net3 = sum(x["it"] for x in last3)
                by_date = {x["date"]: x["vol"] for x in bars[-10:]}
                vol3 = sum(by_date.get(x["date"], 0.0) for x in last3) or sum(vols[-3:])
                ratio = (net3 / vol3) if vol3 > 0 else 0.0
                if ratio >= 0.15:
                    ahxin_h = True
                elif ratio >= 0.10:
                    ahxin_m = True
                elif ratio >= 0.05:
                    ahxin_s = True

    kd = b["kdToday"]
    pe_cheap = b["pePr"] is not None and b["pePr"] <= lc["peCheapPrMax"]
    pe_low = b["pePr"] is not None and b["pePr"] <= lc["peLowPrMax"]
    is_left = pe_cheap or (kd["matchesKdOversold"] and (pe_low or pb >= 20.0)) or (kd["matchesKdLowZone"] and pe_low) or (pb >= lc["deepDipPct"] and (pe_low or kd["kToday"] < 35))
    is_rebound = any([
        matches_spring, matches_kd_div, matches_neg_bias, matches_reclaim5, matches_climax,
        matches_dryup, matches_support, kd["matchesKdGoldLow"], matches_tomorrow,
        (15.0 <= pb < 20.0 and kd["matchesKdGold"]),
    ])
    is_right = any([matches_ma, matches_sky, matches_pre_sky, matches_on_board, (matches_tight and stood_t), kd["matchesKdPassivate"], ahxin_h, ahxin_m, ahxin_s])

    return {
        "symbol": b["symbol"], "name": b["name"], "livePrice": b["livePrice"], "changePct": b["changePct"],
        "pePr": b["pePr"], "currentPe": b["currentPe"], "epsYoy": b["epsYoy"],
        "kToday": kd["kToday"], "kdInfo": kd, "pullback3m": pb, "distMa20Pct": dist_ma20, "volRatio": vol_ratio,
        "volAvg5": vol_avg5, "estVolToday": est_vol_t, "intradayVolFactor": intraday_vol_factor, "closeToday": c_t, "ma5": ma5, "ma20": ma20,
        "roomToMa20Pct": room_to_ma20, "trendUp": trend_up, "rsDiff": rs_diff,
        "market": market, "benchLabel": bench_label,
        "matchesUpperShadowReject": matches_upper_shadow_reject, "matchesStabilize": matches_stabilize,
        "yoy": b["yoy"], "matchesMarginsRising": matches_margins_rising,
        "marginDrop": margin_drop, "revDecel": rev_decel,
        "instDualDump": inst_dual_dump, "instNetDump": inst_net_dump, "instItDump": inst_it_dump, "instAccum": inst_accum,
        "instTurnBuy": inst_turn_buy,
        "matchesSpring": matches_spring, "matchesKdDivergence": matches_kd_div, "matchesPullbackSupport": matches_support,
        "matchesReclaim5MA": matches_reclaim5, "matchesTomorrow": matches_tomorrow,
        "matchesClimaxHammer": matches_climax, "matchesExhaustionDoji": matches_dryup,
        "matchesMA": matches_ma, "matchesSky": matches_sky, "matchesPreSky": matches_pre_sky,
        "matchesTightSeam": matches_tight, "matchesOnBoard": matches_on_board, "matchesVolume": matches_vol,
        "matchesAhXinHard": ahxin_h, "matchesAhXinMedium": ahxin_m, "matchesAhXinSoft": ahxin_s,
        "matchesBo": matches_bo, "matchesJet": False,
        "isLeft": is_left, "isRebound": is_rebound, "isRight": is_right,
    }


def get_risk_flags(s: dict[str, Any]) -> list[str]:
    flags = []
    if s["epsYoy"] is not None and s["epsYoy"] <= CFG["left"]["epsTrapYoyMax"]:
        flags.append("EPS下滑")
    if s["marginDrop"]:
        flags.append("毛利承壓")
    if s["revDecel"]:
        flags.append("營收減速")
    if s["instDualDump"]:
        flags.append("土洋同賣")
    elif s["instNetDump"]:
        flags.append("法人賣超")
    elif s["instItDump"]:
        flags.append("投信調節")
    return flags


def _clean_reason(label: str) -> str:
    return re.sub(r"[+-]\d+$", "", label.replace("⚠️", "")).strip()


def score_left(s: dict[str, Any]) -> dict[str, Any]:
    C = CFG["scoring"]["left"]
    items: list[tuple[int, str]] = []
    raw = 0
    if s["pePr"] is not None:
        if s["pePr"] <= C["peUltraLowPr"]:
            raw += C["peUltraLowPts"]; items.append((C["peUltraLowPts"], "PE極低"))
        elif s["pePr"] <= C["peScaleMaxPr"]:
            p = round(C["peUltraLowPts"] * (C["peScaleMaxPr"] - s["pePr"]) / (C["peScaleMaxPr"] - C["peUltraLowPr"]))
            if p > 0:
                raw += p; items.append((p, "PE低位"))
    elif s["pullback3m"] >= C["noPePullbackMin"]:
        raw += C["noPePullbackPts"]; items.append((C["noPePullbackPts"], "跌深折價"))

    if s["kToday"] < 20:
        raw += C["kdOversoldPts"]; items.append((C["kdOversoldPts"], "KD超賣"))
    elif s["kToday"] < C["kdScaleMax"]:
        p = round(C["kdOversoldPts"] * (C["kdScaleMax"] - s["kToday"]) / (C["kdScaleMax"] - 20))
        if p > 0:
            raw += p; items.append((p, "KD低檔"))

    if s["pullback3m"] >= C["pullbackMaxPct"]:
        raw += C["pullbackMaxPts"]; items.append((C["pullbackMaxPts"], "深跌"))
    elif s["pullback3m"] >= C["pullbackMinPct"]:
        p = round(C["pullbackMaxPts"] * (s["pullback3m"] - C["pullbackMinPct"]) / (C["pullbackMaxPct"] - C["pullbackMinPct"]))
        if p > 0:
            raw += p; items.append((p, "回檔"))

    if s["matchesStabilize"]:
        raw += C["stabilizePts"]; items.append((C["stabilizePts"], "止穩"))

    if s["epsYoy"] is not None:
        if s["epsYoy"] >= C["epsHighYoy"]:
            raw += C["epsHighPts"]; items.append((C["epsHighPts"], "EPS大增"))
        elif s["epsYoy"] >= C["epsMidYoy"]:
            raw += C["epsMidPts"]; items.append((C["epsMidPts"], "EPS向上"))
        elif s["epsYoy"] <= CFG["left"]["epsTrapYoyMax"]:
            raw += C["epsTrapPenalty"]; items.append((C["epsTrapPenalty"], "EPS下滑"))
    if s["yoy"] is not None and s["yoy"] > 0:
        p = C["revYoyHighPts"] if s["yoy"] >= C["revYoyHighMin"] else C["revYoyPosPts"]
        raw += p; items.append((p, "營收YoY"))
    if s["matchesMarginsRising"]:
        raw += C["marginsRisingPts"]; items.append((C["marginsRisingPts"], "三率三升"))
    if s["instAccum"]:
        raw += C["instAccumPts"]; items.append((C["instAccumPts"], "法人低接"))
    if s["marginDrop"]:
        raw += C["marginDropPenalty"]; items.append((C["marginDropPenalty"], "毛利承壓"))
    if s["revDecel"]:
        raw += C["revDecelPenalty"]; items.append((C["revDecelPenalty"], "營收減速"))
    if s["instDualDump"]:
        raw += C["instDualDumpPenalty"]; items.append((C["instDualDumpPenalty"], "土洋同賣"))
    elif s["instNetDump"]:
        raw += C["instNetDumpPenalty"]; items.append((C["instNetDumpPenalty"], "法人賣超"))
    elif s["instItDump"]:
        raw += C["instItDumpPenalty"]; items.append((C["instItDumpPenalty"], "投信調節"))

    sc = max(0, min(100, round(raw)))
    return {"score": sc, "tier": _tier(sc), "reasons": [_clean_reason(r) for r in _top_reasons(items, 4)]}


def score_rebound(s: dict[str, Any]) -> dict[str, Any]:
    C = CFG["scoring"]["rebound"]
    items: list[tuple[int, str]] = []
    pat = 0
    if s["matchesSpring"]: pat += C["springPts"]; items.append((C["springPts"], "破底翻"))
    if s["matchesKdDivergence"]: pat += C["kdDivPts"]; items.append((C["kdDivPts"], "KD底背離"))
    if s["matchesPullbackSupport"]: pat += C["supportPts"]; items.append((C["supportPts"], "回檔有撐"))
    if s["kdInfo"]["matchesKdGoldLow"]: pat += C["kdGoldLowPts"]; items.append((C["kdGoldLowPts"], "低檔金叉"))
    elif s["kdInfo"]["matchesKdGold"]: pat += C["kdGoldPts"]; items.append((C["kdGoldPts"], "KD金叉"))
    if s["matchesReclaim5MA"]: pat += C["reclaim5Pts"]; items.append((C["reclaim5Pts"], "站回5MA"))
    if s["matchesTomorrow"]: pat += C["tomorrowPts"]; items.append((C["tomorrowPts"], "準備三陽"))
    pat = min(C["patternCap"], pat)

    ov = 0
    if s["distMa20Pct"] <= C["negBiasDeep"]: ov += C["negBiasMaxPts"]; items.append((C["negBiasMaxPts"], "深負乖離"))
    elif s["distMa20Pct"] <= C["negBiasStart"]:
        p = round(C["negBiasMaxPts"] * (C["negBiasStart"] - s["distMa20Pct"]) / (C["negBiasStart"] - C["negBiasDeep"]))
        if p > 0: ov += p; items.append((p, "負乖離"))
    if s["kToday"] < 20: ov += C["kdLowPts"]; items.append((C["kdLowPts"], "KD極低"))
    elif s["kToday"] < C["kdScaleMax"]:
        p = round(C["kdLowPts"] * (C["kdScaleMax"] - s["kToday"]) / (C["kdScaleMax"] - 20))
        if p > 0: ov += p; items.append((p, "KD低檔"))
    if s["matchesClimaxHammer"]: ov += C["climaxPts"]; items.append((C["climaxPts"], "爆量換手"))
    elif s["matchesExhaustionDoji"]: ov += C["dryupPts"]; items.append((C["dryupPts"], "連跌縮量"))
    elif s["changePct"] >= 2.0 and s["volRatio"] >= 1.1: ov += C["volReboundPts"]; items.append((C["volReboundPts"], "帶量反攻"))
    elif s["changePct"] > 0: ov += C["greenKPts"]; items.append((C["greenKPts"], "紅K止穩"))
    ov = min(C["oversoldCap"], ov)

    chip = 0
    if s["instTurnBuy"]: chip += C["instTurnBuyPts"]; items.append((C["instTurnBuyPts"], "法人轉買"))
    if s["yoy"] is not None and s["yoy"] > 0:
        p = C["revYoyHighPts"] if s["yoy"] >= C["revYoyHighMin"] else C["revYoyPosPts"]
        chip += p; items.append((p, "營收YoY"))
    if s["epsYoy"] is not None and s["epsYoy"] >= C["epsGrowthMin"]:
        chip += C["epsGrowthPts"]; items.append((C["epsGrowthPts"], "EPS成長"))
    chip = min(C["chipCap"], chip)

    adj = 0
    if s["roomToMa20Pct"] >= C["roomGoodMin"]:
        adj += C["roomGoodPts"]; items.append((C["roomGoodPts"], "反彈空間"))
    elif 0 <= s["roomToMa20Pct"] < C["roomTightMax"]:
        adj += C["roomTightPenalty"]; items.append((C["roomTightPenalty"], "空間偏窄"))
    if s["matchesUpperShadowReject"]:
        adj += C["upperShadowPenalty"]; items.append((C["upperShadowPenalty"], "上影倒貨"))
    if s["instDualDump"]:
        adj += C["instDualDumpPenalty"]; items.append((C["instDualDumpPenalty"], "土洋同賣"))
    b_lbl = s.get("benchLabel", "大盤")
    if s["rsDiff"] >= C["rsHighMin"]:
        adj += C["rsHighPts"]; items.append((C["rsHighPts"], f"RS強於{b_lbl}"))
    elif s["rsDiff"] >= C["rsMidMin"]:
        adj += C["rsMidPts"]; items.append((C["rsMidPts"], "RS抗跌"))
    elif s["rsDiff"] <= C["rsLagMax"]:
        adj += C["rsLagPenalty"]; items.append((C["rsLagPenalty"], "RS落後"))

    sc = max(0, min(100, round(pat + ov + chip + adj)))
    return {"score": sc, "tier": _tier(sc), "reasons": [_clean_reason(r) for r in _top_reasons(items, 3)]}


def score_right(s: dict[str, Any]) -> dict[str, Any]:
    C = CFG["scoring"]["right"]
    items: list[tuple[int, str]] = []
    brk = 0
    if s["matchesMA"]: brk += C["maBreakPts"]; items.append((C["maBreakPts"], "三陽開泰"))
    if s["matchesSky"]: brk += C["skyPts"]; items.append((C["skyPts"], "萬里無雲"))
    elif s["matchesPreSky"]: brk += C["preSkyPts"]; items.append((C["preSkyPts"], "準備新高"))
    if s["matchesTightSeam"]: brk += C["tightSeamPts"]; items.append((C["tightSeamPts"], "密密縫"))
    if s["matchesOnBoard"] and not s["matchesMA"]: brk += C["onBoardPts"]; items.append((C["onBoardPts"], "認錯上車"))
    if s["matchesVolume"]: brk += C["volPts"]; items.append((C["volPts"], "放量"))
    if s["changePct"] >= C["chgMidMin"]:
        p = C["chgStrongPts"] if s["changePct"] >= C["chgStrongMin"] else C["chgMidPts"]
        brk += p; items.append((p, "強勢表態"))
    brk = min(C["breakoutCap"], brk)

    inst = 0
    if s["matchesAhXinHard"]: inst += C["ahXinHardPts"]; items.append((C["ahXinHardPts"], "阿信超硬"))
    elif s["matchesAhXinMedium"]: inst += C["ahXinMedPts"]; items.append((C["ahXinMedPts"], "阿信有硬"))
    elif s["matchesAhXinSoft"]: inst += C["ahXinSoftPts"]; items.append((C["ahXinSoftPts"], "阿信微硬"))
    if s["matchesJet"]: inst += C["jetPts"]; items.append((C["jetPts"], "類股噴射"))
    if s["kdInfo"]["matchesKdPassivate"]: inst += C["kdPassivatePts"]; items.append((C["kdPassivatePts"], "高檔鈍化"))
    if s["instTurnBuy"]: inst += C["instTurnBuyPts"]; items.append((C["instTurnBuyPts"], "法人轉買"))
    inst = min(C["instCap"], inst)

    gro = 0
    if s["matchesMarginsRising"]: gro += C["marginsRisingPts"]; items.append((C["marginsRisingPts"], "三率三升"))
    if s["matchesBo"]: gro += C["boPts"]; items.append((C["boPts"], "月增勃發"))
    if s["yoy"] is not None and s["yoy"] > 0:
        p = C["revYoyHighPts"] if s["yoy"] >= C["revYoyHighMin"] else (C["revYoyMidPts"] if s["yoy"] >= C["revYoyMidMin"] else C["revYoyPosPts"])
        gro += p; items.append((p, "營收YoY"))
    if s["epsYoy"] is not None and s["epsYoy"] >= C["epsGrowthMin"]:
        gro += C["epsGrowthPts"]; items.append((C["epsGrowthPts"], "EPS成長"))
    gro = min(C["growthCap"], gro)

    adj = 0
    if s["trendUp"] is False:
        adj += C["counterTrendPenalty"]; items.append((C["counterTrendPenalty"], "逆勢反彈"))
    b_lbl = s.get("benchLabel", "大盤")
    if s["rsDiff"] >= C["rsHighMin"]:
        adj += C["rsHighPts"]; items.append((C["rsHighPts"], f"RS強於{b_lbl}"))
    elif s["rsDiff"] >= C["rsMidMin"]:
        adj += C["rsMidPts"]; items.append((C["rsMidPts"], f"RS勝{b_lbl}"))
    elif s["rsDiff"] <= C["rsLagMax"]:
        adj += C["rsLagPenalty"]; items.append((C["rsLagPenalty"], "RS落後"))

    sc = max(0, min(100, round(brk + inst + gro + adj)))
    return {"score": sc, "tier": _tier(sc), "reasons": [_clean_reason(r) for r in _top_reasons(items, 3)]}


def evaluate_holding(h: dict[str, Any], b: dict[str, Any], a: dict[str, Any] | None) -> dict[str, Any]:
    bars = b["bars"]
    live = float(b["livePrice"])
    cost = float(h["cost"])
    strat = h.get("strategy", "left")
    trimmed = bool(h.get("trimmed", False))
    buy_date = str(h.get("buyDate") or tw_today_str())
    custom_stop = _safe_float(h.get("customStop"))
    if custom_stop is not None and custom_stop <= 0:
        custom_stop = None

    pnl_pct = ((live - cost) / cost) * 100.0 if cost > 0 else 0.0
    closes = [x["close"] for x in bars]
    closes[-1] = live
    ma5 = sum(closes[-5:]) / min(5, len(closes))
    ma10 = sum(closes[-10:]) / min(10, len(closes))
    ma20 = sum(closes[-20:]) / min(20, len(closes))

    bars_since = [x for x in bars if x["date"] >= buy_date]
    hold_days = max(1, len(bars_since))
    high_since = max([cost, live] + [x["high"] for x in bars_since])
    dd_pct = ((high_since - live) / high_since) * 100.0 if high_since > 0 else 0.0

    ex = CFG["exits"]
    level, label, note, defense = "GREEN", "續抱", "", 0.0
    if strat == "rebound":
        er = ex["rebound"]
        hard = custom_stop or round(cost * er["hardStopMult"], 2)
        defense = max(hard, round(ma5, 2)) if trimmed else hard
        if live < hard:
            level, label, note = "RED", "停損", f"< ${hard}"
        elif trimmed and live < ma5:
            level, label, note = "RED", "破5MA全清", f"${ma5:.1f}"
        elif hold_days >= er["maxHoldDays"] and pnl_pct < er["timeStopMinPnlPct"]:
            level, label, note = "RED", "時間停損", f"滿{hold_days}日未發動"
        elif not trimmed and (live >= ma20 * er["ma20TouchRatio"] or pnl_pct >= er["trimProfitPct"]):
            level, label, note = "YELLOW", "減碼一半", f"達20MA/${ma20:.1f}或+{er['trimProfitPct']:.0f}%"
        else:
            note = f"守 ${defense:.1f}（第{hold_days}日）"
    elif strat == "right":
        er = ex["right"]
        init_stop = custom_stop or round(cost * er["initStopMult"], 2)
        trail10 = round(high_since * er["trailKeepMult"], 2)
        defense = max(init_stop, round(ma10, 2), trail10) if (trimmed or pnl_pct >= er["trailDrawdownPct"]) else max(init_stop, round(ma10, 2))
        if live < init_stop:
            level, label, note = "RED", "停損", f"< ${init_stop}"
        elif live < ma10:
            level, label, note = "RED", "破10MA", f"${ma10:.1f}"
        elif high_since >= cost * er["trailActivateMult"] and dd_pct >= er["trailDrawdownPct"]:
            level, label, note = "RED", "移動停利", f"高點${high_since:.1f}回檔-{dd_pct:.1f}%"
        elif not trimmed and pnl_pct >= er["trimProfitPct"]:
            level, label, note = "YELLOW", "減碼1/3", f"獲利+{pnl_pct:.1f}%鎖利"
        elif a and a["distMa20Pct"] >= er["overheatBias20Pct"] and a["changePct"] <= er["overheatDropPct"]:
            level, label, note = "YELLOW", "過熱減碼", f"正乖離+{a['distMa20Pct']:.1f}%轉弱"
        else:
            note = f"守 ${defense:.1f}，趨勢完好別亂賣"
    else:
        el = ex["left"]
        hard = custom_stop or round(cost * el["hardStopMult"], 2)
        defense = hard
        eps_trap = a is not None and a["epsYoy"] is not None and a["epsYoy"] <= CFG["left"]["epsTrapYoyMax"]
        fund_break = bool(a and (eps_trap or (a["marginDrop"] and a["instDualDump"])))
        if live < hard:
            level, label, note = "RED", "停損", f"< ${hard}"
        elif fund_break:
            level, label, note = "RED", "基本面破功", "EPS轉衰或毛利跌+土洋同賣"
        elif b["pePr"] is not None and b["pePr"] >= el["peExitPr"]:
            level, label, note = "RED", "PE昂貴全清", f"PR{b['pePr']}%"
        elif trimmed and live < ma20:
            level, label, note = "RED", "破20MA全清", f"${ma20:.1f}"
        elif not trimmed and ((b["pePr"] is not None and b["pePr"] >= el["peTrimPr"]) or pnl_pct >= el["trimProfitPct"]):
            level, label, note = "YELLOW", "減碼一半", f"PE PR{b['pePr']}%" if (b["pePr"] is not None and b["pePr"] >= el["peTrimPr"]) else f"獲利+{pnl_pct:.1f}%"
        else:
            pe_txt = f"PR{b['pePr']}%" if b["pePr"] is not None else "-"
            note = f"基本面OK（PE {pe_txt}），守${defense:.1f}"

    buf_pct = ((live - defense) / defense) * 100.0 if defense > 0 else 0.0
    return {
        "symbol": b["symbol"], "name": b["name"], "strategy": strat,
        "livePrice": live, "cost": cost, "pnlPct": pnl_pct,
        "defense": defense, "bufferPct": buf_pct,
        "level": level, "label": label, "note": note,
    }


def _roc_to_iso(roc_str: str) -> str:
    s = re.sub(r"\D", "", str(roc_str or ""))
    if len(s) == 7:
        return f"{int(s[:3]) + 1911:04d}-{s[3:5]}-{s[5:7]}"
    if len(s) == 6:
        return f"{int(s[:2]) + 1911:04d}-{s[2:4]}-{s[4:6]}"
    return ""


def fetch_official_ex_div_map() -> dict[str, list[dict[str, Any]]]:
    """Fetch upcoming & recent official TWSE/TPEx ex-dividend schedules (cash & stock dividends)."""
    out: dict[str, list[dict[str, Any]]] = {}
    # TWSE TWT48U_ALL
    twse = http_get_json("https://openapi.twse.com.tw/v1/exchangeReport/TWT48U_ALL", timeout=15)
    if isinstance(twse, list):
        for r in twse:
            sym = str(r.get("Code", "")).strip().upper()
            d_iso = _roc_to_iso(str(r.get("Date", "")))
            cash_div = _safe_float(r.get("CashDividend")) or 0.0
            stk_ratio = _safe_float(r.get("StockDividendRatio")) or 0.0
            if sym and d_iso and (cash_div > 0 or stk_ratio > 0):
                out.setdefault(sym, []).append({"date": d_iso, "cashDiv": cash_div, "stockRatio": stk_ratio, "source": "TWSE"})
    # TPEx exright_prepost
    tpex = http_get_json("https://www.tpex.org.tw/openapi/v1/tpex_exright_prepost", timeout=20)
    if isinstance(tpex, list):
        for r in tpex:
            sym = str(r.get("SecuritiesCompanyCode", "")).strip().upper()
            d_iso = _roc_to_iso(str(r.get("ExRrightsExDividendDate", "")))
            cash_div = _safe_float(r.get("CashDividend")) or 0.0
            stk_ratio = _safe_float(r.get("StockDividendRatio")) or 0.0
            if sym and d_iso and (cash_div > 0 or stk_ratio > 0):
                out.setdefault(sym, []).append({"date": d_iso, "cashDiv": cash_div, "stockRatio": stk_ratio, "source": "TPEX"})
    return out


def fetch_multi_user_data(api_url: str) -> dict[str, Any] | None:
    if not api_url:
        return None
    data = http_get_json(api_url, timeout=20)
    if not data or not data.get("ok"):
        return None
    users = [u for u in (data.get("users") or []) if isinstance(u, dict) and u.get("userId")]
    holdings = [
        h for h in (data.get("holdings") or [])
        if isinstance(h, dict) and h.get("userId") and h.get("symbol") and _safe_float(h.get("cost"))
    ]
    return {
        "users": users,
        "holdings": holdings,
        "hasModelSchema": "modelHoldings" in data,
        "portfolioState": data.get("portfolioState") if isinstance(data.get("portfolioState"), dict) else {},
        "modelHoldings": [m for m in (data.get("modelHoldings") or []) if isinstance(m, dict) and m.get("symbol") and _safe_float(m.get("entryPrice"))],
        "modelTrades": [t for t in (data.get("modelTrades") or []) if isinstance(t, dict) and t.get("symbol")],
        "weeklyReports": [w for w in (data.get("weeklyReports") or []) if isinstance(w, dict)],
        "missedSignals": [x for x in (data.get("missedSignals") or []) if isinstance(x, dict) and x.get("symbol")],
    }


def _single_index_state(closes: list[float], buf_pct: float) -> str:
    if not closes or len(closes) < 22:
        return "rebound"
    n = len(closes)

    def ma(days: int, off: int = 0) -> float:
        sl = closes[max(0, n - off - days) : n - off]
        return sum(sl) / len(sl)

    c, c_prev = closes[-1], closes[-2]
    ma20, ma20p = ma(20, 0), ma(20, 1)
    has60 = n >= 62
    ma60 = ma(60, 0) if has60 else 0.0
    ma60p = ma(60, 1) if has60 else 0.0
    buf = (buf_pct or 1.5) / 100.0
    if has60 and ((c < ma60 and c_prev < ma60p) or c < ma60 * (1.0 - buf)) and ma60 < ma60p:
        return "left"
    if c >= ma20 and ma20 >= ma20p and (not has60 or c >= ma60 * (1.0 - buf * 0.5)):
        return "right"
    return "rebound"


def detect_market_regime(twse_closes: list[float], tpex_closes: list[float] | None = None) -> dict[str, Any]:
    mp = CFG["modelPortfolio"]
    exp_map = mp.get("maxExposureByRegime") or {"right": 1.0, "divergent": 0.65, "rebound": 0.8, "left": 0.4}
    buf_pct = float(mp.get("regimeBufferPct", 1.5))
    if not twse_closes or len(twse_closes) < 22:
        return {"regime": "rebound", "label": "修正震盪盤", "emoji": "⚡", "maxExposure": float(exp_map["rebound"]), "desc": "資料不足預設防守反彈（上限8成）"}
    tw_st = _single_index_state(twse_closes, buf_pct)
    otc_st = _single_index_state(tpex_closes, buf_pct) if (tpex_closes and len(tpex_closes) >= 22) else tw_st

    if tw_st == "left":
        return {"regime": "left", "label": "深度錯殺盤", "emoji": "💎", "maxExposure": float(exp_map["left"]), "desc": "加權破季線確認下彎，只留4成嚴選左側（6成現金）"}
    if tw_st == "right" and otc_st == "left":
        return {"regime": "rebound", "label": "權值強中小弱", "emoji": "⚖️", "maxExposure": float(exp_map.get("divergent", 0.65)), "desc": "加權強但櫃買破季線，保守上限6.5成"}
    if tw_st == "right":
        return {"regime": "right", "label": "多頭順風盤", "emoji": "🚀", "maxExposure": float(exp_map["right"]), "desc": "加權站穩20MA/60MA且櫃買無破線，上限10成（最後2成限S級）"}
    return {"regime": "rebound", "label": "修正震盪盤", "emoji": "⚡", "maxExposure": float(exp_map["rebound"]), "desc": "加權震盪修正，上限8成主攻跌深反彈"}


def calc_trade_ranges(strategy: str, live_price: float, ma5: float, ma20: float) -> dict[str, float]:
    mp = CFG["modelPortfolio"]
    br = mp["buyRanges"].get(strategy, mp["buyRanges"]["left"])
    tr = mp["trimRanges"].get(strategy, mp["trimRanges"]["left"])
    p = float(live_price)
    buy_low = round(p * br["lowMult"], 2)
    buy_high = round(p * br["highMult"], 2)
    if strategy == "right" and ma5 > 0:
        buy_low = round(max(ma5, p * br["lowMult"]), 2)
        if buy_low > buy_high:
            buy_low = round(p * 0.99, 2)
            buy_high = round(p * 1.01, 2)
    buy_mid = round((buy_low + buy_high) / 2.0, 2)
    trim_low = round(buy_mid * (1.0 + tr["lowPct"] / 100.0), 2)
    trim_high = round(buy_mid * (1.0 + tr["highPct"] / 100.0), 2)
    if strategy == "rebound" and ma20 > buy_mid * 1.03:
        t1 = min(ma20, buy_mid * (1.0 + tr["lowPct"] / 100.0))
        t2 = max(ma20, buy_mid * (1.0 + tr["highPct"] / 100.0))
        trim_low = round(t1, 2)
        trim_high = round(t2, 2)
    trim_mid = round((trim_low + trim_high) / 2.0, 2)
    ex = CFG["exits"].get(strategy, CFG["exits"]["left"])
    stop_mult = ex.get("hardStopMult") or ex.get("initStopMult") or 0.85
    stop_price = round(buy_mid * stop_mult, 2)
    return {
        "buyLow": buy_low, "buyHigh": buy_high, "buyMid": buy_mid,
        "trimLow": trim_low, "trimHigh": trim_high, "trimMid": trim_mid,
        "stopPrice": stop_price,
    }


def select_daily_model_picks(
    regime: str,
    left_clean: list[dict[str, Any]],
    rebound_all: list[dict[str, Any]],
    right_all: list[dict[str, Any]],
    held_syms: set[str],
    max_slots: int,
    sector_counts: dict[str, int] | None = None,
    group_by_symbol: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    mp = CFG["modelPortfolio"]
    slots = min(int(mp["maxPicksPerDay"]), max(0, int(max_slots)))
    if slots == 0:
        return []
    limit_move = float((mp.get("friction") or {}).get("limitMovePct", 9.5))
    max_per_sector = int(mp.get("maxPerSector", 2))
    sec_counts = dict(sector_counts or {})
    g_map = group_by_symbol or {}

    def can_add_sector(sym: str) -> bool:
        g = g_map.get(sym, "")
        return True if not g else sec_counts.get(g, 0) < max_per_sector

    def mark_sector(sym: str) -> None:
        g = g_map.get(sym, "")
        if g:
            sec_counts[g] = sec_counts.get(g, 0) + 1

    eval_key = {"left": "leftEval", "rebound": "reboundEval", "right": "rightEval"}
    pool_map = {"left": left_clean, "rebound": rebound_all, "right": right_all}
    picked: list[dict[str, Any]] = []
    used = set(held_syms)

    outlier = None
    if regime != "left":
        cands = sorted(
            [
                s for s in left_clean
                if s["symbol"] not in used
                and s["changePct"] < limit_move
                and can_add_sector(s["symbol"])
                and s["leftEval"]["score"] >= mp["outlierLeftScore"]
                and s.get("pePr") is not None
                and s["pePr"] <= mp["outlierLeftMaxPePr"]
            ],
            key=lambda x: -x["leftEval"]["score"],
        )
        if cands:
            outlier = cands[0]

    primary_slots = max(0, slots - 1) if outlier else slots
    pk = eval_key.get(regime, "reboundEval")
    primary_pool = sorted(
        [
            s for s in pool_map.get(regime, [])
            if s["symbol"] not in used
            and s["changePct"] < limit_move
            and s[pk]["score"] >= mp["minPickScore"]
            and (not outlier or s["symbol"] != outlier["symbol"])
        ],
        key=lambda x: -x[pk]["score"],
    )
    for s in primary_pool:
        if len(picked) >= primary_slots:
            break
        if not can_add_sector(s["symbol"]):
            continue
        picked.append({
            "stock": s, "strategy": regime, "score": s[pk]["score"], "tier": s[pk]["tier"],
            "isOutlier": False, "ranges": calc_trade_ranges(regime, s["livePrice"], s["ma5"], s["ma20"]),
        })
        used.add(s["symbol"])
        mark_sector(s["symbol"])

    if outlier and len(picked) < slots and outlier["symbol"] not in used and can_add_sector(outlier["symbol"]):
        picked.append({
            "stock": outlier, "strategy": "left", "score": outlier["leftEval"]["score"],
            "tier": outlier["leftEval"]["tier"], "isOutlier": True,
            "ranges": calc_trade_ranges("left", outlier["livePrice"], outlier["ma5"], outlier["ma20"]),
        })
        used.add(outlier["symbol"])
        mark_sector(outlier["symbol"])
    return picked


def _fmt_price(v: float) -> str:
    return f"{v:.0f}" if v >= 100 and abs(v - round(v)) < 0.05 else f"{v:.1f}"


def _build_entry_snapshot(s: dict[str, Any], strat: str, regime_info: dict[str, Any], score: int, tier: str, is_outlier: bool, group_name: str, is_cyclical: bool = False) -> str:
    snap = {
        "v": CFG.get("version", "1.6.0"),
        "regime": regime_info["regime"],
        "market": s.get("market", "TWSE"),
        "group": group_name,
        "cyclical": bool(is_cyclical),
        "strategy": strat,
        "score": score,
        "tier": tier,
        "outlier": is_outlier,
        "pePr": s.get("pePr"),
        "pe": s.get("currentPe"),
        "k": round(float(s.get("kToday", 50.0)), 1),
        "pb3m": s.get("pullback3m"),
        "bias20": round(float(s.get("distMa20Pct", 0.0)), 1),
        "epsYoy": round(float(s["epsYoy"]), 1) if s.get("epsYoy") is not None else None,
        "yoy": round(float(s["yoy"]), 1) if s.get("yoy") is not None else None,
        "rs": s.get("rsDiff"),
        "vol5": round(float(s.get("volAvg5", 0.0)), 0),
        "trendUp": bool(s.get("trendUp", True)),
        "flags": {
            "stabilize": bool(s.get("matchesStabilize")),
            "spring": bool(s.get("matchesSpring")),
            "kdDiv": bool(s.get("matchesKdDivergence")),
            "maBreak": bool(s.get("matchesMA")),
            "sky": bool(s.get("matchesSky")),
            "tight": bool(s.get("matchesTightSeam")),
            "ahxin": bool(s.get("matchesAhXinHard") or s.get("matchesAhXinMedium") or s.get("matchesAhXinSoft")),
            "jet": bool(s.get("matchesJet")),
            "upperReject": bool(s.get("matchesUpperShadowReject")),
        },
    }
    return json.dumps(snap, ensure_ascii=False, separators=(",", ":"))


def _calc_max_drawdown(equity_series: list[float]) -> float:
    if not equity_series:
        return 0.0
    peak = 0.0
    max_dd = 0.0
    for eq in equity_series:
        if eq > peak:
            peak = eq
        dd = eq - peak
        if dd < max_dd:
            max_dd = dd
    return round(max_dd, 2)


def _fmt_wan(twd: float) -> str:
    return f"{round(twd / 10000.0):,}萬"


def step_model_portfolio(
    run_date: str,
    regime_info: dict[str, Any],
    portfolio_state: dict[str, Any],
    existing_holdings: list[dict[str, Any]],
    existing_trades: list[dict[str, Any]],
    existing_weeklies: list[dict[str, Any]],
    existing_missed: list[dict[str, Any]],
    ex_div_map: dict[str, list[dict[str, Any]]],
    group_by_symbol: dict[str, str],
    cyclical_set: set[str],
    twse_price: float | None,
    tpex_price: float | None,
    bundles: dict[str, dict[str, Any]],
    analyzed: dict[str, dict[str, Any]],
    left_clean: list[dict[str, Any]],
    rebound_all: list[dict[str, Any]],
    right_all: list[dict[str, Any]],
) -> dict[str, Any]:
    mp = CFG["modelPortfolio"]
    cfg_ver = str(CFG.get("version", "1.6.0"))
    init_cap = float(_safe_float(portfolio_state.get("initialCapital")) or mp.get("initialCapital", 20000000))
    min_buy_pct = float(mp.get("minBuyEquityPct", 0.03))
    max_part_rate = float(mp.get("maxParticipationRate", 0.10))
    max_missed_day = int(mp.get("maxMissedPerDay", 5))
    max_exposure = float(regime_info.get("maxExposure", 0.80))
    last2_thr = float(mp.get("lastTwoTenthsThreshold", 0.80))
    last2_min_sc = int(mp.get("lastTwoTenthsMinScore", 80))

    fr = mp.get("friction") or {}
    buy_fee_rate = float(fr.get("feeRate", 0.001425)) * float(fr.get("feeDiscount", 0.3))
    sell_cost_rate = buy_fee_rate + float(fr.get("taxRate", 0.003))
    rt_cost_pct = float(fr.get("roundTripCostPct", 0.3855))
    limit_move = float(fr.get("limitMovePct", 9.5))
    loss_pause_n = int(mp.get("consecutiveLossPause", 3))
    cooldown_mult = float(mp.get("cooldownUnitMult", 0.5))
    ts_now = dt.datetime.now(TW_TZ).strftime("%Y-%m-%d %H:%M:%S")

    # Initialize or load real TWD cash balance
    if _safe_float(portfolio_state.get("cash")) is not None:
        cash = float(portfolio_state["cash"])
    else:
        spent_existing = 0.0
        for mh in existing_holdings:
            cb = _safe_float(mh.get("costBasis"))
            if cb and cb > 0:
                spent_existing += cb
            else:
                spent_existing += init_cap * 0.10 * float(mh.get("units") or 1.0)
        cash = max(0.0, init_cap - spent_existing)

    # Losing-streak cooldown across last N sell trades
    prev_sells = [t for t in existing_trades if t.get("action") in ("賣一半", "出一半", "全出", "部分賣出", "出清")]
    recent_sells = prev_sells[-loss_pause_n:] if loss_pause_n > 0 else []
    cooldown_active = len(recent_sells) >= loss_pause_n and all(
        (float(_safe_float(t.get("realizedPnlPct")) or 0.0)) < 0 for t in recent_sells
    )

    last_run_date = str(portfolio_state.get("lastRunDate") or "")
    already_ran_today = (last_run_date == run_date) or any(str(t.get("date", "")).startswith(run_date) for t in existing_trades)

    next_holdings: list[dict[str, Any]] = []
    new_trades: list[dict[str, Any]] = []
    red_lines: list[str] = []
    yel_lines: list[str] = []
    grn_compact: list[str] = []
    deferred_lines: list[str] = []
    strat_tag = {"left": "左", "rebound": "彈", "right": "右"}

    def _hydrate_shares_cost(mh: dict[str, Any]) -> tuple[int, float]:
        ep = float(mh["entryPrice"])
        u = float(mh.get("units") or 1.0)
        sh = int(_safe_float(mh.get("shares")) or 0)
        cb = float(_safe_float(mh.get("costBasis")) or 0.0)
        if sh <= 0 and ep > 0:
            sh = int(math.floor((init_cap * 0.10 * u) / (ep * (1.0 + buy_fee_rate))))
        if cb <= 0 and sh > 0 and ep > 0:
            cb = round(sh * ep * (1.0 + buy_fee_rate))
        return max(0, sh), max(0.0, cb)

    # 1. Process SELLS / TRIMS first so freed cash is available for today's buys (T+2 offset)
    for mh in existing_holdings:
        sym = str(mh["symbol"]).upper()
        strat = str(mh.get("strategy") or "left")
        entry_price = float(mh["entryPrice"])
        units = float(mh.get("units") or 1.0)
        shares, cost_basis = _hydrate_shares_cost(mh)
        trimmed = bool(mh.get("trimmed", False))
        entry_date = str(mh.get("entryDate") or run_date)
        b = bundles.get(sym)
        if not b:
            mh_keep = dict(mh)
            mh_keep.update({"shares": shares, "costBasis": round(cost_basis)})
            next_holdings.append(mh_keep)
            grn_compact.append(f"{mh.get('name', sym)}(暫無報價)")
            continue
        h_eval_in = {
            "symbol": sym, "strategy": strat, "cost": entry_price, "buyDate": entry_date,
            "trimmed": trimmed, "customStop": _safe_float(mh.get("customStop")),
        }
        ev = evaluate_holding(h_eval_in, b, analyzed.get(sym))
        live = float(b["livePrice"])
        # Auto-apply any unapplied corporate action (split / 除權息) occurring on/after entryDate!
        last_adj_date = str(mh.get("lastAdjDate") or "")
        for ca in (b.get("corpActions") or []):
            ca_dt = str(ca.get("date") or "")
            if ca_dt >= entry_date and ca_dt > last_adj_date:
                fac = float(ca.get("factor") or 1.0)
                if fac > 0 and abs(fac - 1.0) > 0.02:
                    entry_price = round(entry_price * fac, 2)
                    shares = max(1, round(shares / fac))
                    last_adj_date = ca_dt
                    mh = dict(mh)
                    mh["entryPrice"] = entry_price
                    mh["shares"] = shares
                    mh["lastAdjDate"] = ca_dt
                    mh["highSince"] = round(float(_safe_float(mh.get("highSince")) or entry_price) * fac, 2)
                    mh["lowSince"] = round(float(_safe_float(mh.get("lowSince")) or entry_price) * fac, 2)
                    if not already_ran_today:
                        new_trades.append({
                            "timestamp": ts_now, "date": run_date, "action": "除權息調整", "symbol": sym,
                            "name": ev["name"], "strategy": strat, "price": entry_price, "units": units,
                            "shares": shares, "amountTwd": 0, "realizedTwd": 0, "entryPrice": entry_price,
                            "realizedPnlPct": "", "realizedUnitPct": "",
                            "note": f"事件日{ca_dt} 還原係數{fac:.4f}",
                            "configVersion": str(mh.get("configVersion") or cfg_ver), "snapshotJson": "",
                        })
                    ev = evaluate_holding(
                        {"symbol": sym, "strategy": strat, "cost": entry_price, "buyDate": entry_date, "trimmed": trimmed, "customStop": _safe_float(mh.get("customStop"))},
                        b, analyzed.get(sym),
                    )
        # Official TWSE/TPEx cash dividend handling (catches normal 3%-8% ex-div gaps!)
        for ex_ev in (ex_div_map.get(sym) or []):
            ex_dt = str(ex_ev.get("date") or "")
            cash_div = float(ex_ev.get("cashDiv") or 0.0)
            if cash_div > 0 and entry_date < ex_dt <= run_date and ex_dt > last_adj_date and shares > 0:
                div_twd = round(shares * cash_div)
                entry_price = round(max(0.01, entry_price - cash_div), 2)
                cost_basis = max(0.0, cost_basis - div_twd)
                last_adj_date = ex_dt
                mh = dict(mh)
                mh["entryPrice"] = entry_price
                mh["costBasis"] = round(cost_basis)
                mh["lastAdjDate"] = ex_dt
                if not already_ran_today:
                    cash += div_twd
                    new_trades.append({
                        "timestamp": ts_now, "date": run_date, "action": "現金股利", "symbol": sym,
                        "name": ev["name"], "strategy": strat, "price": cash_div, "units": units,
                        "shares": shares, "amountTwd": div_twd, "realizedTwd": div_twd, "entryPrice": entry_price,
                        "realizedPnlPct": "", "realizedUnitPct": "",
                        "note": f"官方{ex_ev.get('source','')}除息{ex_dt} 每股${cash_div:.3f}",
                        "configVersion": str(mh.get("configVersion") or cfg_ver), "snapshotJson": "",
                    })
                ev = evaluate_holding(
                    {"symbol": sym, "strategy": strat, "cost": entry_price, "buyDate": entry_date, "trimmed": trimmed, "customStop": _safe_float(mh.get("customStop"))},
                    b, analyzed.get(sym),
                )
        high_since = max(float(_safe_float(mh.get("highSince")) or entry_price), entry_price, live)
        low_since = min(float(_safe_float(mh.get("lowSince")) or entry_price), entry_price, live)
        mfe_pct = round(((high_since - entry_price) / entry_price) * 100.0, 2) if entry_price > 0 else 0.0
        mae_pct = round(((low_since - entry_price) / entry_price) * 100.0, 2) if entry_price > 0 else 0.0
        chg_pct = float(b.get("changePct", 0.0))
        st_lbl = strat_tag.get(strat, "左")
        exit_snap = json.dumps({"v": cfg_ver, "mfe": mfe_pct, "mae": mae_pct, "regime": regime_info["regime"]}, ensure_ascii=False, separators=(",", ":"))

        if ev["level"] == "RED" and chg_pct <= -limit_move:
            deferred_lines.append(f"• {sym} {ev['name']} [{st_lbl}] ${_fmt_price(live)} ({chg_pct:+.1f}%) 跌停鎖死順延明日")
            mh2 = dict(mh)
            mh2.update({"shares": shares, "costBasis": round(cost_basis), "highSince": round(high_since, 2), "lowSince": round(low_since, 2), "updatedAt": ts_now})
            next_holdings.append(mh2)
            continue

        if ev["level"] == "YELLOW" and not trimmed:
            tr = mp["trimRanges"].get(strat, mp["trimRanges"]["left"])
            t_low = round(entry_price * (1.0 + tr["lowPct"] / 100.0), 2)
            t_high = round(entry_price * (1.0 + tr["highPct"] / 100.0), 2)
            exit_price = round(live if live > t_high else ((t_low + t_high) / 2.0 if live >= t_low else live), 2)
            sell_shares = max(1, shares // 2) if shares > 1 else shares
            rem_shares = shares - sell_shares
            proceeds = round(sell_shares * exit_price * (1.0 - sell_cost_rate))
            alloc_cost = round(cost_basis * (sell_shares / shares)) if shares > 0 else 0.0
            realized_twd = round(proceeds - alloc_cost)
            net_pnl = round(((proceeds - alloc_cost) / alloc_cost) * 100.0, 2) if alloc_cost > 0 else 0.0
            exit_units = round(units * (sell_shares / shares), 2) if shares > 0 else round(units / 2.0, 2)
            unit_pnl = round((realized_twd / init_cap) * 100.0 * float(mp["maxUnits"]), 2)
            y_reason = "觸及20MA" if ("20MA" in ev["note"] and live >= float(ev.get("defense", 0))) else ("PE達標" if "PR" in ev["note"] else f"達停利+{int(round(tr['lowPct']))}%")
            yel_lines.append(
                f"{sym} {ev['name']} (一半)\n$ {_fmt_price(t_low)}~${_fmt_price(t_high)}\n{y_reason}"
            )
            if not already_ran_today:
                cash += proceeds
                new_trades.append({
                    "timestamp": ts_now, "date": run_date, "action": "賣一半", "symbol": sym,
                    "name": ev["name"], "strategy": strat, "price": exit_price, "units": exit_units,
                    "shares": sell_shares, "amountTwd": proceeds, "realizedTwd": realized_twd,
                    "entryPrice": entry_price, "realizedPnlPct": net_pnl, "realizedUnitPct": unit_pnl,
                    "note": f"停利區${_fmt_price(t_low)}~${_fmt_price(t_high)} 扣3折稅費",
                    "configVersion": str(mh.get("configVersion") or cfg_ver), "snapshotJson": exit_snap,
                })
                if rem_shares > 0:
                    mh2 = dict(mh)
                    mh2.update({
                        "shares": rem_shares, "costBasis": round(cost_basis - alloc_cost),
                        "units": round(units - exit_units, 2), "trimmed": True,
                        "highSince": round(high_since, 2), "lowSince": round(low_since, 2), "updatedAt": ts_now,
                    })
                    next_holdings.append(mh2)
            else:
                next_holdings.append(mh)
        elif ev["level"] == "RED":
            exit_half = (strat == "right" and ev["label"] == "破10MA" and not trimmed and shares > 1)
            sell_shares = max(1, shares // 2) if exit_half else shares
            rem_shares = shares - sell_shares
            proceeds = round(sell_shares * live * (1.0 - sell_cost_rate))
            alloc_cost = round(cost_basis * (sell_shares / shares)) if shares > 0 else 0.0
            realized_twd = round(proceeds - alloc_cost)
            net_pnl = round(((proceeds - alloc_cost) / alloc_cost) * 100.0, 2) if alloc_cost > 0 else 0.0
            exit_units = round(units * (sell_shares / shares), 2) if shares > 0 else units
            unit_pnl = round((realized_twd / init_cap) * 100.0 * float(mp["maxUnits"]), 2)
            act_txt = "出一半" if exit_half else "全出"
            disp_tag = "(一半)" if exit_half else "(全部)"
            sell_low = round(live * 0.994, 2)
            sell_high = round(live * 1.004, 2)
            sell_rng_txt = f"${_fmt_price(sell_low)}~${_fmt_price(sell_high)}"
            red_lines.append(
                f"{sym} {ev['name']} {disp_tag}\n$ {_fmt_price(sell_low)}~${_fmt_price(sell_high)}\n{ev['label']}"
            )
            if not already_ran_today:
                cash += proceeds
                new_trades.append({
                    "timestamp": ts_now, "date": run_date, "action": act_txt, "symbol": sym,
                    "name": ev["name"], "strategy": strat, "price": live, "units": exit_units,
                    "shares": sell_shares, "amountTwd": proceeds, "realizedTwd": realized_twd,
                    "entryPrice": entry_price, "realizedPnlPct": net_pnl, "realizedUnitPct": unit_pnl,
                    "note": f"{ev['label']} {ev['note']} 扣3折稅費".strip(),
                    "configVersion": str(mh.get("configVersion") or cfg_ver), "snapshotJson": exit_snap,
                })
                if exit_half and rem_shares > 0:
                    mh2 = dict(mh)
                    mh2.update({
                        "shares": rem_shares, "costBasis": round(cost_basis - alloc_cost),
                        "units": round(units - exit_units, 2), "trimmed": True,
                        "highSince": round(high_since, 2), "lowSince": round(low_since, 2), "updatedAt": ts_now,
                    })
                    next_holdings.append(mh2)
            else:
                next_holdings.append(mh)
        else:
            net_unr = ev["pnlPct"] - rt_cost_pct
            grn_compact.append(f"{ev['name']}({net_unr:+.0f}%)")
            mh2 = dict(mh)
            mh2.update({"shares": shares, "costBasis": round(cost_basis), "highSince": round(high_since, 2), "lowSince": round(low_since, 2), "updatedAt": ts_now})
            next_holdings.append(mh2)

    # 2. Mark-to-market equity & dynamic budget check
    held_mv_after_exits = sum(
        int(_safe_float(mh.get("shares")) or 0) * float(bundles[str(mh["symbol"]).upper()]["livePrice"])
        for mh in next_holdings if str(mh["symbol"]).upper() in bundles
    )
    equity_mid = cash + held_mv_after_exits
    max_allowed_mv = equity_mid * max_exposure
    budget_avail = max(0.0, min(cash, max_allowed_mv - held_mv_after_exits))
    min_buy_twd = equity_mid * min_buy_pct
    target_per_pick = equity_mid * (0.05 if cooldown_active else 0.10)

    sector_counts: dict[str, int] = {}
    for mh in next_holdings:
        g = group_by_symbol.get(str(mh["symbol"]).upper(), "")
        if g:
            sector_counts[g] = sector_counts.get(g, 0) + 1

    held_syms = {str(x["symbol"]).upper() for x in next_holdings}
    max_slots = int(mp["maxPicksPerDay"]) if budget_avail >= min_buy_twd else 0
    cand_picks = select_daily_model_picks(
        regime_info["regime"], left_clean, rebound_all, right_all,
        held_syms, max_slots, sector_counts, group_by_symbol,
    )

    picks: list[dict[str, Any]] = []
    missed_today: list[dict[str, Any]] = []
    remaining_budget = budget_avail
    running_mv = held_mv_after_exits
    liq_capped_notes: list[str] = []

    for p in cand_picks:
        s = p["stock"]
        r = p["ranges"]
        g_name = group_by_symbol.get(s["symbol"], "")
        if remaining_budget < min_buy_twd:
            missed_today.append({"date": run_date, "symbol": s["symbol"], "name": s["name"], "strategy": p["strategy"], "score": p["score"], "entryMid": r["buyMid"], "reason": "水位或現金已滿", "configVersion": cfg_ver})
            continue
        projected_exp = (running_mv + min(target_per_pick, remaining_budget)) / equity_mid if equity_mid > 0 else 1.0
        if projected_exp > last2_thr + 1e-6 and p["score"] < last2_min_sc:
            missed_today.append({"date": run_date, "symbol": s["symbol"], "name": s["name"], "strategy": p["strategy"], "score": p["score"], "entryMid": r["buyMid"], "reason": "最後2成限S級", "configVersion": cfg_ver})
            continue
        # Liquidity participation cap: single order <= 10% of 5-day average daily turnover (TWD)
        vol5_lots = float(s.get("volAvg5") or 0.0)
        avg_turnover_twd = vol5_lots * 1000.0 * float(s["livePrice"])
        liq_cap_twd = (avg_turnover_twd * max_part_rate) if avg_turnover_twd > 0 else target_per_pick
        alloc = min(target_per_pick, remaining_budget, liq_cap_twd)
        if alloc < min_buy_twd:
            missed_today.append({"date": run_date, "symbol": s["symbol"], "name": s["name"], "strategy": p["strategy"], "score": p["score"], "entryMid": r["buyMid"], "reason": f"流動性不足(均額{_fmt_wan(avg_turnover_twd)})", "configVersion": cfg_ver})
            liq_capped_notes.append(f"{s['name']}(均額{_fmt_wan(avg_turnover_twd)})")
            continue
        buy_shares = int(math.floor(alloc / (r["buyMid"] * (1.0 + buy_fee_rate))))
        if buy_shares <= 0:
            continue
        actual_cost = round(buy_shares * r["buyMid"] * (1.0 + buy_fee_rate))
        if actual_cost > cash + 1:
            continue
        p_copy = dict(p)
        p_copy["shares"] = buy_shares
        p_copy["amountTwd"] = actual_cost
        p_copy["liqCapped"] = (liq_cap_twd < target_per_pick)
        picks.append(p_copy)
        remaining_budget -= actual_cost
        running_mv += buy_shares * float(s["livePrice"])

        if not already_ran_today:
            rs_clean = "·".join(_clean_reason(x) for x in s[{"left": "leftEval", "rebound": "reboundEval", "right": "rightEval"}[p["strategy"]]]["reasons"][:3])
            snap_json = _build_entry_snapshot(s, p["strategy"], regime_info, p["score"], p["tier"], p["isOutlier"], g_name, s["symbol"] in cyclical_set)
            cash -= actual_cost
            next_holdings.append({
                "symbol": s["symbol"], "name": s["name"], "strategy": p["strategy"],
                "entryDate": run_date, "entryPrice": r["buyMid"],
                "units": round(actual_cost / (equity_mid * 0.10), 2) if equity_mid > 0 else 1.0,
                "shares": buy_shares, "costBasis": actual_cost,
                "trimmed": False, "highSince": r["buyMid"], "lowSince": r["buyMid"],
                "lastAdjDate": "", "customStop": "", "reason": rs_clean, "configVersion": cfg_ver, "updatedAt": ts_now,
            })
            new_trades.append({
                "timestamp": ts_now, "date": run_date, "action": "買進", "symbol": s["symbol"],
                "name": s["name"], "strategy": p["strategy"], "price": r["buyMid"],
                "units": round(actual_cost / (equity_mid * 0.10), 2) if equity_mid > 0 else 1.0,
                "shares": buy_shares, "amountTwd": actual_cost, "realizedTwd": "",
                "entryPrice": r["buyMid"], "realizedPnlPct": "", "realizedUnitPct": "",
                "note": f"區間${_fmt_price(r['buyLow'])}~${_fmt_price(r['buyHigh'])} {buy_shares:,}股{' (流動性縮量)' if p_copy['liqCapped'] else ''}{' (破格)' if p['isOutlier'] else ''}{' (降檔)' if cooldown_active else ''}",
                "configVersion": cfg_ver, "snapshotJson": snap_json,
            })

    # Also capture top unpicked A/S candidates into MissedSignals (up to maxMissedPerDay) for counterfactual review
    picked_syms_all = {p["stock"]["symbol"] for p in picks} | held_syms
    pool_cur = {"left": left_clean, "rebound": rebound_all, "right": right_all}[regime_info["regime"]]
    pk_cur = {"left": "leftEval", "rebound": "reboundEval", "right": "rightEval"}[regime_info["regime"]]
    missed_syms_seen = {m["symbol"] for m in missed_today}
    for s in sorted(pool_cur, key=lambda x: -x[pk_cur]["score"]):
        if len(missed_today) >= max_missed_day:
            break
        if s["symbol"] in picked_syms_all or s["symbol"] in missed_syms_seen:
            continue
        if s[pk_cur]["score"] < mp["minPickScore"]:
            break
        r_m = calc_trade_ranges(regime_info["regime"], s["livePrice"], s["ma5"], s["ma20"])
        why = "漲停鎖死" if s["changePct"] >= limit_move else ("同產業上限" if sector_counts.get(group_by_symbol.get(s["symbol"], ""), 0) >= int(mp.get("maxPerSector", 2)) else "名額已滿")
        missed_today.append({"date": run_date, "symbol": s["symbol"], "name": s["name"], "strategy": regime_info["regime"], "score": s[pk_cur]["score"], "entryMid": r_m["buyMid"], "reason": why, "configVersion": cfg_ver})
        missed_syms_seen.add(s["symbol"])

    # Backfill 5/10/20 trading-day counterfactual returns on existing MissedSignals
    updated_missed: list[dict[str, Any]] = []
    for m in existing_missed:
        m2 = dict(m)
        sym = str(m2.get("symbol", "")).upper()
        ep = float(_safe_float(m2.get("entryMid")) or 0.0)
        sig_dt = str(m2.get("date") or "")
        b = bundles.get(sym)
        if b and ep > 0 and sig_dt:
            after_bars = [x for x in b["bars"] if x["date"] > sig_dt]
            if len(after_bars) >= 5 and _safe_float(m2.get("d5Pct")) is None:
                m2["d5Pct"] = round(((after_bars[4]["close"] - ep) / ep) * 100.0, 2)
            if len(after_bars) >= 10 and _safe_float(m2.get("d10Pct")) is None:
                m2["d10Pct"] = round(((after_bars[9]["close"] - ep) / ep) * 100.0, 2)
            if len(after_bars) >= 20 and _safe_float(m2.get("d20Pct")) is None:
                m2["d20Pct"] = round(((after_bars[19]["close"] - ep) / ep) * 100.0, 2)
        updated_missed.append(m2)
    if not already_ran_today:
        existing_m_keys = {(str(x.get("date", "")), str(x.get("symbol", "")).upper()) for x in updated_missed}
        for mt in missed_today:
            if (mt["date"], mt["symbol"]) not in existing_m_keys:
                updated_missed.append(mt)

    # Next-day fill/slippage verification on recent BUY trades
    slippage_updates: list[dict[str, Any]] = []
    for t in existing_trades:
        if t.get("action") != "買進" or str(t.get("date", "")) >= run_date:
            continue
        sym = str(t.get("symbol", "")).upper()
        ep = float(_safe_float(t.get("entryPrice")) or _safe_float(t.get("price")) or 0.0)
        b = bundles.get(sym)
        if b and ep > 0:
            day_bars = [x for x in b["bars"] if x["date"] == str(t.get("date", ""))]
            if day_bars:
                db = day_bars[0]
                slip_pct = round(((db["close"] - ep) / ep) * 100.0, 2)
                touched = (db["low"] <= ep <= db["high"])
                slippage_updates.append({"date": t.get("date"), "symbol": sym, "slippagePct": slip_pct, "touchedMid": touched})

    # 3. Final true TWD mark-to-market & performance stats
    all_trades = list(existing_trades) + list(new_trades)
    sell_trades = [t for t in all_trades if t.get("action") in ("賣一半", "出一半", "全出", "部分賣出", "出清")]
    realized_twd_sum = sum(float(_safe_float(t.get("realizedTwd")) or 0.0) for t in sell_trades)
    wins = sum(1 for t in sell_trades if (float(_safe_float(t.get("realizedPnlPct")) or 0.0)) > 0)
    win_rate_pct = round((wins / len(sell_trades)) * 100.0, 1) if sell_trades else 0.0
    gross_win_twd = sum(float(_safe_float(t.get("realizedTwd")) or 0.0) for t in sell_trades if (float(_safe_float(t.get("realizedTwd")) or 0.0)) > 0)
    gross_loss_twd = abs(sum(float(_safe_float(t.get("realizedTwd")) or 0.0) for t in sell_trades if (float(_safe_float(t.get("realizedTwd")) or 0.0)) < 0))
    if gross_loss_twd > 0 or gross_win_twd > 0:
        profit_factor = round(gross_win_twd / gross_loss_twd, 2) if gross_loss_twd > 0 else 99.9
    else:
        gw_u = sum(float(_safe_float(t.get("realizedUnitPct")) or 0.0) for t in sell_trades if (float(_safe_float(t.get("realizedUnitPct")) or 0.0)) > 0)
        gl_u = abs(sum(float(_safe_float(t.get("realizedUnitPct")) or 0.0) for t in sell_trades if (float(_safe_float(t.get("realizedUnitPct")) or 0.0)) < 0))
        profit_factor = round(gw_u / gl_u, 2) if gl_u > 0 else (99.9 if gw_u > 0 else 0.0)

    final_mv = sum(
        int(_safe_float(mh.get("shares")) or 0) * float(bundles[str(mh["symbol"]).upper()]["livePrice"])
        for mh in next_holdings if str(mh["symbol"]).upper() in bundles
    )
    final_equity = round(cash + final_mv)
    exposure_pct = round((final_mv / final_equity) * 100.0, 1) if final_equity > 0 else 0.0
    total_return_pct = round(((final_equity - init_cap) / init_cap) * 100.0, 2) if init_cap > 0 else 0.0
    realized_total_pct = round((realized_twd_sum / init_cap) * 100.0, 2) if init_cap > 0 else 0.0
    unrealized_total_pct = round(total_return_pct - realized_total_pct, 2)

    peak_equity = max(float(_safe_float(portfolio_state.get("peakEquity")) or init_cap), init_cap, float(final_equity))
    max_dd_pct = round(((final_equity - peak_equity) / peak_equity) * 100.0, 2) if peak_equity > 0 else 0.0
    rem_deploy_twd = round(max(0.0, min(cash, final_equity * max_exposure - final_mv)))

    mfe_list, mae_list = [], []
    for t in sell_trades:
        sj = t.get("snapshotJson")
        if sj and isinstance(sj, str) and sj.startswith("{"):
            try:
                d = json.loads(sj)
                if d.get("mfe") is not None:
                    mfe_list.append(float(d["mfe"]))
                if d.get("mae") is not None:
                    mae_list.append(float(d["mae"]))
            except Exception:
                pass
    avg_mfe = round(sum(mfe_list) / len(mfe_list), 2) if mfe_list else 0.0
    avg_mae = round(sum(mae_list) / len(mae_list), 2) if mae_list else 0.0

    bench_start_twse = float(_safe_float(portfolio_state.get("benchStartTwse")) or 0.0)
    if bench_start_twse <= 0 and existing_weeklies:
        bench_start_twse = float(_safe_float(existing_weeklies[0].get("benchTwse")) or 0.0)
    if bench_start_twse <= 0 and twse_price and twse_price > 0:
        bench_start_twse = float(twse_price)
    twse_ret_pct = round(((float(twse_price) - bench_start_twse) / bench_start_twse) * 100.0, 2) if (twse_price and bench_start_twse > 0) else 0.0
    alpha_twse_pct = round(total_return_pct - twse_ret_pct, 2)

    iso_y, iso_w, _ = dt.datetime.now(TW_TZ).isocalendar()
    week_key = f"{iso_y}-W{iso_w:02d}"
    weekly_row = {
        "weekKey": week_key, "date": run_date, "regime": regime_info["label"],
        "cashUnits": round((cash / final_equity) * 10.0, 1) if final_equity > 0 else 10.0,
        "heldUnits": round((final_mv / final_equity) * 10.0, 1) if final_equity > 0 else 0.0,
        "realizedTotalPct": realized_total_pct, "unrealizedTotalPct": unrealized_total_pct,
        "totalReturnPct": total_return_pct, "winRatePct": win_rate_pct,
        "closedTrades": len(sell_trades),
        "benchTwse": round(float(twse_price), 2) if twse_price else "",
        "alphaTwsePct": alpha_twse_pct,
        "profitFactor": profit_factor,
        "maxDrawdownPct": max_dd_pct,
        "avgMfePct": avg_mfe,
        "avgMaePct": avg_mae,
        "configVersion": cfg_ver,
        "note": f"淨值{_fmt_wan(final_equity)} 現金{_fmt_wan(cash)} | 同期加權{twse_ret_pct:+.2f}%",
    }
    next_state = {
        "initialCapital": round(init_cap),
        "cash": round(cash),
        "peakEquity": round(peak_equity),
        "benchStartTwse": round(bench_start_twse, 2) if bench_start_twse > 0 else 0,
        "lastRunDate": run_date,
    }
    return {
        "alreadyRanToday": already_ran_today,
        "cooldownActive": cooldown_active,
        "nextState": next_state,
        "nextHoldings": next_holdings,
        "newTrades": new_trades,
        "updatedMissed": updated_missed,
        "missedTodayCount": len(missed_today),
        "slippageChecks": len(slippage_updates),
        "liqCappedNotes": liq_capped_notes,
        "picks": picks,
        "redLines": red_lines,
        "yelLines": yel_lines,
        "grnCompact": grn_compact,
        "deferredLines": deferred_lines,
        "stats": {
            "initialCapital": round(init_cap), "equity": final_equity, "cash": round(cash),
            "marketValue": round(final_mv), "exposurePct": exposure_pct,
            "maxExposurePct": round(max_exposure * 100), "remDeployTwd": rem_deploy_twd,
            "targetPerPick": round(target_per_pick), "minBuyTwd": round(min_buy_twd),
            "realizedTotalPct": realized_total_pct, "unrealizedTotalPct": unrealized_total_pct,
            "totalReturnPct": total_return_pct, "winRatePct": win_rate_pct,
            "closedTrades": len(sell_trades), "twseRetPct": twse_ret_pct,
            "alphaTwsePct": alpha_twse_pct, "profitFactor": profit_factor,
            "maxDrawdownPct": max_dd_pct, "avgMfePct": avg_mfe, "avgMaePct": avg_mae,
            "rtCostPct": rt_cost_pct,
        },
        "weeklyRow": weekly_row,
    }


def sync_model_to_sheets(api_url: str, sync_payload: dict[str, Any]) -> bool:
    if not api_url:
        return False
    # Extract key query param from HOLDINGS_API_URL (?key=...)
    key_m = re.search(r"[?&]key=([^&]+)", api_url)
    base_url = api_url.split("?")[0]
    body_obj = dict(sync_payload)
    body_obj["action"] = "syncModel"
    if key_m:
        body_obj["key"] = key_m.group(1)
    body = json.dumps(body_obj, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        base_url, data=body, method="POST",
        headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            txt = resp.read().decode("utf-8", "ignore")
            ok = '"ok":true' in txt.replace(" ", "").lower()
            print(f"Sheets syncModel HTTP {resp.status} ok={ok} resp={txt[:140]}")
            return ok
    except Exception as exc:
        print(f"Warning: failed to sync model portfolio to Sheets ({exc})")
        return False


def fetch_forward_pe_map(targets: list[tuple[str, str, float]]) -> dict[str, dict[str, Any]]:
    """Fetch real institutional consensus Forward PE from Yahoo Finance (cookie + crumb).

    targets: list of (symbol, market, live_price). Only called for the 0-3 final daily picks.
    Returns {symbol: {"forwardPe": float|None, "forwardEps": float|None, "analysts": int|None, "source": "yahoo"}}.
    Gracefully returns {} or omits uncovered small caps (no fabricated estimates).
    """
    if not targets:
        return {}
    browser_ua = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
    )
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    opener.addheaders = [("User-Agent", browser_ua), ("Accept", "*/*")]

    crumb = ""
    for crumb_host in ("query1.finance.yahoo.com", "query2.finance.yahoo.com"):
        try:
            try:
                opener.open("https://fc.yahoo.com", timeout=10).read()
            except Exception:
                pass
            raw_c = opener.open(f"https://{crumb_host}/v1/test/getcrumb", timeout=10).read().decode("utf-8", "ignore").strip()
            if raw_c and "{" not in raw_c and "<" not in raw_c:
                crumb = raw_c
                break
        except Exception:
            continue
    if not crumb:
        print("Warning: Yahoo Finance crumb unavailable; Forward PE will show '-'.")
        return {}

    crumb_q = urllib.parse.quote(crumb, safe="")
    out: dict[str, dict[str, Any]] = {}
    for sym, market, live_price in targets:
        primary_sfx = ".TWO" if market == "TPEX" else ".TW"
        alt_sfx = ".TW" if primary_sfx == ".TWO" else ".TWO"
        entry: dict[str, Any] = {"forwardPe": None, "forwardEps": None, "analysts": None, "source": "yahoo"}
        got_data = False
        for sfx in (primary_sfx, alt_sfx):
            if got_data:
                break
            y_sym = f"{sym}{sfx}"
            for host in ("query1.finance.yahoo.com", "query2.finance.yahoo.com"):
                url = (
                    f"https://{host}/v10/finance/quoteSummary/{urllib.parse.quote(y_sym, safe='.')}"
                    f"?modules=defaultKeyStatistics,summaryDetail,earningsTrend&crumb={crumb_q}"
                )
                try:
                    raw = opener.open(url, timeout=12).read().decode("utf-8")
                    data = json.loads(raw)
                    results = (data.get("quoteSummary") or {}).get("result") or []
                    if not results:
                        continue
                    res = results[0]
                    ks = res.get("defaultKeyStatistics") or {}
                    sd = res.get("summaryDetail") or {}
                    fwd_eps = _safe_float((ks.get("forwardEps") or {}).get("raw"))
                    fwd_pe_api = _safe_float((ks.get("forwardPE") or {}).get("raw")) or _safe_float((sd.get("forwardPE") or {}).get("raw"))
                    fwd_pe = None
                    if live_price and live_price > 0 and fwd_eps and fwd_eps > 0.01:
                        cand = live_price / fwd_eps
                        if 0 < cand < 250:
                            fwd_pe = round(cand, 1)
                    elif fwd_pe_api and 0 < fwd_pe_api < 250:
                        fwd_pe = round(fwd_pe_api, 1)
                    analysts = None
                    for tr in ((res.get("earningsTrend") or {}).get("trend") or []):
                        if tr.get("period") == "+1y":
                            na = _safe_float(((tr.get("earningsEstimate") or {}).get("numberOfAnalysts") or {}).get("raw"))
                            if na is not None and na > 0:
                                analysts = int(na)
                            break
                    entry = {
                        "forwardPe": fwd_pe,
                        "forwardEps": round(fwd_eps, 2) if fwd_eps is not None else None,
                        "analysts": analysts,
                        "source": "yahoo",
                    }
                    got_data = True
                    break
                except urllib.error.HTTPError as exc:
                    if exc.code == 404:
                        break  # try alternate suffix
                    continue
                except Exception:
                    continue
        out[sym] = entry
    return out


def build_model_message(
    regime_info: dict[str, str],
    bench_label: str,
    sim: dict[str, Any],
    show_weekly: bool = False,
    fwd_pe_map: dict[str, dict[str, Any]] | None = None,
) -> str:
    mmdd = dt.datetime.now(TW_TZ).strftime("%m/%d")
    st = sim["stats"]
    parts = [f"🍱 午報 {mmdd}\n• {regime_info['label']}"]

    # Today's buy list (stock + price range + top 1-2 strongest reasons + PE / Forward PE)
    picks = sim["picks"]
    if not picks:
        parts.append("🎯 今日買進\n無（觀望）")
    else:
        eval_key_map = {"left": "leftEval", "rebound": "reboundEval", "right": "rightEval"}
        blocks = []
        for p in picks:
            s = p["stock"]
            r = p["ranges"]
            tag = " (破格)" if p["isOutlier"] else ""
            rs_top = [_clean_reason(x) for x in s[eval_key_map[p["strategy"]]]["reasons"][:2]]
            rs_txt = "·".join(rs_top) if rs_top else "多因子達標"
            pe_txt = f"{s['currentPe']:.1f}x" if s.get("currentPe") is not None else "-"
            fwd_info = (fwd_pe_map or {}).get(s["symbol"]) or {}
            fwd_pe = fwd_info.get("forwardPe")
            fwd_txt = f"{fwd_pe:.1f}x" if fwd_pe is not None else "-"
            pe_line = f"PE {pe_txt}｜前瞻 {fwd_txt}"
            blocks.append(f"{s['symbol']} {s['name']}{tag}\n$ {_fmt_price(r['buyLow'])}~${_fmt_price(r['buyHigh'])}\n{rs_txt}\n{pe_line}")
        parts.append("🎯 今日買進\n" + "\n\n".join(blocks))

    # Today's sell list (stock + half/all + price range + exact trigger reason)
    r_l, y_l, d_l = sim["redLines"], sim["yelLines"], sim.get("deferredLines", [])
    sells = r_l + y_l
    if sells or d_l:
        s_blocks = []
        for dl in d_l:
            s_blocks.append(dl)
        s_blocks.extend(sells)
        parts.append("📤 今日賣出\n" + "\n\n".join(s_blocks))
    else:
        parts.append("📤 今日賣出\n無")

    if show_weekly:
        parts.append(
            f"📈 週結算\n• 總報酬 {st['totalReturnPct']:+.2f}%\n• 勝率 {st['winRatePct']:.0f}%"
        )

    msg = "\n\n".join(parts)
    if len(msg) > 4500:
        msg = msg[:4450] + "\n...(已截斷)"
    return msg


def send_line_push(token: str, user_id: str, text: str) -> None:
    body = json.dumps({
        "to": user_id,
        "messages": [{"type": "text", "text": text[:4900]}],
    }).encode("utf-8")
    req = urllib.request.Request(
        LINE_PUSH_URL,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        print(f"LINE push to {user_id[:6]}... HTTP {resp.status}")


def main() -> int:
    dry_run = "--dry-run" in sys.argv
    force_weekly = "--weekly" in sys.argv or os.environ.get("FORCE_WEEKLY", "0") == "1"
    force_send = os.environ.get("FORCE_SEND", "0") == "1"

    # Safety guard: never send automatic lunch alerts outside configured Asia/Taipei window
    lw = CFG.get("lunchWindow", {})
    win_start = lw.get("startHour", 11) * 60 + lw.get("startMinute", 30)
    win_end = lw.get("endHour", 13) * 60 + lw.get("endMinute", 35)
    now_tw = dt.datetime.now(TW_TZ)
    mins_tw = now_tw.hour * 60 + now_tw.minute
    if not (win_start <= mins_tw <= win_end) and not force_send and not dry_run:
        print(f"Outside lunch window ({lw.get('startHour',11):02d}:{lw.get('startMinute',30):02d}-{lw.get('endHour',13):02d}:{lw.get('endMinute',35):02d} Asia/Taipei, now={now_tw.strftime('%H:%M')}); skipping automatic push.")
        return 0

    is_open, latest_date = check_taiwan_market_open()
    print(f"Taiwan today={tw_today_str()}, latest 2330 bar={latest_date}, market_open={is_open}")
    if not is_open and not force_send and not dry_run:
        print("Taiwan stock market appears closed today; skipping LINE alert.")
        return 0

    # Load subscribers & autonomous model portfolio state from Google Sheets
    api_url = os.environ.get("HOLDINGS_API_URL", "").strip()
    default_uid = os.environ.get("LINE_USER_ID", "").strip()
    users: list[dict[str, Any]] = []
    portfolio_state: dict[str, Any] = {}
    model_holdings: list[dict[str, Any]] = []
    model_trades: list[dict[str, Any]] = []
    weekly_reports: list[dict[str, Any]] = []
    missed_signals: list[dict[str, Any]] = []
    has_model_schema = False

    if "--sample-multi" in sys.argv:
        users = [{"userId": "U_DEMO_A", "nickname": "阿信", "active": True, "notifyMode": "daily"}]
        has_model_schema = True
        portfolio_state = {"initialCapital": 20000000, "cash": 14100000, "peakEquity": 20400000, "benchStartTwse": 37271.13}
        model_holdings = [
            {"symbol": "3189", "name": "景碩", "strategy": "right", "entryDate": "2026-12-01", "entryPrice": 370.0, "units": 1.0, "shares": 5400, "costBasis": 1998854, "trimmed": False, "highSince": 420.0, "lowSince": 350.0, "configVersion": "1.5.0"},
            {"symbol": "2330", "name": "台積電", "strategy": "rebound", "entryDate": "2026-12-10", "entryPrice": 1900.0, "units": 1.0, "shares": 1052, "costBasis": 1999655, "trimmed": False, "highSince": 2120.0, "lowSince": 1880.0, "configVersion": "1.5.0"},
            {"symbol": "6532", "name": "瑞耘", "strategy": "left", "entryDate": "2026-11-20", "entryPrice": 62.0, "units": 1.0, "shares": 32244, "costBasis": 1999983, "trimmed": False, "highSince": 76.0, "lowSince": 60.5, "configVersion": "1.5.0"},
        ]
        model_trades = [
            {"date": "2026-12-05", "action": "賣一半", "symbol": "2376", "realizedPnlPct": 13.61, "realizedUnitPct": 6.81, "realizedTwd": 136100, "snapshotJson": '{"mfe":15.2,"mae":-1.1}'},
            {"date": "2026-12-12", "action": "全出", "symbol": "3037", "realizedPnlPct": -6.39, "realizedUnitPct": -6.39, "realizedTwd": -127800, "snapshotJson": '{"mfe":2.4,"mae":-6.4}'},
        ]
        weekly_reports = [
            {"weekKey": "2026-W51", "totalReturnPct": 0.42, "benchTwse": 37271.13},
        ]
    else:
        api_data = fetch_multi_user_data(api_url) if api_url else None
        if api_data is not None:
            users = [u for u in api_data["users"] if u.get("active", True)]
            has_model_schema = api_data["hasModelSchema"]
            portfolio_state = api_data["portfolioState"]
            model_holdings = api_data["modelHoldings"]
            model_trades = api_data["modelTrades"]
            weekly_reports = api_data["weeklyReports"]
            missed_signals = api_data["missedSignals"]
            print(f"Loaded Sheets: {len(users)} user(s), modelSchema={has_model_schema}, cash={portfolio_state.get('cash')}, modelHoldings={len(model_holdings)}, modelTrades={len(model_trades)}, missed={len(missed_signals)}")
            if not users and default_uid:
                users = [{"userId": default_uid, "nickname": "", "active": True, "notifyMode": "daily"}]
        else:
            if api_url:
                print("Warning: HOLDINGS_API_URL unreachable or invalid; using single default user.")
            uid = default_uid or "U_DEFAULT"
            users = [{"userId": uid, "nickname": "", "active": True, "notifyMode": "daily"}]

    # Watchlist decrypt (strictly in memory)
    name_map: dict[str, str] = {}
    market_map: dict[str, str] = {}
    groups: list[dict[str, Any]] = []
    pass_env = os.environ.get("AHWINGO_PASS", "").strip()
    if pass_env:
        try:
            name_map, market_map, groups = decrypt_watchlist_in_memory(pass_env)
            print(f"Decrypted watchlist in memory: {len(name_map)} symbols, {len(groups)} groups, {len(market_map)} market tags.")
        except Exception as exc:
            print(f"Warning: failed to decrypt watchlist ({exc})")

    # Fetch BOTH official benchmark indices WITH full closes for Market Regime detection
    b_syms = CFG.get("benchmarkSymbols") or {"TWSE": "TWS:TSE01:INDEX", "TPEX": "TWS:OTC01:INDEX"}
    twse_data = fetch_index_data(b_syms["TWSE"])
    tpex_data = fetch_index_data(b_syms["TPEX"])
    twse_chg = twse_data["changePct"] if twse_data else 0.0
    tpex_chg = tpex_data["changePct"] if tpex_data else 0.0
    bench_parts = []
    if twse_data:
        bench_parts.append(f"加權{twse_chg:+.1f}%")
    if tpex_data:
        bench_parts.append(f"櫃買{tpex_chg:+.1f}%")
    bench_label = " ".join(bench_parts)
    regime_info = detect_market_regime(
        twse_data["closes"] if twse_data else [],
        tpex_data["closes"] if tpex_data else [],
    )
    print(f"Benchmarks: {bench_label or 'unavailable'} | Regime: {regime_info['label']}")

    # Fetch market bundles ONCE for watchlist + model holdings
    target_syms = sorted(set(list(name_map.keys()) + [str(h["symbol"]).upper() for h in model_holdings]))
    bundles: dict[str, dict[str, Any]] = {}
    if target_syms:
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
            futs = {ex.submit(fetch_stock_bundle, s, name_map.get(s, "")): s for s in target_syms}
            for fut in concurrent.futures.as_completed(futs):
                sym = futs[fut]
                try:
                    b = fut.result()
                    if b:
                        bundles[sym] = b
                except Exception:
                    pass
    print(f"Fetched {len(bundles)} / {len(target_syms)} stock bundles.")

    # Sector jet detection
    jet_syms: set[str] = set()
    for g in groups:
        syms = g.get("symbols") or []
        chgs = [bundles[s]["changePct"] for s in syms if s in bundles]
        if chgs and (sum(chgs) / len(chgs)) >= 3.0:
            jet_syms.update(syms)

    jet_min_chg = CFG.get("scoring", {}).get("right", {}).get("jetMinStockChg", 2.0)

    # Analyze all ONCE (TWSE vs 加權, TPEx vs 櫃買)
    analyzed: dict[str, dict[str, Any]] = {}
    left_clean, rebound_all, right_all = [], [], []
    for sym, b in bundles.items():
        mkt = "TPEX" if market_map.get(sym) == "TPEX" else "TWSE"
        b_chg = tpex_chg if mkt == "TPEX" else twse_chg
        a = analyze_stock(b, b_chg, mkt)
        if not a:
            continue
        if sym in jet_syms and a["changePct"] >= jet_min_chg and a["closeToday"] >= a["ma5"]:
            a["matchesJet"] = True
        a["leftEval"] = score_left(a)
        a["reboundEval"] = score_rebound(a)
        a["rightEval"] = score_right(a)
        analyzed[sym] = a
        if sym in name_map:
            if a["isLeft"] and not get_risk_flags(a):
                left_clean.append(a)
            if a["isRebound"]:
                rebound_all.append(a)
            if a["isRight"] or a["matchesJet"]:
                right_all.append(a)

    # Primary sector & cyclical sets
    group_by_symbol: dict[str, str] = {}
    cyclical_set: set[str] = set(CFG.get("cyclicalSymbols") or [])
    cyc_groups = set(CFG.get("cyclicalGroups") or [])
    for g in groups:
        g_name = str(g.get("name") or "")
        for s in (g.get("symbols") or []):
            if s not in group_by_symbol:
                group_by_symbol[s] = g_name
            if g_name in cyc_groups:
                cyclical_set.add(s)

    # Fetch official TWSE/TPEx ex-dividend schedules (catches normal 3%-8% cash dividends)
    ex_div_map = fetch_official_ex_div_map()
    print(f"Official ex-div entries loaded: {sum(len(v) for v in ex_div_map.values())} events ({len(ex_div_map)} symbols).")

    # Step autonomous real-capital (2,000萬) portfolio ledger (v1.7)
    run_date = tw_today_str()
    is_friday = (now_tw.isoweekday() == 5)
    show_weekly = is_friday or force_weekly
    sim = step_model_portfolio(
        run_date, regime_info, portfolio_state, model_holdings, model_trades, weekly_reports,
        missed_signals, ex_div_map, group_by_symbol, cyclical_set,
        twse_data["price"] if twse_data else None,
        tpex_data["price"] if tpex_data else None,
        bundles, analyzed, left_clean, rebound_all, right_all,
    )

    fwd_targets = [
        (p["stock"]["symbol"], p["stock"].get("market", "TWSE"), float(p["stock"]["livePrice"]))
        for p in sim["picks"]
    ]
    fwd_pe_map = fetch_forward_pe_map(fwd_targets)
    if fwd_pe_map:
        print("Forward PE:", {k: v.get("forwardPe") for k, v in fwd_pe_map.items()})
    msg = build_model_message(regime_info, bench_label, sim, show_weekly=show_weekly, fwd_pe_map=fwd_pe_map)

    # Sync updated portfolio state/holdings/trades/missed/weekly report back to Google Sheets
    if not dry_run and api_url:
        if has_model_schema:
            sync_model_to_sheets(api_url, {
                "runDate": run_date,
                "portfolioState": sim["nextState"],
                "modelHoldings": sim["nextHoldings"],
                "newTrades": sim["newTrades"],
                "missedSignals": sim["updatedMissed"][-200:],
                "weeklyReport": sim["weeklyRow"] if show_weekly else None,
            })
        else:
            print("Note: Google Sheets Apps Script is still v1 (no modelHoldings tab yet). Paste v2 Apps Script to enable auto paper-trading ledger!")

    token = os.environ.get("LINE_CHANNEL_ACCESS_TOKEN", "").strip()
    if not dry_run and not token:
        print("Error: LINE_CHANNEL_ACCESS_TOKEN secret is missing.", file=sys.stderr)
        return 1

    sent_cnt = 0
    failed_cnt = 0
    if dry_run:
        print(f"\n=== DRY RUN MODEL REPORT (len={len(msg)}, weekly={show_weekly}, alreadyRan={sim['alreadyRanToday']}) ===")
        print(msg)
        sent_cnt = 1
    else:
        for u in users:
            uid = str(u.get("userId", "")).strip()
            if not uid or uid in ("U_DEFAULT", "U_SAMPLE"):
                continue
            nick = str(u.get("nickname", "") or "").strip()
            try:
                send_line_push(token, uid, msg)
                sent_cnt += 1
            except Exception as exc:
                print(f"Error pushing to {nick or uid[:6]}: {exc}", file=sys.stderr)
                failed_cnt += 1

    print(f"Done. sent={sent_cnt}, failed={failed_cnt}, newTrades={len(sim['newTrades'])}, equity={sim['stats']['equity']}, cash={sim['stats']['cash']}")
    return 0 if (failed_cnt == 0 or sent_cnt > 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
