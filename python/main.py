#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Vipshop captcha login protocol chain, Python stdlib-first version.

Flow: postLogin -> captchaFlowData -> getURL -> getImage(q/a) -> YunMa -> check(ticket) -> postLogin(ticket).
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import math
import os
import random
import secrets
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
import zlib
from pathlib import Path

LOGIN_URL = "https://passport.vip.com/login?whereFrom=vipotd&src=https%3A%2F%2Fe.vip.com%2Fmain.html"
UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36"
API_KEY = "70f71280d5d547b2a7bb370a529aeea1"
SKEY = "3c5ad16dbc06cd16ae1fd3344d87f16b"
PARAM_SECRET = "00e5358a4ddd6be5d5212c01b42c4967"
SIGN_SECRET = "ea6f62dad8ee40638832f3bd125f1a37"
WAP_API_KEY = "8cec5243ade04ed3a02c5972bcda0d3f"
WAP_SIGN_SECRET = "d97f3d38280d4c64a55c48a8f589907a"
BOOTSTRAP_VERSION = "vsc-3025eccc.js"
DEFAULT_YUNMA_TYPE = "30026"


def md5_hex(s: str) -> str:
    return hashlib.md5(str(s).encode()).hexdigest()


def sha1_hex(s: str) -> str:
    return hashlib.sha1(str(s).encode()).hexdigest()


def rand_hex(nbytes: int) -> str:
    return secrets.token_hex(nbytes)


def encode_form(data: dict) -> bytes:
    return urllib.parse.urlencode({k: "" if v is None else str(v) for k, v in data.items()}).encode()


def pkcs7_pad(b: bytes, block: int = 16) -> bytes:
    n = block - (len(b) % block)
    return b + bytes([n]) * n


def aes_128_cbc_encrypt(plain: bytes, key: bytes, iv: bytes) -> bytes:
    try:
        from Crypto.Cipher import AES  # type: ignore

        return AES.new(key, AES.MODE_CBC, iv).encrypt(pkcs7_pad(plain))
    except Exception:
        # Local fallback used in this workspace. For Windows portability, install pycryptodome.
        proc = subprocess.run(
            ["openssl", "enc", "-aes-128-cbc", "-K", key.hex(), "-iv", iv.hex(), "-nosalt"],
            input=plain,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        return proc.stdout


def vip_encrypt_params(params: dict) -> str:
    safe_chars = "-_.!~*'()"
    plain = "&".join(
        f"{k}={urllib.parse.quote('' if v is None else str(v), safe=safe_chars)}" for k, v in params.items()
    ).encode()
    iv = secrets.token_bytes(16)
    key = hashlib.md5(PARAM_SECRET.encode()).digest()
    ciphertext = aes_128_cbc_encrypt(plain, key, iv)
    return base64.b64encode(iv + ciphertext).decode()


class CookieJar:
    def __init__(self) -> None:
        self.map: dict[str, str] = {}

    def set(self, name: str, value: str) -> None:
        self.map[name] = value

    def get(self, name: str, default: str = "") -> str:
        return self.map.get(name, default)

    def update_from_headers(self, headers) -> None:
        values = []
        if hasattr(headers, "get_all"):
            values = headers.get_all("Set-Cookie") or []
        else:
            v = headers.get("Set-Cookie") if headers else None
            values = [v] if v else []
        for h in values:
            first = str(h).split(";", 1)[0]
            if "=" in first:
                k, v = first.split("=", 1)
                if k.strip():
                    self.map[k.strip()] = v

    def merge_cookie_string(self, cookie_string: str) -> None:
        for part in str(cookie_string or "").split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                if k:
                    self.set(k, v)

    def merge_object(self, obj: dict) -> None:
        for k, v in (obj or {}).items():
            if v not in (None, ""):
                self.set(str(k), str(v))

    def header(self) -> str:
        return "; ".join(f"{k}={v}" for k, v in self.map.items())


def init_synthetic_cookies(jar: CookieJar, login_url: str) -> None:
    ts = int(time.time() * 1000)
    qs = urllib.parse.parse_qs(urllib.parse.urlparse(login_url).query)
    src = qs.get("src", [""])[0]
    if src and not jar.get("vipshop_passport_src"):
        jar.set("vipshop_passport_src", urllib.parse.quote(src, safe=""))
    if not jar.get("mars_pid"):
        jar.set("mars_pid", "0")
    if not jar.get("mars_cid"):
        jar.set("mars_cid", f"{ts}_{rand_hex(16)}")
    if not jar.get("mars_sid"):
        jar.set("mars_sid", rand_hex(16))
    if not jar.get("visit_id"):
        jar.set("visit_id", rand_hex(16).upper())
    if not jar.get("sfl_d"):
        jar.set("sfl_d", "0")
    if not jar.get("tfs_c"):
        jar.set("tfs_c", "1")
    if not jar.get("pg_session_no"):
        jar.set("pg_session_no", "1")
    if not jar.get("vip_tracker_source_from"):
        jar.set("vip_tracker_source_from", "")


def vip_auth(url: str, params: dict, jar: CookieJar, sign_secret: str = SIGN_SECRET, cid_first: bool = False) -> str:
    parsed = urllib.parse.urlparse(url)
    merged = dict(params)
    for k, v in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
        merged[k] = v
    hash_input = "&".join(f"{k}={merged.get(k, '')}" for k in sorted(merged) if k != "api_key")
    hash_param = sha1_hex(hash_input)
    api = parsed.path + (("?" + parsed.query) if parsed.query else "")
    cookie_part = (jar.get("mars_cid") + jar.get("mars_sid")) if cid_first else (jar.get("mars_sid") + jar.get("mars_cid"))
    sign = sha1_hex(api + hash_param + cookie_part + sign_secret)
    return "OAuth api_sign=" + sign


class Session:
    def __init__(self) -> None:
        self.jar = CookieJar()

    def request(self, url: str, method: str = "GET", data: dict | bytes | None = None, headers: dict | None = None) -> tuple[int, bytes]:
        h = dict(headers or {})
        if self.jar.header():
            h["Cookie"] = self.jar.header()
        body = None
        if data is not None:
            body = data if isinstance(data, (bytes, bytearray)) else encode_form(data)
        req = urllib.request.Request(url, data=body, headers=h, method=method)
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read()
            self.jar.update_from_headers(resp.headers)
            return resp.status, raw

EDGE_COOKIE_ALLOW = {
    "mars_pid", "mars_cid", "mars_sid", "visit_id", "_jzqco", "sfl_d", "tfs_c", "pg_session_no",
    "vip_tracker_source_from", "vip_sec_fp_vvid", "vip_sec_fp_smtoken", "tfs_fp_token",
    "vip_sec_fp_wtk", "tfs_fp_timestamp", "smidV2", "VIP_QR_FIRST", "VipCI_te",
    "fdc_area_id", "pc_fdc_area_id", "pc_fdc_source_ip", "vip_city_code",
    "vip_province", "vip_wh", "vip_ipver", "vipshop_passport_src",
}


def should_import_edge_cookie(name: str) -> bool:
    return name in EDGE_COOKIE_ALLOW or name.startswith(".thumbcache_")


def decrypt_edge_cookie(host: str, value: str, encrypted_value: bytes, password: str) -> str:
    if value:
        return value
    enc = encrypted_value or b""
    if enc[:3] in (b"v10", b"v11"):
        enc = enc[3:]
    key = hashlib.pbkdf2_hmac("sha1", password.encode(), b"saltysalt", 1003, 16)
    iv = b" " * 16
    proc = subprocess.run(
        ["openssl", "enc", "-aes-128-cbc", "-d", "-K", key.hex(), "-iv", iv.hex(), "-nopad"],
        input=enc, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
    )
    pt = proc.stdout
    if pt:
        pad = pt[-1]
        if 0 < pad <= 16:
            pt = pt[:-pad]
    host_hash = hashlib.sha256(host.encode()).digest()
    if pt.startswith(host_hash):
        pt = pt[32:]
    return pt.decode("utf-8", errors="replace")


def load_edge_vip_cookies(profile: str | None = None) -> dict[str, str]:
    base = Path.home() / "Library/Application Support/Microsoft Edge"
    profiles = [p for p in [profile, "Profile 1", "Default"] if p]
    cookie_db = None
    for prof in profiles:
        for rel in ["Cookies", "Network/Cookies"]:
            path = base / prof / rel
            if path.exists():
                cookie_db = path
                break
        if cookie_db:
            break
    if not cookie_db:
        raise RuntimeError("Microsoft Edge Cookies DB not found")
    password = subprocess.check_output(["security", "find-generic-password", "-w", "-s", "Microsoft Edge Safe Storage"], text=True).strip()
    tmp = Path(tempfile.gettempdir()) / f"edge-cookies-{os.getpid()}-{secrets.token_hex(4)}.sqlite"
    shutil.copy2(cookie_db, tmp)
    out: dict[str, str] = {}
    try:
        con = sqlite3.connect(str(tmp))
        rows = con.execute("select host_key,name,value,encrypted_value from cookies where host_key like '%vip.com%'").fetchall()
        con.close()
        for host, name, value, encrypted_value in rows:
            if not should_import_edge_cookie(name):
                continue
            val = decrypt_edge_cookie(host, value, encrypted_value, password)
            if val and all(ord(ch) <= 255 for ch in val):
                out[name] = val
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass
    return out


def load_cookie_file(path: str) -> dict[str, str]:
    text = Path(path).read_text().strip()
    if not text:
        return {}
    if text.startswith("{"):
        return {str(k): str(v) for k, v in json.loads(text).items()}
    obj = {}
    for part in text.split(";"):
        if "=" in part:
            k, v = part.strip().split("=", 1)
            obj[k] = v
    return obj


def fingerprint_data(jar: CookieJar) -> dict:
    return {
        "type": ["browser", "screen", "mars", "bootstrap"],
        "browser": {"ua": UA},
        "screen": {"width": 1920, "height": 1243},
        "mars": {"cid": jar.get("mars_cid")},
        "bootstrap": {"version": BOOTSTRAP_VERSION},
    }


def secret_time_point(points_join: str) -> int:
    head = str(points_join)[:16]
    try:
        tail = int(head) % 991
    except ValueError:
        tail = random.randint(992, 995)
    return int(time.time()) * 1000 + tail


def post_login(sess: Session, login_url: str, username: str, password: str, captcha_id: str = "", captcha_ticket: str = "") -> dict:
    where_from = urllib.parse.parse_qs(urllib.parse.urlparse(login_url).query).get("whereFrom", [""])[0]
    origin = {
        "loginName": username,
        "password": md5_hex(password),
        "remUser": 0,
        "whereFrom": where_from,
        "captchaId": captcha_id,
        "captchaTicket": captcha_ticket,
        "api_key": API_KEY,
    }
    body = {
        "api_key": API_KEY,
        "pc_eversion": 1,
        "skey": SKEY,
        "pc_edata": vip_encrypt_params(origin),
    }
    url = "https://passport.vip.com/login/postLogin"
    headers = {
        "Accept": "application/json, text/javascript, */*; q=0.01",
        "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
        "Origin": "https://passport.vip.com",
        "Referer": login_url,
        "User-Agent": UA,
        "X-Requested-With": "XMLHttpRequest",
        "Authorization": vip_auth(url, body, sess.jar),
        "sec-ch-ua": '"Not/A)Brand";v="99", "Chromium";v="148"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"macOS"',
    }
    _, raw = sess.request(url, "POST", body, headers)
    return json.loads(raw.decode())


def captcha_get_url(sess: Session, flow: dict) -> tuple[str, dict]:
    template_id = f"{flow['templateId']}?v={int(time.time() * 1000)}"
    body = {
        "v": 1,
        "source": 0,
        "captchaId": flow["captchaId"],
        "captchaType": flow["captchaType"],
        "data": json.dumps(fingerprint_data(sess.jar), separators=(",", ":"), ensure_ascii=False),
        "templateId": template_id,
        "language": "",
    }
    headers = {
        "Accept": "text/javascript, text/html, application/xml, text/xml, */*",
        "Content-Type": "application/x-www-form-urlencoded",
        "Origin": "https://passport.vip.com",
        "Referer": "https://passport.vip.com/",
        "User-Agent": UA,
        "sec-ch-ua": '"Not/A)Brand";v="99", "Chromium";v="148"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"macOS"',
    }
    _, raw = sess.request("https://captcha-pc.vip.com/getURL", "POST", body, headers)
    js = json.loads(raw.decode())
    if js.get("code") != 0:
        raise RuntimeError(f"getURL failed: {js}")
    return template_id, js["data"]


def download_image(sess: Session, captcha_type: str | int, image_id: str, out: Path) -> bytes:
    url = "https://captcha-pc.vip.com/getImage?" + urllib.parse.urlencode(
        {"v": 1, "captchaType": captcha_type, "imageId": image_id}
    )
    headers = {"Accept": "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8", "Referer": "https://passport.vip.com/", "User-Agent": UA}
    _, raw = sess.request(url, "GET", None, headers)
    out.write_bytes(raw)
    return raw


def png_read_rgba(path: Path) -> tuple[int, int, list[bytes]]:
    data = path.read_bytes()
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("not png")
    pos, w, h, bit, color, idat = 8, 0, 0, 0, 0, b""
    while pos < len(data):
        ln = struct.unpack(">I", data[pos : pos + 4])[0]; pos += 4
        typ = data[pos : pos + 4]; pos += 4
        chunk = data[pos : pos + ln]; pos += ln + 4
        if typ == b"IHDR":
            w, h, bit, color, comp, filt, inter = struct.unpack(">IIBBBBB", chunk)
            if bit != 8 or color not in (2, 6) or inter != 0:
                raise ValueError("unsupported png")
        elif typ == b"IDAT":
            idat += chunk
        elif typ == b"IEND":
            break
    bpp = 4 if color == 6 else 3
    raw = zlib.decompress(idat)
    stride = w * bpp
    rows, prev, i = [], bytearray(stride), 0
    for _ in range(h):
        f = raw[i]; i += 1
        cur = bytearray(raw[i : i + stride]); i += stride
        for x in range(stride):
            a = cur[x - bpp] if x >= bpp else 0
            b = prev[x]
            c = prev[x - bpp] if x >= bpp else 0
            if f == 1:
                cur[x] = (cur[x] + a) & 255
            elif f == 2:
                cur[x] = (cur[x] + b) & 255
            elif f == 3:
                cur[x] = (cur[x] + ((a + b) // 2)) & 255
            elif f == 4:
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pr = a if pa <= pb and pa <= pc else (b if pb <= pc else c)
                cur[x] = (cur[x] + pr) & 255
            elif f != 0:
                raise ValueError("bad png filter")
        if color == 2:
            row = b"".join(bytes(cur[j : j + 3]) + b"\xff" for j in range(0, len(cur), 3))
            rows.append(row)
        else:
            rows.append(bytes(cur))
        prev = cur
    return w, h, rows


def png_chunk(typ: bytes, payload: bytes) -> bytes:
    return struct.pack(">I", len(payload)) + typ + payload + struct.pack(">I", binascii.crc32(typ + payload) & 0xFFFFFFFF)


def png_write_rgba(path: Path, w: int, h: int, rows: list[bytes]) -> None:
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    raw = b"".join(b"\x00" + r for r in rows)
    path.write_bytes(b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", ihdr) + png_chunk(b"IDAT", zlib.compress(raw, 9)) + png_chunk(b"IEND", b""))


def stack_png(q_path: Path, a_path: Path, out_path: Path) -> None:
    w1, h1, r1 = png_read_rgba(q_path)
    w2, h2, r2 = png_read_rgba(a_path)
    w = max(w1, w2)

    def pad(row: bytes, old_w: int) -> bytes:
        return row if old_w == w else row + b"\xff\xff\xff\xff" * (w - old_w)

    png_write_rgba(out_path, w, h1 + h2, [pad(r, w1) for r in r1] + [pad(r, w2) for r in r2])


def parse_points(s: str) -> list[list[int]]:
    out = []
    for part in str(s).split("|"):
        if not part:
            continue
        x, y = part.split(",", 1)
        out.append([round(float(x)), round(float(y))])
    return out


def uses_dual_yunma_images(typ: str) -> bool:
    return str(typ) == "30026"


def build_yunma_payload(token: str, image_path: Path, typ: str = DEFAULT_YUNMA_TYPE, image2_path: Path | None = None) -> dict:
    if not token:
        raise RuntimeError("missing YUNMA_TOKEN or --yunma-token")
    payload = {"token": token, "type": str(typ), "image": base64.b64encode(image_path.read_bytes()).decode()}
    if uses_dual_yunma_images(typ):
        if image2_path is None:
            raise RuntimeError("yunma type 30026 requires image2_path")
        payload["image2"] = base64.b64encode(image2_path.read_bytes()).decode()
    return payload


def adjust_yunma_points(raw_points: list[list[int]], typ: str = DEFAULT_YUNMA_TYPE, offset_y: int = 0) -> list[list[int]]:
    points = raw_points[:3]
    if uses_dual_yunma_images(typ):
        return points
    return [[x, max(0, y - offset_y)] for x, y in points]


def yunma_solve(token: str, image_path: Path, typ: str = DEFAULT_YUNMA_TYPE, image2_path: Path | None = None) -> list[list[int]]:
    payload = build_yunma_payload(token, image_path, typ, image2_path)
    req = urllib.request.Request(
        "https://api.jfbym.com/api/YmServer/customApi",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        js = json.loads(resp.read().decode())
    if js.get("code") != 10000:
        raise RuntimeError(f"yunma failed: {js}")
    coord = js.get("data", {}).get("data") if isinstance(js.get("data"), dict) else js.get("data")
    return parse_points(coord)


def check_captcha(sess: Session, flow: dict, template_id: str, points: list[list[int]]) -> dict:
    flat = [str(round(v)) for xy in points[:3] for v in xy]
    data = fingerprint_data(sess.jar)
    data["points"] = flat
    data["antiCacheTime"] = secret_time_point("".join(flat))
    body = {
        "v": 1,
        "source": 0,
        "captchaId": flow["captchaId"],
        "captchaType": flow["captchaType"],
        "data": json.dumps(data, separators=(",", ":"), ensure_ascii=False),
        "templateId": template_id,
        "language": "",
        "_": random.random(),
    }
    headers = {
        "Accept": "application/json, text/javascript",
        "Content-Type": "application/x-www-form-urlencoded",
        "Origin": "https://passport.vip.com",
        "Referer": "https://passport.vip.com/",
        "User-Agent": UA,
        "sec-ch-ua": '"Not/A)Brand";v="99", "Chromium";v="148"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"macOS"',
    }
    _, raw = sess.request("https://captcha-pc.vip.com/check", "POST", body, headers)
    js = json.loads(raw.decode())
    if js.get("code") != 0:
        raise RuntimeError(f"captcha check failed: {js}; points={points}")
    return js


def defend_base_body(redirect_url: str, way: str | None = None) -> dict:
    u = urllib.parse.urlparse(redirect_url)
    q = urllib.parse.parse_qs(u.query)
    body = {"sign": q.get("sign", [""])[0], "challengeId": q.get("challengeId", [""])[0]}
    if way:
        body["challengeWayName"] = way
    body["api_key"] = WAP_API_KEY
    return body


def safe_post(sess: Session, endpoint: str, body: dict) -> dict:
    url = f"https://safe.vip.com/Challenge/v2/{endpoint}"
    headers = {
        "Accept": "application/json, text/javascript, */*; q=0.01",
        "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
        "Origin": "https://defend.vip.com",
        "Referer": "https://defend.vip.com/",
        "User-Agent": UA,
        "Authorization": vip_auth(url, body, sess.jar, WAP_SIGN_SECRET, cid_first=True),
    }
    status, raw = sess.request(url, "POST", body, headers)
    try:
        data = json.loads(raw.decode())
    except Exception:
        data = {"raw": raw.decode(errors="replace")}
    return {"status": status, "data": data, "request": body}


def safe_get_way(sess: Session, redirect_url: str) -> dict:
    return safe_post(sess, "getWay", defend_base_body(redirect_url))


def safe_get_data(sess: Session, redirect_url: str, way: str) -> dict:
    return safe_post(sess, "getData", defend_base_body(redirect_url, way))


def safe_validate(sess: Session, redirect_url: str, way: str, code: str) -> dict:
    body = defend_base_body(redirect_url, way)
    body["input"] = code
    out = safe_post(sess, "validate", body)
    token = ((out.get("data") or {}).get("data") or {}).get("challengeToken") or (out.get("data") or {}).get("challengeToken")
    if token:
        out["callback"] = check_challenge_login(sess, redirect_url, token)
    return out


def check_challenge_login(sess: Session, redirect_url: str, challenge_token: str) -> dict:
    u = urllib.parse.urlparse(redirect_url)
    q = urllib.parse.parse_qs(u.query)
    callback = q.get("callback", ["https://passport.vip.com/login/checkChallengeLogin"])[0]
    parts = urllib.parse.urlparse(callback)
    qs = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
    qs["challengeId"] = q.get("challengeId", [""])[0]
    qs["challengeToken"] = challenge_token
    url = urllib.parse.urlunparse(parts._replace(query=urllib.parse.urlencode(qs)))
    headers = {"Accept": "application/json, text/javascript, */*; q=0.01", "Referer": redirect_url, "User-Agent": UA, "X-Requested-With": "XMLHttpRequest"}
    status, raw = sess.request(url, "GET", None, headers)
    try:
        data = json.loads(raw.decode())
    except Exception:
        data = {"raw": raw.decode(errors="replace")}
    return {"status": status, "data": data, "url": url}


def solve_captcha(sess: Session, flow: dict, save_dir: Path, yunma_token: str | None, manual_points: str | None, yunma_type: str) -> tuple[str, list[list[int]]]:
    save_dir.mkdir(parents=True, exist_ok=True)
    template_id, info = captcha_get_url(sess, flow)
    ts = int(time.time() * 1000)
    q_path = save_dir / f"q_{ts}.png"
    a_path = save_dir / f"a_{ts}.png"
    download_image(sess, flow["captchaType"], info["qp"], q_path)
    download_image(sess, flow["captchaType"], info["ap"], a_path)
    if manual_points:
        points = parse_points(manual_points)
    else:
        if not yunma_token:
            raise RuntimeError("missing YUNMA_TOKEN or --yunma-token")
        if uses_dual_yunma_images(yunma_type):
            raw_points = yunma_solve(yunma_token, q_path, yunma_type, a_path)
        else:
            combined = save_dir / f"combined_{ts}.png"
            stack_png(q_path, a_path, combined)
            raw_points = yunma_solve(yunma_token, combined, yunma_type)
        offset_y = int(float(info.get("qh") or 0))
        points = adjust_yunma_points(raw_points, yunma_type, offset_y)
    if len(points) < 3:
        raise RuntimeError(f"need 3 points, got {points}")
    js = check_captcha(sess, flow, template_id, points)
    return js["data"]["ticket"], points


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("-u", "--username", required=True)
    ap.add_argument("-p", "--password", required=True)
    ap.add_argument("--login-url", default=LOGIN_URL)
    ap.add_argument("--yunma-token", default=os.getenv("YUNMA_TOKEN"))
    ap.add_argument("--yunma-type", default=DEFAULT_YUNMA_TYPE)
    ap.add_argument("--manual-points", help="例如: 132,62|68,61|199,62")
    ap.add_argument("--send-defend-code", action="store_true", help="进入手机二次验证后调用 getData 发送/重发验证码")
    ap.add_argument("--defend-code", help="提交手机验证码 validate，并回调 checkChallengeLogin")
    ap.add_argument("--defend-way", help="默认使用 getWay 返回的第一种方式，例如 VerifyBoundPhone")
    ap.add_argument("--edge-cookies", action="store_true", help="从本机 Microsoft Edge 导入 vip.com 设备指纹 cookie")
    ap.add_argument("--edge-profile", help="Edge profile 名称，默认 Profile 1，找不到再尝试 Default")
    ap.add_argument("--cookie-string", help="手工导入 Cookie header")
    ap.add_argument("--cookie-file", help="从文件导入 Cookie header 或 JSON 对象")
    ap.add_argument("--save-dir", default=str(Path.cwd() / "captures"))
    ap.add_argument("--stop-after-ticket", action="store_true")
    args = ap.parse_args()

    sess = Session()
    sess.request(args.login_url, "GET", None, {"User-Agent": UA, "Referer": "https://www.google.com/"})
    if args.edge_cookies:
        edge_cookies = load_edge_vip_cookies(args.edge_profile)
        sess.jar.merge_object(edge_cookies)
        print(f"[0] imported {len(edge_cookies)} Edge vip.com cookies")
    if args.cookie_file:
        sess.jar.merge_object(load_cookie_file(args.cookie_file))
    if args.cookie_string:
        sess.jar.merge_cookie_string(args.cookie_string)
    init_synthetic_cookies(sess.jar, args.login_url)
    print("[1] postLogin 获取 captchaFlowData ...")
    first = post_login(sess, args.login_url, args.username, args.password)
    print(json.dumps(first, ensure_ascii=False, indent=2))
    flow = ((first.get("data") or {}).get("captchaFlowData") or None)
    if not flow:
        return
    print("[2] getURL/getImage/check 验证码 ...")
    ticket, points = solve_captcha(sess, flow, Path(args.save_dir), args.yunma_token, args.manual_points, args.yunma_type)
    print(json.dumps({"captcha_passed": True, "points": points, "ticket_prefix": ticket[:48] + "..."}, ensure_ascii=False, indent=2))
    if args.stop_after_ticket:
        return
    print("[3] 带 captchaTicket 再次 postLogin ...")
    second = post_login(sess, args.login_url, args.username, args.password, flow["captchaId"], ticket)
    print(json.dumps(second, ensure_ascii=False, indent=2))
    redirect = (second.get("data") or {}).get("redirectUrl") or second.get("redirectUrl")
    if redirect and "defend.vip.com" in str(redirect):
        print("[4] 纯协议读取 defend getWay ...")
        way_resp = safe_get_way(sess, redirect)
        print(json.dumps(way_resp, ensure_ascii=False, indent=2))
        defend_way = args.defend_way or (((way_resp.get("data") or {}).get("data") or [{}])[0].get("name"))
        if args.send_defend_code and defend_way:
            print(f"[5] 纯协议 getData 发送/重发 {defend_way} 验证码 ...")
            print(json.dumps(safe_get_data(sess, redirect, defend_way), ensure_ascii=False, indent=2))
        if args.defend_code and defend_way:
            print(f"[6] 纯协议 validate {defend_way} ...")
            print(json.dumps(safe_validate(sess, redirect, defend_way, args.defend_code), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
