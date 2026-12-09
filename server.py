#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Chat Room —— 自带存储的轻量聊天室（零第三方依赖）。

- 密码校验在服务端，通过后下发 HttpOnly Cookie 会话
- 消息存本地 SQLite，发布沙箱内可持久化
- 只暴露一个 HTTP 端口，监听 PORT 并绑定 0.0.0.0
"""
import base64
import binascii
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import shutil
import sqlite3
import threading
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, unquote, urlparse

def _load_rooms():
    """房间列表：一个密码对应一个房间，数据互相隔离。

    优先读环境变量 CHAT_ROOMS（JSON 数组），格式：
        [{"id": "main", "name": "会话一", "password": "letmein"}]
    没配置时退回一个演示房间，密码取 CHAT_ROOM_PASSWORD，默认 letmein。
    """
    raw = (os.environ.get("CHAT_ROOMS") or "").strip()
    if raw:
        try:
            items = json.loads(raw)
            rooms = []
            for item in items:
                rid = str(item.get("id") or "").strip()
                pwd = str(item.get("password") or "")
                if not rid or not pwd:
                    continue
                rooms.append({"id": rid, "name": str(item.get("name") or rid), "password": pwd})
            if rooms:
                return tuple(rooms)
        except (ValueError, AttributeError, TypeError):
            print("CHAT_ROOMS 不是合法的 JSON，已退回单房间演示配置")
    return ({
        "id": "main",
        "name": os.environ.get("CHAT_ROOM_NAME", "会话一"),
        "password": os.environ.get("CHAT_ROOM_PASSWORD", "letmein"),
    },)


ROOMS = _load_rooms()
ROOM_BY_ID = {room["id"]: room for room in ROOMS}
DEFAULT_ROOM = ROOMS[0]["id"]

# 管理员后台账号：与聊天室密码完全独立，只能进后台，不能进任何会话。
ADMIN_NAME = os.environ.get("YCS_ADMIN_NAME", "admin")

# AI 助手每天每个房间的提问上限：模型调用走创建者的额度，防止被人一口气刷光。
# 计数放在内存里，服务重启即清零——够用作保险丝，不必落库。
AI_DAILY_LIMIT = int(os.environ.get("AI_DAILY_LIMIT", "300"))
_AI_USAGE = {}
_AI_USAGE_LOCK = threading.Lock()


def _normalize_password(value):
    """密码容错：全角转半角并去掉空白，避免输入法/复制粘贴导致的误判。"""
    text = str(value or "")
    out = []
    for ch in text:
        code = ord(ch)
        if 0xFF01 <= code <= 0xFF5E:
            ch = chr(code - 0xFEE0)
        if ch.isspace() or ch in ("\u200b", "\u200c", "\u200d", "\ufeff"):
            continue
        out.append(ch)
    return "".join(out)


def _const_eq(left, right):
    """常量时间字符串比较：统一转 bytes，避免中文等非 ASCII 触发 TypeError。"""
    return hmac.compare_digest(str(left).encode("utf-8"), str(right).encode("utf-8"))


def _room_for_password(value):
    """密码正确时返回对应房间；密码错误返回 None。"""
    given = _normalize_password(value)
    for room in ROOMS:
        if _const_eq(given, room["password"]):
            return room
    return None


def _room_public(room):
    return {"id": room["id"], "name": room["name"]}


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "chat.db")
# 共享文件落盘存放：大文件不进 SQLite，避免整块读入内存与数据库膨胀。
STORE_DIR = os.path.join(BASE_DIR, "files_store")
TMP_DIR = os.path.join(STORE_DIR, "_tmp")
# 登录页图片单独存放，不跟聊天文件混在一起，删除/清理互不影响。
LOGIN_DIR = os.path.join(BASE_DIR, "login_store")
LOGIN_MAX_BYTES = 4 * 1024 * 1024
LOGIN_MAX_COUNT = 12
COOKIE_NAME = "chat_room_session"
SESSION_TTL = 30 * 24 * 3600


def _load_secret(filename, env_name, length):
    """取密钥：环境变量 > 本地文件 > 首次随机生成并落盘。

    生成的 .admin-password / .session-secret 已在 .gitignore 里，不会进仓库。
    """
    value = (os.environ.get(env_name) or "").strip()
    if value:
        return value
    path = os.path.join(BASE_DIR, filename)
    try:
        with open(path, "r", encoding="utf-8") as f:
            saved = f.read().strip()
        if saved:
            return saved
    except OSError:
        pass
    value = secrets.token_urlsafe(length)
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(value)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except OSError:
        pass
    return value


ADMIN_PASSWORD = _load_secret(".admin-password", "YCS_ADMIN_PASSWORD", 12)
_secret = _load_secret(".session-secret", "CHAT_ROOM_SECRET", 32)

# AI 助手（可选）：留空则前端不显示入口。密钥请用环境变量注入，别写进代码。
AI_ENDPOINT = (os.environ.get("YCS_AI_ENDPOINT") or "").rstrip("/")
AI_KEY = os.environ.get("YCS_AI_KEY") or ""


# 会话用无状态签名 token：过期时间、房间与随机数编进 token 并由签名保护，
# 服务端不保存会话状态，进程重启后已登录用户不会掉线。
def _sign(token):
    return hmac.new(_secret.encode(), token.encode(), hashlib.sha256).hexdigest()


def _new_token(room_id):
    expiry = str(int(time.time()) + SESSION_TTL)
    nonce = secrets.token_urlsafe(18)
    body = ".".join((expiry, room_id, nonce))
    return body + "." + _sign(body)


def _valid_token(cookie_header):
    """校验 Cookie，返回房间 id；无效返回 None。"""
    try:
        jar = SimpleCookie()
        jar.load(cookie_header or "")
        morsel = jar.get(COOKIE_NAME)
        if not morsel:
            return None
        parts = morsel.value.split(".")
        if len(parts) != 4:
            return None
        expiry_s, room_id, nonce, sig = parts
        if not _const_eq(sig, _sign(".".join((expiry_s, room_id, nonce)))):
            return None
        if int(expiry_s) <= time.time():
            return None
        return room_id if room_id in ROOM_BY_ID else None
    except Exception:
        return None


ADMIN_COOKIE = "ycs_admin"
ADMIN_TTL = 12 * 3600

# 页面里的 AI 配置用占位符，启动时替换成环境变量里的值：
# 这样仓库里不会出现任何真实域名或密钥，同一个 HTML 也能部署到任意环境。
_INDEX_CACHE = None


def _render_index():
    """读取 index.html 并把 AI 占位符替换成实际配置（只算一次，缓存在内存里）。"""
    global _INDEX_CACHE
    if _INDEX_CACHE is None:
        with open(os.path.join(BASE_DIR, "index.html"), "rb") as f:
            html = f.read().decode("utf-8")
        html = html.replace("__YCS_AI_ENDPOINT__", AI_ENDPOINT).replace("__YCS_AI_KEY__", AI_KEY)
        _INDEX_CACHE = html.encode("utf-8")
    return _INDEX_CACHE


def _new_admin_token():
    expiry = str(int(time.time()) + ADMIN_TTL)
    nonce = secrets.token_urlsafe(18)
    body = ".".join(("admin", expiry, nonce))
    return body + "." + _sign(body)


def _valid_admin(cookie_header):
    """管理员 Cookie 校验：角色、签名、有效期三重检查。"""
    try:
        jar = SimpleCookie()
        jar.load(cookie_header or "")
        morsel = jar.get(ADMIN_COOKIE)
        if not morsel:
            return False
        parts = morsel.value.split(".")
        if len(parts) != 4:
            return False
        role, expiry_s, nonce, sig = parts
        if role != "admin":
            return False
        if not _const_eq(sig, _sign(".".join((role, expiry_s, nonce)))):
            return False
        return int(expiry_s) > time.time()
    except Exception:
        return False


def _is_admin_name(user):
    """名称是否命中管理员账号（不区分大小写）。"""
    return _const_eq(str(user or "").strip().casefold(), ADMIN_NAME.strip().casefold())


def _admin_match(user, password):
    """管理员账号密码比对（名称不区分大小写，密码做同样容错）。"""
    return bool(_is_admin_name(user) and _const_eq(_normalize_password(password), ADMIN_PASSWORD))


MAX_IMAGE_BYTES = 8 * 1024 * 1024
MAX_AUDIO_BYTES = 6 * 1024 * 1024
MAX_FILE_BYTES = 200 * 1024 * 1024          # 单文件上限 200MB
UPLOAD_CHUNK = 4 * 1024 * 1024              # 分片大小 4MB（单次请求体很小，不受网关限制）
ROOM_QUOTA_BYTES = 4 * 1024 * 1024 * 1024   # 每个会话文件总量上限 4GB
LEGACY_MAX_BYTES = 24 * 1024 * 1024         # 旧版 base64 接口的兼容上限
UPLOAD_TTL = 6 * 3600                       # 未完成的分片超过 6 小时自动清理
ALLOWED_MIME = {"image/png", "image/jpeg", "image/gif", "image/webp"}
ALLOWED_AUDIO_MIME = {"audio/webm", "audio/webm;codecs=opus", "audio/ogg", "audio/mp4", "audio/mpeg", "audio/x-m4a"}

# 分片上传会话：只存在内存里，进程重启后前端会重新初始化。
_UPLOADS = {}
_UPLOAD_LOCK = threading.Lock()


def ensure_store():
    """确保落盘目录存在。"""
    for path in (STORE_DIR, TMP_DIR, LOGIN_DIR):
        try:
            os.makedirs(path, exist_ok=True)
        except OSError:
            pass


def cleanup_tmp():
    """清理残留的半截分片（进程崩溃/断电留下的）。"""
    ensure_store()
    now = time.time()
    try:
        for name in os.listdir(TMP_DIR):
            full = os.path.join(TMP_DIR, name)
            try:
                if now - os.path.getmtime(full) > UPLOAD_TTL:
                    if os.path.isdir(full):
                        shutil.rmtree(full, ignore_errors=True)
                    else:
                        os.remove(full)
            except OSError:
                pass
    except OSError:
        pass


def file_path(file_id):
    """共享文件在磁盘上的真实路径。"""
    safe = "".join(ch for ch in str(file_id) if ch.isalnum() or ch in "-_")
    return os.path.join(STORE_DIR, safe)


# GB2312 一级汉字区（B0A1–D7F9）按拼音排序，用各区起点反查拼音首字母。
# 没有 I / U / V 开头的拼音，所以表里也不含它们。
_INITIAL_BOUNDS = (
    ("A", 0xB0A1), ("B", 0xB0C5), ("C", 0xB2C1), ("D", 0xB4EE), ("E", 0xB6EA),
    ("F", 0xB7A2), ("G", 0xB8C1), ("H", 0xB9FE), ("J", 0xBBF7), ("K", 0xBFA6),
    ("L", 0xC0AC), ("M", 0xC2E8), ("N", 0xC4C3), ("O", 0xC5B6), ("P", 0xC5BE),
    ("Q", 0xC6DA), ("R", 0xC8BB), ("S", 0xC8F6), ("T", 0xCBFA), ("W", 0xCDDA),
    ("X", 0xCEF4), ("Y", 0xD1B9), ("Z", 0xD4D1),
)


def file_initial(name):
    """文件名首字母，供文件区右侧字母索引用。非汉字/字母/数字一律归到 '#'。"""
    text = str(name or "").strip()
    if not text:
        return "#"
    ch = text[0]
    if ch.isascii() and ch.isalpha():
        return ch.upper()
    if not ("\u4e00" <= ch <= "\u9fff"):
        return "#"
    try:
        raw = ch.encode("gb2312")
    except (UnicodeEncodeError, LookupError):
        return "#"
    if len(raw) != 2:
        return "#"
    code = (raw[0] << 8) | raw[1]
    if code < 0xB0A1 or code > 0xD7F9:
        return "#"
    letter = "#"
    for start, bound in _INITIAL_BOUNDS:
        if code >= bound:
            letter = start
        else:
            break
    return letter


def drop_stored(file_ids):
    """删除数据库记录对应的磁盘文件（容错，不抛异常）。"""
    for ident in file_ids:
        try:
            target = file_path(ident)
            if os.path.isfile(target):
                os.remove(target)
        except OSError:
            pass


def room_used_bytes(room):
    """当前会话已占用的字节数（文件 + 图片 + 语音）。"""
    try:
        conn = sqlite3.connect(DB_PATH)
        try:
            used = conn.execute(
                "SELECT COALESCE(SUM(size), 0) FROM files WHERE room = ?", (room,)
            ).fetchone()[0] or 0
            used += conn.execute(
                "SELECT COALESCE(SUM(LENGTH(data)), 0) FROM images WHERE room = ?", (room,)
            ).fetchone()[0] or 0
            used += conn.execute(
                "SELECT COALESCE(SUM(LENGTH(data)), 0) FROM audios WHERE room = ?", (room,)
            ).fetchone()[0] or 0
        finally:
            conn.close()
        return int(used)
    except Exception:
        return 0


def _now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# ---- 侧栏公告：管理端填写，聊天页两侧空白滚动展示 ----
SIDENAV_KEY = "sidenav"
SIDENAV_TITLE = "站内公告"
SIDENAV_SPEEDS = ("slow", "normal", "fast")
SIDENAV_MAX_ITEMS = 20
SIDENAV_MAX_LEN = 200


def get_sidenav():
    """读侧栏公告；没存过或数据坏了都退回默认（关闭、无内容）。"""
    cfg = {"enabled": False, "title": SIDENAV_TITLE, "speed": "normal", "items": []}
    try:
        conn = sqlite3.connect(DB_PATH)
        try:
            row = conn.execute(
                "SELECT value FROM settings WHERE key = ?", (SIDENAV_KEY,)
            ).fetchone()
        finally:
            conn.close()
        if not row:
            return cfg
        data = json.loads(row[0])
        if not isinstance(data, dict):
            return cfg
        if isinstance(data.get("enabled"), bool):
            cfg["enabled"] = data["enabled"]
        if isinstance(data.get("title"), str) and data["title"].strip():
            cfg["title"] = data["title"].strip()[:40]
        if data.get("speed") in SIDENAV_SPEEDS:
            cfg["speed"] = data["speed"]
        items = data.get("items")
        if isinstance(items, list):
            cfg["items"] = [
                str(x).replace("\r", "").strip()[:SIDENAV_MAX_LEN]
                for x in items if str(x).strip()
            ][:SIDENAV_MAX_ITEMS]
    except Exception:
        pass
    return cfg


def save_sidenav(payload):
    """保存侧栏公告：条数与字数都截断，避免一条超长文本把两侧栏撑变形。"""
    raw_items = payload.get("items")
    if not isinstance(raw_items, list):
        raw_items = []
    items = []
    for item in raw_items:
        text = str(item).replace("\r", "").strip()
        if text:
            items.append(text[:SIDENAV_MAX_LEN])
        if len(items) >= SIDENAV_MAX_ITEMS:
            break
    speed = payload.get("speed")
    title = str(payload.get("title", "")).strip()[:40] or SIDENAV_TITLE
    cfg = {
        "enabled": bool(payload.get("enabled")),
        "title": title,
        "speed": speed if speed in SIDENAV_SPEEDS else "normal",
        "items": items,
    }
    conn = sqlite3.connect(DB_PATH)
    try:
        conn.execute(
            "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            (SIDENAV_KEY, json.dumps(cfg, ensure_ascii=False), _now_iso()),
        )
        conn.commit()
    finally:
        conn.close()
    return cfg


LOGIN_GALLERY_KEY = "login_gallery"


def get_login_gallery():
    """登录页图片区配置。默认开着：没传图时前端显示占位框，让人知道这里能放图。"""
    cfg = {"enabled": True, "title": "共享图集"}
    try:
        conn = sqlite3.connect(DB_PATH)
        try:
            row = conn.execute(
                "SELECT value FROM settings WHERE key = ?", (LOGIN_GALLERY_KEY,)
            ).fetchone()
        finally:
            conn.close()
        if row and row[0]:
            data = json.loads(row[0])
            if isinstance(data, dict):
                if isinstance(data.get("enabled"), bool):
                    cfg["enabled"] = data["enabled"]
                title = data.get("title")
                if isinstance(title, str) and title.strip():
                    cfg["title"] = title.strip()[:24]
    except Exception:
        pass
    return cfg


def save_login_gallery(payload):
    cfg = {
        "enabled": bool(payload.get("enabled")),
        "title": str(payload.get("title", "")).strip()[:24] or "共享图集",
    }
    conn = sqlite3.connect(DB_PATH)
    try:
        conn.execute(
            "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            (LOGIN_GALLERY_KEY, json.dumps(cfg, ensure_ascii=False), _now_iso()),
        )
        conn.commit()
    finally:
        conn.close()
    return cfg


def login_image_path(image_id):
    safe = "".join(ch for ch in str(image_id) if ch.isalnum() or ch in "-_")
    return os.path.join(LOGIN_DIR, safe)


def list_login_images():
    try:
        conn = sqlite3.connect(DB_PATH)
        try:
            rows = conn.execute(
                "SELECT id, name, mime, size, width, height FROM login_images "
                "ORDER BY sort ASC, created_at ASC"
            ).fetchall()
        finally:
            conn.close()
    except sqlite3.Error:
        return []
    return [
        {
            "id": row[0], "name": row[1], "mime": row[2], "size": row[3],
            "width": row[4], "height": row[5],
            "url": "/api/login-image?id=" + row[0],
        }
        for row in rows
    ]


def add_login_image(name, mime, payload, width=0, height=0):
    ensure_store()
    conn = sqlite3.connect(DB_PATH)
    try:
        count = conn.execute("SELECT COUNT(*) FROM login_images").fetchone()[0]
        if count >= LOGIN_MAX_COUNT:
            raise ValueError("最多 %d 张" % LOGIN_MAX_COUNT)
        image_id = secrets.token_urlsafe(12)
        with open(login_image_path(image_id), "wb") as handle:
            handle.write(payload)
        sort = conn.execute("SELECT COALESCE(MAX(sort), 0) + 1 FROM login_images").fetchone()[0]
        conn.execute(
            "INSERT INTO login_images (id, name, mime, size, width, height, sort, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (image_id, name, mime, len(payload), int(width or 0), int(height or 0), sort, _now_iso()),
        )
        conn.commit()
        return image_id
    finally:
        conn.close()


def delete_login_image(image_id):
    conn = sqlite3.connect(DB_PATH)
    try:
        row = conn.execute("SELECT id FROM login_images WHERE id = ?", (image_id,)).fetchone()
        if not row:
            return False
        conn.execute("DELETE FROM login_images WHERE id = ?", (image_id,))
        conn.commit()
    finally:
        conn.close()
    try:
        os.remove(login_image_path(image_id))
    except OSError:
        pass
    return True


def reorder_login_images(ids):
    conn = sqlite3.connect(DB_PATH)
    try:
        for index, image_id in enumerate(ids):
            conn.execute("UPDATE login_images SET sort = ? WHERE id = ?", (index + 1, image_id))
        conn.commit()
    finally:
        conn.close()
    return list_login_images()


def _ensure_room_column(conn, table):
    """老库升级：补上 room 列，历史数据归到默认会话。"""
    cols = [row[1] for row in conn.execute("PRAGMA table_info(%s)" % table).fetchall()]
    if "room" not in cols:
        conn.execute(
            "ALTER TABLE %s ADD COLUMN room TEXT NOT NULL DEFAULT '%s'" % (table, DEFAULT_ROOM)
        )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_%s_room ON %s (room)" % (table, table))


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS messages ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "room TEXT NOT NULL DEFAULT 'main', "
        "nick TEXT NOT NULL, content TEXT NOT NULL, created_at TEXT NOT NULL, "
        "image_id TEXT, audio_id TEXT)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS images ("
        "id TEXT PRIMARY KEY, room TEXT NOT NULL DEFAULT 'main', "
        "mime TEXT NOT NULL, data BLOB NOT NULL, created_at TEXT NOT NULL)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS audios ("
        "id TEXT PRIMARY KEY, room TEXT NOT NULL DEFAULT 'main', "
        "mime TEXT NOT NULL, data BLOB NOT NULL, "
        "duration REAL NOT NULL DEFAULT 0, created_at TEXT NOT NULL)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS files ("
        "id TEXT PRIMARY KEY, room TEXT NOT NULL DEFAULT 'main', "
        "name TEXT NOT NULL, mime TEXT NOT NULL, "
        "size INTEGER NOT NULL, data BLOB NOT NULL, uploader TEXT NOT NULL, "
        "created_at TEXT NOT NULL)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS folders ("
        "id TEXT PRIMARY KEY, room TEXT NOT NULL DEFAULT 'main', "
        "name TEXT NOT NULL, owner TEXT NOT NULL, created_at TEXT NOT NULL)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS settings ("
        "key TEXT PRIMARY KEY, value TEXT NOT NULL, "
        "updated_at TEXT NOT NULL DEFAULT '')"
    )
    # 登录页图片：每行一张，文件本体放 login_store/，这里只存元数据与排序。
    conn.execute(
        "CREATE TABLE IF NOT EXISTS login_images ("
        "id TEXT PRIMARY KEY, name TEXT NOT NULL, mime TEXT NOT NULL, "
        "size INTEGER NOT NULL, width INTEGER NOT NULL DEFAULT 0, "
        "height INTEGER NOT NULL DEFAULT 0, sort INTEGER NOT NULL DEFAULT 0, "
        "created_at TEXT NOT NULL)"
    )
    cols = [row[1] for row in conn.execute("PRAGMA table_info(messages)").fetchall()]
    if "image_id" not in cols:
        conn.execute("ALTER TABLE messages ADD COLUMN image_id TEXT")
    if "audio_id" not in cols:
        conn.execute("ALTER TABLE messages ADD COLUMN audio_id TEXT")
    file_cols = [row[1] for row in conn.execute("PRAGMA table_info(files)").fetchall()]
    if "disk" not in file_cols:
        # disk=1 表示内容在 files_store/ 里，data 列为空占位（大文件不再进库）。
        conn.execute("ALTER TABLE files ADD COLUMN disk INTEGER NOT NULL DEFAULT 0")
    # 文件夹归类 + 回收站（软删除）：deleted_at 非空即已在回收站，磁盘文件保留。
    if "folder_id" not in file_cols:
        conn.execute("ALTER TABLE files ADD COLUMN folder_id TEXT")
    if "deleted_at" not in file_cols:
        conn.execute("ALTER TABLE files ADD COLUMN deleted_at TEXT")
    if "deleted_by" not in file_cols:
        conn.execute("ALTER TABLE files ADD COLUMN deleted_by TEXT")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_files_folder ON files (folder_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_files_deleted ON files (deleted_at)")
    for table in ("messages", "images", "audios", "files"):
        _ensure_room_column(conn, table)
    conn.commit()
    conn.close()
    ensure_store()
    cleanup_tmp()


class Handler(BaseHTTPRequestHandler):
    server_version = "ChatRoom/1.0"

    def _room(self):
        """从 Cookie 解析当前会话房间；无效返回 None。"""
        return _valid_token(self.headers.get("Cookie", ""))

    def _send(self, code, obj, extra_headers=None, as_bytes=False, content_type="application/json; charset=utf-8"):
        data = obj if as_bytes else json.dumps(obj, ensure_ascii=False).encode("utf-8")
        headers = {
            "Content-Type": content_type,
            "Content-Length": str(len(data)),
            "Cache-Control": "no-store",
        }
        # extra_headers 支持 dict，也支持 [(k, v)] 列表——同一个响应要下发多条 Set-Cookie 时用列表。
        extra = extra_headers or {}
        extra_items = list(extra) if isinstance(extra, (list, tuple)) else list(extra.items())
        if extra_items:
            # 显式传入的同名头（例如登录页图片要允许缓存）以 extra 为准，避免下发两份 Cache-Control。
            overridden = {str(k).lower() for k, _v in extra_items}
            headers = {k: v for k, v in headers.items() if k.lower() not in overridden}
        self.send_response(code)
        for key, value in list(headers.items()) + extra_items:
            self.send_header(key, value)
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _send_audio(self, mime, payload):
        """支持 Range 请求，保证音频可重复播放与拖动进度。"""
        total = len(payload)
        header = self.headers.get("Range", "")
        match = re.match(r"^bytes=(\d*)-(\d*)$", header.strip()) if header else None
        if match:
            start_s, end_s = match.group(1), match.group(2)
            try:
                if start_s:
                    start = int(start_s)
                    end = int(end_s) if end_s else total - 1
                else:
                    length = int(end_s) if end_s else 0
                    start, end = max(0, total - length), total - 1
            except ValueError:
                start, end = 0, total - 1
            if start >= total or end < start or total == 0:
                self._send(416, {"error": "range not satisfiable"}, {"Content-Range": "bytes */%d" % total})
                return
            end = min(end, total - 1)
            chunk = payload[start:end + 1]
            self.send_response(206)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(chunk)))
            self.send_header("Content-Range", "bytes %d-%d/%d" % (start, end, total))
            self.send_header("Cache-Control", "private, max-age=86400")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            try:
                self.wfile.write(chunk)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        self._send(200, payload, {
            "Content-Type": mime,
            "Cache-Control": "private, max-age=86400",
            "X-Content-Type-Options": "nosniff",
            "Accept-Ranges": "bytes",
        }, as_bytes=True)

    def _body(self, max_bytes=65536):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except (TypeError, ValueError):
            return {}
        if length <= 0 or length > max_bytes:
            self._drain(length)
            return {}
        try:
            value = json.loads(self.rfile.read(length).decode("utf-8"))
            return value if isinstance(value, dict) else {}
        except Exception:
            return {}

    def _content_length(self):
        try:
            return max(0, int(self.headers.get("Content-Length", "0")))
        except (TypeError, ValueError):
            return 0

    def _drain(self, length):
        """把没读完的请求体吃掉，避免同一连接上下一个请求错位。"""
        remaining = length
        while remaining > 0:
            try:
                buf = self.rfile.read(min(262144, remaining))
            except (OSError, ValueError):
                return
            if not buf:
                return
            remaining -= len(buf)

    def _stream_to_file(self, path, offset, length):
        """把请求体按块直接写进文件指定位置，全程不整块进内存。"""
        written = 0
        with open(path, "r+b") as handle:
            handle.seek(offset)
            remaining = length
            while remaining > 0:
                buf = self.rfile.read(min(262144, remaining))
                if not buf:
                    break
                handle.write(buf)
                remaining -= len(buf)
                written += len(buf)
            handle.flush()
        if written < length:
            self._drain(length - written)
        return written

    def _send_disk_file(self, path, mime, filename, total, inline=False):
        """从磁盘流式下载，支持 Range（大文件可断点续传）。inline=True 供图库缩略图/预览使用。"""
        start, end = 0, total - 1
        partial = False
        header = self.headers.get("Range", "")
        match = re.match(r"^bytes=(\d*)-(\d*)$", header.strip()) if header else None
        if match:
            start_s, end_s = match.group(1), match.group(2)
            try:
                if start_s:
                    start = int(start_s)
                    end = int(end_s) if end_s else total - 1
                else:
                    length = int(end_s) if end_s else 0
                    start, end = max(0, total - length), total - 1
            except ValueError:
                start, end = 0, total - 1
            if total == 0 or start >= total or end < start:
                self._send(416, {"error": "range not satisfiable"},
                           {"Content-Range": "bytes */%d" % total})
                return
            end = min(end, total - 1)
            partial = True

        kind = "inline" if inline else "attachment"
        disposition = kind
        if filename:
            ascii_name = "".join(
                ch if 32 <= ord(ch) < 127 and ch not in '\\";' else "_" for ch in filename
            )[:120] or "file"
            disposition = "%s; filename=\"%s\"; filename*=UTF-8''%s" % (
                kind, ascii_name, quote(filename)
            )

        self.send_response(206 if partial else 200)
        self.send_header("Content-Type", mime or "application/octet-stream")
        self.send_header("Content-Length", str(end - start + 1))
        if partial:
            self.send_header("Content-Range", "bytes %d-%d/%d" % (start, end, total))
        self.send_header("Content-Disposition", disposition)
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

        remaining = end - start + 1
        try:
            with open(path, "rb") as handle:
                handle.seek(start)
                while remaining > 0:
                    buf = handle.read(min(262144, remaining))
                    if not buf:
                        break
                    self.wfile.write(buf)
                    remaining -= len(buf)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    # ---------- 管理后台 ----------

    def _query(self, name):
        for part in urlparse(self.path).query.split("&"):
            if part.startswith(name + "="):
                return unquote(part[len(name) + 1:])
        return ""

    def _admin_overview(self):
        conn = sqlite3.connect(DB_PATH)
        try:
            rooms = []
            totals = {"messages": 0, "files": 0, "trash": 0, "images": 0, "audios": 0, "bytes": 0}
            for room in ROOMS:
                rid = room["id"]
                msg_count, last_at = conn.execute(
                    "SELECT COUNT(*), MAX(created_at) FROM messages WHERE room = ?", (rid,)
                ).fetchone()
                file_count, file_bytes = conn.execute(
                    "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM files "
                    "WHERE room = ? AND deleted_at IS NULL", (rid,)
                ).fetchone()
                trash_count, trash_bytes = conn.execute(
                    "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM files "
                    "WHERE room = ? AND deleted_at IS NOT NULL", (rid,)
                ).fetchone()
                img_count, img_bytes = conn.execute(
                    "SELECT COUNT(*), COALESCE(SUM(LENGTH(data)), 0) FROM images WHERE room = ?", (rid,)
                ).fetchone()
                aud_count, aud_bytes = conn.execute(
                    "SELECT COUNT(*), COALESCE(SUM(LENGTH(data)), 0) FROM audios WHERE room = ?", (rid,)
                ).fetchone()
                rooms.append({
                    "id": rid,
                    "name": room["name"],
                    "messages": msg_count or 0,
                    "files": file_count or 0,
                    "trash": trash_count or 0,
                    "images": img_count or 0,
                    "audios": aud_count or 0,
                    "bytes": (file_bytes or 0) + (trash_bytes or 0) + (img_bytes or 0) + (aud_bytes or 0),
                    "lastAt": last_at or "",
                })
                totals["messages"] += msg_count or 0
                totals["files"] += file_count or 0
                totals["trash"] += trash_count or 0
                totals["images"] += img_count or 0
                totals["audios"] += aud_count or 0
                totals["bytes"] += (file_bytes or 0) + (trash_bytes or 0) + (img_bytes or 0) + (aud_bytes or 0)
            return {"rooms": rooms, "totals": totals, "admin": ADMIN_NAME}
        finally:
            conn.close()

    def _admin_get(self, path):
        """处理管理后台的 GET 接口；命中返回 True。"""
        if path == "/api/admin/session":
            self._send(200, {"ok": _valid_admin(self.headers.get("Cookie", ""))})
            return True
        if path not in ("/api/admin/messages", "/api/admin/files",
                        "/api/admin/rooms", "/api/admin/trash"):
            return False
        if not _valid_admin(self.headers.get("Cookie", "")):
            self._send(401, {"error": "unauthorized"})
            return True
        try:
            if path == "/api/admin/rooms":
                self._send(200, self._admin_overview())
                return True
            if path == "/api/admin/trash":
                conn = sqlite3.connect(DB_PATH)
                try:
                    rows = conn.execute(
                        "SELECT f.id, f.room, f.name, f.size, f.uploader, f.created_at, "
                        "f.deleted_at, f.deleted_by, COALESCE(d.name, '') "
                        "FROM files f LEFT JOIN folders d ON d.id = f.folder_id "
                        "WHERE f.deleted_at IS NOT NULL "
                        "ORDER BY f.deleted_at DESC LIMIT 1000"
                    ).fetchall()
                finally:
                    conn.close()
                self._send(200, {"trash": [
                    {"id": r[0],
                     "room": (ROOM_BY_ID.get(r[1]) or {}).get("name", r[1]),
                     "roomId": r[1],
                     "name": r[2], "size": r[3], "uploader": r[4],
                     "time": r[5], "deletedAt": r[6], "deletedBy": r[7] or "—",
                     "folder": r[8]} for r in rows
                ]})
                return True
            room = self._query("room")
            if room not in ROOM_BY_ID:
                self._send(400, {"error": "bad room"})
                return True
            conn = sqlite3.connect(DB_PATH)
            if path == "/api/admin/messages":
                rows = conn.execute(
                    "SELECT m.id, m.nick, m.content, m.created_at, m.image_id, m.audio_id "
                    "FROM messages m WHERE m.room = ? ORDER BY m.id DESC LIMIT 1000", (room,)
                ).fetchall()
                payload = {"messages": [
                    {"id": r[0], "nick": r[1], "content": r[2], "time": r[3],
                     "hasImage": bool(r[4]), "hasAudio": bool(r[5])} for r in rows
                ]}
            else:
                rows = conn.execute(
                    "SELECT f.id, f.name, f.size, f.uploader, f.created_at, "
                    "COALESCE(d.name, '') FROM files f "
                    "LEFT JOIN folders d ON d.id = f.folder_id "
                    "WHERE f.room = ? AND f.deleted_at IS NULL "
                    "ORDER BY f.rowid DESC LIMIT 1000", (room,)
                ).fetchall()
                payload = {"files": [
                    {"id": r[0], "name": r[1], "size": r[2], "uploader": r[3],
                     "time": r[4], "folder": r[5]}
                    for r in rows
                ]}
            conn.close()
            self._send(200, payload)
            return True
        except Exception as exc:
            self._send(500, {"error": str(exc)})
            return True

    def _admin_post(self, path, body):
        """处理管理后台的写接口；命中返回 True。"""
        if path == "/api/admin/login":
            if _admin_match(body.get("name", ""), body.get("password", "")):
                cookie = "%s=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=%d" % (
                    ADMIN_COOKIE, _new_admin_token(), ADMIN_TTL
                )
                self._send(200, {"ok": True, "name": ADMIN_NAME}, {"Set-Cookie": cookie})
            else:
                self._send(401, {"error": "wrong credentials"})
            return True
        if path == "/api/admin/logout":
            self._send(200, {"ok": True}, {
                "Set-Cookie": "%s=; Path=/; Max-Age=0" % ADMIN_COOKIE
            })
            return True
        if not path.startswith("/api/admin/"):
            return False
        if not _valid_admin(self.headers.get("Cookie", "")):
            self._send(401, {"error": "unauthorized"})
            return True

        if path == "/api/admin/sidenav":
            try:
                cfg = save_sidenav(body)
                self._send(200, {"ok": True, "sidenav": cfg})
            except Exception as exc:
                self._send(500, {"error": str(exc)})
            return True

        if path == "/api/admin/login-gallery":
            try:
                cfg = save_login_gallery(body)
                self._send(200, {"ok": True, "gallery": cfg})
            except Exception as exc:
                self._send(500, {"error": str(exc)})
            return True

        if path == "/api/admin/login-image":
            name = "".join(ch for ch in str(body.get("name", "")).strip()[:120] if ch not in "\r\n")
            mime = str(body.get("mime", ""))[:80]
            raw = str(body.get("data", ""))
            if not mime.startswith("image/"):
                self._send(400, {"error": "只支持图片"})
                return True
            if not raw:
                self._send(400, {"error": "图片内容为空"})
                return True
            try:
                payload = base64.b64decode(raw, validate=True)
            except (binascii.Error, ValueError):
                self._send(400, {"error": "图片内容损坏"})
                return True
            if not payload or len(payload) > LOGIN_MAX_BYTES:
                self._send(413, {"error": "单张图片请控制在 %d MB 以内" % (LOGIN_MAX_BYTES // 1024 // 1024)})
                return True
            try:
                image_id = add_login_image(
                    name or "图片", mime, payload,
                    body.get("width") or 0, body.get("height") or 0,
                )
            except ValueError as exc:
                self._send(409, {"error": str(exc)})
                return True
            self._send(200, {"ok": True, "id": image_id, "images": list_login_images()})
            return True

        if path == "/api/admin/login-image/delete":
            image_id = str(body.get("id", "")).strip()[:64]
            if delete_login_image(image_id):
                self._send(200, {"ok": True, "images": list_login_images()})
            else:
                self._send(404, {"error": "not found"})
            return True

        if path == "/api/admin/login-image/order":
            ids = body.get("ids")
            if not isinstance(ids, list):
                self._send(400, {"error": "bad order"})
                return True
            clean = [str(x)[:64] for x in ids if str(x).strip()]
            self._send(200, {"ok": True, "images": reorder_login_images(clean)})
            return True

        room = str(body.get("room", "")).strip()
        all_rooms = room in ("", "all", "*")
        if not all_rooms and room not in ROOM_BY_ID:
            self._send(400, {"error": "bad room"})
            return True
        try:
            conn = sqlite3.connect(DB_PATH)
            if path == "/api/admin/delete-messages":
                if all_rooms:
                    removed = conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
                    conn.execute("DELETE FROM messages")
                    conn.execute("DELETE FROM images")
                    conn.execute("DELETE FROM audios")
                else:
                    removed = conn.execute(
                        "SELECT COUNT(*) FROM messages WHERE room = ?", (room,)
                    ).fetchone()[0]
                    conn.execute("DELETE FROM messages WHERE room = ?", (room,))
                    conn.execute("DELETE FROM images WHERE room = ?", (room,))
                    conn.execute("DELETE FROM audios WHERE room = ?", (room,))
                conn.commit()
                conn.close()
                self._send(200, {"ok": True, "removed": removed})
                return True
            if path == "/api/admin/delete-message":
                try:
                    msg_id = int(body.get("id", 0))
                except (TypeError, ValueError):
                    msg_id = 0
                row = conn.execute(
                    "SELECT image_id, audio_id FROM messages WHERE id = ?", (msg_id,)
                ).fetchone() if msg_id else None
                if not row:
                    conn.close()
                    self._send(404, {"error": "not found"})
                    return True
                conn.execute("DELETE FROM messages WHERE id = ?", (msg_id,))
                for table, ident in (("images", row[0]), ("audios", row[1])):
                    if not ident:
                        continue
                    still = conn.execute(
                        "SELECT 1 FROM messages WHERE image_id = ? OR audio_id = ? LIMIT 1", (ident, ident)
                    ).fetchone()
                    if not still:
                        conn.execute("DELETE FROM %s WHERE id = ?" % table, (ident,))
                conn.commit()
                conn.close()
                self._send(200, {"ok": True})
                return True
            if path == "/api/admin/delete-files":
                # 统一软删除：先进回收站，管理员可在回收站恢复或彻底删除。
                stamp = _now_iso()
                if all_rooms:
                    removed = conn.execute(
                        "SELECT COUNT(*) FROM files WHERE deleted_at IS NULL").fetchone()[0]
                    conn.execute(
                        "UPDATE files SET deleted_at = ?, deleted_by = ? WHERE deleted_at IS NULL",
                        (stamp, ADMIN_NAME))
                else:
                    removed = conn.execute(
                        "SELECT COUNT(*) FROM files WHERE room = ? AND deleted_at IS NULL",
                        (room,)).fetchone()[0]
                    conn.execute(
                        "UPDATE files SET deleted_at = ?, deleted_by = ? "
                        "WHERE room = ? AND deleted_at IS NULL",
                        (stamp, ADMIN_NAME, room))
                conn.commit()
                conn.close()
                self._send(200, {"ok": True, "removed": removed})
                return True
            if path == "/api/admin/delete-file":
                file_id = str(body.get("id", "")).strip()[:64]
                row = conn.execute(
                    "SELECT 1 FROM files WHERE id = ? AND deleted_at IS NULL", (file_id,)
                ).fetchone()
                if not row:
                    conn.close()
                    self._send(404, {"error": "not found"})
                    return True
                conn.execute(
                    "UPDATE files SET deleted_at = ?, deleted_by = ? WHERE id = ?",
                    (_now_iso(), ADMIN_NAME, file_id))
                conn.commit()
                conn.close()
                self._send(200, {"ok": True})
                return True
            if path == "/api/admin/restore-file":
                file_id = str(body.get("id", "")).strip()[:64]
                row = conn.execute(
                    "SELECT 1 FROM files WHERE id = ? AND deleted_at IS NOT NULL", (file_id,)
                ).fetchone()
                if not row:
                    conn.close()
                    self._send(404, {"error": "not found"})
                    return True
                # 原文件夹若已被删掉，恢复到根目录，避免文件看不见。
                conn.execute(
                    "UPDATE files SET deleted_at = NULL, deleted_by = NULL, "
                    "folder_id = CASE WHEN folder_id IN (SELECT id FROM folders) "
                    "THEN folder_id ELSE NULL END WHERE id = ?", (file_id,))
                conn.commit()
                conn.close()
                self._send(200, {"ok": True})
                return True
            if path == "/api/admin/purge-file":
                file_id = str(body.get("id", "")).strip()[:64]
                row = conn.execute("SELECT disk FROM files WHERE id = ?", (file_id,)).fetchone()
                if not row:
                    conn.close()
                    self._send(404, {"error": "not found"})
                    return True
                conn.execute("DELETE FROM files WHERE id = ?", (file_id,))
                conn.commit()
                conn.close()
                if row[0]:
                    drop_stored([file_id])
                self._send(200, {"ok": True})
                return True
            if path == "/api/admin/purge-trash":
                ids = [r[0] for r in conn.execute(
                    "SELECT id FROM files WHERE deleted_at IS NOT NULL AND disk = 1").fetchall()]
                removed = conn.execute(
                    "SELECT COUNT(*) FROM files WHERE deleted_at IS NOT NULL").fetchone()[0]
                conn.execute("DELETE FROM files WHERE deleted_at IS NOT NULL")
                conn.commit()
                conn.close()
                drop_stored(ids)
                self._send(200, {"ok": True, "removed": removed})
                return True
            if path == "/api/admin/purge":
                if all_rooms:
                    ids = [r[0] for r in conn.execute(
                        "SELECT id FROM files WHERE disk = 1").fetchall()]
                    conn.execute("DELETE FROM messages")
                    conn.execute("DELETE FROM images")
                    conn.execute("DELETE FROM audios")
                    conn.execute("DELETE FROM files")
                else:
                    ids = [r[0] for r in conn.execute(
                        "SELECT id FROM files WHERE room = ? AND disk = 1", (room,)).fetchall()]
                    for table in ("messages", "images", "audios", "files"):
                        conn.execute("DELETE FROM %s WHERE room = ?" % table, (room,))
                conn.commit()
                conn.close()
                drop_stored(ids)
                self._send(200, {"ok": True})
                return True
            conn.close()
            self._send(404, {"error": "not found"})
            return True
        except Exception as exc:
            self._send(500, {"error": str(exc)})
            return True

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            try:
                self._send(200, _render_index(), as_bytes=True, content_type="text/html; charset=utf-8")
            except OSError:
                self._send(500, {"error": "index.html missing"})
            return
        if path in ("/admin", "/admin/"):
            # 后台入口不进菜单：没有管理员 Cookie 就直接回登录页，页面上看不到任何后台痕迹。
            if not _valid_admin(self.headers.get("Cookie", "")):
                code = self._query("sharecode")
                target = "/" + ("?sharecode=" + quote(code, safe="") if code else "")
                self._send(302, b"", {"Location": target}, as_bytes=True,
                           content_type="text/plain; charset=utf-8")
                return
            try:
                with open(os.path.join(BASE_DIR, "admin.html"), "rb") as f:
                    self._send(200, f.read(), as_bytes=True, content_type="text/html; charset=utf-8")
            except OSError:
                self._send(500, {"error": "admin.html missing"})
            return
        if path.startswith("/vendor/"):
            # 只放行 vendor 目录下的 .js/.css，供 AI 助手用的云服务 SDK 本地加载。
            rel = unquote(path[len("/vendor/"):])
            if (not rel or ".." in rel or "/" in rel or "\\" in rel
                    or not rel.endswith((".js", ".css"))):
                self._send(404, {"error": "not found"})
                return
            ctype = "text/css; charset=utf-8" if rel.endswith(".css") else "text/javascript; charset=utf-8"
            try:
                with open(os.path.join(BASE_DIR, "vendor", rel), "rb") as f:
                    self._send(200, f.read(), as_bytes=True, content_type=ctype)
            except OSError:
                self._send(404, {"error": "not found"})
            return
        if path.startswith("/api/admin/") and self._admin_get(path):
            return
        if path == "/api/settings":
            # 侧栏公告是公开内容，登录前就要能拿到，方便首屏直接渲染。
            self._send(200, {"sidenav": get_sidenav()})
            return
        if path == "/api/login-images":
            # 登录页图片同样是公开内容，登录前就要能渲染出来。
            self._send(200, {"gallery": get_login_gallery(), "images": list_login_images()})
            return
        if path == "/api/login-image":
            image_id = self._query("id") or ""
            mime = ""
            try:
                conn = sqlite3.connect(DB_PATH)
                try:
                    row = conn.execute(
                        "SELECT mime FROM login_images WHERE id = ?", (image_id,)
                    ).fetchone()
                finally:
                    conn.close()
                mime = (row[0] if row else "") or ""
            except sqlite3.Error:
                mime = ""
            full = login_image_path(image_id)
            if not mime or not os.path.exists(full):
                self._send(404, {"error": "not found"})
                return
            try:
                with open(full, "rb") as handle:
                    data = handle.read()
            except OSError:
                self._send(404, {"error": "not found"})
                return
            # 图片 id 不复用、内容不变，可以放心让浏览器缓存一天，登录页秒开。
            self._send(200, data, {"Cache-Control": "public, max-age=86400"},
                       as_bytes=True, content_type=mime)
            return
        if path == "/api/session":
            room_id = self._room()
            room_obj = ROOM_BY_ID.get(room_id) if room_id else None
            self._send(200, {
                "ok": bool(room_obj),
                "room": _room_public(room_obj) if room_obj else None,
            })
            return
        if path == "/api/messages":
            room = self._room()
            if not room:
                self._send(401, {"error": "unauthorized"})
                return
            try:
                conn = sqlite3.connect(DB_PATH)
                rows = conn.execute(
                    "SELECT m.id, m.nick, m.content, m.created_at, m.image_id, m.audio_id, "
                    "a.duration FROM messages m LEFT JOIN audios a ON m.audio_id = a.id "
                    "WHERE m.room = ? ORDER BY m.id ASC LIMIT 2000", (room,)
                ).fetchall()
                conn.close()
                self._send(200, {"messages": [
                    {"id": r[0], "nick": r[1], "content": r[2], "time": r[3], "imageId": r[4],
                     "audioId": r[5], "duration": r[6] or 0} for r in rows
                ]})
            except Exception as exc:
                self._send(500, {"error": str(exc)})
            return
        if path == "/api/files":
            room = self._room()
            if not room:
                self._send(401, {"error": "unauthorized"})
                return
            try:
                conn = sqlite3.connect(DB_PATH)
                rows = conn.execute(
                    "SELECT id, name, mime, size, uploader, created_at, folder_id "
                    "FROM files WHERE room = ? AND deleted_at IS NULL "
                    "ORDER BY rowid DESC LIMIT 500", (room,)
                ).fetchall()
                folders = conn.execute(
                    "SELECT id, name, owner, created_at FROM folders WHERE room = ? "
                    "ORDER BY rowid ASC LIMIT 300", (room,)
                ).fetchall()
                conn.close()
                self._send(200, {
                    "files": [
                        {"id": r[0], "name": r[1], "mime": r[2], "size": r[3],
                         "uploader": r[4], "createdAt": r[5], "folderId": r[6] or "",
                         "initial": file_initial(r[1])}
                        for r in rows
                    ],
                    "folders": [
                        {"id": f[0], "name": f[1], "owner": f[2], "createdAt": f[3]}
                        for f in folders
                    ],
                })
            except Exception as exc:
                self._send(500, {"error": str(exc)})
            return
        if path == "/api/download":
            room = self._room()
            if not room:
                self._send(401, {"error": "unauthorized"})
                return
            query = urlparse(self.path).query
            file_id = query.split("id=", 1)[-1].split("&", 1)[0] if "id=" in query else ""
            # inline=1 让浏览器内联渲染（图库缩略图与预览用），否则强制下载
            inline = "inline=1" in query.split("&")
            try:
                conn = sqlite3.connect(DB_PATH)
                row = conn.execute(
                    "SELECT name, mime, data, disk, size FROM files "
                    "WHERE id = ? AND room = ? AND deleted_at IS NULL",
                    (file_id, room),
                ).fetchone()
                conn.close()
            except Exception as exc:
                self._send(500, {"error": str(exc)})
                return
            if not row:
                self._send(404, {"error": "not found"})
                return
            safe_name = "".join(ch for ch in str(row[0])[:200] if ch not in "\r\n") or "file"
            mime = row[1] or "application/octet-stream"
            if row[3]:
                target = file_path(file_id)
                try:
                    total = os.path.getsize(target)
                except OSError:
                    self._send(404, {"error": "file missing"})
                    return
                self._send_disk_file(target, mime, safe_name, total, inline=inline)
                return
            ascii_name = "".join(ch if 32 <= ord(ch) < 127 and ch not in '\\";' else "_" for ch in safe_name)[:120] or "file"
            kind = "inline" if inline else "attachment"
            disposition = "%s; filename=\"%s\"; filename*=UTF-8''%s" % (kind, ascii_name, quote(safe_name))
            self._send(200, row[2] or b"", {
                "Content-Type": mime,
                "Content-Disposition": disposition,
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store",
            }, as_bytes=True)
            return
        if path == "/api/audio":
            room = self._room()
            if not room:
                self._send(401, {"error": "unauthorized"})
                return
            query = urlparse(self.path).query
            audio_id = query.split("id=", 1)[-1].split("&", 1)[0] if "id=" in query else ""
            try:
                conn = sqlite3.connect(DB_PATH)
                row = conn.execute("SELECT mime, data FROM audios WHERE id = ? AND room = ?", (audio_id, room)).fetchone()
                conn.close()
            except Exception as exc:
                self._send(500, {"error": str(exc)})
                return
            if not row:
                self._send(404, {"error": "not found"})
                return
            self._send_audio(row[0], row[1])
            return
        if path == "/api/image":
            room = self._room()
            if not room:
                self._send(401, {"error": "unauthorized"})
                return
            image_id = urlparse(self.path).query.split("id=", 1)[-1].split("&", 1)[0] if "id=" in urlparse(self.path).query else ""
            try:
                conn = sqlite3.connect(DB_PATH)
                row = conn.execute("SELECT mime, data FROM images WHERE id = ? AND room = ?", (image_id, room)).fetchone()
                conn.close()
            except Exception as exc:
                self._send(500, {"error": str(exc)})
                return
            if not row:
                self._send(404, {"error": "not found"})
                return
            self._send(200, row[1], {
                "Content-Type": row[0],
                "Cache-Control": "private, max-age=86400",
                "X-Content-Type-Options": "nosniff",
            }, as_bytes=True)
            return
        self._send(404, {"error": "not found"})

    # ---------- 分片上传 ----------

    def _upload_session(self, upload_id):
        with _UPLOAD_LOCK:
            return _UPLOADS.get(upload_id)

    def _upload_drop(self, upload_id, remove_file=True):
        with _UPLOAD_LOCK:
            session = _UPLOADS.pop(upload_id, None)
        if session and remove_file:
            try:
                os.remove(session["path"])
            except OSError:
                pass
        return session

    def _handle_upload(self, path):
        """大文件上传：初始化 → 分片（原始二进制）→ 合并落盘 → 入库。"""
        room = self._room()
        if not room:
            self._drain(self._content_length())
            self._send(401, {"error": "unauthorized"})
            return
        if path == "/api/upload/init":
            self._upload_init(room)
        elif path == "/api/upload/chunk":
            self._upload_chunk(room)
        elif path == "/api/upload/finish":
            self._upload_finish(room)
        else:
            self._upload_abort()

    def _safe_folder(self, folder_id, room):
        """只接受当前会话真实存在的文件夹，其余当根目录处理。"""
        if not folder_id:
            return ""
        try:
            conn = sqlite3.connect(DB_PATH)
            row = conn.execute(
                "SELECT 1 FROM folders WHERE id = ? AND room = ?", (folder_id, room)
            ).fetchone()
            conn.close()
            return folder_id if row else ""
        except Exception:
            return ""

    def _upload_init(self, room):
        body = self._body(16384)
        name = "".join(ch for ch in str(body.get("name", "")).strip()[:200] if ch not in "\r\n")
        mime = str(body.get("mime", ""))[:120] or "application/octet-stream"
        uploader = str(body.get("uploader", "")).strip()[:24] or "匿名"
        folder_id = self._safe_folder(str(body.get("folderId", "")).strip()[:64], room)
        try:
            size = int(body.get("size", 0))
        except (TypeError, ValueError):
            size = 0
        if not name or size <= 0:
            self._send(400, {"error": "bad file"})
            return
        if size > MAX_FILE_BYTES:
            self._send(413, {"error": "too large", "limit": MAX_FILE_BYTES})
            return
        used = room_used_bytes(room)
        if used + size > ROOM_QUOTA_BYTES:
            self._send(413, {"error": "quota", "used": used, "limit": ROOM_QUOTA_BYTES})
            return
        ensure_store()
        try:
            free = shutil.disk_usage(STORE_DIR).free
        except OSError:
            free = 0
        # 磁盘只剩一点时不收：写满会让 SQLite 也写不进去，整站都挂。
        if free and free < size + 200 * 1024 * 1024:
            self._send(507, {"error": "no space", "free": free})
            return
        upload_id = secrets.token_urlsafe(12)
        tmp = os.path.join(TMP_DIR, "up_" + upload_id + ".part")
        try:
            # 先占位，后续分片按偏移写入，支持乱序与重传。
            with open(tmp, "wb") as handle:
                handle.truncate(size)
        except OSError as exc:
            self._send(500, {"error": str(exc)})
            return
        with _UPLOAD_LOCK:
            _UPLOADS[upload_id] = {
                "room": room, "name": name, "mime": mime, "uploader": uploader,
                "folder_id": folder_id,
                "size": size, "path": tmp, "got": set(),
                "chunks": int(math.ceil(size / float(UPLOAD_CHUNK))),
                "created": time.time(),
            }
        self._send(200, {
            "uploadId": upload_id, "chunk": UPLOAD_CHUNK,
            "chunks": int(math.ceil(size / float(UPLOAD_CHUNK))),
            "limit": MAX_FILE_BYTES,
        })

    def _upload_chunk(self, room):
        upload_id = self._query("upload")
        try:
            index = int(self._query("index"))
        except (TypeError, ValueError):
            index = -1
        length = self._content_length()
        session = self._upload_session(upload_id)
        if not session or session["room"] != room:
            self.close_connection = True
            self._send(410, {"error": "upload expired"})
            return
        total = session["size"]
        expected = min(UPLOAD_CHUNK, total - index * UPLOAD_CHUNK) if index >= 0 else -1
        if expected <= 0:
            self.close_connection = True
            self._send(400, {"error": "bad chunk"})
            return
        if length != expected:
            # 长度不符时直接断开，避免为了对齐而读掉几百 MB。
            self.close_connection = True
            self._send(400, {"error": "bad chunk size", "expect": expected})
            return
        try:
            written = self._stream_to_file(session["path"], index * UPLOAD_CHUNK, length)
        except OSError as exc:
            self._send(500, {"error": str(exc)})
            return
        if written != expected:
            self._send(500, {"error": "incomplete chunk"})
            return
        with _UPLOAD_LOCK:
            session["got"].add(index)
        self._send(200, {"ok": True, "index": index})

    def _upload_finish(self, room):
        self._body(4096)
        upload_id = self._query("upload")
        session = self._upload_session(upload_id)
        if not session or session["room"] != room:
            self._send(410, {"error": "upload expired"})
            return
        if len(session["got"]) != session["chunks"]:
            self._send(400, {"error": "incomplete",
                             "got": len(session["got"]), "chunks": session["chunks"]})
            return
        try:
            if os.path.getsize(session["path"]) != session["size"]:
                self._upload_drop(upload_id)
                self._send(400, {"error": "size mismatch"})
                return
        except OSError:
            self._upload_drop(upload_id)
            self._send(400, {"error": "lost upload"})
            return
        file_id = secrets.token_urlsafe(16)
        ensure_store()
        dest = file_path(file_id)
        try:
            os.replace(session["path"], dest)
        except OSError as exc:
            self._upload_drop(upload_id)
            self._send(500, {"error": str(exc)})
            return
        self._upload_drop(upload_id, remove_file=False)
        try:
            conn = sqlite3.connect(DB_PATH)
            conn.execute(
                "INSERT INTO files (id, room, name, mime, size, data, uploader, created_at, disk, folder_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)",
                (file_id, room, session["name"], session["mime"], session["size"],
                 sqlite3.Binary(b""), session["uploader"],
                 time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                 session.get("folder_id") or None),
            )
            conn.commit()
            conn.close()
        except Exception as exc:
            try:
                os.remove(dest)
            except OSError:
                pass
            self._send(500, {"error": str(exc)})
            return
        self._send(200, {"id": file_id, "size": session["size"]})

    def _upload_abort(self):
        self._body(4096)
        self._upload_drop(self._query("upload"))
        self._send(200, {"ok": True})

    def _file_post(self, path, body):
        """文件区：新建/删除文件夹，删除自己的文件（进回收站，不真删磁盘）。"""
        room = self._room()
        if not room:
            self._send(401, {"error": "unauthorized"})
            return
        nick = "".join(ch for ch in str(body.get("nick", "")).strip()[:24] if ch not in "\r\n") or "匿名"
        conn = sqlite3.connect(DB_PATH)
        try:
            if path == "/api/folder/create":
                name = "".join(ch for ch in str(body.get("name", "")).strip()[:40] if ch not in "\r\n")
                if not name:
                    self._send(400, {"error": "empty name"})
                    return
                total = conn.execute(
                    "SELECT COUNT(*) FROM folders WHERE room = ?", (room,)
                ).fetchone()[0]
                if total >= 300:
                    self._send(413, {"error": "too many folders"})
                    return
                dup = conn.execute(
                    "SELECT 1 FROM folders WHERE room = ? AND name = ?", (room, name)
                ).fetchone()
                if dup:
                    self._send(409, {"error": "duplicate"})
                    return
                fid = secrets.token_urlsafe(12)
                stamp = _now_iso()
                conn.execute(
                    "INSERT INTO folders (id, room, name, owner, created_at) VALUES (?, ?, ?, ?, ?)",
                    (fid, room, name, nick, stamp))
                conn.commit()
                self._send(200, {"ok": True, "folder": {
                    "id": fid, "name": name, "owner": nick, "createdAt": stamp}})
                return
            if path == "/api/folder/delete":
                fid = str(body.get("id", "")).strip()[:64]
                row = conn.execute(
                    "SELECT owner FROM folders WHERE id = ? AND room = ?", (fid, room)
                ).fetchone()
                if not row:
                    self._send(404, {"error": "not found"})
                    return
                if row[0] != nick:
                    self._send(403, {"error": "not owner"})
                    return
                active = conn.execute(
                    "SELECT COUNT(*) FROM files WHERE folder_id = ? AND deleted_at IS NULL", (fid,)
                ).fetchone()[0]
                if active:
                    self._send(409, {"error": "not empty", "count": active})
                    return
                # 回收站里属于该文件夹的文件解绑，将来恢复时回到根目录。
                conn.execute("UPDATE files SET folder_id = NULL WHERE folder_id = ?", (fid,))
                conn.execute("DELETE FROM folders WHERE id = ?", (fid,))
                conn.commit()
                self._send(200, {"ok": True})
                return
            # /api/file/delete
            fid = str(body.get("id", "")).strip()[:64]
            row = conn.execute(
                "SELECT uploader FROM files WHERE id = ? AND room = ? AND deleted_at IS NULL",
                (fid, room)).fetchone()
            if not row:
                self._send(404, {"error": "not found"})
                return
            if (row[0] or "") != nick:
                self._send(403, {"error": "not owner"})
                return
            conn.execute(
                "UPDATE files SET deleted_at = ?, deleted_by = ? WHERE id = ?",
                (_now_iso(), nick, fid))
            conn.commit()
            self._send(200, {"ok": True})
        except Exception as exc:
            self._send(500, {"error": str(exc)})
        finally:
            conn.close()

    def do_POST(self):
        path = urlparse(self.path).path
        if path in ("/api/upload/init", "/api/upload/chunk",
                    "/api/upload/finish", "/api/upload/abort"):
            self._handle_upload(path)
            return
        if path == "/api/image":
            body_limit = MAX_IMAGE_BYTES * 4 // 3 + 65536
        elif path == "/api/admin/login-image":
            body_limit = LOGIN_MAX_BYTES * 4 // 3 + 200000
        elif path == "/api/audio":
            body_limit = MAX_AUDIO_BYTES * 4 // 3 + 65536
        elif path == "/api/upload-file":
            body_limit = LEGACY_MAX_BYTES * 4 // 3 + 65536
        else:
            body_limit = 65536
        body = self._body(body_limit)
        if path.startswith("/api/admin/") and self._admin_post(path, body):
            return
        if path in ("/api/folder/create", "/api/folder/delete", "/api/file/delete"):
            self._file_post(path, body)
            return
        if path == "/api/upload-file":
            room = self._room()
            if not room:
                self._send(401, {"error": "unauthorized"})
                return
            name = "".join(ch for ch in str(body.get("name", "")).strip()[:200] if ch not in "\r\n")
            mime = str(body.get("mime", ""))[:120] or "application/octet-stream"
            uploader = str(body.get("uploader", "")).strip()[:24] or "匿名"
            folder_id = self._safe_folder(str(body.get("folderId", "")).strip()[:64], room)
            raw = str(body.get("data", ""))
            if not name or not raw:
                self._send(400, {"error": "bad file"})
                return
            if len(raw) > LEGACY_MAX_BYTES * 4 // 3 + 1024:
                self._send(413, {"error": "too large", "limit": MAX_FILE_BYTES})
                return
            try:
                payload = base64.b64decode(raw, validate=True)
            except (binascii.Error, ValueError):
                self._send(400, {"error": "bad file"})
                return
            if not payload or len(payload) > LEGACY_MAX_BYTES:
                self._send(413, {"error": "too large", "limit": MAX_FILE_BYTES})
                return
            file_id = secrets.token_urlsafe(16)
            try:
                conn = sqlite3.connect(DB_PATH)
                conn.execute(
                    "INSERT INTO files (id, room, name, mime, size, data, uploader, created_at, folder_id) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (file_id, room, name, mime, len(payload), sqlite3.Binary(payload), uploader,
                     time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), folder_id or None),
                )
                conn.commit()
                conn.close()
                self._send(200, {"id": file_id})
            except Exception as exc:
                self._send(500, {"error": str(exc)})
            return
        if path == "/api/login":
            # 与聊天室共用同一个登录框：名称+密码命中管理员账号，直接进后台，不暴露独立入口。
            if _admin_match(body.get("name", ""), body.get("password", "")):
                cookie = "%s=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=%d" % (
                    ADMIN_COOKIE, _new_admin_token(), ADMIN_TTL
                )
                self._send(200, {"ok": True, "admin": True, "name": ADMIN_NAME},
                           {"Set-Cookie": cookie})
                return
            # 名称是管理员但密码不对：直接拒绝，避免误落进某个聊天会话。
            if _is_admin_name(body.get("name", "")):
                self._send(401, {"error": "wrong password"})
                return
            matched = _room_for_password(body.get("password", ""))
            if matched:
                cookie = "%s=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=%d" % (
                    COOKIE_NAME, _new_token(matched["id"]), SESSION_TTL
                )
                self._send(200, {"ok": True, "room": _room_public(matched)}, {"Set-Cookie": cookie})
            else:
                self._send(401, {"error": "wrong password"})
            return
        if path == "/api/logout":
            # 退出登录：会话 Cookie 必须清；顺带清掉管理员 Cookie，公用电脑上不留后台权限。
            expired = "; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
            self._send(200, {"ok": True}, [
                ("Set-Cookie", COOKIE_NAME + "=" + expired),
                ("Set-Cookie", ADMIN_COOKIE + "=" + expired),
            ])
            return
        if path == "/api/image":
            room = self._room()
            if not room:
                self._send(401, {"error": "unauthorized"})
                return
            mime = str(body.get("mime", ""))
            raw = str(body.get("data", ""))
            if mime not in ALLOWED_MIME or not raw:
                self._send(400, {"error": "bad image"})
                return
            if len(raw) > MAX_IMAGE_BYTES * 2:
                self._send(413, {"error": "too large"})
                return
            try:
                payload = base64.b64decode(raw, validate=True)
            except (binascii.Error, ValueError):
                self._send(400, {"error": "bad image"})
                return
            if not payload or len(payload) > MAX_IMAGE_BYTES:
                self._send(413, {"error": "too large"})
                return
            image_id = secrets.token_urlsafe(16)
            try:
                conn = sqlite3.connect(DB_PATH)
                conn.execute(
                    "INSERT INTO images (id, room, mime, data, created_at) VALUES (?, ?, ?, ?, ?)",
                    (image_id, room, mime, sqlite3.Binary(payload),
                     time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())),
                )
                conn.commit()
                conn.close()
                self._send(200, {"id": image_id})
            except Exception as exc:
                self._send(500, {"error": str(exc)})
            return
        if path == "/api/audio":
            room = self._room()
            if not room:
                self._send(401, {"error": "unauthorized"})
                return
            mime = str(body.get("mime", ""))
            raw = str(body.get("data", ""))
            try:
                duration = float(body.get("duration", 0))
            except (TypeError, ValueError):
                duration = 0
            duration = max(0, min(duration, 300))
            if mime not in ALLOWED_AUDIO_MIME or not raw:
                self._send(400, {"error": "bad audio"})
                return
            if len(raw) > MAX_AUDIO_BYTES * 2:
                self._send(413, {"error": "too large"})
                return
            try:
                payload = base64.b64decode(raw, validate=True)
            except (binascii.Error, ValueError):
                self._send(400, {"error": "bad audio"})
                return
            if not payload or len(payload) > MAX_AUDIO_BYTES:
                self._send(413, {"error": "too large"})
                return
            audio_id = secrets.token_urlsafe(16)
            try:
                conn = sqlite3.connect(DB_PATH)
                conn.execute(
                    "INSERT INTO audios (id, room, mime, data, duration, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (audio_id, room, mime, sqlite3.Binary(payload), duration,
                     time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())),
                )
                conn.commit()
                conn.close()
                self._send(200, {"id": audio_id})
            except Exception as exc:
                self._send(500, {"error": str(exc)})
            return
        if path == "/api/clear":
            room = self._room()
            if not room:
                self._send(401, {"error": "unauthorized"})
                return
            matched = _room_for_password(body.get("password", ""))
            if not matched or matched["id"] != room:
                self._send(401, {"error": "wrong password"})
                return
            try:
                conn = sqlite3.connect(DB_PATH)
                doomed = [r[0] for r in conn.execute(
                    "SELECT id FROM files WHERE room = ? AND disk = 1", (room,)).fetchall()]
                conn.execute("DELETE FROM messages WHERE room = ?", (room,))
                conn.execute("DELETE FROM images WHERE room = ?", (room,))
                conn.execute("DELETE FROM audios WHERE room = ?", (room,))
                conn.execute("DELETE FROM files WHERE room = ?", (room,))
                conn.commit()
                conn.close()
                drop_stored(doomed)
                self._send(200, {"ok": True})
            except Exception as exc:
                self._send(500, {"error": str(exc)})
            return
        if path == "/api/ai/claim":
            # 提问前先领一次额度：房间内每人每天共享 AI_DAILY_LIMIT 次。
            room = self._room()
            if not room:
                self._send(401, {"error": "unauthorized"})
                return
            day = time.strftime("%Y-%m-%d", time.localtime())
            with _AI_USAGE_LOCK:
                for stale in [k for k in list(_AI_USAGE) if k[1] != day]:
                    _AI_USAGE.pop(stale, None)
                used = _AI_USAGE.get((room, day), 0)
                if used >= AI_DAILY_LIMIT:
                    self._send(429, {"error": "ai daily limit", "limit": AI_DAILY_LIMIT})
                    return
                _AI_USAGE[(room, day)] = used + 1
            self._send(200, {"ok": True, "remaining": AI_DAILY_LIMIT - used - 1})
            return
        if path == "/api/messages":
            room = self._room()
            if not room:
                self._send(401, {"error": "unauthorized"})
                return
            nick = str(body.get("nick", "")).strip()[:24]
            content = str(body.get("content", "")).strip()[:4000]
            image_id = str(body.get("imageId", "")).strip()[:64]
            audio_id = str(body.get("audioId", "")).strip()[:64]
            if not nick or (not content and not image_id and not audio_id):
                self._send(400, {"error": "empty"})
                return
            try:
                conn = sqlite3.connect(DB_PATH)
                if image_id:
                    exists = conn.execute("SELECT 1 FROM images WHERE id = ? AND room = ?", (image_id, room)).fetchone()
                    if not exists:
                        conn.close()
                        self._send(400, {"error": "bad image id"})
                        return
                if audio_id:
                    exists = conn.execute("SELECT 1 FROM audios WHERE id = ? AND room = ?", (audio_id, room)).fetchone()
                    if not exists:
                        conn.close()
                        self._send(400, {"error": "bad audio id"})
                        return
                conn.execute(
                    "INSERT INTO messages (room, nick, content, created_at, image_id, audio_id) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (room, nick, content, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                     image_id or None, audio_id or None),
                )
                conn.commit()
                conn.close()
                self._send(200, {"ok": True})
            except Exception as exc:
                self._send(500, {"error": str(exc)})
            return
        self._send(404, {"error": "not found"})

    def log_message(self, fmt, *args):
        return


def main():
    init_db()
    port = int(os.environ.get("PORT", "3000"))
    if os.environ.get("OPEN_BROWSER") == "1":
        import threading
        import webbrowser
        threading.Timer(0.8, lambda: webbrowser.open("http://127.0.0.1:%d/" % port)).start()
        print("YouCanSpeak started: http://127.0.0.1:%d/" % port)
        for item in ROOMS:
            print("  room %s (%s) -> password: %s" % (item["name"], item["id"], item["password"]))
        print("  admin: %s / %s  (change it with YCS_ADMIN_PASSWORD)" % (ADMIN_NAME, ADMIN_PASSWORD))
        print("  AI assistant: %s" % ("on" if AI_KEY else "off (set YCS_AI_KEY to enable)"))
        print("Close this window to stop the server.")
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
