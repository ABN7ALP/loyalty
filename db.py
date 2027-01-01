"""قاعدة البيانات (SQLite) — بطاقات الولاء، الحركات، الاشتراكات بالإشعارات، والإعدادات."""
import os, sqlite3, secrets, hashlib, hmac, datetime as dt, threading

DB_PATH = os.environ.get("LOYALTY_DB", os.path.join(os.path.dirname(os.path.abspath(__file__)), "loyalty.db"))
_lock = threading.Lock()

DEFAULTS = {
    "cafe_name": "اسم الكافيه",
    "stamps_needed": "6",
    "reward_text": "مشروب ساخن مجاني",
    "welcome_text": "خود بطاقة أختامك، وكل 6 مشروبات السابع علينا ☕",
    "color_primary": "#3B2418",
    "color_accent": "#C8873E",
    "stamp_cooldown": "20",            # ثواني بين ختمين لنفس البطاقة (حماية من الكبس المكرر)
    "miss_days": "21",                 # بعد كم يوم غياب بيوصل "اشتقنالك"
}


def now():
    return dt.datetime.now().replace(microsecond=0)


def iso(t=None):
    return (t or now()).isoformat(sep=" ")


class DB:
    def __init__(self, path=DB_PATH):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)   # مجلد الـ Volume على Railway
        self.con = sqlite3.connect(path, check_same_thread=False, timeout=20)
        self.con.row_factory = sqlite3.Row
        self.con.execute("PRAGMA journal_mode=WAL")
        self.con.execute("PRAGMA foreign_keys=ON")
        self.con.executescript("""
        CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE IF NOT EXISTS cards(
            id INTEGER PRIMARY KEY,
            token TEXT UNIQUE NOT NULL,          -- محتوى الباركود (نفسو لاحقاً بـ Apple/Google Wallet)
            code TEXT UNIQUE NOT NULL,           -- رقم قصير 6 خانات للإدخال اليدوي
            name TEXT, birthday TEXT,            -- birthday بصيغة MM-DD (اختياري)
            phone TEXT,                          -- اختياري (للواتساب لاحقاً)
            stamps INTEGER NOT NULL DEFAULT 0,
            total_stamps INTEGER NOT NULL DEFAULT 0,
            rewards INTEGER NOT NULL DEFAULT 0,
            created TEXT NOT NULL, last_visit TEXT, last_stamp TEXT,
            bday_year INTEGER, miss_sent TEXT);
        CREATE TABLE IF NOT EXISTS events(
            id INTEGER PRIMARY KEY, card_id INTEGER REFERENCES cards(id) ON DELETE CASCADE,
            kind TEXT NOT NULL, amount INTEGER DEFAULT 0, at TEXT NOT NULL, note TEXT);
        CREATE INDEX IF NOT EXISTS ev_at ON events(at);
        CREATE TABLE IF NOT EXISTS push_subs(
            id INTEGER PRIMARY KEY, card_id INTEGER REFERENCES cards(id) ON DELETE CASCADE,
            endpoint TEXT UNIQUE NOT NULL, p256dh TEXT NOT NULL, auth TEXT NOT NULL, created TEXT NOT NULL);
        """)
        for k, v in DEFAULTS.items():
            self.con.execute("INSERT OR IGNORE INTO settings VALUES(?,?)", (k, v))
        if not self.get("secret"):
            self.set("secret", secrets.token_hex(32))
        self.con.commit()

    # ── الإعدادات ──
    def get(self, k, default=None):
        r = self.con.execute("SELECT value FROM settings WHERE key=?", (k,)).fetchone()
        return r["value"] if r else default

    def set(self, k, v):
        with _lock:
            self.con.execute("INSERT OR REPLACE INTO settings VALUES(?,?)", (k, str(v))); self.con.commit()

    def settings(self):
        s = {r["key"]: r["value"] for r in self.con.execute("SELECT * FROM settings")}
        s["stamps_needed"] = max(2, min(20, int(s.get("stamps_needed") or 6)))
        return s

    # ── كلمات السر (PBKDF2 + ملح) ──
    def set_password(self, key, pw):
        salt = os.urandom(16)
        h = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 200_000)
        self.set(key, salt.hex() + "$" + h.hex())

    def check_password(self, key, pw):
        v = self.get(key)
        if not v: return False
        salt, h = v.split("$")
        return hmac.compare_digest(hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200_000).hex(), h)

    def is_setup(self):
        return bool(self.get("admin_pw")) and bool(self.get("staff_pin"))

    # ── البطاقات ──
    def new_card(self, name=None, birthday=None, phone=None):
        with _lock:
            for _ in range(20):
                token = secrets.token_urlsafe(12)
                code = f"{secrets.randbelow(10**6):06d}"
                try:
                    cur = self.con.execute(
                        "INSERT INTO cards(token,code,name,birthday,phone,created) VALUES(?,?,?,?,?,?)",
                        (token, code, name or None, birthday or None, phone or None, iso()))
                    self.con.execute("INSERT INTO events(card_id,kind,at) VALUES(?,?,?)", (cur.lastrowid, "join", iso()))
                    self.con.commit()
                    return self.card_by_id(cur.lastrowid)
                except sqlite3.IntegrityError:
                    continue
        raise RuntimeError("could not allocate card")

    def card_by_id(self, cid):
        return self.con.execute("SELECT * FROM cards WHERE id=?", (cid,)).fetchone()

    def card_by_token(self, token):
        return self.con.execute("SELECT * FROM cards WHERE token=?", (token,)).fetchone()

    def find_card(self, q):
        """بالباركود أو بالرقم القصير."""
        q = (q or "").strip()
        if not q: return None
        if q.isdigit() and len(q) == 6:
            return self.con.execute("SELECT * FROM cards WHERE code=?", (q,)).fetchone()
        return self.card_by_token(q.rsplit("/", 1)[-1])

    def update_profile(self, cid, name, birthday, phone):
        with _lock:
            self.con.execute("UPDATE cards SET name=?, birthday=?, phone=? WHERE id=?",
                             (name or None, birthday or None, phone or None, cid)); self.con.commit()

    def add_stamps(self, cid, n=1, force=False):
        """يرجع (البطاقة، رسالة خطأ أو None)."""
        s = self.settings(); need = s["stamps_needed"]
        with _lock:
            c = self.card_by_id(cid)
            if c["stamps"] >= need:
                return c, "البطاقة مكتملة — سلّم المشروب المجاني أولاً"
            if c["last_stamp"] and not force:
                gap = (now() - dt.datetime.fromisoformat(c["last_stamp"])).total_seconds()
                if gap < int(s.get("stamp_cooldown") or 20):
                    return c, f"انضاف ختم لهالبطاقة قبل {int(gap)} ثانية. إذا طلب تاني، اكبس «تأكيد»"
            n = max(1, min(n, need - c["stamps"]))
            self.con.execute("UPDATE cards SET stamps=stamps+?, total_stamps=total_stamps+?, last_visit=?, last_stamp=? WHERE id=?",
                             (n, n, iso(), iso(), cid))
            self.con.execute("INSERT INTO events(card_id,kind,amount,at) VALUES(?,?,?,?)", (cid, "stamp", n, iso()))
            self.con.commit()
        return self.card_by_id(cid), None

    def redeem(self, cid):
        need = self.settings()["stamps_needed"]
        with _lock:
            c = self.card_by_id(cid)
            if c["stamps"] < need:
                return c, f"لسا {need - c['stamps']} أختام للمشروب المجاني"
            self.con.execute("UPDATE cards SET stamps=0, rewards=rewards+1, last_visit=? WHERE id=?", (iso(), cid))
            self.con.execute("INSERT INTO events(card_id,kind,at) VALUES(?,?,?)", (cid, "redeem", iso()))
            self.con.commit()
        return self.card_by_id(cid), None

    def undo_last(self, cid):
        """تراجع عن آخر ختم (إذا الكاشير غلط)."""
        with _lock:
            e = self.con.execute("SELECT * FROM events WHERE card_id=? AND kind='stamp' ORDER BY id DESC LIMIT 1", (cid,)).fetchone()
            c = self.card_by_id(cid)
            if not e or c["stamps"] < e["amount"]: return c, "ما في ختم للتراجع عنه"
            self.con.execute("UPDATE cards SET stamps=stamps-?, total_stamps=total_stamps-?, last_stamp=NULL WHERE id=?", (e["amount"], e["amount"], cid))
            self.con.execute("UPDATE events SET kind='stamp_undone' WHERE id=?", (e["id"],))
            self.con.commit()
        return self.card_by_id(cid), None

    def log(self, cid, kind, note=None):
        with _lock:
            self.con.execute("INSERT INTO events(card_id,kind,at,note) VALUES(?,?,?,?)", (cid, kind, iso(), note)); self.con.commit()

    # ── الإشعارات ──
    def add_sub(self, cid, endpoint, p256dh, auth):
        with _lock:
            self.con.execute("INSERT OR REPLACE INTO push_subs(card_id,endpoint,p256dh,auth,created) VALUES(?,?,?,?,?)",
                             (cid, endpoint, p256dh, auth, iso())); self.con.commit()

    def subs(self, cid=None):
        if cid is None: return self.con.execute("SELECT * FROM push_subs").fetchall()
        return self.con.execute("SELECT * FROM push_subs WHERE card_id=?", (cid,)).fetchall()

    def drop_sub(self, endpoint):
        with _lock:
            self.con.execute("DELETE FROM push_subs WHERE endpoint=?", (endpoint,)); self.con.commit()

    # ── الإحصائيات ──
    def stats(self):
        today = dt.date.today().isoformat(); m30 = (now() - dt.timedelta(days=30)).isoformat(sep=" ")
        one = lambda q, *a: self.con.execute(q, a).fetchone()[0] or 0
        total = one("SELECT COUNT(*) FROM cards")
        active30 = one("SELECT COUNT(*) FROM cards WHERE last_visit>=?", m30)
        returning = one("SELECT COUNT(*) FROM cards WHERE total_stamps>=2 AND last_visit>=?", m30)
        return dict(
            cards=total,
            new_today=one("SELECT COUNT(*) FROM cards WHERE created>=?", today),
            stamps_today=one("SELECT SUM(amount) FROM events WHERE kind='stamp' AND at>=?", today),
            rewards_total=one("SELECT COUNT(*) FROM events WHERE kind='redeem'"),
            rewards_month=one("SELECT COUNT(*) FROM events WHERE kind='redeem' AND at>=?", m30),
            active30=active30,
            returning_pct=round(100 * returning / active30) if active30 else 0,
            push_subs=one("SELECT COUNT(DISTINCT card_id) FROM push_subs"),
        )

    def daily_stamps(self, days=14):
        start = (dt.date.today() - dt.timedelta(days=days - 1))
        rows = {r[0]: r[1] for r in self.con.execute(
            "SELECT substr(at,1,10) d, SUM(amount) FROM events WHERE kind='stamp' AND at>=? GROUP BY d", (start.isoformat(),))}
        return [((start + dt.timedelta(days=i)).isoformat(), rows.get((start + dt.timedelta(days=i)).isoformat(), 0)) for i in range(days)]

    def recent_events(self, limit=30):
        return self.con.execute("""SELECT e.*, c.name, c.code FROM events e LEFT JOIN cards c ON c.id=e.card_id
                                   ORDER BY e.id DESC LIMIT ?""", (limit,)).fetchall()

    def cards(self, q="", limit=200):
        s = f"%{q}%"
        return self.con.execute("""SELECT * FROM cards WHERE IFNULL(name,'') LIKE ? OR code LIKE ? OR IFNULL(phone,'') LIKE ?
                                   ORDER BY IFNULL(last_visit, created) DESC LIMIT ?""", (s, s, s, limit)).fetchall()

    def birthday_due(self):
        md = dt.date.today().strftime("%m-%d"); y = dt.date.today().year
        return self.con.execute("SELECT * FROM cards WHERE birthday=? AND IFNULL(bday_year,0)<?", (md, y)).fetchall()

    def mark_bday(self, cid):
        with _lock:
            self.con.execute("UPDATE cards SET bday_year=? WHERE id=?", (dt.date.today().year, cid)); self.con.commit()

    def miss_due(self, days):
        lim = (now() - dt.timedelta(days=days)).isoformat(sep=" ")
        again = (now() - dt.timedelta(days=30)).isoformat(sep=" ")
        return self.con.execute("""SELECT * FROM cards WHERE last_visit IS NOT NULL AND last_visit<?
                                   AND (miss_sent IS NULL OR miss_sent<?)""", (lim, again)).fetchall()

    def mark_miss(self, cid):
        with _lock:
            self.con.execute("UPDATE cards SET miss_sent=? WHERE id=?", (iso(), cid)); self.con.commit()
