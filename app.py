"""نظام بطاقة الولاء للكافيه — المرحلة الأولى: بطاقة ويب بالباركود (بدون Apple/Google).

التشغيل:  uvicorn app:app --host 0.0.0.0 --port 8000
الصفحات:
  /join          ← الزبون (من QR الستاند)
  /c/<token>     ← بطاقة الزبون
  /staff         ← الكاشير (مسح وإضافة ختم)
  /admin         ← صاحب الكافيه (إحصائيات، إعدادات، عروض)
  /setup         ← أول تشغيل: كلمة سر المدير ورمز الكاشير
"""
import io, os, hmac, hashlib, time, threading, logging, re, datetime as dt
from fastapi import FastAPI, Request, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
import qrcode, qrcode.image.svg

from db import DB, iso
import push

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
BASE = os.path.dirname(os.path.abspath(__file__))
db = DB()
push.ensure_vapid(db)
app = FastAPI(title="Loyalty", docs_url=None, redoc_url=None)
app.mount("/static", StaticFiles(directory=os.path.join(BASE, "static")), name="static")
T = Jinja2Templates(directory=os.path.join(BASE, "templates"))
COOKIE_CARD = "my_card"


def ctx(request, **kw):
    s = db.settings()
    return {"request": request, "s": s, "base_url": base_url(request), **kw}


def base_url(request):
    return (os.environ.get("PUBLIC_URL") or str(request.base_url)).rstrip("/")


# ── الجلسات (كوكي موقّعة) ──
def sign(role, hours):
    exp = int(time.time()) + hours * 3600
    msg = f"{role}:{exp}"
    sig = hmac.new(db.get("secret").encode(), msg.encode(), hashlib.sha256).hexdigest()[:32]
    return f"{msg}:{sig}"


def role_of(request):
    v = request.cookies.get("sess", "")
    try:
        role, exp, sig = v.split(":")
        good = hmac.new(db.get("secret").encode(), f"{role}:{exp}".encode(), hashlib.sha256).hexdigest()[:32]
        if hmac.compare_digest(sig, good) and int(exp) > time.time():
            return role
    except ValueError:
        pass
    return None


def need(request, *roles):
    if role_of(request) not in roles:
        raise HTTPException(401)


@app.exception_handler(401)
async def unauth(request, exc):
    if request.url.path.startswith("/api/"):
        return JSONResponse({"error": "سجّل الدخول من جديد"}, 401)
    return RedirectResponse("/admin/login" if request.url.path.startswith("/admin") else "/staff", 303)


# ── حماية بسيطة من تخمين كلمة السر ──
_fails = {}


def throttle(request):
    ip = request.client.host if request.client else "?"
    t, n = _fails.get(ip, (0, 0))
    if n >= 5 and time.time() - t < 300:
        raise HTTPException(429, "محاولات كتيرة — جرّب بعد 5 دقايق")
    return ip


def failed(ip):
    t, n = _fails.get(ip, (0, 0)); _fails[ip] = (time.time(), n + 1 if time.time() - t < 300 else 1)


def card_json(c):
    s = db.settings()
    return {"code": c["code"], "name": c["name"], "stamps": c["stamps"], "need": s["stamps_needed"],
            "full": c["stamps"] >= s["stamps_needed"], "rewards": c["rewards"], "total": c["total_stamps"],
            "last_visit": c["last_visit"], "token": c["token"]}


def qr_svg(data, size=None):
    img = qrcode.make(data, image_factory=qrcode.image.svg.SvgPathImage, box_size=10, border=2)
    buf = io.BytesIO(); img.save(buf)
    svg = buf.getvalue().decode()
    return re.sub(r"<\?xml[^>]*\?>", "", svg)


# ═════════ أول تشغيل ═════════
@app.get("/setup", response_class=HTMLResponse)
def setup_page(request: Request):
    if db.is_setup(): return RedirectResponse("/admin", 303)
    return T.TemplateResponse(request, "setup.html", ctx(request))


@app.post("/setup")
def setup_save(request: Request, cafe_name: str = Form(...), admin_pw: str = Form(...), staff_pin: str = Form(...)):
    if db.is_setup(): raise HTTPException(403)
    if len(admin_pw) < 6 or not re.fullmatch(r"\d{4,8}", staff_pin):
        return T.TemplateResponse(request, "setup.html", ctx(request, error="كلمة سر المدير 6 أحرف على الأقل، ورمز الكاشير من 4 لـ 8 أرقام"), 400)
    db.set("cafe_name", cafe_name.strip()); db.set_password("admin_pw", admin_pw); db.set_password("staff_pin", staff_pin)
    r = RedirectResponse("/admin", 303); r.set_cookie("sess", sign("admin", 12), httponly=True, samesite="lax"); return r


@app.middleware("http")
async def first_run(request: Request, call_next):
    p = request.url.path
    if not db.is_setup() and not (p.startswith("/setup") or p.startswith("/static")):
        return RedirectResponse("/setup", 303)
    return await call_next(request)


# ═════════ الزبون ═════════
@app.get("/")
def home():
    return RedirectResponse("/join", 303)


@app.get("/join", response_class=HTMLResponse)
def join_page(request: Request):
    tok = request.cookies.get(COOKIE_CARD)
    if tok and db.card_by_token(tok):              # عندو بطاقة على هالموبايل
        return RedirectResponse(f"/c/{tok}", 303)
    return T.TemplateResponse(request, "join.html", ctx(request))


@app.post("/join")
def join(request: Request, name: str = Form(""), bday_d: str = Form(""), bday_m: str = Form("")):
    tok = request.cookies.get(COOKIE_CARD)
    if tok and db.card_by_token(tok): return RedirectResponse(f"/c/{tok}", 303)
    bday = None
    if bday_d.isdigit() and bday_m.isdigit() and 1 <= int(bday_d) <= 31 and 1 <= int(bday_m) <= 12:
        bday = f"{int(bday_m):02d}-{int(bday_d):02d}"
    c = db.new_card(name.strip()[:40] or None, bday)
    r = RedirectResponse(f"/c/{c['token']}?new=1", 303)
    r.set_cookie(COOKIE_CARD, c["token"], max_age=10 * 365 * 86400, httponly=True, samesite="lax")
    return r


@app.get("/c/{token}", response_class=HTMLResponse)
def card_page(request: Request, token: str):
    c = db.card_by_token(token)
    if not c: return T.TemplateResponse(request, "notfound.html", ctx(request), 404)
    r = T.TemplateResponse(request, "card.html", ctx(request, c=c, qr=qr_svg(c["token"]), vapid=db.get("vapid_public")))
    r.set_cookie(COOKIE_CARD, c["token"], max_age=10 * 365 * 86400, httponly=True, samesite="lax")
    return r


@app.get("/api/card/{token}")
def card_api(token: str):
    c = db.card_by_token(token)
    if not c: raise HTTPException(404)
    return card_json(c)


@app.post("/api/card/{token}/profile")
async def card_profile(token: str, request: Request):
    c = db.card_by_token(token)
    if not c: raise HTTPException(404)
    d = await request.json()
    bday = d.get("birthday") or None
    if bday and not re.fullmatch(r"(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])", bday): bday = None
    phone = re.sub(r"[^\d+]", "", d.get("phone") or "")[:20] or None
    db.update_profile(c["id"], (d.get("name") or "").strip()[:40], bday, phone)
    return {"ok": True}


@app.post("/api/card/{token}/push")
async def card_push(token: str, request: Request):
    c = db.card_by_token(token)
    if not c: raise HTTPException(404)
    d = await request.json()
    try:
        db.add_sub(c["id"], d["endpoint"], d["keys"]["p256dh"], d["keys"]["auth"])
    except (KeyError, TypeError):
        raise HTTPException(400)
    threading.Thread(target=push.send, args=(db, c["id"], "تم تفعيل التذكيرات ✓", f"رح نخبرك بأختامك وعروض {db.get('cafe_name')}", f"/c/{token}"), daemon=True).start()
    return {"ok": True}


@app.get("/c/{token}/manifest.webmanifest")
def manifest(token: str):
    s = db.settings()
    return JSONResponse({
        "name": f"بطاقتي — {s['cafe_name']}", "short_name": s["cafe_name"][:12], "lang": "ar", "dir": "rtl",
        "start_url": f"/c/{token}", "scope": "/", "display": "standalone",
        "background_color": s["color_primary"], "theme_color": s["color_primary"],
        "icons": [{"src": "/icon.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "any maskable"}],
    }, media_type="application/manifest+json")


@app.get("/icon.svg")
def icon():
    s = db.settings()
    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><rect width="512" height="512" rx="112" fill="{s['color_primary']}"/>
<g fill="none" stroke="{s['color_accent']}" stroke-width="30" stroke-linecap="round" stroke-linejoin="round">
<path d="M120 220h220v80a90 90 0 0 1-90 90h-40a90 90 0 0 1-90-90z"/><path d="M340 240h22a42 42 0 0 1 0 84h-22"/>
<path d="M180 110c0 20 20 28 20 50M250 110c0 20 20 28 20 50"/></g></svg>"""
    return Response(svg, media_type="image/svg+xml", headers={"Cache-Control": "max-age=86400"})


@app.get("/sw.js")
def sw():
    with open(os.path.join(BASE, "static", "sw.js"), encoding="utf-8") as f:
        return Response(f.read(), media_type="application/javascript", headers={"Service-Worker-Allowed": "/", "Cache-Control": "no-cache"})


# ═════════ الكاشير ═════════
@app.get("/staff", response_class=HTMLResponse)
def staff(request: Request):
    if role_of(request) not in ("staff", "admin"):
        return T.TemplateResponse(request, "login.html", ctx(request, who="staff"))
    return T.TemplateResponse(request, "staff.html", ctx(request))


@app.post("/staff/login")
def staff_login(request: Request, pin: str = Form(...)):
    ip = throttle(request)
    if not db.check_password("staff_pin", pin):
        failed(ip); return T.TemplateResponse(request, "login.html", ctx(request, who="staff", error="الرمز غلط"), 401)
    r = RedirectResponse("/staff", 303); r.set_cookie("sess", sign("staff", 14), httponly=True, samesite="lax"); return r


@app.get("/logout")
def logout():
    r = RedirectResponse("/staff", 303); r.delete_cookie("sess"); return r


@app.get("/api/staff/card")
def staff_card(request: Request, q: str):
    need(request, "staff", "admin")
    c = db.find_card(q)
    if not c: return JSONResponse({"error": "ما لقينا بطاقة بهالكود"}, 404)
    return card_json(c)


def _notify_stamp(c):
    s = db.settings(); left = s["stamps_needed"] - c["stamps"]
    if left <= 0:
        push.send(db, c["id"], "مبروك! مشروبك الجاي علينا 🎁", f"كمّلت أختامك بـ {s['cafe_name']}", f"/c/{c['token']}")
    else:
        push.send(db, c["id"], "تم إضافة ختم ☕", f"{c['stamps']} من {s['stamps_needed']} — باقيلك {left} لـ {s['reward_text']}", f"/c/{c['token']}")


@app.post("/api/staff/stamp")
async def staff_stamp(request: Request):
    need(request, "staff", "admin")
    d = await request.json()
    c = db.card_by_token(d.get("token", ""))
    if not c: raise HTTPException(404)
    c, err = db.add_stamps(c["id"], int(d.get("count") or 1), bool(d.get("force")))
    if err: return JSONResponse({"error": err, "card": card_json(c), "confirm": "قبل" in err}, 409)
    threading.Thread(target=_notify_stamp, args=(c,), daemon=True).start()
    return card_json(c)


@app.post("/api/staff/redeem")
async def staff_redeem(request: Request):
    need(request, "staff", "admin")
    d = await request.json()
    c = db.card_by_token(d.get("token", ""))
    if not c: raise HTTPException(404)
    c, err = db.redeem(c["id"])
    if err: return JSONResponse({"error": err, "card": card_json(c)}, 409)
    threading.Thread(target=push.send, args=(db, c["id"], "صحتين! 🎁", "استلمت مشروبك المجاني، وبلّشت بطاقة جديدة", f"/c/{c['token']}"), daemon=True).start()
    return card_json(c)


@app.post("/api/staff/undo")
async def staff_undo(request: Request):
    need(request, "staff", "admin")
    d = await request.json()
    c = db.card_by_token(d.get("token", ""))
    if not c: raise HTTPException(404)
    c, err = db.undo_last(c["id"])
    if err: return JSONResponse({"error": err, "card": card_json(c)}, 409)
    return card_json(c)


# ═════════ صاحب الكافيه ═════════
@app.get("/admin/login", response_class=HTMLResponse)
def admin_login_page(request: Request):
    return T.TemplateResponse(request, "login.html", ctx(request, who="admin"))


@app.post("/admin/login")
def admin_login(request: Request, password: str = Form(...)):
    ip = throttle(request)
    if not db.check_password("admin_pw", password):
        failed(ip); return T.TemplateResponse(request, "login.html", ctx(request, who="admin", error="كلمة السر غلط"), 401)
    r = RedirectResponse("/admin", 303); r.set_cookie("sess", sign("admin", 12), httponly=True, samesite="lax"); return r


@app.get("/admin", response_class=HTMLResponse)
def admin(request: Request, q: str = "", msg: str = ""):
    need(request, "admin")
    return T.TemplateResponse(request, "admin.html", ctx(request, st=db.stats(), daily=db.daily_stamps(), events=db.recent_events(),
                                                           cards=db.cards(q), q=q, msg=msg))


@app.post("/admin/settings")
def admin_settings(request: Request, cafe_name: str = Form(...), stamps_needed: int = Form(...), reward_text: str = Form(...),
                   welcome_text: str = Form(""), color_primary: str = Form(...), color_accent: str = Form(...),
                   staff_pin: str = Form(""), contact_email: str = Form("")):
    need(request, "admin")
    db.set("cafe_name", cafe_name.strip()[:40] or "الكافيه")
    db.set("stamps_needed", max(2, min(20, stamps_needed)))
    db.set("reward_text", reward_text.strip()[:60]); db.set("welcome_text", welcome_text.strip()[:160])
    for k, v in (("color_primary", color_primary), ("color_accent", color_accent)):
        if re.fullmatch(r"#[0-9a-fA-F]{6}", v): db.set(k, v)
    if contact_email.strip(): db.set("contact_email", contact_email.strip()[:80])
    if staff_pin.strip():
        if not re.fullmatch(r"\d{4,8}", staff_pin.strip()):
            return RedirectResponse("/admin?msg=" + "رمز الكاشير لازم يكون 4 لـ 8 أرقام", 303)
        db.set_password("staff_pin", staff_pin.strip())
    return RedirectResponse("/admin?msg=تم حفظ الإعدادات ✓", 303)


@app.post("/admin/broadcast")
def admin_broadcast(request: Request, title: str = Form(...), body: str = Form(...)):
    need(request, "admin")
    ids = sorted({s["card_id"] for s in db.subs()})
    def job():
        n = sum(1 for cid in ids if push.send(db, cid, title.strip()[:60], body.strip()[:180], f"/c/{db.card_by_id(cid)['token']}"))
        logging.info("broadcast sent to %s/%s", n, len(ids))
    threading.Thread(target=job, daemon=True).start()
    for cid in ids: db.log(cid, "offer", title[:60])
    return RedirectResponse(f"/admin?msg=عم ينبعت العرض لـ {len(ids)} زبون مفعّلين التذكيرات", 303)


@app.get("/admin/poster", response_class=HTMLResponse)
def poster(request: Request):
    need(request, "admin")
    return T.TemplateResponse(request, "poster.html", ctx(request, qr=qr_svg(base_url(request) + "/join")))


@app.get("/admin/export.csv")
def export(request: Request):
    need(request, "admin")
    rows = ["code,name,birthday,phone,stamps,total_stamps,rewards,created,last_visit"]
    esc = lambda v: '"' + ("" if v is None else str(v)).replace('"', '""') + '"'
    for c in db.cards(limit=100000):
        rows.append(",".join(esc(c[k]) for k in ("code", "name", "birthday", "phone", "stamps", "total_stamps", "rewards", "created", "last_visit")))
    return Response("\ufeff" + "\n".join(rows), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": "attachment; filename=customers.csv"})


# ═════════ المهام اليومية: عيد الميلاد + "اشتقنالك" ═════════
def daily_jobs():
    while True:
        try:
            h = dt.datetime.now().hour
            if 10 <= h < 20:
                s = db.settings()
                for c in db.birthday_due():
                    name = c["name"] or ""
                    push.send(db, c["id"], f"كل عام وانت بخير {name} 🎂", f"{s['cafe_name']} بيهديك مشروب على حسابنا اليوم", f"/c/{c['token']}")
                    db.mark_bday(c["id"]); db.log(c["id"], "birthday")
                for c in db.miss_due(int(s.get("miss_days") or 21)):
                    push.send(db, c["id"], "اشتقنالك ☕", f"صرلك فترة ما مرقت على {s['cafe_name']} — أختامك ناطرتك", f"/c/{c['token']}")
                    db.mark_miss(c["id"]); db.log(c["id"], "miss")
        except Exception as e:
            logging.exception("daily job: %s", e)
        time.sleep(1800)


@app.on_event("startup")
def _start():
    threading.Thread(target=daily_jobs, daemon=True).start()
