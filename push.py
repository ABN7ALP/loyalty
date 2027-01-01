"""إشعارات الويب (Web Push): مفاتيح VAPID تتولّد مرة وحدة وتنحفظ بقاعدة البيانات."""
import json, base64, logging
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

log = logging.getLogger("push")


def ensure_vapid(db):
    if db.get("vapid_private"):
        return
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    pub = key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    db.set("vapid_private", pem)
    db.set("vapid_public", base64.urlsafe_b64encode(pub).rstrip(b"=").decode())


def send(db, card_id, title, body, url=None):
    """يبعت إشعار لكل أجهزة البطاقة. يرجع عدد الإرسالات الناجحة."""
    try:
        from pywebpush import webpush, WebPushException
    except ImportError:
        log.warning("pywebpush غير مثبت"); return 0
    ok = 0
    payload = json.dumps({"title": title, "body": body, "url": url or "/"}, ensure_ascii=False)
    for s in db.subs(card_id):
        try:
            webpush({"endpoint": s["endpoint"], "keys": {"p256dh": s["p256dh"], "auth": s["auth"]}}, payload,
                    vapid_private_key=db.get("vapid_private"), vapid_claims={"sub": "mailto:" + (db.get("contact_email") or "admin@example.com")},
                    ttl=86400, timeout=10)
            ok += 1
        except WebPushException as e:
            code = getattr(e.response, "status_code", None)
            if code in (404, 410):                  # الاشتراك انتهى (حذف التطبيق/ألغى الإذن)
                db.drop_sub(s["endpoint"])
            log.warning("push failed %s %s", code, e)
        except Exception as e:                     # شبكة أو غيره — ما نوقف السيرفر
            log.warning("push error %s", e)
    return ok
