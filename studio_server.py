import hashlib
import json
import mimetypes
import secrets
import shutil
import tempfile
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import requests

SITE_DIR = Path(__file__).resolve().parent
CRED_PATH = Path(r"C:\Users\hanna\.gemini\antigravity\scratch\youtube-whatif-3d\credentials\tiktok_client.json")
SESSION_FILE = SITE_DIR / ".studio_session.json"
REDIRECT_URI = "http://localhost:8765/callback"
SCOPES = "user.info.basic,video.upload,video.publish"

PENDING_VERIFIERS: dict[str, str] = {}


def load_client() -> dict:
    return json.loads(CRED_PATH.read_text(encoding="utf-8"))


def save_session(data: dict) -> None:
    SESSION_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")


def load_session() -> dict | None:
    if not SESSION_FILE.exists():
        return None
    return json.loads(SESSION_FILE.read_text(encoding="utf-8"))


def get_valid_token() -> str | None:
    sess = load_session()
    if not sess:
        return None
    if sess.get("refresh_token"):
        cli = load_client()
        r = requests.post(
            "https://open.tiktokapis.com/v2/oauth/token/",
            data={
                "client_key": cli["client_key"],
                "client_secret": cli["client_secret"],
                "grant_type": "refresh_token",
                "refresh_token": sess["refresh_token"],
            },
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            timeout=20,
        )
        if r.ok and "access_token" in r.json():
            new_sess = r.json()
            save_session(new_sess)
            return new_sess["access_token"]
    return sess.get("access_token")


def fetch_creator_info(access_token: str) -> dict:
    r1 = requests.post(
        "https://open.tiktokapis.com/v2/post/publish/creator_info/query/",
        headers={"Authorization": f"Bearer {access_token}", "Content-Type": "application/json; charset=UTF-8"},
        timeout=20,
    )
    info = r1.json().get("data", {}) if r1.ok else {}
    r2 = requests.get(
        "https://open.tiktokapis.com/v2/user/info/",
        params={"fields": "open_id,display_name,avatar_url"},
        headers={"Authorization": f"Bearer {access_token}"},
        timeout=20,
    )
    if r2.ok:
        user = r2.json().get("data", {}).get("user", {})
        info.setdefault("creator_nickname", user.get("display_name"))
        info.setdefault("creator_avatar_url", user.get("avatar_url"))
    return info


class StudioHandler(BaseHTTPRequestHandler):
    def send_json(self, code: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def serve_static(self, rel_path: str) -> None:
        clean = rel_path.lstrip("/") or "studio.html"
        if ".." in clean or clean.startswith(".") or clean.endswith(".py"):
            self.send_response(404)
            self.end_headers()
            return
        target = (SITE_DIR / clean).resolve()
        if not str(target).startswith(str(SITE_DIR.resolve())) or not target.is_file():
            self.send_response(404)
            self.end_headers()
            return
        ctype = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
        data = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/auth/tiktok":
            cli = load_client()
            state = secrets.token_urlsafe(16)
            code_verifier = secrets.token_urlsafe(64)[:64]
            code_challenge = hashlib.sha256(code_verifier.encode("ascii")).hexdigest()
            PENDING_VERIFIERS[state] = code_verifier
            params = {
                "client_key": cli["client_key"],
                "scope": SCOPES,
                "response_type": "code",
                "redirect_uri": REDIRECT_URI,
                "state": state,
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
            }
            self.send_response(302)
            self.send_header("Location", f"https://www.tiktok.com/v2/auth/authorize/?{urllib.parse.urlencode(params)}")
            self.end_headers()
            return

        if path == "/callback":
            code = (qs.get("code") or [None])[0]
            state = (qs.get("state") or [""])[0]
            verifier = PENDING_VERIFIERS.pop(state, None)
            if not code or not verifier:
                self.send_json(400, {"error": "Authorization failed or cancelled."})
                return
            cli = load_client()
            r = requests.post(
                "https://open.tiktokapis.com/v2/oauth/token/",
                data={
                    "client_key": cli["client_key"],
                    "client_secret": cli["client_secret"],
                    "code": code,
                    "grant_type": "authorization_code",
                    "redirect_uri": REDIRECT_URI,
                    "code_verifier": verifier,
                },
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout=30,
            )
            tok = r.json()
            if "access_token" not in tok:
                self.send_json(400, {"error": "Token exchange failed", "detail": tok})
                return
            save_session(tok)
            self.send_response(302)
            self.send_header("Location", "/studio.html")
            self.end_headers()
            return

        if path == "/api/session":
            token = get_valid_token()
            if not token:
                self.send_json(200, {"connected": False})
                return
            self.send_json(200, {"connected": True, "creator": fetch_creator_info(token)})
            return

        if path == "/api/status":
            token = get_valid_token()
            if not token:
                self.send_json(401, {"error": "Not connected"})
                return
            pub_id = (qs.get("publish_id") or [""])[0].strip()
            if not pub_id:
                self.send_json(400, {"error": "Missing publish_id"})
                return
            r = requests.post(
                "https://open.tiktokapis.com/v2/post/publish/status/fetch/",
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json; charset=UTF-8"},
                json={"publish_id": pub_id},
                timeout=20,
            )
            self.send_json(r.status_code, r.json())
            return

        self.serve_static(path)

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/api/logout":
            if SESSION_FILE.exists():
                SESSION_FILE.unlink()
            self.send_json(200, {"ok": True})
            return

        if parsed.path != "/api/publish":
            self.send_json(404, {"error": "Not found"})
            return

        token = get_valid_token()
        if not token:
            self.send_json(401, {"error": "Not connected to TikTok."})
            return

        try:
            meta_raw = urllib.parse.unquote(self.headers.get("X-Post-Meta", "{}"))
            meta = json.loads(meta_raw)
        except Exception as e:
            self.send_json(400, {"error": f"Invalid metadata header: {e}"})
            return

        privacy = str(meta.get("privacy_level", "")).strip()
        if not privacy:
            self.send_json(400, {"error": "Privacy level must be manually selected."})
            return

        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            self.send_json(400, {"error": "Empty video upload."})
            return

        tmp_dir = Path(tempfile.mkdtemp(prefix="sz_tt_"))
        tmp_path = tmp_dir / "upload.mp4"
        try:
            remaining = length
            with tmp_path.open("wb") as f:
                while remaining > 0:
                    chunk = self.rfile.read(min(remaining, 1024 * 1024))
                    if not chunk:
                        break
                    f.write(chunk)
                    remaining -= len(chunk)

            size = tmp_path.stat().st_size
            post_info = {
                "title": str(meta.get("title", "")).strip()[:2200],
                "privacy_level": privacy,
                "disable_comment": not bool(meta.get("allow_comment")),
                "disable_duet": not bool(meta.get("allow_duet")),
                "disable_stitch": not bool(meta.get("allow_stitch")),
                "brand_organic_toggle": bool(meta.get("brand_organic_toggle")),
                "brand_content_toggle": bool(meta.get("brand_content_toggle")),
                "is_aigc": bool(meta.get("is_aigc")),
            }
            init_resp = requests.post(
                "https://open.tiktokapis.com/v2/post/publish/video/init/",
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json; charset=UTF-8"},
                json={
                    "post_info": post_info,
                    "source_info": {
                        "source": "FILE_UPLOAD",
                        "video_size": size,
                        "chunk_size": size,
                        "total_chunk_count": 1,
                    },
                },
                timeout=30,
            )
            if not init_resp.ok:
                self.send_json(init_resp.status_code, {"error": init_resp.text})
                return

            data = init_resp.json().get("data", {})
            upload_url = data["upload_url"]
            publish_id = data["publish_id"]

            with tmp_path.open("rb") as f:
                put_resp = requests.put(
                    upload_url,
                    data=f,
                    headers={"Content-Range": f"bytes 0-{size - 1}/{size}", "Content-Type": "video/mp4"},
                    timeout=300,
                )
            put_resp.raise_for_status()
            self.send_json(200, {"publish_id": publish_id, "mode": "direct_post"})
        except Exception as e:
            self.send_json(500, {"error": str(e)})
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def log_message(self, fmt: str, *args) -> None:
        print(f"[studio] {fmt % args}", flush=True)


if __name__ == "__main__":
    print("Shorts Zone Studio running at http://localhost:8765/studio.html", flush=True)
    ThreadingHTTPServer(("localhost", 8765), StudioHandler).serve_forever()
