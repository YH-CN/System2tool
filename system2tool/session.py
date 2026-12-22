"""Local session & authentication isolation layer.

Credentials are read strictly from `.env.local` (or environment variables) and session cookies
are cached locally under `.sessions/`. Passwords, raw cookies, and tokens never enter tool schemas
or agent outputs.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Dict

import httpx
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, modes

ROOT_DIR = Path(__file__).resolve().parent.parent
ENV_FILE = ROOT_DIR / ".env.local"
SESSION_DIR = ROOT_DIR / ".sessions"


def load_local_env() -> Dict[str, str]:
    env: Dict[str, str] = {}
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip()
    for k in ("OA_BASE_URL", "OA_USERNAME", "OA_PASSWORD", "GIT_BASE_URL", "GIT_USERNAME", "GIT_PASSWORD"):
        if k in os.environ:
            env[k] = os.environ[k]
    return env


def cryptojs_des_encrypt(plaintext: str, passphrase: str) -> str:
    """Pure-Python reproduction of CryptoJS v3.1 `CryptoJS.DES.encrypt(Utf8.parse(pt), seed)`."""
    salt = os.urandom(8)
    digest = hashlib.md5(passphrase.encode("utf-8") + salt).digest()
    key_3des = digest[:8] * 3  # EDE with K1=K2=K3 is mathematically identical to single DES
    iv = digest[8:16]
    padder = padding.PKCS7(64).padder()
    padded = padder.update(plaintext.encode("utf-8")) + padder.finalize()
    encryptor = Cipher(TripleDES(key_3des), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    return base64.b64encode(b"Salted__" + salt + ciphertext).decode("ascii")


class OASessionManager:
    """Pure-HTTP protocol session manager for Seeyon OA V8.1SP2 (zero GUI / zero browser)."""

    def __init__(self) -> None:
        self._env = load_local_env()
        self.base_url = self._env["OA_BASE_URL"].rstrip("/")
        self.cookie_file = SESSION_DIR / "oa_cookies.json"
        SESSION_DIR.mkdir(parents=True, exist_ok=True)

    def _load_cookies(self) -> Dict[str, str]:
        if self.cookie_file.exists():
            try:
                return json.loads(self.cookie_file.read_text(encoding="utf-8"))
            except Exception:
                return {}
        return {}

    def _save_cookies(self, cookies: httpx.Cookies) -> None:
        data = {k: v for k, v in cookies.items()}
        self.cookie_file.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def _is_session_valid(self, client: httpx.Client) -> bool:
        try:
            resp = client.post(
                "/seeyon/ajax.do?method=ajaxAction&managerName=loginUserManager",
                data={"managerMethod": "isLeave", "arguments": "[]"},
                headers={"X-Requested-With": "XMLHttpRequest"},
            )
            if resp.status_code != 200:
                return False
            text = resp.text.strip()
            if "login_form" in text or "main.do?method=login" in text:
                return False
            return text in ("true", "false")
        except Exception:
            return False

    def login(self, client: httpx.Client) -> None:
        client.cookies.clear()
        r0 = client.get("/seeyon/main.do")
        r0.raise_for_status()
        m = re.search(r"var\s+_SecuritySeed\s*=\s*['\"]([^'\"]+)['\"]", r0.text)
        if not m:
            raise RuntimeError("Failed to extract _SecuritySeed from OA login page")
        seed = m.group(1)
        enc_pwd = cryptojs_des_encrypt(self._env["OA_PASSWORD"], seed)
        r1 = client.post(
            "/seeyon/main.do?method=login",
            data={
                "authorization": "",
                "login.timezone": "GMT+8:00",
                "province": "",
                "city": "",
                "redirect_url": "",
                "token_login_app_id": "",
                "token_login_third_user_id": "",
                "request_auth_authenticator": "",
                "rectangle": "",
                "login_username": self._env["OA_USERNAME"],
                "login_password": enc_pwd,
                "login_validatePwdStrength": "4",
                "fontSize": "14",
                "screenWidth": "1920",
                "screenHeight": "1080",
            },
        )
        r1.raise_for_status()
        if "indexOpenWindow.jsp" not in str(r1.url) and "login_form" in r1.text:
            raise RuntimeError("OA protocol login rejected; check credentials or account status.")
        self._save_cookies(client.cookies)

    def get_client(self, force_relogin: bool = False) -> httpx.Client:
        cookies = {} if force_relogin else self._load_cookies()
        probe = httpx.Client(
            base_url=self.base_url,
            cookies=cookies,
            follow_redirects=True,
            timeout=25.0,
            headers={"User-Agent": "Mozilla/5.0 (System2Tool Protocol Client)"},
        )
        try:
            if force_relogin or not cookies or not self._is_session_valid(probe):
                self.login(probe)
            valid_cookies = self._load_cookies()
        finally:
            probe.close()
        return httpx.Client(
            base_url=self.base_url,
            cookies=valid_cookies,
            follow_redirects=True,
            timeout=25.0,
            headers={"User-Agent": "Mozilla/5.0 (System2Tool Protocol Client)"},
        )


class GitLabSessionManager:
    """Pure-HTTP protocol session manager for internal GitLab (LDAP + standard sign-in)."""

    def __init__(self) -> None:
        self._env = load_local_env()
        self.base_url = self._env["GIT_BASE_URL"].rstrip("/")
        self.cookie_file = SESSION_DIR / "git_cookies.json"
        SESSION_DIR.mkdir(parents=True, exist_ok=True)

    def _load_cookies(self) -> Dict[str, str]:
        if self.cookie_file.exists():
            try:
                return json.loads(self.cookie_file.read_text(encoding="utf-8"))
            except Exception:
                return {}
        return {}

    def _save_cookies(self, cookies: httpx.Cookies) -> None:
        data = {k: v for k, v in cookies.items()}
        self.cookie_file.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def _is_session_valid(self, client: httpx.Client) -> bool:
        try:
            r = client.get("/api/v4/user")
            return r.status_code == 200 and "username" in r.json()
        except Exception:
            return False

    def login(self, client: httpx.Client) -> None:
        client.cookies.clear()
        g0 = client.get("/users/sign_in")
        g0.raise_for_status()
        forms = re.findall(r'(<form[^>]*action="([^"]+)"[^>]*>.*?</form>)', g0.text, re.I | re.S)
        ldap_entry = next(((f, a) for f, a in forms if "ldap" in a), None)
        if ldap_entry:
            fhtml, action = ldap_entry
            tok = re.search(r'name="authenticity_token"\s+value="([^"]+)"', fhtml)
            if not tok:
                raise RuntimeError("Failed to find GitLab LDAP authenticity_token")
            client.post(
                action,
                data={
                    "authenticity_token": tok.group(1),
                    "username": self._env["GIT_USERNAME"],
                    "password": self._env["GIT_PASSWORD"],
                    "remember_me": "0",
                },
            )
        if not self._is_session_valid(client):
            g0b = client.get("/users/sign_in")
            forms_b = re.findall(r'(<form[^>]*action="([^"]+)"[^>]*>.*?</form>)', g0b.text, re.I | re.S)
            std = next(((f, a) for f, a in forms_b if a == "/users/sign_in"), None)
            if not std:
                raise RuntimeError("GitLab login failed")
            tok = re.search(r'name="authenticity_token"\s+value="([^"]+)"', std[0]).group(1)
            client.post(
                "/users/sign_in",
                data={
                    "authenticity_token": tok,
                    "user[login]": self._env["GIT_USERNAME"],
                    "user[password]": self._env["GIT_PASSWORD"],
                    "user[remember_me]": "0",
                },
            )
        if not self._is_session_valid(client):
            raise RuntimeError("GitLab authentication unsuccessful")
        self._save_cookies(client.cookies)

    def get_client(self, force_relogin: bool = False) -> httpx.Client:
        cookies = {} if force_relogin else self._load_cookies()
        probe = httpx.Client(
            base_url=self.base_url,
            cookies=cookies,
            follow_redirects=True,
            timeout=20.0,
            headers={"User-Agent": "Mozilla/5.0 (System2Tool Protocol Client)"},
        )
        try:
            if force_relogin or not cookies or not self._is_session_valid(probe):
                self.login(probe)
            valid_cookies = self._load_cookies()
        finally:
            probe.close()
        return httpx.Client(
            base_url=self.base_url,
            cookies=valid_cookies,
            follow_redirects=True,
            timeout=20.0,
            headers={"User-Agent": "Mozilla/5.0 (System2Tool Protocol Client)"},
        )
