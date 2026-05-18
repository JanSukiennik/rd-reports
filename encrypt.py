"""
Encrypt an HTML report with AES-256-GCM, producing a self-contained
index.html that asks for username/password and decrypts client-side.

Usage: python encrypt.py <input.html> <output.html> <username> <password> [--title "..."]

Security notes:
- Content is encrypted with AES-256-GCM, key derived via PBKDF2-HMAC-SHA256
  (250 000 iterations) from the password + a random 16-byte salt.
- The username is enforced client-side (cosmetic gate). Real protection is
  the password, because without it the ciphertext is unrecoverable.
- Anyone who has the password can read the report. Anyone who doesn't
  cannot — the encrypted blob in index.html reveals nothing.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

PBKDF2_ITERATIONS = 250_000
KEY_LEN = 32  # AES-256
SALT_LEN = 16
IV_LEN = 12


def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LEN,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_html(plaintext: str, password: str) -> dict:
    salt = os.urandom(SALT_LEN)
    iv = os.urandom(IV_LEN)
    key = derive_key(password, salt)
    aes = AESGCM(key)
    ciphertext = aes.encrypt(iv, plaintext.encode("utf-8"), associated_data=None)
    return {
        "salt": base64.b64encode(salt).decode("ascii"),
        "iv": base64.b64encode(iv).decode("ascii"),
        "ct": base64.b64encode(ciphertext).decode("ascii"),
        "iter": PBKDF2_ITERATIONS,
    }


WRAPPER_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<meta name="color-scheme" content="light only" />
<meta name="theme-color" content="#F5F1EA" />
<meta name="robots" content="noindex, nofollow" />
<title>__TITLE__</title>
<link rel="preconnect" href="https://fonts.googleapis.com" />
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
<link href="https://fonts.googleapis.com/css2?family=Instrument+Serif:ital@0;1&family=IBM+Plex+Sans:wght@300;400;500;600&display=swap" rel="stylesheet" />
<style>
  :root{
    --bg:#F5F1EA; --paper:#FBF8F2; --ink:#16140F; --muted:#6B6661;
    --line:#D9D2C4; --rule:#1c1a16; --red:#B83A1F;
    --serif:'Instrument Serif',ui-serif,Georgia,serif;
    --sans:'IBM Plex Sans',ui-sans-serif,system-ui,sans-serif;
  }
  *{box-sizing:border-box}
  html,body{margin:0;padding:0;background:var(--bg);color:var(--ink);font-family:var(--sans);font-weight:400;font-size:16px;-webkit-font-smoothing:antialiased}
  .gate{min-height:100vh;display:grid;place-items:center;padding:32px}
  .card{
    width:100%;max-width:380px;background:var(--paper);border:1px solid var(--line);
    padding:40px 32px 32px;border-radius:2px;
    box-shadow:0 1px 0 rgba(28,26,22,.04),0 12px 32px -16px rgba(28,26,22,.18);
  }
  .eyebrow{font-size:11px;letter-spacing:.18em;text-transform:uppercase;color:var(--muted);margin:0 0 12px}
  h1{font-family:var(--serif);font-weight:400;font-size:34px;line-height:1.1;margin:0 0 8px;letter-spacing:-.01em}
  .sub{color:var(--muted);font-size:14px;line-height:1.5;margin:0 0 28px}
  label{display:block;font-size:12px;letter-spacing:.12em;text-transform:uppercase;color:var(--muted);margin:0 0 6px}
  input{
    width:100%;background:#fff;border:1px solid var(--line);border-radius:1px;
    padding:11px 13px;font:400 15px/1.2 var(--sans);color:var(--ink);outline:none;
    transition:border-color .15s ease,box-shadow .15s ease;
  }
  input:focus{border-color:var(--rule);box-shadow:0 0 0 3px rgba(28,26,22,.06)}
  .field + .field{margin-top:14px}
  button{
    width:100%;margin-top:20px;padding:12px 16px;background:var(--rule);color:var(--paper);
    border:0;border-radius:1px;font:500 13px/1 var(--sans);letter-spacing:.12em;text-transform:uppercase;
    cursor:pointer;transition:background .15s ease;
  }
  button:hover{background:var(--red)}
  button:disabled{opacity:.6;cursor:wait}
  .err{margin-top:14px;color:var(--red);font-size:13px;min-height:1.2em}
  .foot{margin-top:28px;font-size:11px;color:var(--muted);letter-spacing:.04em}
  .foot span{font-family:var(--serif);font-style:italic;font-size:13px}
  noscript{display:block;color:var(--red);font-size:13px;margin-top:12px}
</style>
</head>
<body>
<main class="gate" id="gate">
  <form class="card" id="loginForm" autocomplete="off">
    <p class="eyebrow">R&amp;D Studio &middot; Restricted</p>
    <h1>__TITLE__</h1>
    <p class="sub">This report is private. Enter your credentials to continue.</p>
    <div class="field">
      <label for="u">Login</label>
      <input id="u" name="username" type="text" autocomplete="username" autocapitalize="off" autocorrect="off" spellcheck="false" required />
    </div>
    <div class="field">
      <label for="p">Password</label>
      <input id="p" name="password" type="password" autocomplete="current-password" required />
    </div>
    <button type="submit" id="go">Unlock</button>
    <div class="err" id="err" role="alert" aria-live="polite"></div>
    <noscript>This report requires JavaScript to decrypt.</noscript>
    <div class="foot"><span>R&amp;D Studio</span> &middot; Warsaw</div>
  </form>
</main>
<script id="payload" type="application/json">__PAYLOAD__</script>
<script>
(function(){
  const EXPECTED_USER = __USER_JSON__;
  const payload = JSON.parse(document.getElementById('payload').textContent);
  const form = document.getElementById('loginForm');
  const errEl = document.getElementById('err');
  const btn   = document.getElementById('go');

  function b64ToBuf(b64){
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i=0;i<bin.length;i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }

  async function deriveKey(password, saltBuf, iterations){
    const enc = new TextEncoder();
    const base = await crypto.subtle.importKey(
      'raw', enc.encode(password), {name:'PBKDF2'}, false, ['deriveKey']
    );
    return crypto.subtle.deriveKey(
      {name:'PBKDF2', salt:saltBuf, iterations:iterations, hash:'SHA-256'},
      base,
      {name:'AES-GCM', length:256},
      false,
      ['decrypt']
    );
  }

  async function attempt(username, password){
    if (username !== EXPECTED_USER) throw new Error('bad creds');
    const salt = b64ToBuf(payload.salt);
    const iv   = b64ToBuf(payload.iv);
    const ct   = b64ToBuf(payload.ct);
    const key  = await deriveKey(password, salt, payload.iter);
    const ptBuf = await crypto.subtle.decrypt({name:'AES-GCM', iv:iv}, key, ct);
    return new TextDecoder().decode(ptBuf);
  }

  function renderHtml(html){
    // Replace the entire document. Inline scripts in the original report
    // won't execute via innerHTML; document.write after a fresh open() does.
    document.open();
    document.write(html);
    document.close();
  }

  form.addEventListener('submit', async function(ev){
    ev.preventDefault();
    errEl.textContent = '';
    btn.disabled = true; btn.textContent = 'Unlocking…';
    const u = document.getElementById('u').value.trim();
    const p = document.getElementById('p').value;
    try {
      const html = await attempt(u, p);
      renderHtml(html);
    } catch (e) {
      btn.disabled = false; btn.textContent = 'Unlock';
      errEl.textContent = 'Incorrect login or password.';
      document.getElementById('p').value = '';
      document.getElementById('p').focus();
    }
  });

  // focus username on load
  window.addEventListener('DOMContentLoaded', () => document.getElementById('u').focus());
})();
</script>
</body>
</html>
"""


def build_wrapper(payload: dict, username: str, title: str) -> str:
    return (
        WRAPPER_TEMPLATE
        .replace("__TITLE__", title)
        .replace("__PAYLOAD__", json.dumps(payload))
        .replace("__USER_JSON__", json.dumps(username))
    )


def extract_title(html: str, fallback: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", html, flags=re.IGNORECASE | re.DOTALL)
    if not m:
        return fallback
    raw = re.sub(r"\s+", " ", m.group(1)).strip()
    return raw or fallback


def main() -> int:
    ap = argparse.ArgumentParser(description="Encrypt an HTML report for static hosting.")
    ap.add_argument("input", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("username")
    ap.add_argument("password")
    ap.add_argument("--title", default=None, help="Override gate title; defaults to <title> of input.")
    args = ap.parse_args()

    plaintext = args.input.read_text(encoding="utf-8")
    title = args.title or extract_title(plaintext, "Protected Report")
    payload = encrypt_html(plaintext, args.password)
    html = build_wrapper(payload, args.username, title)
    args.output.write_text(html, encoding="utf-8")
    print(f"Wrote {args.output} ({args.output.stat().st_size:,} bytes)")
    print(f"  source:     {args.input}  ({len(plaintext):,} chars)")
    print(f"  ciphertext: {len(payload['ct']):,} b64 chars")
    print(f"  title:      {title}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
