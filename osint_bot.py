#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
OSINT Finder Bot — lightweight, Render-ready
Free APIs: ip-api.com, phonenumbers, python-whois
Persistent cache: sqlite3 (reduces repeated external calls)
Designed to run as a long-running worker (polling)
"""

import os
import re
import time
import json
import socket
import sqlite3
import logging
import requests
import phonenumbers
import whois
from phonenumbers import geocoder, carrier

from telegram import Update
from telegram.ext import ApplicationBuilder, CommandHandler, ContextTypes

# ---------------- CONFIG ----------------
# Prefer environment variable on Render. Fallback to the provided token if env missing.
BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "8262689184:AAHLdkY41EFq9yKTGrK3YQCaprqGo3CJUw4")

# HIBP not used by default (free-only design). If you want to enable later, set env HIBP_API_KEY.
HIBP_API_KEY = os.environ.get("HIBP_API_KEY", "")  # optional

# sqlite cache file (persistent across restarts on Render)
CACHE_DB = os.environ.get("CACHE_DB_PATH", "osint_cache.sqlite3")
CACHE_TTL_SECONDS = int(os.environ.get("CACHE_TTL_SECONDS", str(60 * 60)))  # default 1 hour
# ----------------------------------------

# Logging
logging.basicConfig(
    format="%(asctime)s - %(levelname)s - %(message)s", level=logging.INFO
)
logger = logging.getLogger(__name__)

# ---------------- Database (simple cache) ----------------
def init_db():
    conn = sqlite3.connect(CACHE_DB, check_same_thread=False)
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS cache (
            key TEXT PRIMARY KEY,
            value TEXT,
            ts INTEGER
        )
        """
    )
    conn.commit()
    return conn

DB_CONN = init_db()

def cache_get(key):
    cur = DB_CONN.cursor()
    cur.execute("SELECT value, ts FROM cache WHERE key = ?", (key,))
    row = cur.fetchone()
    if not row:
        return None
    value, ts = row
    if int(time.time()) - ts > CACHE_TTL_SECONDS:
        # expired
        cur.execute("DELETE FROM cache WHERE key = ?", (key,))
        DB_CONN.commit()
        return None
    return value

def cache_set(key, value):
    cur = DB_CONN.cursor()
    ts = int(time.time())
    cur.execute(
        "INSERT OR REPLACE INTO cache (key, value, ts) VALUES (?, ?, ?)",
        (key, value, ts),
    )
    DB_CONN.commit()

# ---------------- Utilities ----------------
def safe_resolve_host_to_ip(hostname):
    try:
        return socket.gethostbyname(hostname)
    except Exception as e:
        return None

def ip_geo_lookup(ip):
    """
    Uses free ip-api.com for light geolocation.
    """
    try:
        r = requests.get(
            f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,query",
            timeout=6,
        )
        j = r.json()
        if j.get("status") == "success":
            parts = []
            if j.get("city"):
                parts.append(j["city"])
            if j.get("regionName"):
                parts.append(j["regionName"])
            if j.get("country"):
                parts.append(j["country"])
            loc = ", ".join(parts) if parts else "Unknown"
            return f"IP: {j.get('query')}\nLocation: {loc}\nISP: {j.get('isp')}"
        return "No geo info."
    except Exception as e:
        return f"IP geo lookup failed: {e}"

def whois_lookup(domain):
    try:
        w = whois.whois(domain)
        out = []
        if w.domain_name:
            out.append(f"Domain: {domain}")
        if w.registrar:
            out.append(f"Registrar: {w.registrar}")
        # creation_date & expiration_date can be lists or single value
        if w.creation_date:
            out.append(f"Created: {w.creation_date}")
        if w.expiration_date:
            out.append(f"Expires: {w.expiration_date}")
        if w.emails:
            out.append(f"Emails: {w.emails}")
        if out:
            return "\n".join(out)
        else:
            return "WHOIS: No public info."
    except Exception as e:
        return f"WHOIS lookup failed: {e}"

# Optional HIBP (not enabled by default)
def hibp_breach_check(email):
    if not HIBP_API_KEY:
        return "HIBP not configured."
    try:
        headers = {"hibp-api-key": HIBP_API_KEY, "User-Agent": "OSINT-Finder-Bot"}
        r = requests.get(
            f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}",
            headers=headers,
            timeout=8,
        )
        if r.status_code == 200:
            breaches = r.json()
            names = [b.get("Name", "") for b in breaches]
            return f"Breaches: {', '.join(names[:6])}"
        elif r.status_code == 404:
            return "No breaches found."
        else:
            return f"HIBP response: {r.status_code}"
    except Exception as e:
        return f"HIBP lookup failed: {e}"

# Small username existence checker (lightweight): HEAD request to known profiles
SOCIAL_PROVIDERS = {
    "github": "https://github.com/{}",
    "twitter": "https://twitter.com/{}",
    "instagram": "https://www.instagram.com/{}",
    "reddit": "https://www.reddit.com/user/{}",
    "facebook": "https://www.facebook.com/{}",
    "linkedin": "https://www.linkedin.com/in/{}",
}

def username_probe(username, timeout=6):
    results = {}
    for name, url_template in SOCIAL_PROVIDERS.items():
        url = url_template.format(username)
        try:
            r = requests.head(url, allow_redirects=True, timeout=timeout)
            # 200 likely exists, 404 doesn't. Treat 200-399 as exists (some sites redirect)
            exists = 200 <= r.status_code < 400
            results[name] = {"exists": exists, "url": url, "status": r.status_code}
        except Exception:
            results[name] = {"exists": False, "url": url, "status": None}
    return results

# ---------------- Bot Handlers ----------------
async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    text = (
        "🔍 *OSINT Finder Bot*\n\n"
        "Commands:\n"
        "/scanemail `<email>` - domain -> IP -> geo -> WHOIS\n"
        "/scannumber `<+8801XXXXXXXX>` - phone validation, carrier, country\n"
        "/scandomain `<example.com>` - DNS -> IP -> geo -> WHOIS\n"
        "/scanuser `<username>` - quick profile existence check on common platforms\n\n"
        "This bot uses only public free services and keeps a local cache to reduce API calls."
    )
    await update.message.reply_text(text, parse_mode="Markdown")

async def help_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await start(update, context)

async def scan_email(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await update.message.reply_text("Usage: /scanemail test@example.com")
        return
    email = context.args[0].strip()
    key = f"email:{email}"
    cached = cache_get(key)
    if cached:
        await update.message.reply_text(cached, parse_mode="Markdown")
        return

    await update.message.reply_text("🔎 Scanning email (light checks)...")
    out = [f"🔎 Results for `{email}`"]
    m = re.match(r".+@(.+)$", email)
    if not m:
        await update.message.reply_text("Invalid email format.", parse_mode="Markdown")
        return

    domain = m.group(1)
    ip = safe_resolve_host_to_ip(domain)
    if ip:
        out.append(f"Domain `{domain}` -> IP: `{ip}`")
        out.append(ip_geo_lookup(ip))
    else:
        out.append(f"Could not resolve `{domain}` to an IP.")

    out.append("\nWHOIS:")
    out.append(whois_lookup(domain))

    out.append("\nBreach check:")
    out.append(hibp_breach_check(email))

    result = "\n".join(out)
    cache_set(key, result)
    await update.message.reply_text(result, parse_mode="Markdown")

async def scan_number(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await update.message.reply_text("Usage: /scannumber +8801XXXXXXXX")
        return
    raw = context.args[0].strip()
    key = f"number:{raw}"
    cached = cache_get(key)
    if cached:
        await update.message.reply_text(cached, parse_mode="Markdown")
        return

    await update.message.reply_text("🔎 Scanning phone number...")
    try:
        num = phonenumbers.parse(raw, None)
        valid = phonenumbers.is_valid_number(num)
        country = geocoder.description_for_number(num, "en")
        carr = carrier.name_for_number(num, "en") or "Unknown"
        e164 = phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.E164)
        out = [
            f"🔎 Results for `{raw}`",
            f"Valid: `{valid}`",
            f"Country: `{country}`",
            f"Carrier: `{carr}`",
            f"E164: `{e164}`",
        ]
        result = "\n".join(out)
    except Exception as e:
        result = f"Phone parse error: {e}"

    cache_set(key, result)
    await update.message.reply_text(result, parse_mode="Markdown")

async def scan_domain(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await update.message.reply_text("Usage: /scandomain example.com")
        return
    domain = context.args[0].strip().lower()
    # normalize
    domain = re.sub(r"^https?://", "", domain).split("/")[0]
    key = f"domain:{domain}"
    cached = cache_get(key)
    if cached:
        await update.message.reply_text(cached, parse_mode="Markdown")
        return

    await update.message.reply_text("🔎 Scanning domain...")
    ip = safe_resolve_host_to_ip(domain)
    out = [f"🔎 Results for `{domain}`"]
    if ip:
        out.append(f"IP: `{ip}`")
        out.append(ip_geo_lookup(ip))
    else:
        out.append("Could not resolve DNS to IP.")

    out.append("\nWHOIS:")
    out.append(whois_lookup(domain))

    result = "\n".join(out)
    cache_set(key, result)
    await update.message.reply_text(result, parse_mode="Markdown")

async def scan_user(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await update.message.reply_text("Usage: /scanuser username")
        return
    username = context.args[0].strip()
    key = f"user:{username}"
    cached = cache_get(key)
    if cached:
        await update.message.reply_text(cached, parse_mode="Markdown")
        return

    await update.message.reply_text("🔎 Probing username on common platforms...")
    res = username_probe(username)
    lines = [f"🔎 Username probe for `{username}`"]
    for prov, info in res.items():
        s = "Exists" if info["exists"] else "Not found"
        status = info["status"] if info["status"] is not None else "-"
        lines.append(f"{prov}: {s} (status: {status}) — {info['url']}")
    result = "\n".join(lines)
    cache_set(key, result)
    await update.message.reply_text(result, parse_mode="Markdown")

# ---------------- Main ----------------
def main():
    if BOT_TOKEN == "" or BOT_TOKEN is None:
        logger.error("No TELEGRAM_BOT_TOKEN configured. Set TELEGRAM_BOT_TOKEN env var.")
        return

    app = ApplicationBuilder().token(BOT_TOKEN).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("help", help_cmd))
    app.add_handler(CommandHandler("scanemail", scan_email))
    app.add_handler(CommandHandler("scannumber", scan_number))
    app.add_handler(CommandHandler("scandomain", scan_domain))
    app.add_handler(CommandHandler("scanuser", scan_user))

    logger.info("Starting OSINT Finder Bot (polling)...")
    app.run_polling()  # polling is OK for Render background worker

if __name__ == "__main__":
    main()