import os
import sys
import re
import json
import time
import csv
import base64
import socket
import shutil
import datetime
import subprocess
import threading
import ctypes
from concurrent.futures import ThreadPoolExecutor
import customtkinter as ctk
from tkinter import filedialog, messagebox

# --- Appearance Configuration ---
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

# --- SAFE CONFIG PATH FOR INSTALLED EXE & PORTABLE RUNS ---
IS_FROZEN = getattr(sys, 'frozen', False)

if IS_FROZEN:
    EXE_DIR = os.path.dirname(sys.executable)
else:
    EXE_DIR = os.path.dirname(os.path.abspath(__file__))

LOCAL_INSTALL_CONFIG = os.path.join(EXE_DIR, "config.json")

if IS_FROZEN:
    APPDATA_DIR = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "LabAdminVIT")
    os.makedirs(APPDATA_DIR, exist_ok=True)
    CONFIG_FILE = os.path.join(APPDATA_DIR, "config.json")

    if not os.path.exists(CONFIG_FILE) and os.path.exists(LOCAL_INSTALL_CONFIG):
        try:
            shutil.copyfile(LOCAL_INSTALL_CONFIG, CONFIG_FILE)
        except Exception:
            pass
else:
    CONFIG_FILE = LOCAL_INSTALL_CONFIG

# --- GLOBAL subprocess.run TIMEOUT GUARD ---
_ORIG_RUN = subprocess.run

def _run_with_timeout(cmd, *args, timeout=None, **kwargs):
    if timeout is None:
        cmd_s = cmd if isinstance(cmd, str) else " ".join(str(c) for c in cmd)
        if any(x in cmd_s for x in ("robocopy", "msiexec")):
            timeout = 600
        elif any(x in cmd_s for x in ("net use", "powershell", "quser", "wmic", "shutdown", "taskkill")):
            timeout = 180
        else:
            timeout = 30
    return _ORIG_RUN(cmd, *args, timeout=timeout, **kwargs)

subprocess.run = _run_with_timeout

# --- TARGET NAME VALIDATION ---
TARGET_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,253}[A-Za-z0-9])?$")
IPV4_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")

# --- WINDOWS DPAPI CREDENTIAL VAULT ---
CREDENTIALS_FILE = os.path.join(
    os.environ.get("APPDATA", os.path.expanduser("~")), "LabAdminVIT", "credentials.dat")

try:
    from ctypes import wintypes

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    _CRYPTPROTECT_UI_FORBIDDEN = 0x01

    def _dpapi_protect(plaintext):
        raw = plaintext.encode("utf-16-le")
        buf = ctypes.create_string_buffer(raw)
        blob_in = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        blob_out = _DATA_BLOB()
        if not ctypes.windll.crypt32.CryptProtectData(
                ctypes.byref(blob_in), None, None, None, None,
                _CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(blob_out)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return ctypes.string_at(blob_out.pbData, blob_out.cbData)
        finally:
            ctypes.windll.kernel32.LocalFree(blob_out.pbData)

    def _dpapi_unprotect(blob):
        buf = ctypes.create_string_buffer(bytes(blob))
        blob_in = _DATA_BLOB(len(blob), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        blob_out = _DATA_BLOB()
        if not ctypes.windll.crypt32.CryptUnprotectData(
                ctypes.byref(blob_in), None, None, None, None,
                _CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(blob_out)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return ctypes.string_at(blob_out.pbData, blob_out.cbData).decode("utf-16-le")
        finally:
            ctypes.windll.kernel32.LocalFree(blob_out.pbData)

    DPAPI_AVAILABLE = True
except Exception:
    DPAPI_AVAILABLE = False


def save_remembered_password(password):
    if not DPAPI_AVAILABLE or not password:
        return False
    try:
        os.makedirs(os.path.dirname(CREDENTIALS_FILE), exist_ok=True)
        with open(CREDENTIALS_FILE, "wb") as f:
            f.write(_dpapi_protect(password))
        return True
    except Exception:
        return False


def load_remembered_password():
    if not DPAPI_AVAILABLE or not os.path.exists(CREDENTIALS_FILE):
        return None
    try:
        with open(CREDENTIALS_FILE, "rb") as f:
            return _dpapi_unprotect(f.read())
    except Exception:
        return None


def clear_remembered_password():
    try:
        if os.path.exists(CREDENTIALS_FILE):
            os.remove(CREDENTIALS_FILE)
    except Exception:
        pass


def is_admin_elevated():
    """Returns True if the current process is running with Windows UAC Administrator privileges."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def clean_ps_error(err_text):
    """Strips verbose PowerShell CLIXML XML wrappers into readable plain text."""
    if not err_text:
        return ""
    if "#< CLIXML" in err_text or "<Objs " in err_text:
        msgs = re.findall(r'<S S="Error">(.*?)</S>', err_text, flags=re.DOTALL)
        if msgs:
            cleaned = "".join(msgs).replace("_x000D__x000A_", " ").replace("\r", " ").replace("\n", " ")
            cleaned = re.sub(r"\s+", " ", cleaned).strip()
            return cleaned
    return re.sub(r"\s+", " ", err_text).strip()


# --- HOSTS PRESETS ---
DEFAULT_HOSTS = """# Copyright (c) 1993-2009 Microsoft Corp.
# UNBLOCKED HOSTS FILE (DEFAULT)

127.0.0.1       localhost
::1             localhost
172.16.9.77 www.smarts311.com
172.16.9.77 smarts311.com
"""

BLOCK_ALL_HOSTS = """# Copyright (c) 1993-2009 Microsoft Corp.
# SITE-BLOCKING HOSTS FILE

172.16.9.77 www.smarts311.com
172.16.9.77 smarts311.com

127.0.0.1       localhost
::1             localhost

# --- BLOCKED SITES ---
0.0.0.0 www.geometrydash.com
0.0.0.0 chatgpt.com
0.0.0.0 bing.com
0.0.0.0 in.yahoo.com
0.0.0.0 duckduckgo.com
0.0.0.0 yandex.com
0.0.0.0 @gemini
0.0.0.0 @aimode
0.0.0.0 app.3daimtrainer.com
0.0.0.0 rdrop.link
0.0.0.0 x-vpn.en.softonic.com
0.0.0.0 developers.cloudflare.com
0.0.0.0 www.crazygames.com
0.0.0.0 www.onlinegames.com
0.0.0.0 hillclimb-racing.com
0.0.0.0 en.softonic.com
0.0.0.0 games.io
0.0.0.0 hill-climb-racing.en.softonic.com
0.0.0.0 poki.com
0.0.0.0 playhop.com
0.0.0.0 www.ufreegames.com
0.0.0.0 www.onlinegames.io
0.0.0.0 www.arkadium.com
0.0.0.0 www.cartoonnetworkhq.com
0.0.0.0 www.worldgamesh5.com
0.0.0.0 pubg.com
0.0.0.0 www.msn.com
0.0.0.0 www.ea.com
0.0.0.0 www.aarp.org
0.0.0.0 www.rockstargames.com
0.0.0.0 www.manoramaonline.com
0.0.0.0 www.agame.com
0.0.0.0 www.boomerangtv.co.uk
0.0.0.0 www.aol.com
0.0.0.0 beinternetawesome.withgoogle.com
0.0.0.0 www.torproject.org
0.0.0.0 www.techspot.com
0.0.0.0 sourceforge.net
0.0.0.0 onionbrowser.com
0.0.0.0 en.uptodown.com
0.0.0.0 filehippo.com
0.0.0.0 tor-browser-official-private-secure.en.softonic.com
0.0.0.0 www.beautiful.ai
0.0.0.0 www.semrush.com
0.0.0.0 fliki.ai
0.0.0.0 www.adcreative.ai
0.0.0.0 www.synthesia.io
0.0.0.0 experiments.withgoogle.com
0.0.0.0 www.britannica.com
0.0.0.0 www.wikihow.com
0.0.0.0 www.cbc.ca
0.0.0.0 www.statista.com
0.0.0.0 watchdocumentaries.com
0.0.0.0 oceanofgames.com
0.0.0.0 coolrom.com.au
0.0.0.0 g.co
0.0.0.0 gamesyy.com
0.0.0.0 gamesfrog.com
0.0.0.0 myninja.ai
0.0.0.0 www.tabnine.com
0.0.0.0 www.ninjatech.ai
0.0.0.0 zzzcode.ai
0.0.0.0 www.codeconvert.ai
0.0.0.0 www.mymap.ai
0.0.0.0 www.taskade.com
0.0.0.0 deepmind.google
0.0.0.0 favtutor.com
0.0.0.0 www.docuwriter.ai
0.0.0.0 www.carwale.com
0.0.0.0 sharetxt.live
0.0.0.0 www.perplexity.ai
0.0.0.0 www.copy.ai
0.0.0.0 deepai.org
0.0.0.0 www.bing.com
0.0.0.0 openguessr.com
0.0.0.0 www.olx.in
0.0.0.0 www.instagram.com
0.0.0.0 tamilrockers.my
0.0.0.0 isaidub9.com
0.0.0.0 isaimini.pro.in
0.0.0.0 podcasters.spotify.com
0.0.0.0 2moviesda.com
0.0.0.0 store.epicgames.com
0.0.0.0 www.movavi.com
0.0.0.0 doodles.google
0.0.0.0 addons.mozilla.org
0.0.0.0 www.deepseek.com
0.0.0.0 cs.nyu.edu
0.0.0.0 talkai.info
0.0.0.0 chatgptfree.ai
0.0.0.0 knowee.ai
0.0.0.0 lmarena.ai
0.0.0.0 Julius.ai
0.0.0.0 litcoder.in
0.0.0.0 chat.tune.app
0.0.0.0 aichatting.net
0.0.0.0 auth.julius.ai
0.0.0.0 chatgptis.org
0.0.0.0 zerogpt.net
0.0.0.0 zerogpt.org
0.0.0.0 www.zerogpt.plus
0.0.0.0 zerogpt.tools
0.0.0.0 zerogpt.cc
0.0.0.0 www.yeschat.ai
0.0.0.0 dashboard.blaze.today
0.0.0.0 blaze.today
0.0.0.0 chatgptunlimited.org
0.0.0.0 www.chess.com
0.0.0.0 monica.im
0.0.0.0 www.chatbot.com
0.0.0.0 aws.amazon.com
0.0.0.0 wordpress.org
0.0.0.0 www.gradescope.com
0.0.0.0 otter.ai
0.0.0.0 highlightai.com
0.0.0.0 www.txyz.ai
0.0.0.0 www.askcodi.com
0.0.0.0 replika.com
0.0.0.0 www.blackbox.ai
0.0.0.0 chatlyai.app
0.0.0.0 studentai.app
0.0.0.0 www.grammarly.com
0.0.0.0 schoolai.com
0.0.0.0 everask.ai
0.0.0.0 www.geoguessr.com
0.0.0.0 www.phind.com
0.0.0.0 earth.google.com
0.0.0.0 chat.hix.ai
0.0.0.0 unblocked-games.s3.amazonaws.com
0.0.0.0 monkey3three.github.io
0.0.0.0 monkey3three.com
0.0.0.0 vocalnutria9174.github.io
0.0.0.0 dinosaurgame.app
0.0.0.0 deadshot.io
0.0.0.0 cpstest.org
0.0.0.0 clickpersecond.com
0.0.0.0 geoguessr.com
0.0.0.0 eaglecraft.com
0.0.0.0 hillclimbrace.io
0.0.0.0 workik.com
0.0.0.0 chatai.com
0.0.0.0 www.aichatting.net
0.0.0.0 online-clipboard.online
0.0.0.0 goonlinetools.com
0.0.0.0 cl1p.net
0.0.0.0 klipit.in
0.0.0.0 onlineclipboard.org
0.0.0.0 live-clipboard.netlify.app
0.0.0.0 magictool.ai
0.0.0.0 fellou.ai
0.0.0.0 ctrl.vi
0.0.0.0 www.researchgate.net
0.0.0.0 www.easycopy.io
0.0.0.0 whatwebcando.today
0.0.0.0 evercoder.github.io
0.0.0.0 pastebin.com
0.0.0.0 ditto-cp.sourceforge.io
0.0.0.0 evernote.com
0.0.0.0 simplenote.com
0.0.0.0 ev.io
0.0.0.0 www.emailnator.com
0.0.0.0 app.tabnine.com
0.0.0.0 codechef.com
0.0.0.0 www.popai.pro
0.0.0.0 cursor.com
0.0.0.0 www.getmerlin.in
0.0.0.0 ollama.com
0.0.0.0 beta.theb.ai
0.0.0.0 sider.ai
0.0.0.0 theb.ai
0.0.0.0 pattersons.com
0.0.0.0 www.newsletteroperator.com
0.0.0.0 www.beehiiv.com
0.0.0.0 milkroad.com
0.0.0.0 all.accor.com
0.0.0.0 monkeytype.com
0.0.0.0 www.typingtest.com
0.0.0.0 www.typing.com
0.0.0.0 www.livechat.com
0.0.0.0 10fastfingers.com
0.0.0.0 www.typewizz.com
0.0.0.0 www.scribd.com
0.0.0.0 bpsdoha.net
0.0.0.0 early-mind-965043.framer.app
0.0.0.0 donkey.to
0.0.0.0 kiro.dev
0.0.0.0 www.codiga.io
0.0.0.0 www.jetbrains.com
0.0.0.0 cloud.google.com
0.0.0.0 grok.com
0.0.0.0 x.ai
0.0.0.0 bito.ai
0.0.0.0 www.jasper.ai
0.0.0.0 www.meta.ai
0.0.0.0 elicit.com
0.0.0.0 www.notion.com
0.0.0.0 platform.openai.com
0.0.0.0 www.wolframalpha.com
0.0.0.0 consensus.app
0.0.0.0 www.khanmigo.ai
0.0.0.0 snyk.io
0.0.0.0 qoder.com
0.0.0.0 www.copado.com
0.0.0.0 www.coderabbit.ai
0.0.0.0 www.codacy.com
0.0.0.0 gitlab.com
0.0.0.0 bitbucket.org
0.0.0.0 www.reviewboard.org
0.0.0.0 www.gerritcodereview.com
0.0.0.0 kallithea-scm.org
0.0.0.0 kodus.io
0.0.0.0 sharetext.io
0.0.0.0 toffeeshare.com
0.0.0.0 chat.z.ai
0.0.0.0 copypaste.me
0.0.0.0 venice.ai
0.0.0.0 www.tenorshare.com
0.0.0.0 www.hotbot.com
0.0.0.0 send-anywhere.com
0.0.0.0 krunker.io
0.0.0.0 copy-paste.online
0.0.0.0 www.maxai.co
0.0.0.0 chromewebstore.google.com
0.0.0.0 harpa.ai
0.0.0.0 iotdesignpro.com
0.0.0.0 www.yahoo.com
0.0.0.0 brave.com
0.0.0.0 chat.two.ai
0.0.0.0 filetransfer.io
0.0.0.0 www.worldguessr.com
0.0.0.0 kuick.io
0.0.0.0 now.gg
0.0.0.0 gamepix.com
0.0.0.0 itch.io
0.0.0.0 kongregate.com
0.0.0.0 crazygamesonline.io
0.0.0.0 plays.org
0.0.0.0 poki.io
0.0.0.0 netflix.com
0.0.0.0 hotstar.com
0.0.0.0 disneyplus.com
0.0.0.0 primevideo.com
0.0.0.0 sonyLIV.com
0.0.0.0 twitch.tv
0.0.0.0 dailymotion.com
0.0.0.0 vimeo.com
0.0.0.0 9gag.com
0.0.0.0 reddit.com
0.0.0.0 crazygames.com
0.0.0.0 y8.com
0.0.0.0 friv.com
0.0.0.0 miniplay.com
0.0.0.0 kizi.com
0.0.0.0 armor-games.com
0.0.0.0 addictinggames.com
0.0.0.0 silvergames.com
0.0.0.0 lagged.com
0.0.0.0 primarygames.com
0.0.0.0 girlsgogames.com
0.0.0.0 mathplayground.com
0.0.0.0 unblockedgames76.net
0.0.0.0 unblockedgames66ez.com
0.0.0.0 unblockedgamesworld.com
0.0.0.0 ubg365.github.io
0.0.0.0 ubg44.github.io
0.0.0.0 tyroneunblockedgames.com
0.0.0.0 classroom6x.com
0.0.0.0 classroom30x.com
0.0.0.0 unblockedgames911.net
0.0.0.0 youtube.com
0.0.0.0 www.youtube.com
0.0.0.0 worldguessr.com
0.0.0.0 timeguessr.com
0.0.0.0 protonvpn.com
0.0.0.0 nordvpn.com
0.0.0.0 expressvpn.com
0.0.0.0 windscribe.com
0.0.0.0 tunnelbear.com
0.0.0.0 opera.com
0.0.0.0 hide.me
0.0.0.0 kproxy.com
0.0.0.0 proxysite.com
0.0.0.0 croxyproxy.com
0.0.0.0 transfernow.net
0.0.0.0 www.transfernow.net
0.0.0.0 fromsmash.com
0.0.0.0 wetransfer.com
0.0.0.0 sendgb.com
0.0.0.0 wormhole.app
0.0.0.0 gofile.io
0.0.0.0 mega.nz
0.0.0.0 mediafire.com
0.0.0.0 pairdrop.net
0.0.0.0 snapdrop.net
0.0.0.0 dropbox.com
0.0.0.0 chat.openai.com
0.0.0.0 openai.com
0.0.0.0 chat.mistral.ai
0.0.0.0 mistral.ai
0.0.0.0 claude.ai
0.0.0.0 anthropic.com
0.0.0.0 bard.google.com
0.0.0.0 gemini.google.com
0.0.0.0 perplexity.ai
0.0.0.0 you.com
0.0.0.0 poe.com
0.0.0.0 character.ai
0.0.0.0 copilot.microsoft.com
0.0.0.0 huggingface.co
0.0.0.0 stability.ai
0.0.0.0 midjourney.com
0.0.0.0 duckai.ai
0.0.0.0 lmstudio.ai
0.0.0.0 pi.ai
0.0.0.0 inflection.ai
0.0.0.0 openrouter.ai
0.0.0.0 deepseek.com
0.0.0.0 qwen.ai
0.0.0.0 chat.qwen.ai
0.0.0.0 kimi.ai
0.0.0.0 moonshot.ai
0.0.0.0 cohere.com
0.0.0.0 writesonic.com
0.0.0.0 jasper.ai
0.0.0.0 copy.ai
0.0.0.0 rytr.me
0.0.0.0 simplenote.ai
0.0.0.0 quillbot.com
0.0.0.0 scribbr.com
0.0.0.0 wordtune.com
0.0.0.0 paraphraser.io
0.0.0.0 smallseotools.com
0.0.0.0 prepostseo.com
0.0.0.0 grammarly.com
0.0.0.0 zerogpt.com
0.0.0.0 gptzero.me
0.0.0.0 originality.ai
0.0.0.0 leonardo.ai
0.0.0.0 runwayml.com
0.0.0.0 pika.art
0.0.0.0 nightcafe.studio
0.0.0.0 artbreeder.com
0.0.0.0 canva.com
0.0.0.0 invideo.io
0.0.0.0 kapwing.com
0.0.0.0 githubcopilot.com
0.0.0.0 copilot.github.com
0.0.0.0 cursor.sh
0.0.0.0 codeium.com
0.0.0.0 tabnine.com
0.0.0.0 askcodi.com
0.0.0.0 codiga.io
0.0.0.0 codegpt.co
0.0.0.0 mutable.ai
0.0.0.0 sourcegraph.com
0.0.0.0 phind.com
0.0.0.0 replit.com
0.0.0.0 bolt.new
0.0.0.0 lovable.dev
0.0.0.0 blackbox.ai
0.0.0.0 chat.deepseek.com
0.0.0.0 qodo.ai
0.0.0.0 continue.dev
0.0.0.0 explain.dev
0.0.0.0 codepal.ai
0.0.0.0 codedamn.com
0.0.0.0 studyx.ai
0.0.0.0 tutorai.me
0.0.0.0 gptengineer.app
0.0.0.0 temp-mail.org
0.0.0.0 10minutemail.com
0.0.0.0 guerrillamail.com
0.0.0.0 mailinator.com
0.0.0.0 yopmail.com
0.0.0.0 emailnator.com
0.0.0.0 yahoo.com
0.0.0.0 bit.ly
0.0.0.0 tinyurl.com
0.0.0.0 shorturl.at
0.0.0.0 cutt.ly
0.0.0.0 rebrand.ly
0.0.0.0 facebook.com
0.0.0.0 twitter.com
0.0.0.0 x.com
0.0.0.0 www.airforshare.com
0.0.0.0 snapchat.com
0.0.0.0 tiktok.com
0.0.0.0 discord.com
"""


def _hosts_rule_matches(line, domain):
    """True if a hosts-file line blocks exactly `domain` (or its www variant)."""
    parts = line.split()
    if len(parts) < 2:
        return False
    host = parts[1].lower().rstrip(".")
    return host == domain or host == f"www.{domain}"


def normalize_hosts(text):
    """Collapse duplicate host rules and drop blank lines."""
    seen = set()
    out = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            out.append(raw.rstrip())
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        key = (parts[0], parts[1].lower())
        if key in seen:
            continue
        seen.add(key)
        out.append(f"{parts[0]} {parts[1]}")
    return "\n".join(out) + "\n"


# ==============================================================================
# PURE WINRM REMOTE EXECUTION ENGINE (WORKGROUP & K7 COMPATIBLE)
# ==============================================================================
def invoke_winrm(target, user, password, ps_script_block, timeout=180):
    """
    Executes a PowerShell script block on a remote Workgroup PC via WinRM.
    Explicitly imports Microsoft.PowerShell.Security and uses 64-bit Windows PowerShell
    with Base64 EncodedCommand to avoid module autoload or quote-escaping issues.
    """
    full_user = f"{target}\\{user}" if "\\" not in user else user
    safe_pass = password.replace("'", "''")
    safe_user = full_user.replace("'", "''")

    ps_exe = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    if not os.path.exists(ps_exe):
        ps_exe = "powershell.exe"

    wrapper = f"""
$ErrorActionPreference = 'Stop'
try {{
    Import-Module Microsoft.PowerShell.Security -ErrorAction Stop
}} catch {{
    try {{
        [System.Reflection.Assembly]::LoadWithPartialName('System.Security') | Out-Null
    }} catch {{}}
}}
$secPass = ConvertTo-SecureString '{safe_pass}' -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential('{safe_user}', $secPass)
$so = New-PSSessionOption -SkipCACheck -SkipCNCheck -SkipRevocationCheck
try {{
    Invoke-Command -ComputerName '{target}' -Credential $cred -Authentication Negotiate -SessionOption $so -ScriptBlock {{
        {ps_script_block}
    }}
}} catch {{
    Write-Error $_.Exception.Message
    exit 1
}}
"""
    b64_cmd = base64.b64encode(wrapper.encode("utf-16-le")).decode("ascii")
    cmd = f'"{ps_exe}" -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {b64_cmd}'
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)


def invoke_winrm_interactive(target, user, password, task_name, exe_path, exe_args="", timeout=60):
    """
    Launches a GUI application or popup onto the active physical desktop session via
    a transient Interactive Scheduled Task over WinRM.
    """
    b64_exe = base64.b64encode(exe_path.encode("utf-16-le")).decode("ascii")
    b64_args = base64.b64encode(exe_args.encode("utf-16-le")).decode("ascii")

    ps_block = f"""
$loggedOnUser = (Get-CimInstance -ClassName Win32_ComputerSystem).UserName
if ([string]::IsNullOrWhiteSpace($loggedOnUser)) {{
    Write-Output "NO_USER_LOGGED_IN"
    exit 0
}}
$appExe = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{b64_exe}'))
$appArgs = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{b64_args}'))

Unregister-ScheduledTask -TaskName "{task_name}" -Confirm:$false -ErrorAction SilentlyContinue | Out-Null

if ([string]::IsNullOrWhiteSpace($appArgs)) {{
    $taskArgs = "/c start `"`" `"$appExe`""
}} else {{
    $taskArgs = "/c start `"`" `"$appExe`" $appArgs"
}}

$Action = New-ScheduledTaskAction -Execute "cmd.exe" -Argument $taskArgs
$Principal = New-ScheduledTaskPrincipal -UserId $loggedOnUser -LogonType Interactive
Register-ScheduledTask -TaskName "{task_name}" -Action $Action -Principal $Principal -Force | Out-Null
Start-ScheduledTask -TaskName "{task_name}"
Start-Sleep -Seconds 2
Unregister-ScheduledTask -TaskName "{task_name}" -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
Write-Output "LAUNCHED:$loggedOnUser"
"""
    return invoke_winrm(target, user, password, ps_block, timeout=timeout)


def build_remote_unc_path(target, raw_path):
    """
    Safely converts a client path (e.g., 'D:\\xampp123', 'C:\\temp', or 'Users\\student\\Desktop')
    into a remote UNC share ('\\\\target\\d$') and full UNC path ('\\\\target\\d$\\xampp123').
    """
    clean = raw_path.strip().replace("/", "\\")
    if not clean:
        return None, None

    drive_match = re.match(r"^([a-zA-Z]):\\?(.*)$", clean)
    if drive_match:
        drive_letter = drive_match.group(1).lower()
        sub_path = drive_match.group(2).lstrip("\\")
    else:
        drive_letter = "c"
        sub_path = clean.lstrip("\\")

    share = f"\\\\{target}\\{drive_letter}$"
    full_unc_path = f"{share}\\{sub_path}" if sub_path else share
    return share, full_unc_path


def resolve_to_ip(target):
    """Resolves target (hostname or IP) to a valid IPv4 address."""
    try:
        return socket.gethostbyname(target)
    except Exception:
        return None


def is_host_online(target, timeout_ms=800):
    """Reliably checks if a host (IP or Hostname) is online without false positives."""
    try:
        res = subprocess.run(f"ping -n 1 -w {timeout_ms} {target}", shell=True, capture_output=True)
        output = (res.stdout + res.stderr).decode("utf-8", errors="ignore").lower()
        if res.returncode == 0 and ("bytes=" in output or "time=" in output or "time<" in output) and "unreachable" not in output:
            return True
        return False
    except Exception:
        return False


def get_mac_address(target):
    """Resolves IP/Hostname to MAC address via ARP query."""
    ip = resolve_to_ip(target) if not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", target) else target
    if not ip:
        return None, None

    subprocess.run(f"ping -n 1 -w 500 {ip}", shell=True, capture_output=True)
    try:
        output = subprocess.check_output(f"arp -a {ip}", shell=True, text=True, stderr=subprocess.STDOUT)
        matches = re.findall(r"(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}", output)
        if matches:
            return matches[0].replace("-", ":").upper(), ip
    except Exception:
        pass
    return None, ip


class AdminLoginDialog(ctk.CTkToplevel):
    """Modal gate that asks for the administrator credential before the suite opens."""

    def __init__(self, master):
        super().__init__(master)
        self.authenticated = False

        self.title("Administrator Login - Lab-Admin(VIT)")
        self.geometry("470x340")
        self.resizable(False, False)
        self.transient(master)
        self.protocol("WM_DELETE_WINDOW", self._cancel)

        cfg = master.config_data
        remembered = load_remembered_password()

        ctk.CTkLabel(self, text="Lab-Admin(VIT)", font=ctk.CTkFont(size=20, weight="bold")).pack(pady=(24, 2))
        ctk.CTkLabel(self, text="v2.0  WinRM Workgroup Edition", font=ctk.CTkFont(size=11), text_color="gray60").pack(pady=(0, 18))

        ctk.CTkLabel(self, text="Client Administrator Username", font=ctk.CTkFont(size=12, weight="bold")).pack(anchor="w", padx=32)
        self.user_entry = ctk.CTkEntry(self, width=390, height=34, font=ctk.CTkFont(size=13))
        self.user_entry.insert(0, cfg.get("user", "admin"))
        self.user_entry.pack(padx=32, pady=(4, 12))

        ctk.CTkLabel(self, text="Client Administrator Password", font=ctk.CTkFont(size=12, weight="bold")).pack(anchor="w", padx=32)
        self.pass_entry = ctk.CTkEntry(self, width=390, height=34, show="*", font=ctk.CTkFont(size=13))
        if remembered:
            self.pass_entry.insert(0, remembered)
        elif cfg.get("pass"):
            self.pass_entry.insert(0, cfg.get("pass"))
        self.pass_entry.pack(padx=32, pady=(4, 10))

        if DPAPI_AVAILABLE:
            self.remember_var = ctk.BooleanVar(value=bool(remembered))
            ctk.CTkCheckBox(self, text="Remember password on this computer",
                            variable=self.remember_var, font=ctk.CTkFont(size=11)).pack(anchor="w", padx=32, pady=(0, 8))
        else:
            self.remember_var = ctk.BooleanVar(value=False)

        self.err_label = ctk.CTkLabel(self, text="", font=ctk.CTkFont(size=11, weight="bold"), text_color="#e74c3c")
        self.err_label.pack(pady=(0, 8))

        btn_frame = ctk.CTkFrame(self, fg_color="transparent")
        btn_frame.pack(pady=(2, 20))
        ctk.CTkButton(btn_frame, text="LOGIN", width=180, height=38, font=ctk.CTkFont(size=13, weight="bold"),
                      fg_color="#27ae60", hover_color="#1e8449", command=self._login).pack(side="left", padx=6)
        ctk.CTkButton(btn_frame, text="EXIT", width=180, height=38, font=ctk.CTkFont(size=13, weight="bold"),
                      fg_color="#c93b2b", hover_color="#9e2e22", command=self._cancel).pack(side="left", padx=6)

        self.user_entry.bind("<Return>", lambda _e: self.pass_entry.focus_set())
        self.pass_entry.bind("<Return>", lambda _e: self._login())
        self.bind("<Escape>", lambda _e: self._cancel())

        self.update_idletasks()
        self._center_on(master)
        try:
            self.grab_set()
        except Exception:
            pass
        self.pass_entry.focus_set()

    def _center_on(self, master):
        try:
            mw = master.winfo_width() or 1200
            mh = master.winfo_height() or 900
            mx = master.winfo_rootx()
            my = master.winfo_rooty()
            w = self.winfo_width()
            h = self.winfo_height()
            self.geometry(f"+{mx + (mw - w) // 2}+{my + (mh - h) // 2}")
        except Exception:
            pass

    def _login(self):
        user = self.user_entry.get().strip()
        password = self.pass_entry.get()
        if not user or not password:
            self.err_label.configure(text="Username and password are required.")
            return

        master = self.master
        if master.verify_admin_credential(user, password):
            self.authenticated = True
            master.apply_login(user, password, bool(self.remember_var.get()))
            self.destroy()
        else:
            self.err_label.configure(text="Invalid administrator credential. Try again.")
            self.pass_entry.delete(0, "end")
            self.pass_entry.focus_set()

    def _cancel(self):
        self.authenticated = False
        self.destroy()


class ModernAdminApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("⚡ Lab-Admin(VIT) v2.0 - WinRM Workgroup Edition")
        self.geometry("1200x900")
        self.resizable(True, True)

        self.protocol("WM_DELETE_WINDOW", self.on_app_close)

        self.config_data = self.load_config()
        self.online_targets = set()
        self.mac_cache = self.config_data.get("mac_cache", {})
        self.grid_buttons = {}
        self.cancel_task_flag = False

        header_frame = ctk.CTkFrame(self, fg_color="transparent")
        header_frame.pack(fill="x", padx=15, pady=(10, 2))
        header_frame.grid_columnconfigure(0, weight=1)
        header_frame.grid_columnconfigure(1, weight=2)
        header_frame.grid_columnconfigure(2, weight=1)

        elev_status = "🟢 WinRM Active (UAC Admin)" if is_admin_elevated() else "🟡 WinRM Active (Standard User)"
        elev_color = "#2ecc71" if is_admin_elevated() else "#f39c12"
        winrm_badge = ctk.CTkLabel(
            header_frame, text=elev_status,
            font=ctk.CTkFont(size=12, weight="bold"), text_color=elev_color
        )
        winrm_badge.grid(row=0, column=0, sticky="w", padx=5)

        title_label = ctk.CTkLabel(
            header_frame, text="Lab-Admin(VIT) — NETWORK DASHBOARD",
            font=ctk.CTkFont(size=20, weight="bold")
        )
        title_label.grid(row=0, column=1, sticky="nsew")

        reset_btn = ctk.CTkButton(
            header_frame, text="🛑 STOP / RESET", font=ctk.CTkFont(size=12, weight="bold"),
            fg_color="#c93b2b", hover_color="#9e2e22", width=130, height=32,
            command=self.reset_app_state
        )
        reset_btn.grid(row=0, column=2, sticky="e")

        config_card = ctk.CTkFrame(self, corner_radius=10)
        config_card.pack(fill="x", padx=15, pady=5)

        ctk.CTkLabel(config_card, text="Client Username:", font=ctk.CTkFont(weight="bold")).grid(row=0, column=0, padx=10, pady=6, sticky="w")
        self.user_entry = ctk.CTkEntry(config_card, width=160)
        self.user_entry.insert(0, self.config_data.get("user", "admin"))
        self.user_entry.grid(row=0, column=1, padx=5, pady=6)

        ctk.CTkLabel(config_card, text="Client Password:", font=ctk.CTkFont(weight="bold")).grid(row=0, column=2, padx=10, pady=6, sticky="w")
        self.pass_entry = ctk.CTkEntry(config_card, width=160, show="*")
        self.pass_entry.insert(0, self.config_data.get("pass", "smarts"))
        self.pass_entry.grid(row=0, column=3, padx=5, pady=6)

        ctk.CTkButton(
            config_card, text="🔧 Setup Local WinRM", font=ctk.CTkFont(size=11, weight="bold"),
            fg_color="#2980b9", hover_color="#1f6aa5", width=155, height=28,
            command=self.configure_local_winrm
        ).grid(row=0, column=4, padx=10, pady=6, sticky="e")

        ctk.CTkLabel(config_card, text="Target Mode:", font=ctk.CTkFont(weight="bold")).grid(row=1, column=0, padx=10, pady=6, sticky="w")

        self.target_mode_var = ctk.StringVar(value=self.config_data.get("target_mode", "ip_range"))
        mode_sub = ctk.CTkFrame(config_card, fg_color="transparent")
        mode_sub.grid(row=1, column=1, columnspan=2, sticky="w")

        ctk.CTkRadioButton(mode_sub, text="IP Octet Range", variable=self.target_mode_var, value="ip_range", command=self.toggle_target_mode).pack(side="left", padx=5)
        ctk.CTkRadioButton(mode_sub, text="PCs.txt File (Hostnames)", variable=self.target_mode_var, value="hostname_file", command=self.toggle_target_mode).pack(side="left", padx=5)

        self.only_online_var = ctk.BooleanVar(value=self.config_data.get("only_online", False))
        ctk.CTkCheckBox(config_card, text="⚡ Target ONLY Online PCs (Skip Offline)", variable=self.only_online_var, font=ctk.CTkFont(weight="bold"), text_color="#3498db", command=self.save_config).grid(row=1, column=3, columnspan=2, padx=10, pady=6, sticky="w")

        self.target_container = ctk.CTkFrame(config_card, fg_color="transparent")
        self.target_container.grid(row=2, column=0, columnspan=5, sticky="ew", padx=10, pady=6)

        self.setup_target_inputs()

        self.tabview = ctk.CTkTabview(self, corner_radius=10)
        self.tabview.pack(fill="both", expand=True, padx=15, pady=5)

        self.tab_deploy = self.tabview.add("📁 Deploy")
        self.tab_clean = self.tabview.add("🧹 Cleaner")
        self.tab_hosts = self.tabview.add("🌐 Blocker")
        self.tab_delete = self.tabview.add("🗑️ Delete")
        self.tab_admin_ctrl = self.tabview.add("🎮 Control")
        self.tab_exam_sec = self.tabview.add("🔒 Exam")
        self.tab_disk = self.tabview.add("💾 Disk")
        self.tab_power = self.tabview.add("⚡ Power")
        self.tab_scanner = self.tabview.add("📊 Scanner")
        self.tab_grid = self.tabview.add("🔲 Grid")
        self.tab_schedule = self.tabview.add("⏰ Scheduler")

        self.setup_deploy_tab()
        self.setup_clean_tab()
        self.setup_hosts_tab()
        self.setup_delete_tab()
        self.setup_admin_ctrl_tab()
        self.setup_exam_sec_tab()
        self.setup_disk_tab()
        self.setup_power_tab()
        self.setup_scanner_tab()
        self.setup_grid_tab()
        self.setup_schedule_tab()

        self.toggle_target_mode()

        progress_frame = ctk.CTkFrame(self, fg_color="transparent")
        progress_frame.pack(fill="x", padx=15, pady=(2, 2))

        self.lbl_progress = ctk.CTkLabel(progress_frame, text="Task Status: Idle | 0 / 0 Completed", font=ctk.CTkFont(size=12, weight="bold"))
        self.lbl_progress.pack(anchor="w", padx=5)

        self.progress_bar = ctk.CTkProgressBar(progress_frame, height=12)
        self.progress_bar.set(0)
        self.progress_bar.pack(fill="x", padx=5, pady=(2, 5))

        log_frame = ctk.CTkFrame(self, corner_radius=10)
        log_frame.pack(fill="both", expand=True, padx=15, pady=(0, 5))

        terminal_header_frame = ctk.CTkFrame(log_frame, fg_color="transparent")
        terminal_header_frame.pack(fill="x", padx=10, pady=(5, 2))

        ctk.CTkLabel(terminal_header_frame, text="Execution Terminal (WinRM Multi-Threaded Output)", font=ctk.CTkFont(size=13, weight="bold")).pack(side="left")
        ctk.CTkButton(terminal_header_frame, text="💾 Save Audit Log", font=ctk.CTkFont(size=11, weight="bold"), fg_color="#27ae60", hover_color="#1e8449", width=120, height=26, command=self.save_audit_log).pack(side="right")

        self.log_area = ctk.CTkTextbox(log_frame, font=ctk.CTkFont(family="Consolas", size=11), text_color="#00FF66", fg_color="#101214")
        self.log_area.pack(fill="both", expand=True, padx=10, pady=5)

        footer_frame = ctk.CTkFrame(self, corner_radius=6)
        footer_frame.pack(fill="x", padx=15, pady=(0, 8))

        builder_label = ctk.CTkLabel(footer_frame, text=" Build by - POOVARASAN R  |  SMARTS LAB (VIT Chennai)", font=ctk.CTkFont(size=11, weight="bold"), text_color="#3498db")
        builder_label.pack(side="left", padx=10, pady=4)

        version_label = ctk.CTkLabel(footer_frame, text="Lab-Admin(VIT) v2.0 (WinRM Workgroup) ", font=ctk.CTkFont(size=11, weight="bold"), text_color="gray60")
        version_label.pack(side="right", padx=10, pady=4)

    def configure_local_winrm(self):
        """Configures local Admin PC WinRM TrustedHosts='*' with automatic UAC elevation if needed."""
        def _setup():
            self.log("[WINRM SETUP] Configuring local Admin PC WinRM TrustedHosts for Workgroup...")
            inner_ps = (
                "Set-Item WSMan:\\localhost\\Client\\TrustedHosts -Value '*' -Force; "
                "Set-Service WinRM -StartupType Automatic -ErrorAction SilentlyContinue; "
                "Start-Service WinRM -ErrorAction SilentlyContinue"
            )
            inner_b64 = base64.b64encode(inner_ps.encode("utf-16-le")).decode("ascii")

            if is_admin_elevated():
                cmd = f"powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand {inner_b64}"
            else:
                # Auto-trigger Windows UAC elevation prompt without forcing an app restart
                elevate_ps = (
                    f"$p = Start-Process powershell.exe -ArgumentList '-NoProfile -ExecutionPolicy Bypass -EncodedCommand {inner_b64}' "
                    f"-Verb RunAs -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode"
                )
                elev_b64 = base64.b64encode(elevate_ps.encode("utf-16-le")).decode("ascii")
                cmd = f"powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand {elev_b64}"

            res = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=60)
            if res.returncode == 0:
                self.log("[WINRM SETUP] Local TrustedHosts set to '*' successfully!")
                self.ui(messagebox.showinfo, "WinRM Ready", "Local Admin PC WinRM TrustedHosts configured to '*' for Workgroup access.")
            else:
                err = clean_ps_error(res.stderr) or "UAC prompt declined or access denied."
                self.log(f"[WINRM SETUP ERROR] {err}")
                self.ui(messagebox.showerror, "Setup Failed", f"Could not configure TrustedHosts:\n{err}")

        threading.Thread(target=_setup, daemon=True).start()

    def start_daemons(self):
        self.start_scheduler_daemon()
        self.start_heartbeat_daemon()
        self.log("[SYSTEM] Lab-Admin(VIT) v2.0 (Pure WinRM Engine) loaded successfully.")

    def show_login(self):
        self.withdraw()
        self.update_idletasks()

        dlg = AdminLoginDialog(self)
        self.wait_window(dlg)

        if not dlg.authenticated:
            return False

        self.deiconify()
        self.update_idletasks()
        self.after(100, lambda: self.state("zoomed"))
        return True

    def verify_admin_credential(self, user, password):
        cfg = self.config_data
        if (user.strip().lower() == str(cfg.get("user", "admin")).strip().lower()
                and password == cfg.get("pass", "smarts")):
            self.log("[LOGIN] Authenticated with the stored administrator credential.")
            return True

        self.log("[LOGIN] Credential differs from stored one; verifying via WinRM against the lab...")
        return self._live_credential_test(user, password)

    def _live_credential_test(self, user, password, max_targets=5):
        targets = self.get_target_list(ignore_online_filter=True, quiet=True)[:max_targets]
        if not targets:
            self.log("[LOGIN] No targets available to verify the credential.")
            return False

        for t in targets:
            if not is_host_online(t, timeout_ms=500):
                continue
            res = invoke_winrm(t, user, password, "Write-Output 'OK'", timeout=15)
            if res.returncode == 0 and "OK" in (res.stdout or ""):
                self.log(f"[LOGIN] WinRM credential verified against {t}.")
                return True

        self.log("[LOGIN] Credential was not accepted via WinRM by any reachable client.")
        return False

    def apply_login(self, user, password, remember):
        self.config_data["user"] = user
        self.config_data["pass"] = password

        if hasattr(self, "user_entry"):
            self.user_entry.delete(0, "end")
            self.user_entry.insert(0, user)
        if hasattr(self, "pass_entry"):
            self.pass_entry.delete(0, "end")
            self.pass_entry.insert(0, password)

        if remember:
            if save_remembered_password(password):
                self.log("[LOGIN] Password remembered on this computer (encrypted).")
            else:
                self.log("[LOGIN] Could not remember the password on this computer.")
        else:
            clear_remembered_password()
            self.log("[LOGIN] Password not remembered; it will be asked for next time.")

        self.save_config()
        self.log(f"[LOGIN] Administrator '{user}' authenticated.")

    def _set_progress(self, pct, text):
        try:
            self.progress_bar.set(pct)
            self.lbl_progress.configure(text=text)
        except Exception:
            pass

    def _set_progress_text_only(self, text):
        try:
            self.lbl_progress.configure(text=text)
        except Exception:
            pass

    def on_app_close(self):
        try:
            self.save_config()
        except Exception:
            pass
        self.cancel_task_flag = True
        try:
            self.destroy()
        except Exception:
            pass
        try:
            self.quit()
        except Exception:
            pass

    def reset_app_state(self):
        self.cancel_task_flag = True
        self.progress_bar.set(0)
        self.lbl_progress.configure(text="Task Status: Aborted / Reset by Admin")
        self.log("[SYSTEM] 🛑 Reset triggered! Ongoing task execution interrupted.")
        messagebox.showinfo("Reset Triggered", "All active task threads have been flagged for termination.")

    def load_config(self):
        if os.path.exists(CONFIG_FILE):
            try:
                with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                pass
        if os.path.exists(LOCAL_INSTALL_CONFIG):
            try:
                with open(LOCAL_INSTALL_CONFIG, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                pass
        return {}

    def save_config(self):
        if not self._on_main_thread():
            self.ui(self.save_config)
            return

        schedules_data = []
        if hasattr(self, 'sched_rows'):
            for row in self.sched_rows:
                schedules_data.append({
                    "task": row["task"].get(),
                    "hour": row["hour"].get(),
                    "min": row["min"].get(),
                    "ampm": row["ampm"].get(),
                    "msg": row["msg"].get("1.0", "end").strip(),
                    "enable": row["enable"].get()
                })

        # Ensure legacy 'scope1' is never persisted in user fields
        raw_clean_user = self.target_user_cb.get().strip() if hasattr(self, 'target_user_cb') else "student"
        if raw_clean_user.lower() == "scope1":
            raw_clean_user = "student"

        cfg = {
            "user": self.user_entry.get().strip() if hasattr(self, 'user_entry') else "admin",
            "pass": self.pass_entry.get().strip() if hasattr(self, 'pass_entry') else "smarts",
            "target_mode": self.target_mode_var.get() if hasattr(self, 'target_mode_var') else "ip_range",
            "only_online": self.only_online_var.get() if hasattr(self, 'only_online_var') else False,
            "subnet": self.subnet_entry.get().strip() if hasattr(self, 'subnet_entry') else "172.16.9.",
            "start_ip": self.start_ip_entry.get().strip() if hasattr(self, 'start_ip_entry') else "2",
            "end_ip": self.end_ip_entry.get().strip() if hasattr(self, 'end_ip_entry') else "71",
            "pcs_file": self.pcs_file_entry.get().strip() if hasattr(self, 'pcs_file_entry') else "PCs.txt",
            "src": self.src_entry.get().strip() if hasattr(self, 'src_entry') else "",
            "deploy_dest": self.dest_entry.get().strip() if hasattr(self, 'dest_entry') else "Users\\student\\Desktop",
            "clean_user": raw_clean_user,
            "clean_excl": self.excl_entry.get().strip() if hasattr(self, 'excl_entry') else "",
            "clean_folders": {f: v.get() for f, v in self.folder_vars.items()} if hasattr(self, 'folder_vars') else {},
            "clean_root": self.clean_root_var.get() if hasattr(self, 'clean_root_var') else False,
            "clean_user_temp": self.clean_user_temp_var.get() if hasattr(self, 'clean_user_temp_var') else False,
            "clean_win_temp": self.clean_win_temp_var.get() if hasattr(self, 'clean_win_temp_var') else False,
            "clean_recycle_bin": self.clean_recycle_bin_var.get() if hasattr(self, 'clean_recycle_bin_var') else False,
            "delete_path": self.del_path_entry.get().strip() if hasattr(self, 'del_path_entry') else "Users\\student\\Downloads\\unwanted.exe",
            "remote_msg": self.msg_entry.get().strip() if hasattr(self, 'msg_entry') else "",
            "script_path": self.script_path_entry.get().strip() if hasattr(self, 'script_path_entry') else "",
            "installer_switches": self.installer_switches_entry.get().strip() if hasattr(self, 'installer_switches_entry') else "/S",
            "kiosk_url": self.kiosk_url_entry.get().strip() if hasattr(self, 'kiosk_url_entry') else "https://vit.ac.in",
            "kiosk_browser": self.kiosk_browser_cb.get().strip() if hasattr(self, 'kiosk_browser_cb') else "Chrome Kiosk",
            "exe_launch": self.exe_launch_entry.get().strip() if hasattr(self, 'exe_launch_entry') else "chrome.exe",
            "exe_args": self.exe_args_entry.get().strip() if hasattr(self, 'exe_args_entry') else "",
            "proc_name": self.proc_entry.get().strip() if hasattr(self, 'proc_entry') else "chrome.exe",
            "schedules": schedules_data,
            "mac_cache": getattr(self, 'mac_cache', {})
        }
        try:
            with open(CONFIG_FILE, "w", encoding="utf-8") as f:
                json.dump(cfg, f, indent=4)
        except Exception:
            pass

        if IS_FROZEN and LOCAL_INSTALL_CONFIG != CONFIG_FILE:
            try:
                with open(LOCAL_INSTALL_CONFIG, "w", encoding="utf-8") as f:
                    json.dump(cfg, f, indent=4)
            except Exception:
                pass

    def save_audit_log(self):
        log_content = self.log_area.get("1.0", "end").strip()
        if not log_content:
            messagebox.showinfo("Info", "Terminal log is currently empty.")
            return

        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        default_name = f"LabAdminVIT_Audit_{timestamp}.txt"
        filepath = filedialog.asksaveasfilename(initialfile=default_name, defaultextension=".txt", filetypes=[("Text Files", "*.txt")])

        if filepath:
            try:
                with open(filepath, "w", encoding="utf-8") as f:
                    f.write(log_content)
                messagebox.showinfo("Success", f"Audit Log saved successfully to:\n{filepath}")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to save log file: {e}")

    def setup_target_inputs(self):
        self.ip_frame = ctk.CTkFrame(self.target_container, fg_color="transparent")

        ctk.CTkLabel(self.ip_frame, text="Subnet:", font=ctk.CTkFont(weight="bold")).pack(side="left", padx=(0, 5))
        self.subnet_entry = ctk.CTkEntry(self.ip_frame, width=120)
        self.subnet_entry.insert(0, self.config_data.get("subnet", "172.16.9."))
        self.subnet_entry.pack(side="left", padx=5)

        ctk.CTkLabel(self.ip_frame, text="IP Octets:", font=ctk.CTkFont(weight="bold")).pack(side="left", padx=(15, 5))
        self.start_ip_entry = ctk.CTkEntry(self.ip_frame, width=50)
        self.start_ip_entry.insert(0, self.config_data.get("start_ip", "2"))
        self.start_ip_entry.pack(side="left", padx=2)

        ctk.CTkLabel(self.ip_frame, text="to").pack(side="left", padx=2)

        self.end_ip_entry = ctk.CTkEntry(self.ip_frame, width=50)
        self.end_ip_entry.insert(0, self.config_data.get("end_ip", "71"))
        self.end_ip_entry.pack(side="left", padx=2)

        for _e in (self.subnet_entry, self.start_ip_entry, self.end_ip_entry):
            _e.bind("<KeyRelease>", lambda _ev: self.render_grid_buttons())

        self.file_frame = ctk.CTkFrame(self.target_container, fg_color="transparent")

        ctk.CTkLabel(self.file_frame, text="PCs List File Path:", font=ctk.CTkFont(weight="bold")).pack(side="left", padx=(0, 5))
        self.pcs_file_entry = ctk.CTkEntry(self.file_frame, width=380)
        self.pcs_file_entry.insert(0, self.config_data.get("pcs_file", "PCs.txt"))
        self.pcs_file_entry.pack(side="left", padx=5)

        ctk.CTkButton(self.file_frame, text="Browse...", width=90, command=self.browse_pcs_file).pack(side="left", padx=2)

    def toggle_target_mode(self):
        mode = self.target_mode_var.get()
        if mode == "ip_range":
            self.file_frame.pack_forget()
            self.ip_frame.pack(fill="x")
        else:
            self.ip_frame.pack_forget()
            self.file_frame.pack(fill="x")
        self.render_grid_buttons()
        if hasattr(self, 'sched_rows'):
            self.save_config()

    def browse_pcs_file(self):
        fn = filedialog.askopenfilename(filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")])
        if fn:
            self.pcs_file_entry.delete(0, "end")
            self.pcs_file_entry.insert(0, fn)
            self.render_grid_buttons()
            self.save_config()

    def get_target_list(self, ignore_online_filter=False, quiet=False):
        if not self._on_main_thread():
            return []

        mode = self.target_mode_var.get()
        targets = []

        if mode == "ip_range":
            subnet = self.subnet_entry.get().strip()
            try:
                start_ip = int(self.start_ip_entry.get().strip())
                end_ip = int(self.end_ip_entry.get().strip())
                if not (0 <= start_ip <= 255 and 0 <= end_ip <= 255):
                    raise ValueError
                if start_ip > end_ip:
                    if not quiet:
                        messagebox.showerror("Error", "Start octet must be less than or equal to the end octet.")
                    else:
                        self.log(f"[TARGETS] Start octet {start_ip} is above end octet {end_ip}.")
                    return []
                for i in range(start_ip, end_ip + 1):
                    targets.append(f"{subnet}{i}")
            except ValueError:
                if not quiet:
                    messagebox.showerror("Error", "IP octet range must be valid integers between 0 and 255!")
                else:
                    self.log("[TARGETS] IP octet range must be valid integers between 0 and 255.")
                return []
        else:
            filepath = self.pcs_file_entry.get().strip()
            if not os.path.exists(filepath):
                if not quiet:
                    messagebox.showerror("Error", f"PCs list file not found:\n{filepath}")
                else:
                    self.log(f"[TARGETS] PCs list file not found: {filepath}")
                return []
            try:
                with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        clean_line = line.strip()
                        if clean_line and not clean_line.startswith("#"):
                            if not TARGET_RE.match(clean_line):
                                self.log(f"[TARGETS] Ignored invalid entry in {os.path.basename(filepath)}: {clean_line!r}")
                                continue
                            targets.append(clean_line)
            except OSError as e:
                if not quiet:
                    messagebox.showerror("Error", f"Could not read PCs list file:\n{e}")
                return []

        targets = list(dict.fromkeys(targets))

        if self.only_online_var.get() and not ignore_online_filter:
            if not self.online_targets:
                if quiet:
                    self.log("[TARGETS] Task skipped: no online PCs recorded yet. Run 'PC Online Scanner' first.")
                else:
                    messagebox.showwarning("No Online Data", "No online PCs recorded! Please run 'PC Online Scanner' first.")
                return []
            filtered_targets = [t for t in targets if t in self.online_targets]
            self.log(f"[SMART FILTER] Selected {len(filtered_targets)} active PCs out of {len(targets)} total targets.")
            return filtered_targets

        return targets

    def _on_main_thread(self):
        return threading.current_thread() is threading.main_thread()

    def ui(self, fn, *args, **kwargs):
        if self._on_main_thread():
            return fn(*args, **kwargs)
        try:
            self.after(0, lambda: fn(*args, **kwargs))
        except Exception:
            pass
        return None

    def log(self, message):
        self.ui(self._append_log, message)

    def _append_log(self, message):
        try:
            self.log_area.insert("end", message + "\n")
            self.log_area.see("end")
        except Exception:
            pass

    # ---------------- TAB 1: FILE / FOLDER DEPLOYER ----------------
    def setup_deploy_tab(self):
        ctk.CTkLabel(self.tab_deploy, text="Source Local File or Folder:", font=ctk.CTkFont(weight="bold")).pack(anchor="w", pady=(10, 2))

        src_frame = ctk.CTkFrame(self.tab_deploy, fg_color="transparent")
        src_frame.pack(fill="x", pady=2)

        self.src_entry = ctk.CTkEntry(src_frame, placeholder_text="C:\\path\\to\\source")
        self.src_entry.insert(0, self.config_data.get("src", ""))
        self.src_entry.pack(side="left", fill="x", expand=True, padx=(0, 5))

        ctk.CTkButton(src_frame, text="File...", width=90, command=self.browse_file).pack(side="left", padx=2)
        ctk.CTkButton(src_frame, text="Folder...", width=90, command=self.browse_folder).pack(side="left", padx=2)

        ctk.CTkLabel(self.tab_deploy, text="Target Destination Path on Client (Default: Users\\student\\Desktop or Users\\Exam\\Desktop):", font=ctk.CTkFont(weight="bold")).pack(anchor="w", pady=(15, 2))
        self.dest_entry = ctk.CTkEntry(self.tab_deploy)
        saved_dest = self.config_data.get("deploy_dest", "Users\\student\\Desktop")
        if "scope1" in saved_dest.lower():
            saved_dest = "Users\\student\\Desktop"
        self.dest_entry.insert(0, saved_dest)
        self.dest_entry.pack(fill="x", pady=2)

        ctk.CTkButton(
            self.tab_deploy, text="🚀 START FILE DEPLOYMENT", font=ctk.CTkFont(weight="bold"), fg_color="#1f6aa5", width=350, height=38,
            command=lambda: self.run_concurrent_task(self.worker_deploy_file)
        ).pack(pady=20)

    def browse_file(self):
        fn = filedialog.askopenfilename()
        if fn:
            self.src_entry.delete(0, "end")
            self.src_entry.insert(0, fn)

    def browse_folder(self):
        fn = filedialog.askdirectory()
        if fn:
            self.src_entry.delete(0, "end")
            self.src_entry.insert(0, fn)

    def worker_deploy_file(self, target, user, password):
        if self.cancel_task_flag:
            return
        src = os.path.normpath(self.inp("src"))
        dest_rel = self.inp("dest")

        if not src or not os.path.exists(src):
            self.log(f"[ERROR] Local source path not found: {src}")
            return

        share, full_dest_path = build_remote_unc_path(target, dest_rel)
        if not share or not full_dest_path.startswith(f"\\\\{target}\\"):
            self.log(f"[ERROR] Invalid destination path '{dest_rel}' for {target}")
            return

        is_folder = os.path.isdir(src)
        full_user = f"{target}\\{user}" if "\\" not in user else user

        res_net = subprocess.run(f'net use "{share}" "{password}" /user:"{full_user}"', shell=True, capture_output=True)
        if res_net.returncode != 0:
            self.log(f"[ERROR] Connection failed to {share} (Check credentials or if drive exists on {target})")
            return

        try:
            full_dest_path = full_dest_path.rstrip("\\")

            if is_folder:
                src = src.rstrip("\\")
                cmd = f'robocopy "{src}" "{full_dest_path}" /E /IS /IT /J /R:2 /W:2 /NFL /NDL /NJH /NJS'
            else:
                src_dir = os.path.dirname(src).rstrip("\\")
                filename = os.path.basename(src)
                cmd = f'robocopy "{src_dir}" "{full_dest_path}" "{filename}" /IS /IT /R:2 /W:2 /NFL /NDL /NJH /NJS'

            res_copy = subprocess.run(cmd, shell=True, capture_output=True)
            if res_copy.returncode < 8:
                self.log(f"[SUCCESS] Copied to {full_dest_path}")
            else:
                self.log(f"[FAILED] Copy failed on {full_dest_path} (Robocopy code: {res_copy.returncode})")
        finally:
            subprocess.run(f'net use "{share}" /delete /y', shell=True, capture_output=True)

    # ---------------- TAB 2: USER PROFILE & %TEMP% CLEANER ----------------
    def setup_clean_tab(self):
        prof_frame = ctk.CTkFrame(self.tab_clean, fg_color="transparent")
        prof_frame.pack(fill="x", pady=8)

        ctk.CTkLabel(prof_frame, text="Target Client User Profile:", font=ctk.CTkFont(weight="bold")).pack(side="left", padx=5)
        # Only student, Exam, and Admin exist on client PCs (scope1 completely removed)
        self.target_user_cb = ctk.CTkComboBox(prof_frame, values=["student", "Exam", "Admin"], width=160, command=lambda _: self.save_config())
        saved_user = self.config_data.get("clean_user", "student")
        if saved_user.lower() not in ("student", "exam", "admin"):
            saved_user = "student"
        self.target_user_cb.set(saved_user)
        self.target_user_cb.pack(side="left", padx=10)

        folder_frame = ctk.CTkFrame(self.tab_clean)
        folder_frame.pack(fill="x", pady=5, ipadx=10, ipady=8)

        self.folders = ["Desktop", "Documents", "Downloads", "Pictures", "Music", "Videos"]
        self.folder_vars = {}
        saved_folders = self.config_data.get("clean_folders", {})

        for idx, f in enumerate(self.folders):
            var = ctk.BooleanVar(value=saved_folders.get(f, False))
            self.folder_vars[f] = var
            cb = ctk.CTkCheckBox(folder_frame, text=f, variable=var, command=self.save_config)
            cb.grid(row=idx // 3, column=idx % 3, sticky="w", padx=20, pady=6)

        self.clean_root_var = ctk.BooleanVar(value=self.config_data.get("clean_root", False))
        ctk.CTkCheckBox(folder_frame, text="Clean Root Files (C:\\Users\\<profile>\\*)", variable=self.clean_root_var, command=self.save_config).grid(row=2, column=0, columnspan=2, sticky="w", padx=20, pady=6)

        self.clean_user_temp_var = ctk.BooleanVar(value=self.config_data.get("clean_user_temp", False))
        ctk.CTkCheckBox(folder_frame, text="Clean User %TEMP% (AppData\\Local\\Temp)", variable=self.clean_user_temp_var, font=ctk.CTkFont(weight="bold"), text_color="#f39c12", command=self.save_config).grid(row=3, column=0, sticky="w", padx=20, pady=6)

        self.clean_win_temp_var = ctk.BooleanVar(value=self.config_data.get("clean_win_temp", False))
        ctk.CTkCheckBox(folder_frame, text="Clean System Temp (C:\\Windows\\Temp)", variable=self.clean_win_temp_var, font=ctk.CTkFont(weight="bold"), text_color="#e67e22", command=self.save_config).grid(row=3, column=1, columnspan=2, sticky="w", padx=20, pady=6)

        self.clean_recycle_bin_var = ctk.BooleanVar(value=self.config_data.get("clean_recycle_bin", False))
        ctk.CTkCheckBox(folder_frame, text="Clean User Recycle Bin ($Recycle.Bin via WinRM)", variable=self.clean_recycle_bin_var, font=ctk.CTkFont(weight="bold"), text_color="#e74c3c", command=self.save_config).grid(row=4, column=0, columnspan=2, sticky="w", padx=20, pady=6)

        ctk.CTkLabel(self.tab_clean, text="Protected Files / Shortcuts (Leave empty to delete all):", font=ctk.CTkFont(weight="bold")).pack(anchor="w", pady=(8, 2))
        self.excl_entry = ctk.CTkEntry(self.tab_clean, placeholder_text="e.g. shortcut1.lnk, file2.txt")
        self.excl_entry.insert(0, self.config_data.get("clean_excl", ""))
        self.excl_entry.pack(fill="x", pady=2)

        btn_container = ctk.CTkFrame(self.tab_clean, fg_color="transparent")
        btn_container.pack(fill="x", pady=12)

        ctk.CTkButton(
            btn_container, text="🧹 START PROFILE CLEANUP", font=ctk.CTkFont(weight="bold"), fg_color="#c93b2b", hover_color="#9e2e22", width=300, height=38,
            command=lambda: self.run_concurrent_task(self.worker_clean_user)
        ).pack(side="left", expand=True, padx=5)

        ctk.CTkButton(
            btn_container, text="🧹 QUICK CLEAR ONLY %TEMP% & WINDOWS\\TEMP (WinRM)", font=ctk.CTkFont(weight="bold"), fg_color="#d35400", hover_color="#a04000", width=340, height=38,
            command=lambda: self.run_concurrent_task(self.worker_clean_only_temp)
        ).pack(side="left", expand=True, padx=5)

    def worker_clean_user(self, target, user, password):
        if self.cancel_task_flag:
            return
        target_user = self.inp("target_user", "student")
        if target_user not in ("student", "exam", "admin"):
            target_user = "student"
        selected_folders = self.inp("selected_folders", [])
        exclusions = self.inp("exclusions", [])

        share = f"\\\\{target}\\c$"
        full_user = f"{target}\\{user}" if "\\" not in user else user
        res_net = subprocess.run(f'net use "{share}" "{password}" /user:"{full_user}"', shell=True, capture_output=True)
        if res_net.returncode != 0:
            self.log(f"[ERROR] Connection failed to {target}")
            return

        try:
            users_dir = os.path.join(share, "Users")

            if os.path.exists(users_dir):
                matched_profiles = []
                for folder in os.listdir(users_dir):
                    if self.cancel_task_flag:
                        break
                    folder_lower = folder.lower()
                    if folder_lower == target_user or folder_lower.startswith(target_user + "."):
                        matched_profiles.append(os.path.join(users_dir, folder))

                if matched_profiles:
                    for user_path in matched_profiles:
                        if self.cancel_task_flag:
                            break
                        profile_name = os.path.basename(user_path)

                        for folder in selected_folders:
                            if self.cancel_task_flag:
                                break
                            tf_path = os.path.join(user_path, folder)
                            if os.path.exists(tf_path):
                                for item in os.listdir(tf_path):
                                    item_path = os.path.join(tf_path, item)
                                    if os.path.isfile(item_path) and item.lower() not in exclusions:
                                        try: os.remove(item_path)
                                        except: pass
                                    elif os.path.isdir(item_path):
                                        try: shutil.rmtree(item_path)
                                        except: pass

                        if self.inp("clean_root"):
                            protected_root_folders = [
                                "appdata", "desktop", "documents", "downloads",
                                "pictures", "music", "videos", "favorites", "oracle",
                                "contacts", "links", "saved games", "searches",
                                "onedrive", "3d objects", "virtualbox vms", "ntuser.dat",
                                "application data", "cookies", "local settings", "my documents",
                                "nethood", "printhood", "recent", "sendto", "start menu", "templates"
                            ]

                            protected_root_files = ["ntuser", "usrclass", "desktop.ini", "default.migrated"]

                            for item in os.listdir(user_path):
                                item_path = os.path.join(user_path, item)
                                item_lower = item.lower()

                                if item_lower in exclusions or item_lower.startswith('.'):
                                    continue
                                if any(item_lower.startswith(pf) for pf in protected_root_files):
                                    continue

                                if os.path.isfile(item_path):
                                    try: os.remove(item_path)
                                    except: pass
                                elif os.path.isdir(item_path):
                                    if item_lower not in protected_root_folders:
                                        try: shutil.rmtree(item_path)
                                        except: pass

                        if self.inp("clean_user_temp"):
                            user_temp = os.path.join(user_path, "AppData", "Local", "Temp")
                            if os.path.exists(user_temp):
                                for item in os.listdir(user_temp):
                                    item_path = os.path.join(user_temp, item)
                                    try:
                                        if os.path.isfile(item_path): os.remove(item_path)
                                        elif os.path.isdir(item_path): shutil.rmtree(item_path)
                                    except Exception:
                                        pass

                        self.log(f"[SUCCESS] Cleaned profile '{profile_name}' on {target}")
                else:
                    self.log(f"[!] Profile matching '{target_user}' not found on {target}")

            if self.inp("clean_win_temp"):
                win_temp = os.path.join(share, "Windows", "Temp")
                if os.path.exists(win_temp):
                    for item in os.listdir(win_temp):
                        item_path = os.path.join(win_temp, item)
                        try:
                            if os.path.isfile(item_path): os.remove(item_path)
                            elif os.path.isdir(item_path): shutil.rmtree(item_path)
                        except Exception:
                            pass
                self.log(f"[TEMP SUCCESS] Flushed C:\\Windows\\Temp on {target}")

            if self.inp("clean_recycle_bin") and not self.cancel_task_flag:
                ps_code = (
                    f"$t='{target_user}'; "
                    f"$sid=$null; "
                    f"try{{$sid=(New-Object System.Security.Principal.NTAccount($t)).Translate([System.Security.Principal.SecurityIdentifier]).Value}}catch{{}}; "
                    f"if(-not $sid){{try{{$sid=(Get-CimInstance Win32_UserAccount | Where-Object Name -eq $t).SID}}catch{{}}}}; "
                    f"if($sid){{ "
                    f"Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {{ "
                    f"$b = $_.DeviceID + '\\$Recycle.Bin\\' + $sid; "
                    f"if(Test-Path -LiteralPath $b){{ "
                    f"Get-ChildItem -LiteralPath $b -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue "
                    f"}} }} }}"
                )
                res_rb = invoke_winrm(target, user, password, ps_code, timeout=60)
                if res_rb.returncode == 0:
                    self.log(f"[RECYCLE BIN] Flushed Recycle Bin for '{target_user}' on {target}")
                else:
                    self.log(f"[RECYCLE BIN ERROR] Failed on {target}: {clean_ps_error(res_rb.stderr)[:200]}")
        finally:
            subprocess.run(f'net use "{share}" /delete /y', shell=True, capture_output=True)

    def worker_clean_only_temp(self, target, user, password):
        if self.cancel_task_flag:
            return
        target_user = self.inp("target_user", "student")
        if target_user not in ("student", "exam", "admin"):
            target_user = "student"

        ps_code = f"""
$targetPaths = @(
    "C:\\Windows\\Temp\\*",
    "C:\\Users\\{target_user}\\AppData\\Local\\Temp\\*"
)
$deleted = 0
$locked = 0
foreach ($path in $targetPaths) {{
    $items = Get-ChildItem -Path $path -Recurse -Force -ErrorAction SilentlyContinue | Sort-Object -Property @{{Expression={{$_.FullName.Length}}; Descending=$true}}
    foreach ($item in $items) {{
        try {{
            Remove-Item -Path $item.FullName -Force -Recurse -ErrorAction Stop
            $deleted++
        }} catch {{
            $locked++
        }}
    }}
}}
Write-Output "WIPED: $deleted items | LOCKED BY OS: $locked items"
"""
        res = invoke_winrm(target, user, password, ps_code, timeout=90)
        if res.returncode == 0:
            out = (res.stdout or "").strip()
            self.log(f"[TEMP SUCCESS] {target} ({target_user}) -> {out}")
        else:
            err = clean_ps_error(res.stderr) or (res.stdout or "").strip()[:250]
            self.log(f"[TEMP ERROR] {target} -> {err}")

    # ---------------- TAB 3: SITE BLOCKER / HOSTS ----------------
    def setup_hosts_tab(self):
        preset_frame = ctk.CTkFrame(self.tab_hosts, fg_color="transparent")
        preset_frame.pack(fill="x", pady=5)

        ctk.CTkButton(preset_frame, text="⛔ Load Block All Sites", fg_color="#c93b2b", hover_color="#9e2e22", command=self.load_block_preset).pack(side="left", expand=True, fill="x", padx=5)
        ctk.CTkButton(preset_frame, text="✅ Load Unblock All Sites", fg_color="#27ae60", hover_color="#1e8449", command=self.load_unblock_preset).pack(side="left", expand=True, fill="x", padx=5)

        quick_frame = ctk.CTkFrame(self.tab_hosts, fg_color="transparent")
        quick_frame.pack(fill="x", pady=5)

        ctk.CTkLabel(quick_frame, text="Domain:", font=ctk.CTkFont(weight="bold")).pack(side="left", padx=5)
        self.custom_domain_entry = ctk.CTkEntry(quick_frame, placeholder_text="google.com", width=220)
        self.custom_domain_entry.insert(0, "google.com")
        self.custom_domain_entry.pack(side="left", padx=5)

        ctk.CTkButton(quick_frame, text="➕ Block", fg_color="#d35400", width=90, command=self.add_custom_block).pack(side="left", padx=3)
        ctk.CTkButton(quick_frame, text="➖ Unblock", fg_color="#2980b9", width=90, command=self.remove_custom_block).pack(side="left", padx=3)

        self.hosts_text = ctk.CTkTextbox(self.tab_hosts, height=120, font=ctk.CTkFont(family="Consolas", size=11))
        self.hosts_text.pack(fill="both", expand=True, pady=5)

        self.load_block_preset()

        ctk.CTkButton(
            self.tab_hosts, text="🌐 DEPLOY HOSTS FILE CONCURRENTLY", font=ctk.CTkFont(weight="bold"), fg_color="#1f6aa5", width=350, height=38,
            command=lambda: self.run_concurrent_task(self.worker_deploy_hosts, needs_temp_hosts=True)
        ).pack(pady=10)

    def load_block_preset(self):
        self.hosts_text.delete("1.0", "end")
        self.hosts_text.insert("end", normalize_hosts(BLOCK_ALL_HOSTS))

    def load_unblock_preset(self):
        self.hosts_text.delete("1.0", "end")
        self.hosts_text.insert("end", normalize_hosts(DEFAULT_HOSTS))

    def add_custom_block(self):
        domain = self.custom_domain_entry.get().strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
        if domain:
            d_no_www = domain[4:] if domain.startswith("www.") else domain
            d_www = domain if domain.startswith("www.") else f"www.{domain}"
            current = self.hosts_text.get("1.0", "end")
            rules = [f"0.0.0.0 {d_no_www}", f"0.0.0.0 {d_www}"]
            to_add = [r for r in rules if r not in current]
            if to_add:
                self.hosts_text.insert("end", "\n" + "\n".join(to_add))
                self.log(f"[RULES] Added block rule for {d_no_www}")

    def remove_custom_block(self):
        domain = self.custom_domain_entry.get().strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
        if domain:
            d_clean = domain[4:] if domain.startswith("www.") else domain
            lines = self.hosts_text.get("1.0", "end").splitlines()
            filtered = [l for l in lines if not _hosts_rule_matches(l, d_clean)]
            self.hosts_text.delete("1.0", "end")
            self.hosts_text.insert("end", "\n".join(filtered) + "\n")
            self.log(f"[RULES] Removed block rule for {d_clean}")

    def worker_deploy_hosts(self, target, user, password, temp_hosts_file):
        if self.cancel_task_flag:
            return
        share = f"\\\\{target}\\c$"
        full_user = f"{target}\\{user}" if "\\" not in user else user
        subprocess.run(f'net use "{share}" "{password}" /user:"{full_user}"', shell=True, capture_output=True)

        r_hosts = f"{share}\\Windows\\System32\\drivers\\etc\\hosts"
        subprocess.run(f'attrib -r -s -h "{r_hosts}"', shell=True, capture_output=True)

        try:
            backup = f"{r_hosts}.masbak"
            if not os.path.exists(backup):
                try:
                    shutil.copyfile(r_hosts, backup)
                except Exception:
                    pass

            shutil.copyfile(temp_hosts_file, r_hosts)
            subprocess.run(f'attrib +r +s +h "{r_hosts}"', shell=True, capture_output=True)
            invoke_winrm(target, user, password, "ipconfig /flushdns | Out-Null", timeout=25)
            self.log(f"[SUCCESS] Applied Hosts & flushed DNS on {target}")
        except Exception as e:
            self.log(f"[ERROR] Overwrite failed on {target}: {e}")
        finally:
            subprocess.run(f'net use "{share}" /delete /y', shell=True, capture_output=True)

    # ---------------- TAB 4: DELETE PATH ----------------
    def setup_delete_tab(self):
        ctk.CTkLabel(self.tab_delete, text="Target Relative Path to Delete (e.g. Users\\student\\Downloads\\unwanted.exe or Users\\Exam\\...):", font=ctk.CTkFont(weight="bold")).pack(anchor="w", pady=(15, 2))

        self.del_path_entry = ctk.CTkEntry(self.tab_delete)
        saved_del = self.config_data.get("delete_path", "Users\\student\\Downloads\\unwanted.exe")
        if "scope1" in saved_del.lower():
            saved_del = "Users\\student\\Downloads\\unwanted.exe"
        self.del_path_entry.insert(0, saved_del)
        self.del_path_entry.pack(fill="x", pady=5)

        ctk.CTkButton(
            self.tab_delete, text="🗑️ DELETE PATH CONCURRENTLY", font=ctk.CTkFont(weight="bold"), fg_color="#c93b2b", hover_color="#9e2e22", width=350, height=38,
            command=lambda: self.run_concurrent_task(self.worker_delete_target_path)
        ).pack(pady=20)

    def worker_delete_target_path(self, target, user, password):
        if self.cancel_task_flag:
            return
        rel_path = self.inp("del_path")

        share, target_full = build_remote_unc_path(target, rel_path)
        if not share or not target_full or target_full == share or not target_full.startswith(f"\\\\{target}\\"):
            self.log(f"[ERROR] Invalid or unsafe delete path '{rel_path}' on {target}")
            return

        full_user = f"{target}\\{user}" if "\\" not in user else user
        subprocess.run(f'net use "{share}" "{password}" /user:"{full_user}"', shell=True, capture_output=True)

        try:
            target_full = target_full.rstrip("\\")
            if os.path.exists(target_full):
                if os.path.isfile(target_full):
                    os.remove(target_full)
                    self.log(f"[SUCCESS] Deleted file: {target_full}")
                elif os.path.isdir(target_full):
                    shutil.rmtree(target_full)
                    self.log(f"[SUCCESS] Deleted folder: {target_full}")
            else:
                self.log(f"[!] Path not found: {target_full}")
        except Exception as e:
            self.log(f"[ERROR] Failed on {target_full}: {e}")
        finally:
            subprocess.run(f'net use "{share}" /delete /y', shell=True, capture_output=True)

    # ---------------- TAB 5: REMOTE PC ADMIN CONTROL ----------------
    def setup_admin_ctrl_tab(self):
        ctk.CTkLabel(self.tab_admin_ctrl, text="Centralized Client PC Remote Administration (Pure WinRM)", font=ctk.CTkFont(size=14, weight="bold")).pack(anchor="w", pady=(10, 2))
        ctk.CTkLabel(self.tab_admin_ctrl, text="Broadcast interactive screen alerts, terminate remote processes, lock screens, force logoff, or update policies.", text_color="gray70").pack(anchor="w", pady=(0, 12))

        # --- Frame 1: Broadcast Message ---
        msg_frame = ctk.CTkFrame(self.tab_admin_ctrl)
        msg_frame.pack(fill="x", pady=5, padx=5)

        ctk.CTkLabel(msg_frame, text="📢 Send Un-Ignorable Popup Message to Client Screen:", font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=10, pady=(8, 2))

        msg_sub = ctk.CTkFrame(msg_frame, fg_color="transparent")
        msg_sub.pack(fill="x", padx=10, pady=(0, 8))

        self.msg_entry = ctk.CTkEntry(msg_sub, placeholder_text="Enter popup message to display on student/Exam screen...")
        self.msg_entry.insert(0, self.config_data.get("remote_msg", "LAB SESSION ENDING SOON, Please save your work and log off."))
        self.msg_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))

        ctk.CTkButton(
            msg_sub, text="📢 Send Popup", font=ctk.CTkFont(weight="bold"), fg_color="#1f6aa5", width=160,
            command=lambda: self.run_concurrent_task(self.worker_send_msg)
        ).pack(side="right")

        # --- Frame 2: Process Killer ---
        proc_frame = ctk.CTkFrame(self.tab_admin_ctrl)
        proc_frame.pack(fill="x", pady=8, padx=5)

        ctk.CTkLabel(proc_frame, text="🚫 Remote Process Killer (Terminate Unwanted Apps):", font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=10, pady=(8, 2))

        proc_sub = ctk.CTkFrame(proc_frame, fg_color="transparent")
        proc_sub.pack(fill="x", padx=10, pady=(0, 8))

        self.proc_entry = ctk.CTkEntry(proc_sub, placeholder_text="e.g. chrome.exe, msedge.exe, notepad.exe", width=300)
        self.proc_entry.insert(0, self.config_data.get("proc_name", "chrome.exe"))
        self.proc_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))

        ctk.CTkButton(
            proc_sub, text="🚫 Kill Process", font=ctk.CTkFont(weight="bold"), fg_color="#c93b2b", hover_color="#9e2e22", width=160,
            command=lambda: self.run_concurrent_task(self.worker_kill_proc)
        ).pack(side="right")

        # --- Frame 3: Quick Action Buttons ---
        ctrl_btn_frame = ctk.CTkFrame(self.tab_admin_ctrl, fg_color="transparent")
        ctrl_btn_frame.pack(fill="x", pady=12)

        ctk.CTkButton(
            ctrl_btn_frame, text="🔒 LOCK CLIENT SCREENS", font=ctk.CTkFont(weight="bold"), fg_color="#8e44ad", hover_color="#71368a", width=190, height=36,
            command=lambda: self.run_concurrent_task(self.worker_lock_screen)
        ).pack(side="left", expand=True, padx=6)

        ctk.CTkButton(
            ctrl_btn_frame, text="🚪 FORCE LOGOFF USER", font=ctk.CTkFont(weight="bold"), fg_color="#d35400", hover_color="#a04000", width=190, height=36,
            command=lambda: self.run_concurrent_task(self.worker_logoff_user)
        ).pack(side="left", expand=True, padx=6)

        ctk.CTkButton(
            ctrl_btn_frame, text="🔄 UPDATE POLICY", font=ctk.CTkFont(weight="bold"), fg_color="#27ae60", hover_color="#1e8449", width=180, height=36,
            command=lambda: self.run_concurrent_task(self.worker_gpupdate)
        ).pack(side="left", expand=True, padx=6)

        ctk.CTkButton(
            ctrl_btn_frame, text="🧹 FLUSH CLIENT DNS", font=ctk.CTkFont(weight="bold"), fg_color="#2980b9", width=180, height=36,
            command=lambda: self.run_concurrent_task(self.worker_flush_dns)
        ).pack(side="left", expand=True, padx=6)

    def _stage_popup_ps1_on_client(self, target, user, password, script_filename, msg_text, title):
        """Writes the popup .ps1 file via C$ share so WinRM command lines stay short."""
        safe_msg = msg_text.replace("'", "''")
        safe_title = title.replace("'", "''")
        lines = [
            "Add-Type -AssemblyName System.Windows.Forms",
            "Add-Type -AssemblyName System.Drawing",
            "$form = New-Object System.Windows.Forms.Form",
            f"$form.Text = '{safe_title}'",
            "$form.Size = New-Object System.Drawing.Size(960, 340)",
            "$form.StartPosition = 'CenterScreen'",
            "$form.TopMost = $true",
            "$form.FormBorderStyle = 'FixedDialog'",
            "$form.MaximizeBox = $false",
            "$form.MinimizeBox = $false",
            "$label = New-Object System.Windows.Forms.Label",
            f"$label.Text = '{safe_msg}'",
            "$label.Font = New-Object System.Drawing.Font('Segoe UI', 18, [System.Drawing.FontStyle]::Bold)",
            "$label.Dock = 'Top'",
            "$label.Height = 195",
            "$label.TextAlign = 'MiddleCenter'",
            "$label.ForeColor = 'DarkRed'",
            "$button = New-Object System.Windows.Forms.Button",
            "$button.Text = 'I Understand - Acknowledge'",
            "$button.Font = New-Object System.Drawing.Font('Segoe UI', 14, [System.Drawing.FontStyle]::Bold)",
            "$button.Size = New-Object System.Drawing.Size(340, 48)",
            "$button.Location = New-Object System.Drawing.Point(305, 215)",
            "$button.Add_Click({ $form.Close() })",
            "$form.Controls.Add($label)",
            "$form.Controls.Add($button)",
            "$form.ShowDialog() | Out-Null",
        ]
        ui_script = "\r\n".join(lines) + "\r\n"
        share = f"\\\\{target}\\c$"
        full_user = f"{target}\\{user}" if "\\" not in user else user
        res_net = subprocess.run(f'net use "{share}" "{password}" /user:"{full_user}"', shell=True, capture_output=True)
        if res_net.returncode != 0:
            return False, "SMB C$ connection failed"
        try:
            pub_dir = os.path.join(share, "Users", "Public")
            os.makedirs(pub_dir, exist_ok=True)
            local_ps = os.path.join(pub_dir, script_filename)
            with open(local_ps, "w", encoding="utf-8") as f:
                f.write(ui_script)
            return True, f"C:\\Users\\Public\\{script_filename}"
        except Exception as e:
            return False, str(e)
        finally:
            subprocess.run(f'net use "{share}" /delete /y', shell=True, capture_output=True)

    def _run_remote_interactive_popup(self, target, user, password, task_name, script_filename, msg_text, title, timeout=45):
        staged, remote_ps_path_or_err = self._stage_popup_ps1_on_client(
            target, user, password, script_filename, msg_text, title
        )
        if not staged:
            return subprocess.CompletedProcess(args="", returncode=1, stdout="", stderr=remote_ps_path_or_err)

        ps_block = f"""
$loggedOnUser = (Get-CimInstance -ClassName Win32_ComputerSystem).UserName
if ([string]::IsNullOrWhiteSpace($loggedOnUser)) {{
    Write-Output "NO_USER"
    exit 0
}}
Unregister-ScheduledTask -TaskName "{task_name}" -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
$Action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-WindowStyle Hidden -STA -ExecutionPolicy Bypass -File {remote_ps_path_or_err}"
$Principal = New-ScheduledTaskPrincipal -UserId $loggedOnUser -LogonType Interactive
Register-ScheduledTask -TaskName "{task_name}" -Action $Action -Principal $Principal -Force | Out-Null
Start-ScheduledTask -TaskName "{task_name}"
Start-Sleep -Seconds 3
Unregister-ScheduledTask -TaskName "{task_name}" -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
Write-Output "SENT:$loggedOnUser"
"""
        return invoke_winrm(target, user, password, ps_block, timeout=timeout)

    def worker_send_msg(self, target, user, password):
        msg_text = self.inp("msg")
        if not msg_text:
            return

        res = self._run_remote_interactive_popup(
            target, user, password,
            task_name="LabAdminVIT_Msg",
            script_filename="LabAdminVIT_Popup.ps1",
            msg_text=msg_text,
            title="SMARTS LAB - SYSTEM ADMINISTRATOR NOTICE",
            timeout=45
        )
        out = (res.stdout or "").strip()
        if res.returncode == 0 and "SENT:" in out:
            self.log(f"[MSG SUCCESS] Displayed interactive popup on {target} ({out.split(':', 1)[1]})")
        elif "NO_USER" in out:
            self.log(f"[MSG SKIPPED] No user logged in on {target}")
        else:
            self.log(f"[MSG ERROR] Failed on {target}: {(clean_ps_error(res.stderr) or out)[:250]}")

    def worker_kill_proc(self, target, user, password):
        proc_name = self.inp("proc")
        if not proc_name:
            return

        clean_proc = proc_name.strip()
        if clean_proc.lower().endswith(".exe"):
            clean_proc = clean_proc[:-4]

        ps_block = f"""
$running = Get-Process -Name "{clean_proc}" -ErrorAction SilentlyContinue
if ($running) {{
    Stop-Process -Name "{clean_proc}" -Force -ErrorAction Stop
    Write-Output "CLOSED"
}} else {{
    Write-Output "NOT_RUNNING"
}}
"""
        res = invoke_winrm(target, user, password, ps_block, timeout=45)
        out = (res.stdout or "").strip()
        if res.returncode == 0 and "CLOSED" in out:
            self.log(f"[KILL SUCCESS] Terminated {proc_name} on {target}")
        elif "NOT_RUNNING" in out:
            self.log(f"[KILL INFO] {proc_name} was not running on {target}")
        else:
            self.log(f"[KILL ERROR] Failed on {target}: {(clean_ps_error(res.stderr) or out)[:250]}")

    def worker_lock_screen(self, target, user, password):
        if self.cancel_task_flag:
            return
        res = invoke_winrm_interactive(
            target, user, password,
            task_name="LabAdminVIT_Lock",
            exe_path="rundll32.exe",
            exe_args="user32.dll,LockWorkStation",
            timeout=45
        )
        out = (res.stdout or "").strip()
        if res.returncode == 0 and "LAUNCHED:" in out:
            self.log(f"[LOCK SUCCESS] Workstation locked on {target} ({out.split(':', 1)[1]})")
        elif "NO_USER_LOGGED_IN" in out:
            self.log(f"[LOCK INFO] Already at login screen on {target}")
        else:
            self.log(f"[LOCK ERROR] Failed on {target}: {(clean_ps_error(res.stderr) or out)[:250]}")

    def worker_logoff_user(self, target, user, password):
        if self.cancel_task_flag:
            return
        ps_block = """
$loggedOnUser = (Get-CimInstance -ClassName Win32_ComputerSystem).UserName
if ([string]::IsNullOrWhiteSpace($loggedOnUser)) {
    Write-Output "NO_USER"
    exit 0
}
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$res = Invoke-CimMethod -InputObject $os -MethodName Win32Shutdown -Arguments @{ Flags = 4 }
if ($res.ReturnValue -ne 0) {
    & "C:\\Windows\\System32\\logoff.exe" console 2>$null
}
Write-Output "LOGOFF_OK:$loggedOnUser"
"""
        res = invoke_winrm(target, user, password, ps_block, timeout=45)
        out = (res.stdout or "").strip()
        if res.returncode == 0 and "LOGOFF_OK:" in out:
            self.log(f"[LOGOFF SUCCESS] Forced logoff on {target} ({out.split(':', 1)[1]})")
        elif "NO_USER" in out:
            self.log(f"[LOGOFF INFO] No active user logged in on {target}")
        else:
            self.log(f"[LOGOFF ERROR] Failed on {target}: {(clean_ps_error(res.stderr) or out)[:250]}")

    def worker_gpupdate(self, target, user, password):
        res = invoke_winrm(target, user, password, "gpupdate /force", timeout=60)
        if res.returncode == 0:
            self.log(f"[POLICY] Policy refresh triggered on {target}")
        else:
            self.log(f"[POLICY ERROR] Failed on {target}: {clean_ps_error(res.stderr)[:200]}")

    def worker_flush_dns(self, target, user, password):
        res = invoke_winrm(target, user, password, "ipconfig /flushdns", timeout=30)
        if res.returncode == 0:
            self.log(f"[DNS FLUSH] DNS cache flushed on {target}")
        else:
            self.log(f"[DNS FLUSH ERROR] Failed on {target}")

    # ---------------- TAB 6: EXAM SECURITY & ENHANCED EXAM TOOLS ----------------
    def setup_exam_sec_tab(self):
        ctk.CTkLabel(self.tab_exam_sec, text="Exam Security & WinRM Remote Software Deployment", font=ctk.CTkFont(size=14, weight="bold")).pack(anchor="w", pady=(10, 2))
        ctk.CTkLabel(self.tab_exam_sec, text="Lock USB storage, execute scripts/installers via WinRM, launch apps/Kiosk Mode interactively, or control internet access.", text_color="gray70").pack(anchor="w", pady=(0, 12))

        # --- Row 1: USB Storage Control ---
        usb_frame = ctk.CTkFrame(self.tab_exam_sec)
        usb_frame.pack(fill="x", pady=4, padx=5)

        ctk.CTkLabel(usb_frame, text="🔌 Remote USB Storage Lock / Unlock:", font=ctk.CTkFont(weight="bold")).pack(side="left", padx=10, pady=8)

        ctk.CTkButton(
            usb_frame, text="⛔ DISABLE USB", font=ctk.CTkFont(weight="bold"), fg_color="#c93b2b", hover_color="#9e2e22", width=140,
            command=lambda: self.run_concurrent_task(self.worker_usb_disable)
        ).pack(side="right", padx=5, pady=8)

        ctk.CTkButton(
            usb_frame, text="✅ ENABLE USB", font=ctk.CTkFont(weight="bold"), fg_color="#27ae60", hover_color="#1e8449", width=140,
            command=lambda: self.run_concurrent_task(self.worker_usb_enable)
        ).pack(side="right", padx=5, pady=8)

        # --- Row 2: Silent Script, Certificate & EXE/MSI Installer Executor ---
        script_frame = ctk.CTkFrame(self.tab_exam_sec)
        script_frame.pack(fill="x", pady=4, padx=5)

        ctk.CTkLabel(script_frame, text="📦 WinRM Silent Script / Installer Executor (.bat, .cmd, .ps1, .crt, .exe, .msi):", font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=10, pady=(8, 2))

        script_sub = ctk.CTkFrame(script_frame, fg_color="transparent")
        script_sub.pack(fill="x", padx=10, pady=(0, 8))

        self.script_path_entry = ctk.CTkEntry(script_sub, placeholder_text="Select script, .crt cert, or .exe/.msi installer...")
        self.script_path_entry.insert(0, self.config_data.get("script_path", ""))
        self.script_path_entry.pack(side="left", fill="x", expand=True, padx=(0, 5))

        ctk.CTkButton(script_sub, text="Browse...", width=80, command=self.browse_script_file).pack(side="left", padx=2)

        ctk.CTkLabel(script_sub, text="Switches:", font=ctk.CTkFont(size=11, weight="bold")).pack(side="left", padx=(10, 2))
        self.installer_switches_entry = ctk.CTkEntry(script_sub, placeholder_text="/S or /qn", width=110, font=ctk.CTkFont(size=11))
        self.installer_switches_entry.insert(0, self.config_data.get("installer_switches", "/S"))
        self.installer_switches_entry.pack(side="left", padx=5)

        ctk.CTkButton(
            script_sub, text="🚀 INSTALL / EXECUTE", font=ctk.CTkFont(weight="bold"), fg_color="#1f6aa5", width=155,
            command=lambda: self.run_concurrent_task(self.worker_execute_script)
        ).pack(side="right", padx=5)

        # --- Row 3: Remote App / EXE Launcher ---
        exe_frame = ctk.CTkFrame(self.tab_exam_sec)
        exe_frame.pack(fill="x", pady=4, padx=5)

        ctk.CTkLabel(exe_frame, text="🚀 Interactive Desktop App Launcher (WinRM Scheduled Task Token):", font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=10, pady=(8, 2))

        exe_sub = ctk.CTkFrame(exe_frame, fg_color="transparent")
        exe_sub.pack(fill="x", padx=10, pady=(0, 8))

        ctk.CTkLabel(exe_sub, text="App/Path:", font=ctk.CTkFont(size=11, weight="bold")).pack(side="left", padx=(0, 4))
        self.exe_launch_entry = ctk.CTkEntry(exe_sub, placeholder_text="e.g. chrome.exe, notepad.exe, or C:\\Program Files\\...")
        self.exe_launch_entry.insert(0, self.config_data.get("exe_launch", "chrome.exe"))
        self.exe_launch_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))

        ctk.CTkLabel(exe_sub, text="Args:", font=ctk.CTkFont(size=11, weight="bold")).pack(side="left", padx=(0, 4))
        self.exe_args_entry = ctk.CTkEntry(exe_sub, placeholder_text="Optional args e.g. https://vit.ac.in", width=190)
        self.exe_args_entry.insert(0, self.config_data.get("exe_args", ""))
        self.exe_args_entry.pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            exe_sub, text="🚀 LAUNCH APP", font=ctk.CTkFont(weight="bold"), fg_color="#1f6aa5", width=140,
            command=lambda: self.run_concurrent_task(self.worker_launch_exe)
        ).pack(side="right", padx=5)

        # --- Row 4: Kiosk Mode Launcher ---
        kiosk_frame = ctk.CTkFrame(self.tab_exam_sec)
        kiosk_frame.pack(fill="x", pady=4, padx=5)

        ctk.CTkLabel(kiosk_frame, text="🌐 Remote Kiosk Mode Browser Launcher (Lock Screen to Exam Portal):", font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=10, pady=(8, 2))

        kiosk_sub = ctk.CTkFrame(kiosk_frame, fg_color="transparent")
        kiosk_sub.pack(fill="x", padx=10, pady=(0, 8))

        self.kiosk_browser_cb = ctk.CTkComboBox(kiosk_sub, values=["Chrome Kiosk", "Edge Kiosk"], width=125, font=ctk.CTkFont(size=11))
        self.kiosk_browser_cb.set(self.config_data.get("kiosk_browser", "Chrome Kiosk"))
        self.kiosk_browser_cb.pack(side="left", padx=(0, 10))

        self.kiosk_url_entry = ctk.CTkEntry(kiosk_sub, placeholder_text="https://vit.ac.in")
        self.kiosk_url_entry.insert(0, self.config_data.get("kiosk_url", "https://vit.ac.in"))
        self.kiosk_url_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))

        ctk.CTkButton(
            kiosk_sub, text="🔓 CLOSE KIOSK", font=ctk.CTkFont(weight="bold"), fg_color="#d35400", hover_color="#a04000", width=130,
            command=lambda: self.run_concurrent_task(self.worker_close_kiosk)
        ).pack(side="right", padx=5)

        ctk.CTkButton(
            kiosk_sub, text="🔒 LAUNCH KIOSK", font=ctk.CTkFont(weight="bold"), fg_color="#8e44ad", hover_color="#71368a", width=130,
            command=lambda: self.run_concurrent_task(self.worker_launch_kiosk)
        ).pack(side="right", padx=5)

        # --- Row 5: Internet Kill Switch & Inventory Exporter ---
        sec_bottom_frame = ctk.CTkFrame(self.tab_exam_sec, fg_color="transparent")
        sec_bottom_frame.pack(fill="x", pady=8)

        ctk.CTkLabel(sec_bottom_frame, text="🛡️ Internet Kill Switch:", font=ctk.CTkFont(weight="bold")).pack(side="left", padx=(10, 5))

        ctk.CTkButton(
            sec_bottom_frame, text="⛔ BLOCK INTERNET", font=ctk.CTkFont(weight="bold"), fg_color="#c93b2b", hover_color="#9e2e22", width=150,
            command=lambda: self.run_concurrent_task(self.worker_internet_block)
        ).pack(side="left", padx=5)

        ctk.CTkButton(
            sec_bottom_frame, text="✅ ALLOW INTERNET", font=ctk.CTkFont(weight="bold"), fg_color="#27ae60", hover_color="#1e8449", width=150,
            command=lambda: self.run_concurrent_task(self.worker_internet_unblock)
        ).pack(side="left", padx=5)

        ctk.CTkButton(
            sec_bottom_frame, text="📊 EXPORT HARDWARE INVENTORY (CSV)", font=ctk.CTkFont(weight="bold"), fg_color="#d35400", hover_color="#a04000", width=280, height=34,
            command=self.export_inventory_csv
        ).pack(side="right", padx=10)

    def browse_script_file(self):
        fn = filedialog.askopenfilename(filetypes=[("Scripts, Certs & Installers", "*.bat;*.cmd;*.ps1;*.crt;*.cer;*.der;*.exe;*.msi"), ("All Files", "*.*")])
        if fn:
            self.script_path_entry.delete(0, "end")
            self.script_path_entry.insert(0, fn)

    def worker_usb_disable(self, target, user, password):
        if self.cancel_task_flag:
            return
        ps_code = (
            'Set-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR" -Name "Start" -Value 4 -Type DWord; '
            'Stop-Service -Name "USBSTOR" -Force -ErrorAction SilentlyContinue'
        )
        res = invoke_winrm(target, user, password, ps_code, timeout=30)
        if res.returncode == 0:
            self.log(f"[USB LOCK] Disabled USB storage on {target}")
        else:
            self.log(f"[USB LOCK ERROR] Failed on {target}: {clean_ps_error(res.stderr)[:200]}")

    def worker_usb_enable(self, target, user, password):
        if self.cancel_task_flag:
            return
        ps_code = (
            'Set-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR" -Name "Start" -Value 3 -Type DWord; '
            'Start-Service -Name "USBSTOR" -ErrorAction SilentlyContinue'
        )
        res = invoke_winrm(target, user, password, ps_code, timeout=30)
        if res.returncode == 0:
            self.log(f"[USB UNLOCK] Restored USB storage access on {target}")
        else:
            self.log(f"[USB UNLOCK ERROR] Failed on {target}: {clean_ps_error(res.stderr)[:200]}")

    def worker_execute_script(self, target, user, password):
        """Pure WinRM execution for .ps1, .bat, .cmd, .crt/.cer, and .exe/.msi installers."""
        if self.cancel_task_flag:
            return
        local_script = self.inp("script_path")
        if not local_script or not os.path.exists(local_script):
            self.log(f"[SCRIPT ERROR] File not found!")
            return

        share = f"\\\\{target}\\c$"
        full_user = f"{target}\\{user}" if "\\" not in user else user
        res_net = subprocess.run(f'net use "{share}" "{password}" /user:"{full_user}"', shell=True, capture_output=True)
        if res_net.returncode != 0:
            self.log(f"[SCRIPT ERROR] SMB C$ connection failed to {target}")
            return

        remote_temp_file = None
        try:
            filename = os.path.basename(local_script)
            remote_temp_file = os.path.join(share, "Windows", "Temp", filename)
            shutil.copyfile(local_script, remote_temp_file)

            file_ext = filename.lower()
            switches = self.inp("switches", "/S")
            target_file = f"C:\\Windows\\Temp\\{filename}"

            if file_ext.endswith(".msi"):
                ps_cmd = (
                    f"$p = Start-Process -FilePath 'msiexec.exe' -ArgumentList '/i \"{target_file}\" {switches} /norestart' -Wait -PassThru -NoNewWindow; "
                    f"exit $p.ExitCode"
                )
                exec_timeout = 600
            elif file_ext.endswith(".exe"):
                arg_str = f"-ArgumentList '{switches}'" if switches else ""
                ps_cmd = (
                    f"$p = Start-Process -FilePath '{target_file}' {arg_str} -Wait -PassThru -NoNewWindow; "
                    f"exit $p.ExitCode"
                )
                exec_timeout = 600
            elif file_ext.endswith((".crt", ".cer", ".der")):
                ps_cmd = f"Import-Certificate -FilePath '{target_file}' -CertStoreLocation 'Cert:\\LocalMachine\\Root' | Out-Null"
                exec_timeout = 60
            elif file_ext.endswith(".ps1"):
                ps_cmd = f"& '{target_file}'"
                exec_timeout = 300
            else:
                ps_cmd = f"& cmd.exe /c '\"{target_file}\" {switches}'; exit $LASTEXITCODE"
                exec_timeout = 300

            res = invoke_winrm(target, user, password, ps_cmd, timeout=exec_timeout)

            out_text = res.stdout.strip() if res.stdout else ""
            err_text = clean_ps_error(res.stderr) if res.stderr else ""

            if res.returncode == 0:
                self.log(f"[DEPLOY SUCCESS] Executed {filename} via WinRM on {target}")
                if out_text:
                    self.log(f"--- Output from {target} ---\n{out_text}\n----------------------------------")
            else:
                self.log(f"[DEPLOY ERROR] {filename} on {target} exited with code {res.returncode}.")
                if out_text:
                    self.log(f"--- Output from {target} ---\n{out_text}\n----------------------------------")
                if err_text:
                    self.log(f"--- WinRM / Error Log ---\n{err_text[:500]}\n----------------------------------")

        except Exception as e:
            self.log(f"[DEPLOY ERROR] Failed on {target}: {e}")
        finally:
            try:
                if remote_temp_file and os.path.exists(remote_temp_file):
                    os.remove(remote_temp_file)
            except Exception:
                pass
            subprocess.run(f'net use "{share}" /delete /y', shell=True, capture_output=True)

    def worker_launch_exe(self, target, user, password):
        if self.cancel_task_flag:
            return
        exe_target = self.inp("exe_target")
        exe_args = self.inp("exe_args", "")
        if not exe_target:
            return

        res = invoke_winrm_interactive(
            target, user, password,
            task_name="LabAdminVIT_AppLaunch",
            exe_path=exe_target,
            exe_args=exe_args,
            timeout=45
        )
        out = (res.stdout or "").strip()
        if res.returncode == 0 and "LAUNCHED:" in out:
            self.log(f"[LAUNCH SUCCESS] Opened '{exe_target}' interactively on {target} ({out.split(':', 1)[1]})")
        elif "NO_USER_LOGGED_IN" in out:
            self.log(f"[LAUNCH SKIPPED] No user logged into physical monitor on {target}")
        else:
            self.log(f"[LAUNCH ERROR] Failed on {target}: {(clean_ps_error(res.stderr) or out)[:250]}")

    def worker_launch_kiosk(self, target, user, password):
        if self.cancel_task_flag:
            return
        url = self.inp("kiosk_url")
        browser_choice = self.inp("kiosk_browser", "Chrome Kiosk")
        if not url:
            return

        b64_url = base64.b64encode(url.encode("utf-16-le")).decode("ascii")
        if "Chrome" in browser_choice:
            proc_kill = "chrome"
            candidates = [
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            ]
            flag_template = '--kiosk --incognito --no-first-run --no-default-browser-check --user-data-dir="C:\Temp\ChromeKiosk" "{URL}"'
        else:
            proc_kill = "msedge"
            candidates = [
                r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            ]
            flag_template = '--kiosk "{URL}" --edge-kiosk-type=fullscreen --no-first-run --user-data-dir="C:\Temp\EdgeKiosk"'

        cand_ps = ", ".join(f"'{c}'" for c in candidates)
        ps_block = f"""
$loggedOnUser = (Get-CimInstance -ClassName Win32_ComputerSystem).UserName
if ([string]::IsNullOrWhiteSpace($loggedOnUser)) {{
    Write-Output "NO_USER"
    exit 0
}}
$url = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{b64_url}'))
$exePath = @({cand_ps}) | Where-Object {{ Test-Path $_ }} | Select-Object -First 1
if (-not $exePath) {{
    Write-Output "BROWSER_NOT_FOUND"
    exit 1
}}
Stop-Process -Name "{proc_kill}" -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500
$argsLine = '{flag_template}'.Replace('{{URL}}', $url)
$batPath = "C:\\Users\\Public\\LabAdminVIT_Kiosk.bat"
"@echo off`r`nstart `"`" `"$exePath`" $argsLine" | Set-Content -Path $batPath -Encoding ASCII -Force

Unregister-ScheduledTask -TaskName "LabAdminVIT_ExamKiosk" -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
$Action = New-ScheduledTaskAction -Execute $batPath
$Principal = New-ScheduledTaskPrincipal -UserId $loggedOnUser -LogonType Interactive
Register-ScheduledTask -TaskName "LabAdminVIT_ExamKiosk" -Action $Action -Principal $Principal -Force | Out-Null
Start-ScheduledTask -TaskName "LabAdminVIT_ExamKiosk"
Start-Sleep -Seconds 4
Unregister-ScheduledTask -TaskName "LabAdminVIT_ExamKiosk" -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
Write-Output "KIOSK_OK:$loggedOnUser"
"""
        res = invoke_winrm(target, user, password, ps_block, timeout=45)
        out = (res.stdout or "").strip()
        if res.returncode == 0 and "KIOSK_OK:" in out:
            self.log(f"[KIOSK SUCCESS] Launched {browser_choice} ({url}) on {target} ({out.split(':', 1)[1]})")
        elif "NO_USER" in out:
            self.log(f"[KIOSK SKIPPED] No user logged in on {target}")
        elif "BROWSER_NOT_FOUND" in out:
            self.log(f"[KIOSK ERROR] Browser executable not found on {target}")
        else:
            self.log(f"[KIOSK ERROR] Failed on {target}: {(clean_ps_error(res.stderr) or out)[:250]}")

    def worker_close_kiosk(self, target, user, password):
        if self.cancel_task_flag:
            return
        ps_block = """
$killed = $false
if (Get-Process -Name "chrome" -ErrorAction SilentlyContinue) { Stop-Process -Name "chrome" -Force -ErrorAction SilentlyContinue; $killed = $true }
if (Get-Process -Name "msedge" -ErrorAction SilentlyContinue) { Stop-Process -Name "msedge" -Force -ErrorAction SilentlyContinue; $killed = $true }
if ($killed) { Write-Output "CLOSED" } else { Write-Output "NONE" }
"""
        res = invoke_winrm(target, user, password, ps_block, timeout=30)
        out = (res.stdout or "").strip()
        if res.returncode == 0 and "CLOSED" in out:
            self.log(f"[UNLOCK SUCCESS] Closed Kiosk browser sessions on {target}")
        else:
            self.log(f"[UNLOCK INFO] No kiosk browser running on {target}")

    def worker_internet_block(self, target, user, password):
        if self.cancel_task_flag:
            return
        ps_code = (
            "Remove-NetFirewallRule -DisplayName 'BlockInternetAdmin' -ErrorAction SilentlyContinue; "
            "New-NetFirewallRule -DisplayName 'BlockInternetAdmin' -Direction Outbound -Action Block -RemoteAddress '1.0.0.0-255.255.255.255' -Protocol Any | Out-Null"
        )
        res = invoke_winrm(target, user, password, ps_code, timeout=30)
        if res.returncode == 0:
            self.log(f"[FIREWALL LOCK] Public Internet blocked on {target}")
        else:
            self.log(f"[FIREWALL LOCK ERROR] Failed on {target}")

    def worker_internet_unblock(self, target, user, password):
        if self.cancel_task_flag:
            return
        ps_code = "Remove-NetFirewallRule -DisplayName 'BlockInternetAdmin' -ErrorAction SilentlyContinue"
        res = invoke_winrm(target, user, password, ps_code, timeout=30)
        if res.returncode == 0:
            self.log(f"[FIREWALL UNLOCK] Public Internet restored on {target}")
        else:
            self.log(f"[FIREWALL UNLOCK ERROR] Failed on {target}")

    def export_inventory_csv(self):
        targets = self.get_target_list(ignore_online_filter=True)
        if not targets:
            return

        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        filepath = filedialog.asksaveasfilename(initialfile=f"LabAdminVIT_Inventory_{timestamp}.csv", defaultextension=".csv", filetypes=[("CSV Files", "*.csv")])
        if not filepath:
            return

        user = self.user_entry.get().strip()
        password = self.pass_entry.get().strip()

        self.log("\n==================================================")
        self.log(" Gathering Hardware & OS Inventory via WinRM...")
        self.log("==================================================")

        records = []
        lock = threading.Lock()
        self.cancel_task_flag = False

        ps_inv = """
$cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty Name).Trim()
$ramBytes = (Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory
$ram = "$([math]::Round($ramBytes / 1GB, 1)) GB"
$os = (Get-CimInstance Win32_OperatingSystem).Caption.Trim()
$disk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"
$free = "$([math]::Round($disk.FreeSpace / 1GB, 1)) GB"
$loggedUser = (Get-CimInstance Win32_ComputerSystem).UserName
if (-not $loggedUser) { $loggedUser = "None" }
Write-Output "$cpu|$ram|$os|$free|$loggedUser"
"""

        def inv_worker(target):
            if self.cancel_task_flag:
                return
            ip = resolve_to_ip(target) or target
            mac = self.mac_cache.get(target, "Unknown")
            cpu, ram, os_ver, free_disk, active_user = "Offline", "Offline", "Offline", "Offline", "Offline"

            if is_host_online(target, timeout_ms=600):
                res = invoke_winrm(target, user, password, ps_inv, timeout=30)
                if res.returncode == 0 and "|" in (res.stdout or ""):
                    parts = res.stdout.strip().splitlines()[-1].split("|")
                    if len(parts) >= 5:
                        cpu, ram, os_ver, free_disk, active_user = parts[:5]

            with lock:
                records.append([target, ip, mac, active_user, cpu, ram, os_ver, free_disk])
                self.log(f"[INVENTORY] Fetched WinRM telemetry for {target}")

        def inv_thread():
            with ThreadPoolExecutor(max_workers=15) as executor:
                futures = [executor.submit(inv_worker, t) for t in targets]
                for f in futures:
                    if self.cancel_task_flag:
                        break
                    try:
                        f.result()
                    except Exception:
                        pass

            if not self.cancel_task_flag:
                try:
                    with open(filepath, "w", newline="", encoding="utf-8") as f:
                        writer = csv.writer(f)
                        writer.writerow(["Target Host", "IP Address", "MAC Address", "Active User", "CPU Model", "Total RAM", "OS Version", "Free C: Disk"])
                        writer.writerows(records)
                    self.ui(messagebox.showinfo, "Export Complete", f"Inventory exported successfully to:\n{filepath}")
                    self.log(f"[INVENTORY SUCCESS] CSV Export saved to {filepath}")
                except Exception as e:
                    self.ui(messagebox.showerror, "Error", f"Failed to save CSV file: {e}")
            else:
                self.log("[INVENTORY] Export aborted by user.")

        threading.Thread(target=inv_thread, daemon=True).start()

    # ---------------- TAB 7: DISK SPACE CHECKER ----------------
    def setup_disk_tab(self):
        ctk.CTkLabel(self.tab_disk, text="Client Drive C: Storage Audit (WinRM)", font=ctk.CTkFont(size=14, weight="bold")).pack(anchor="w", pady=(10, 2))
        ctk.CTkLabel(self.tab_disk, text="Queries target client C: drives via WinRM and flags systems with < 10 GB free space.", text_color="gray70").pack(anchor="w", pady=(0, 10))

        ctk.CTkButton(
            self.tab_disk, text="💾 SCAN CLIENT DISK STORAGE", font=ctk.CTkFont(weight="bold"), fg_color="#1f6aa5", width=350, height=38,
            command=lambda: self.run_concurrent_task(self.worker_check_disk)
        ).pack(pady=15)

    def worker_check_disk(self, target, user, password):
        if self.cancel_task_flag:
            return
        ps_disk = """
$d = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"
$free = [math]::Round($d.FreeSpace / 1GB, 2)
$total = [math]::Round($d.Size / 1GB, 2)
Write-Output "$free|$total"
"""
        res = invoke_winrm(target, user, password, ps_disk, timeout=30)
        if res.returncode == 0 and "|" in (res.stdout or ""):
            try:
                free_s, total_s = res.stdout.strip().splitlines()[-1].split("|")
                free_gb = float(free_s)
                total_gb = float(total_s)
                if free_gb < 10.0:
                    self.log(f"[⚠️ LOW DISK] {target} -> Free: {free_gb} GB / {total_gb} GB")
                else:
                    self.log(f"[💾 DISK OK]  {target} -> Free: {free_gb} GB / {total_gb} GB")
            except Exception as e:
                self.log(f"[DISK ERROR] Parse error on {target}: {e}")
        else:
            self.log(f"[DISK ERROR] WinRM query failed on {target}")

    # ---------------- TAB 8: POWER CONTROLS, SHUTDOWN TIMER & WOL ----------------
    def setup_power_tab(self):
        ctk.CTkLabel(self.tab_power, text="Remote System Power, Shutdown Timer & Wake-on-LAN (WinRM)", font=ctk.CTkFont(size=14, weight="bold")).pack(anchor="w", pady=(10, 2))
        ctk.CTkLabel(self.tab_power, text="Execute WoL Power-On, Force Restart, Immediate Shutdown, or Timed Shutdown with Interactive Student Warning.", text_color="gray70").pack(anchor="w", pady=(0, 10))

        btn_wol = ctk.CTkButton(
            self.tab_power, text="📡 SEND WAKE-ON-LAN (WOL) MAGIC PACKET", font=ctk.CTkFont(weight="bold"), fg_color="#27ae60", hover_color="#1e8449", width=380, height=38,
            command=self.send_wol_broadcast
        )
        btn_wol.pack(pady=8)

        btn_frame = ctk.CTkFrame(self.tab_power, fg_color="transparent")
        btn_frame.pack(fill="x", pady=8)

        ctk.CTkButton(
            btn_frame, text="🚪 FORCE LOGOFF CLIENTS", font=ctk.CTkFont(weight="bold"), fg_color="#8e44ad", hover_color="#71368a", width=200, height=38,
            command=lambda: self.run_concurrent_task(self.worker_logoff_user)
        ).pack(side="left", expand=True, padx=5)

        ctk.CTkButton(
            btn_frame, text="🔄 REMOTE RESTART NOW", font=ctk.CTkFont(weight="bold"), fg_color="#d35400", hover_color="#a04000", width=200, height=38,
            command=lambda: self.run_concurrent_task(self.worker_power_reboot)
        ).pack(side="left", expand=True, padx=5)

        ctk.CTkButton(
            btn_frame, text="🛑 REMOTE SHUTDOWN NOW", font=ctk.CTkFont(weight="bold"), fg_color="#c93b2b", hover_color="#9e2e22", width=200, height=38,
            command=lambda: self.run_concurrent_task(self.worker_power_shutdown)
        ).pack(side="left", expand=True, padx=5)

        # --- Timed Shutdown with Warning & Emergency Abort ---
        timer_frame = ctk.CTkFrame(self.tab_power)
        timer_frame.pack(fill="x", pady=10, padx=5)

        ctk.CTkLabel(timer_frame, text="⏳ Timed Lab Shutdown + Interactive Popup Warning:", font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=10, pady=(8, 4))

        timer_sub = ctk.CTkFrame(timer_frame, fg_color="transparent")
        timer_sub.pack(fill="x", padx=10, pady=(0, 8))

        ctk.CTkLabel(timer_sub, text="Delay (sec):", font=ctk.CTkFont(size=12, weight="bold")).pack(side="left", padx=(0, 5))
        self.shutdown_delay_entry = ctk.CTkEntry(timer_sub, width=70)
        self.shutdown_delay_entry.insert(0, "300")
        self.shutdown_delay_entry.pack(side="left", padx=(0, 10))

        self.shutdown_msg_entry = ctk.CTkEntry(timer_sub, placeholder_text="Warning message shown on student monitor...")
        self.shutdown_msg_entry.insert(0, "The Lab session is over, students kindly save your work and leave the lab. System will shut down in 5 minutes.")
        self.shutdown_msg_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))

        ctk.CTkButton(
            timer_sub, text="🚨 ABORT SHUTDOWN", font=ctk.CTkFont(weight="bold"), fg_color="#27ae60", hover_color="#1e8449", width=155,
            command=lambda: self.run_concurrent_task(self.worker_abort_shutdown, bypass_confirm=True)
        ).pack(side="right", padx=4)

        ctk.CTkButton(
            timer_sub, text="⏳ START TIMER + POPUP", font=ctk.CTkFont(weight="bold"), fg_color="#c93b2b", hover_color="#9e2e22", width=175,
            command=lambda: self.run_concurrent_task(self.worker_timed_shutdown_popup)
        ).pack(side="right", padx=4)

    def send_wol_broadcast(self):
        if not self._on_main_thread():
            self.ui(self.send_wol_broadcast)
            return

        targets = self.get_target_list(ignore_online_filter=True, quiet=True)
        if not targets:
            return

        self.log("\n==================================================")
        self.log(" Sending Wake-on-LAN (WoL) Magic Packets...")
        self.log("==================================================")

        subnet = self.subnet_entry.get().strip() if hasattr(self, 'subnet_entry') else "172.16.9."
        broadcast_ip = f"{subnet}255"
        self.cancel_task_flag = False

        def wol_thread():
            sent_count = 0
            missing_mac_count = 0

            for target in targets:
                if self.cancel_task_flag:
                    break
                mac, ip = get_mac_address(target) if target not in self.mac_cache else (self.mac_cache[target], resolve_to_ip(target))
                if not mac and target in self.mac_cache:
                    mac = self.mac_cache[target]

                if mac:
                    try:
                        mac_bytes = bytes.fromhex(mac.replace(":", "").replace("-", ""))
                        magic_packet = b'\xff' * 6 + mac_bytes * 16
                        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                            sock.sendto(magic_packet, (broadcast_ip, 9))
                        self.log(f"[WOL SENT] {target} (MAC: {mac})")
                        sent_count += 1
                    except Exception as e:
                        self.log(f"[WOL ERROR] {target}: {e}")
                else:
                    missing_mac_count += 1
                    self.log(f"[WOL SKIPPED] {target} - MAC unknown! (Run PC Scanner while ON first)")

            self.save_config()
            self.log("==================================================")
            self.log(f" WoL Complete | Packets Sent: {sent_count} | Unknown MACs: {missing_mac_count}")
            self.log("==================================================")

        threading.Thread(target=wol_thread, daemon=True).start()

    def worker_power_reboot(self, target, user, password):
        if self.cancel_task_flag:
            return
        res = invoke_winrm(target, user, password, "Restart-Computer -Force", timeout=30)
        if res.returncode == 0:
            self.log(f"[POWER SUCCESS] WinRM Restart triggered on {target}")
        else:
            self.log(f"[POWER ERROR] Restart failed on {target}: {clean_ps_error(res.stderr)[:200]}")

    def worker_power_shutdown(self, target, user, password):
        if self.cancel_task_flag:
            return
        res = invoke_winrm(target, user, password, "Stop-Computer -Force", timeout=30)
        if res.returncode == 0:
            self.log(f"[POWER SUCCESS] WinRM Shutdown triggered on {target}")
        else:
            self.log(f"[POWER ERROR] Shutdown failed on {target}: {clean_ps_error(res.stderr)[:200]}")

    def worker_timed_shutdown_popup(self, target, user, password):
        if self.cancel_task_flag:
            return
        try:
            delay_sec = int(self.inp("shutdown_delay", "300"))
        except ValueError:
            delay_sec = 300
        msg_text = self.inp("shutdown_msg", "Lab session ending soon. Please save your work.")
        staged, remote_ps_path_or_err = self._stage_popup_ps1_on_client(
            target, user, password, "LabAdminVIT_ShutdownPopup.ps1",
            msg_text, "SMARTS LAB - SYSTEM SHUTDOWN WARNING"
        )
        if not staged:
            self.log(f"[SHUTDOWN TIMER ERROR] Failed on {target}: {remote_ps_path_or_err}")
            return

        ps_block = f"""
shutdown.exe /s /t {delay_sec} /f /c "Automated Lab Shutdown"
$loggedOnUser = (Get-CimInstance -ClassName Win32_ComputerSystem).UserName
if ([string]::IsNullOrWhiteSpace($loggedOnUser)) {{
    Write-Output "TIMER_ONLY"
    exit 0
}}
Unregister-ScheduledTask -TaskName "LabAdminVIT_ShutdownMsg" -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
$Action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-WindowStyle Hidden -STA -ExecutionPolicy Bypass -File {remote_ps_path_or_err}"
$Principal = New-ScheduledTaskPrincipal -UserId $loggedOnUser -LogonType Interactive
Register-ScheduledTask -TaskName "LabAdminVIT_ShutdownMsg" -Action $Action -Principal $Principal -Force | Out-Null
Start-ScheduledTask -TaskName "LabAdminVIT_ShutdownMsg"
Start-Sleep -Seconds 3
Unregister-ScheduledTask -TaskName "LabAdminVIT_ShutdownMsg" -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
Write-Output "TIMER_AND_POPUP:$loggedOnUser"
"""
        res = invoke_winrm(target, user, password, ps_block, timeout=45)
        out = (res.stdout or "").strip()
        if res.returncode == 0:
            self.log(f"[SHUTDOWN TIMER] {delay_sec}s timer set on {target} ({out})")
        else:
            self.log(f"[SHUTDOWN TIMER ERROR] Failed on {target}: {(clean_ps_error(res.stderr) or out)[:200]}")

    def worker_abort_shutdown(self, target, user, password):
        if self.cancel_task_flag:
            return
        ps_block = """
$result = shutdown.exe /a 2>&1
if ($LASTEXITCODE -eq 0) {
    Write-Output "ABORTED"
} else {
    Write-Output "NO_TIMER"
}
"""
        res = invoke_winrm(target, user, password, ps_block, timeout=30)
        out = (res.stdout or "").strip()
        if "ABORTED" in out:
            self.log(f"[ABORT SUCCESS] Pending shutdown cancelled on {target}")
        else:
            self.log(f"[ABORT INFO] No active shutdown timer on {target}")

    # ---------------- TAB 9: LIVE SCANNER DASHBOARD ----------------
    def setup_scanner_tab(self):
        top_scan_frame = ctk.CTkFrame(self.tab_scanner, fg_color="transparent")
        top_scan_frame.pack(fill="x", pady=10)

        self.lbl_scan_stats = ctk.CTkLabel(top_scan_frame, text="Status: Ready to Scan | 🟢 Online: 0 | 🔴 Offline: 0", font=ctk.CTkFont(size=13, weight="bold"))
        self.lbl_scan_stats.pack(side="left", padx=5)

        ctk.CTkButton(top_scan_frame, text="🔍 SCAN TARGET PCS NOW", font=ctk.CTkFont(weight="bold"), fg_color="#27ae60", hover_color="#1e8449", width=220, command=self.start_ping_scan).pack(side="right", padx=5)

        self.scan_textbox = ctk.CTkTextbox(self.tab_scanner, font=ctk.CTkFont(family="Consolas", size=11))
        self.scan_textbox.pack(fill="both", expand=True, pady=5)

    def _snapshot_worker_inputs(self):
        try:
            raw_tu = self.target_user_cb.get().strip().lower()
            if raw_tu not in ("student", "exam", "admin"):
                raw_tu = "student"
            return {
                "src": self.src_entry.get().strip(),
                "dest": self.dest_entry.get().strip(),
                "target_user": raw_tu,
                "exclusions": [e.strip().lower() for e in self.excl_entry.get().split(",") if e.strip()],
                "selected_folders": [f for f, v in self.folder_vars.items() if v.get()],
                "clean_root": bool(self.clean_root_var.get()),
                "clean_user_temp": bool(self.clean_user_temp_var.get()),
                "clean_win_temp": bool(self.clean_win_temp_var.get()),
                "clean_recycle_bin": bool(self.clean_recycle_bin_var.get()),
                "del_path": self.del_path_entry.get().strip(),
                "msg": self.msg_entry.get().strip(),
                "proc": self.proc_entry.get().strip(),
                "switches": self.installer_switches_entry.get().strip(),
                "exe_target": self.exe_launch_entry.get().strip(),
                "exe_args": self.exe_args_entry.get().strip(),
                "kiosk_url": self.kiosk_url_entry.get().strip(),
                "kiosk_browser": self.kiosk_browser_cb.get().strip(),
                "shutdown_delay": self.shutdown_delay_entry.get().strip() if hasattr(self, "shutdown_delay_entry") else "300",
                "shutdown_msg": self.shutdown_msg_entry.get().strip() if hasattr(self, "shutdown_msg_entry") else "",
                "sched_msg": getattr(self, "temp_sched_msg", ""),
                "script_path": self.script_path_entry.get().strip(),
            }
        except Exception:
            return {}

    def inp(self, key, default=""):
        ctx = getattr(self, "_task_ctx", None)
        if ctx is not None and key in ctx:
            return ctx[key]
        return default

    def _scan_line(self, text):
        try:
            self.scan_textbox.insert("end", text)
            self.scan_textbox.see("end")
        except Exception:
            pass

    def _scan_stats(self, text):
        try:
            self.lbl_scan_stats.configure(text=text)
        except Exception:
            pass

    def start_ping_scan(self):
        targets = self.get_target_list(ignore_online_filter=True)
        if not targets:
            return

        self.scan_textbox.delete("1.0", "end")
        self.lbl_scan_stats.configure(text=f"Scanning {len(targets)} PCs... Please wait.")
        self.online_targets.clear()
        self.cancel_task_flag = False

        def scan_thread():
            online_count = 0
            offline_count = 0
            lock = threading.Lock()

            def ping_worker(target):
                nonlocal online_count, offline_count
                if self.cancel_task_flag:
                    return
                if is_host_online(target, timeout_ms=800):
                    with lock:
                        online_count += 1
                        self.online_targets.add(target)
                    mac, ip = get_mac_address(target)
                    if mac:
                        with lock:
                            self.mac_cache[target] = mac
                            if ip:
                                self.mac_cache[ip] = mac
                        self.ui(self._scan_line, f"[🟢 ONLINE]  {target}  (MAC: {mac})\n")
                    else:
                        self.ui(self._scan_line, f"[🟢 ONLINE]  {target}\n")
                    self.update_grid_status(target, "online")
                else:
                    with lock:
                        offline_count += 1
                    self.ui(self._scan_line, f"[🔴 OFFLINE] {target}\n")
                    self.update_grid_status(target, "offline")

            with ThreadPoolExecutor(max_workers=20) as executor:
                futures = [executor.submit(ping_worker, t) for t in targets]
                for f in futures:
                    if self.cancel_task_flag:
                        break
                    try:
                        f.result()
                    except Exception:
                        pass

            self.save_config()
            self.ui(self._scan_stats, f"Scan Complete | 🟢 Online: {online_count} | 🔴 Offline: {offline_count} | Total: {len(targets)}")
            self.log(f"[SCAN] PC Scan finished. Recorded {online_count} online PCs and cached their MAC addresses.")

        threading.Thread(target=scan_thread, daemon=True).start()

    # ---------------- TAB 10: DYNAMIC VISUAL INTERACTIVE LAB GRID ----------------
    def setup_grid_tab(self):
        grid_top_frame = ctk.CTkFrame(self.tab_grid, fg_color="transparent")
        grid_top_frame.pack(fill="x", pady=5)

        ctk.CTkLabel(grid_top_frame, text="Interactive Lab Layout Dashboard (WinRM Ready)", font=ctk.CTkFont(size=13, weight="bold")).pack(side="left", padx=5)

        ctk.CTkButton(grid_top_frame, text="🔍 SCAN NOW", font=ctk.CTkFont(size=11, weight="bold"), fg_color="#27ae60", hover_color="#1e8449", width=90, height=26, command=self.start_ping_scan).pack(side="left", padx=15)

        self.auto_heartbeat_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(grid_top_frame, text="⚡ Auto-Heartbeat (30s Live Scan)", variable=self.auto_heartbeat_var, font=ctk.CTkFont(size=12, weight="bold"), text_color="#3498db").pack(side="left", padx=10)

        legend_frame = ctk.CTkFrame(grid_top_frame, fg_color="transparent")
        legend_frame.pack(side="right", padx=5)

        ctk.CTkLabel(legend_frame, text="🟢 Online", text_color="#27ae60", font=ctk.CTkFont(weight="bold")).pack(side="left", padx=5)
        ctk.CTkLabel(legend_frame, text="🔴 Offline", text_color="#c93b2b", font=ctk.CTkFont(weight="bold")).pack(side="left", padx=5)
        ctk.CTkLabel(legend_frame, text="⬛ Unscanned", text_color="gray60", font=ctk.CTkFont(weight="bold")).pack(side="left", padx=5)

        self.grid_scroll = ctk.CTkScrollableFrame(self.tab_grid)
        self.grid_scroll.pack(fill="both", expand=True, pady=5)

    def start_heartbeat_daemon(self):
        def heartbeat_loop():
            while True:
                time.sleep(30)
                try:
                    self.after(0, self._heartbeat_tick)
                except Exception:
                    pass

        threading.Thread(target=heartbeat_loop, daemon=True).start()

    def _heartbeat_tick(self):
        try:
            if not (hasattr(self, 'auto_heartbeat_var') and self.auto_heartbeat_var.get()) \
                    or self.cancel_task_flag:
                return
            targets = self.get_target_list(ignore_online_filter=True, quiet=True)
            if not targets:
                return
            threading.Thread(target=lambda: self._heartbeat_ping_all(targets), daemon=True).start()
        except Exception:
            pass

    def _heartbeat_ping_all(self, targets):
        online_count = 0
        offline_count = 0
        lock = threading.Lock()

        def hb_ping(t):
            nonlocal online_count, offline_count
            if self.cancel_task_flag:
                return
            if is_host_online(t, timeout_ms=800):
                with lock:
                    self.online_targets.add(t)
                    online_count += 1
                self.update_grid_status(t, "online")
            else:
                with lock:
                    self.online_targets.discard(t)
                    offline_count += 1
                self.update_grid_status(t, "offline")

        with ThreadPoolExecutor(max_workers=20) as executor:
            executor.map(hb_ping, targets)

        self.ui(self._scan_stats, f"Heartbeat Active | 🟢 Online: {online_count} | 🔴 Offline: {offline_count} | Total: {len(targets)}")

    def render_grid_buttons(self):
        if not hasattr(self, 'grid_scroll'):
            return

        for btn in self.grid_buttons.values():
            btn.destroy()
        self.grid_buttons.clear()

        targets = self.get_target_list(ignore_online_filter=True)
        if not targets:
            return

        cols = 10
        for idx, target in enumerate(targets):
            display_text = target.split(".")[-1] if "." in target else target
            if len(display_text) > 12:
                display_text = display_text[:10] + ".."

            btn = ctk.CTkButton(
                self.grid_scroll, text=display_text, width=85, height=38,
                fg_color="#2c3e50", hover_color="#34495e", font=ctk.CTkFont(size=11, weight="bold"),
                command=lambda t=target: self.open_pc_action_window(t)
            )
            row_idx = idx // cols
            col_idx = idx % cols
            btn.grid(row=row_idx, column=col_idx, padx=4, pady=4)
            self.grid_buttons[target] = btn

    def update_grid_status(self, target, status):
        def _update():
            if target in self.grid_buttons:
                if status == "online":
                    self.grid_buttons[target].configure(fg_color="#27ae60", hover_color="#1e8449")
                elif status == "offline":
                    self.grid_buttons[target].configure(fg_color="#c93b2b", hover_color="#9e2e22")
        self.after(0, _update)

    def open_pc_action_window(self, target):
        win = ctk.CTkToplevel(self)
        win.title(f"PC Action (WinRM): {target}")
        win.geometry("380x560")
        win.attributes("-topmost", True)

        ctk.CTkLabel(win, text=f"Target PC: {target}", font=ctk.CTkFont(size=15, weight="bold")).pack(pady=10)

        ctk.CTkButton(win, text="🖥️ Remote Desktop (RDP)", fg_color="#1f6aa5", command=lambda: subprocess.Popen(f"mstsc /v:{target}")).pack(fill="x", padx=20, pady=4)
        ctk.CTkButton(win, text="📸 Capture Desktop Screenshot (WinRM)", fg_color="#8e44ad", command=lambda: self.capture_remote_screenshot(target)).pack(fill="x", padx=20, pady=4)
        ctk.CTkButton(win, text="📂 Open C$ Share in Explorer", fg_color="#d35400", command=lambda: subprocess.Popen(f'explorer "\\\\{target}\\c$"')).pack(fill="x", padx=20, pady=4)
        ctk.CTkButton(win, text="🔍 Scan / Ping Target PC", fg_color="#2980b9", hover_color="#1f6aa5", command=lambda: self.single_target_scan(target)).pack(fill="x", padx=20, pady=4)
        ctk.CTkButton(win, text="📡 Send Wake-on-LAN (WOL)", fg_color="#27ae60", hover_color="#1e8449", command=lambda: self.single_target_wol(target)).pack(fill="x", padx=20, pady=4)

        kill_frame = ctk.CTkFrame(win, fg_color="transparent")
        kill_frame.pack(fill="x", padx=20, pady=4)
        popup_proc_entry = ctk.CTkEntry(kill_frame, placeholder_text="e.g. chrome.exe", width=190)
        popup_proc_entry.insert(0, "chrome.exe")
        popup_proc_entry.pack(side="left", padx=(0, 5))
        ctk.CTkButton(kill_frame, text="🚫 Kill Proc", fg_color="#c93b2b", hover_color="#9e2e22", width=120, command=lambda: self.single_target_kill_proc(target, popup_proc_entry)).pack(side="right")

        ctk.CTkButton(win, text="🔒 Lock Workstation Screen", fg_color="#8e44ad", hover_color="#71368a", command=lambda: threading.Thread(target=lambda: self.worker_lock_screen(target, self.user_entry.get().strip(), self.pass_entry.get().strip()), daemon=True).start()).pack(fill="x", padx=20, pady=4)
        ctk.CTkButton(win, text="🚪 Force User Logoff", fg_color="#d35400", hover_color="#a04000", command=lambda: threading.Thread(target=lambda: self.worker_logoff_user(target, self.user_entry.get().strip(), self.pass_entry.get().strip()), daemon=True).start()).pack(fill="x", padx=20, pady=4)
        ctk.CTkButton(win, text="🔄 Reboot PC", fg_color="#27ae60", hover_color="#1e8449", command=lambda: threading.Thread(target=lambda: self.worker_power_reboot(target, self.user_entry.get().strip(), self.pass_entry.get().strip()), daemon=True).start()).pack(fill="x", padx=20, pady=4)
        ctk.CTkButton(win, text="🛑 Shutdown PC", fg_color="#c93b2b", hover_color="#9e2e22", command=lambda: threading.Thread(target=lambda: self.worker_power_shutdown(target, self.user_entry.get().strip(), self.pass_entry.get().strip()), daemon=True).start()).pack(fill="x", padx=20, pady=4)

    def single_target_kill_proc(self, target, proc_entry=None):
        proc_name = (proc_entry.get() if proc_entry is not None else "chrome.exe").strip()
        if not proc_name:
            return
        user = self.user_entry.get().strip()
        password = self.pass_entry.get().strip()
        clean_proc = proc_name[:-4] if proc_name.lower().endswith(".exe") else proc_name

        def kill_single():
            res = invoke_winrm(target, user, password, f'Stop-Process -Name "{clean_proc}" -Force -ErrorAction Stop', timeout=30)
            if res.returncode == 0:
                self.log(f"[KILL SUCCESS] Terminated {proc_name} on {target}")
                self.ui(messagebox.showinfo, "Success", f"Successfully terminated {proc_name} on {target}")
            else:
                self.log(f"[KILL ERROR] Failed on {target}: {clean_ps_error(res.stderr)[:200]}")
                self.ui(messagebox.showerror, "Error", f"Failed to terminate {proc_name} on {target}")
        threading.Thread(target=kill_single, daemon=True).start()

    def single_target_scan(self, target):
        def scan_single():
            self.log(f"[SCAN] Pinging single target {target}...")
            if is_host_online(target, timeout_ms=800):
                mac, ip = get_mac_address(target)
                if mac:
                    self.mac_cache[target] = mac
                    if ip:
                        self.mac_cache[ip] = mac
                self.update_grid_status(target, "online")
                self.log(f"[ONLINE] Target {target} is active.")
                self.ui(messagebox.showinfo, "PC Status", f"Target {target} is 🟢 ONLINE!" + (f"\nMAC: {mac}" if mac else ""))
            else:
                self.update_grid_status(target, "offline")
                self.log(f"[OFFLINE] Target {target} is unreachable.")
                self.ui(messagebox.showwarning, "PC Status", f"Target {target} is 🔴 OFFLINE or unreachable.")
        threading.Thread(target=scan_single, daemon=True).start()

    def single_target_wol(self, target):
        subnet = self.subnet_entry.get().strip() if hasattr(self, 'subnet_entry') else "172.16.9."

        def wol_single_thread():
            mac, ip = get_mac_address(target) if target not in self.mac_cache else (self.mac_cache[target], resolve_to_ip(target))
            if not mac and target in self.mac_cache:
                mac = self.mac_cache[target]

            if mac:
                try:
                    broadcast_ip = f"{subnet}255"
                    mac_bytes = bytes.fromhex(mac.replace(":", "").replace("-", ""))
                    magic_packet = b'\xff' * 6 + mac_bytes * 16
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                        sock.sendto(magic_packet, (broadcast_ip, 9))
                    self.log(f"[WOL SENT] {target} (MAC: {mac})")
                    self.ui(messagebox.showinfo, "Success", f"Wake-on-LAN magic packet sent to {target} ({mac})")
                except Exception as e:
                    self.log(f"[WOL ERROR] {target}: {e}")
                    self.ui(messagebox.showerror, "Error", f"Failed to send WoL packet: {e}")
            else:
                self.log(f"[WOL SKIPPED] {target} - MAC unknown! (Run PC Scanner while ON first)")
                self.ui(messagebox.showwarning, "MAC Unknown", f"MAC address for {target} is unknown. Please run 'PC Online Scanner' while the PC is turned ON first.")
        threading.Thread(target=wol_single_thread, daemon=True).start()

    def capture_remote_screenshot(self, target):
        user = self.user_entry.get().strip() if hasattr(self, 'user_entry') else "admin"
        password = self.pass_entry.get().strip() if hasattr(self, 'pass_entry') else "smarts"

        screenshots_dir = os.path.join(EXE_DIR, "Screenshots")
        os.makedirs(screenshots_dir, exist_ok=True)

        def snap_thread():
            self.log(f"[SCREENSHOT] Capturing desktop screen via WinRM on {target}...")
            share = f"\\\\{target}\\c$"
            full_user = f"{target}\\{user}" if "\\" not in user else user
            res_net = subprocess.run(f'net use "{share}" "{password}" /user:"{full_user}"', shell=True, capture_output=True)
            if res_net.returncode != 0:
                self.log(f"[SCREENSHOT ERROR] SMB connection failed to {target}")
                return

            ps_code = """
try {
    Add-Type -AssemblyName System.Windows.Forms,System.Drawing
    $screen = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
    $bitmap = New-Object System.Drawing.Bitmap $screen.Width, $screen.Height
    $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
    $graphics.CopyFromScreen($screen.Location, [System.Drawing.Point]::Empty, $bitmap.Size)
    $bitmap.Save('C:\\Users\\Public\\snapshot.jpg', [System.Drawing.Imaging.ImageFormat]::Jpeg)
    $graphics.Dispose()
    $bitmap.Dispose()
} catch {
    $_ | Out-File 'C:\\Users\\Public\\snap_error.txt'
}
"""
            public_dir = os.path.join(share, "Users", "Public")
            os.makedirs(public_dir, exist_ok=True)
            remote_script = os.path.join(public_dir, "snap.ps1")

            try:
                with open(remote_script, "w", encoding="utf-8") as f:
                    f.write(ps_code)
            except Exception as e:
                self.log(f"[SCREENSHOT ERROR] Failed to write script: {e}")
                subprocess.run(f'net use "{share}" /delete /y', shell=True, capture_output=True)
                return

            invoke_winrm_interactive(
                target, user, password,
                task_name="LabAdminVIT_Snap",
                exe_path="powershell.exe",
                exe_args='-WindowStyle Hidden -STA -ExecutionPolicy Bypass -File "C:\\Users\\Public\\snap.ps1"',
                timeout=35
            )

            remote_snap = os.path.join(public_dir, "snapshot.jpg")
            remote_err = os.path.join(public_dir, "snap_error.txt")
            deadline = time.time() + 15
            while time.time() < deadline:
                if os.path.exists(remote_snap) or os.path.exists(remote_err):
                    break
                time.sleep(1)

            if os.path.exists(remote_snap):
                timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
                local_snap = os.path.join(screenshots_dir, f"{target}_{timestamp}.jpg")
                try:
                    shutil.copyfile(remote_snap, local_snap)
                    if os.path.exists(remote_snap): os.remove(remote_snap)
                    if os.path.exists(remote_script): os.remove(remote_script)
                    if os.path.exists(remote_err): os.remove(remote_err)

                    self.log(f"[SCREENSHOT SUCCESS] Saved clean screenshot to {local_snap}")
                    subprocess.Popen(f'explorer "{local_snap}"')
                except Exception as e:
                    self.log(f"[SCREENSHOT ERROR] Failed to copy file: {e}")
            else:
                err_msg = "No active desktop session or capture blocked"
                if os.path.exists(remote_err):
                    try:
                        with open(remote_err, "r", encoding="utf-16") as ef:
                            err_msg = ef.read().strip()
                    except Exception:
                        try:
                            with open(remote_err, "r", encoding="utf-8") as ef:
                                err_msg = ef.read().strip()
                        except Exception:
                            pass
                    os.remove(remote_err)
                if os.path.exists(remote_script): os.remove(remote_script)
                self.log(f"[SCREENSHOT ERROR] Could not fetch screen from {target}. Details: {err_msg}")

            subprocess.run(f'net use "{share}" /delete /y', shell=True, capture_output=True)

        threading.Thread(target=snap_thread, daemon=True).start()

    # ---------------- TAB 11: MULTI-TASK AUTOMATED SCHEDULER ----------------
    def setup_schedule_tab(self):
        header_sched_frame = ctk.CTkFrame(self.tab_schedule, fg_color="transparent")
        header_sched_frame.pack(fill="x", pady=(10, 5))

        ctk.CTkLabel(header_sched_frame, text="Automated Maintenance Task Scheduler (10 Schedules - 5 Left / 5 Right)", font=ctk.CTkFont(size=15, weight="bold")).pack(side="left", anchor="w")

        save_btn = ctk.CTkButton(
            header_sched_frame, text="💾 SAVE SCHEDULER SETTINGS", font=ctk.CTkFont(size=12, weight="bold"),
            fg_color="#27ae60", hover_color="#1e8449", height=32,
            command=self.manual_save_schedules
        )
        save_btn.pack(side="right", padx=10)

        ctk.CTkLabel(self.tab_schedule, text="Configure up to 10 automated WinRM routines. Select time via dropdowns (Hour, Minute, AM/PM). Check 'Enable' to activate.", text_color="gray70", font=ctk.CTkFont(size=12)).pack(anchor="w", pady=(0, 10))

        self.sched_rows = []

        main_sched_frame = ctk.CTkScrollableFrame(self.tab_schedule, height=480)
        main_sched_frame.pack(fill="both", expand=True, padx=5, pady=5)

        columns_frame = ctk.CTkFrame(main_sched_frame, fg_color="transparent")
        columns_frame.pack(fill="both", expand=True)
        columns_frame.grid_columnconfigure(0, weight=1)
        columns_frame.grid_columnconfigure(1, weight=1)

        left_col = ctk.CTkFrame(columns_frame, fg_color="transparent")
        left_col.grid(row=0, column=0, sticky="nsew", padx=10)

        right_col = ctk.CTkFrame(columns_frame, fg_color="transparent")
        right_col.grid(row=0, column=1, sticky="nsew", padx=10)

        saved_schedules = self.config_data.get("schedules", [])

        for i in range(10):
            row_data = saved_schedules[i] if i < len(saved_schedules) else {}
            parent_col = left_col if i < 5 else right_col

            row_frame = ctk.CTkFrame(parent_col, corner_radius=8)
            row_frame.pack(fill="x", padx=4, pady=8, ipadx=8, ipady=8)

            ctk.CTkLabel(row_frame, text=f"Sch #{i+1}", font=ctk.CTkFont(size=13, weight="bold"), width=55).pack(side="left", padx=4)

            task_cb = ctk.CTkComboBox(row_frame, values=["Wake-on-LAN (WoL)", "Profile Cleanup", "Screen Lock", "Force Logoff", "Remote Shutdown", "Popup Message"], width=155, font=ctk.CTkFont(size=12), command=lambda _: self.save_config())
            task_cb.set(row_data.get("task", "Profile Cleanup" if i == 0 else "Popup Message"))
            task_cb.pack(side="left", padx=4)

            saved_hour = row_data.get("hour", "06")
            saved_min = row_data.get("min", "00")
            saved_ampm = row_data.get("ampm", "PM")

            hour_cb = ctk.CTkComboBox(row_frame, values=[f"{h:02d}" for h in range(1, 13)], width=62, font=ctk.CTkFont(size=12), command=lambda _: self.save_config())
            hour_cb.set(saved_hour)
            hour_cb.pack(side="left", padx=2)

            ctk.CTkLabel(row_frame, text=":", font=ctk.CTkFont(size=14, weight="bold")).pack(side="left")

            min_cb = ctk.CTkComboBox(row_frame, values=[f"{m:02d}" for m in range(60)], width=62, font=ctk.CTkFont(size=12), command=lambda _: self.save_config())
            min_cb.set(saved_min)
            min_cb.pack(side="left", padx=2)

            ampm_cb = ctk.CTkComboBox(row_frame, values=["AM", "PM"], width=68, font=ctk.CTkFont(size=12), command=lambda _: self.save_config())
            ampm_cb.set(saved_ampm)
            ampm_cb.pack(side="left", padx=4)

            saved_msg = row_data.get("msg", "LAB SESSION ENDING SOON, Please save your work and log off.")
            msg_entry = ctk.CTkTextbox(row_frame, width=220, height=60, font=ctk.CTkFont(size=12))
            msg_entry.insert("1.0", saved_msg)
            msg_entry.pack(side="left", padx=6, pady=2)

            enable_var = ctk.BooleanVar(value=row_data.get("enable", False))
            chk = ctk.CTkCheckBox(row_frame, text="Enable", variable=enable_var, font=ctk.CTkFont(size=12, weight="bold"), text_color="#27ae60", width=65, command=self.save_config)
            chk.pack(side="left", padx=6)

            self.sched_rows.append({
                "task": task_cb,
                "hour": hour_cb,
                "min": min_cb,
                "ampm": ampm_cb,
                "msg": msg_entry,
                "enable": enable_var
            })

    def manual_save_schedules(self):
        self.save_config()
        self.log("[SYSTEM] 💾 Scheduler settings and popup contents saved successfully.")
        messagebox.showinfo("Saved", "Automated Scheduler settings saved successfully!")

    def start_scheduler_daemon(self):
        def scheduler_loop():
            triggered_minutes = set()
            while True:
                time.sleep(15)
                now_dt = datetime.datetime.now()
                current_24hr_str = now_dt.strftime("%H:%M")
                current_min_id = now_dt.strftime("%Y%m%d_%H%M")

                for idx, row in enumerate(getattr(self, 'sched_rows', [])):
                    if row["enable"].get():
                        try:
                            h_val = int(row["hour"].get())
                            m_val = int(row["min"].get())
                            ap_val = row["ampm"].get().strip().upper()

                            if ap_val == "PM" and h_val < 12:
                                h_val += 12
                            elif ap_val == "AM" and h_val == 12:
                                h_val = 0

                            target_24hr = f"{h_val:02d}:{m_val:02d}"

                            if current_24hr_str == target_24hr:
                                unique_key = f"{idx}_{current_min_id}"
                                if unique_key not in triggered_minutes:
                                    triggered_minutes.add(unique_key)
                                    task = row["task"].get()
                                    msg = row["msg"].get("1.0", "end").strip()
                                    self.log(f"[SCHEDULER] Triggering Schedule #{idx+1}: {task} at {target_24hr}")

                                    if task == "Wake-on-LAN (WoL)":
                                        self.send_wol_broadcast()
                                    elif task == "Profile Cleanup":
                                        self.run_concurrent_task(self.worker_clean_user, bypass_confirm=True)
                                    elif task == "Screen Lock":
                                        self.run_concurrent_task(self.worker_lock_screen, bypass_confirm=True)
                                    elif task == "Force Logoff":
                                        self.run_concurrent_task(self.worker_logoff_user, bypass_confirm=True)
                                    elif task == "Remote Shutdown":
                                        self.run_concurrent_task(self.worker_power_shutdown, bypass_confirm=True)
                                    elif task == "Popup Message":
                                        self.run_concurrent_task(self.worker_sched_popup, bypass_confirm=True, sched_msg=msg)
                        except Exception:
                            pass

                if len(triggered_minutes) > 50:
                    triggered_minutes.clear()

        threading.Thread(target=scheduler_loop, daemon=True).start()

    def worker_sched_popup(self, target, user, password):
        if self.cancel_task_flag:
            return
        msg_text = self.inp("sched_msg", "System maintenance alert.")
        if not msg_text:
            return

        res = self._run_remote_interactive_popup(
            target, user, password,
            task_name="LabAdminVIT_SchedMsg",
            script_filename="LabAdminVIT_SchedPopup.ps1",
            msg_text=msg_text,
            title="SMARTS LAB - SYSTEM ADMINISTRATOR NOTICE",
            timeout=45
        )
        out = (res.stdout or "").strip()
        if res.returncode == 0 and "SENT:" in out:
            self.log(f"[SCHEDULER MSG] Popup displayed on {target}")
        else:
            self.log(f"[SCHEDULER MSG] Skipped/Failed on {target}: {out}")

    def run_concurrent_task(self, target_worker_fn, needs_temp_hosts=False, bypass_confirm=False, sched_msg=None):
        if not self._on_main_thread():
            self.ui(self.run_concurrent_task, target_worker_fn, needs_temp_hosts, bypass_confirm, sched_msg)
            return

        raw_targets = self.get_target_list(ignore_online_filter=True, quiet=bypass_confirm)
        if not raw_targets:
            return

        user = self.user_entry.get().strip()
        password = self.pass_entry.get().strip()

        if sched_msg is not None:
            self.temp_sched_msg = sched_msg

        self.save_config()
        self._task_ctx = self._snapshot_worker_inputs()

        temp_hosts_file = None
        if needs_temp_hosts:
            temp_folder = os.environ.get("TEMP", os.path.expanduser("~"))
            temp_hosts_file = os.path.join(temp_folder, "temp_hosts_deploy.txt")

            try:
                with open(temp_hosts_file, "w", encoding="utf-8") as f:
                    f.write(self.hosts_text.get("1.0", "end"))
            except Exception as e:
                self.log(f"[ERROR] CRITICAL: Failed to create local temp hosts file: {e}")
                return

        self.cancel_task_flag = False

        def prescan_and_execute():
            self.log("\n==================================================")
            self.log(f" Pre-Scanning {len(raw_targets)} Targets Before Execution...")
            self.ui(self._set_progress_text_only, f"Task Status: Pre-scanning {len(raw_targets)} PCs...")

            online_list = []
            scan_lock = threading.Lock()

            def ping_check(t):
                if self.cancel_task_flag:
                    return
                if is_host_online(t, timeout_ms=800):
                    with scan_lock:
                        online_list.append(t)
                        self.online_targets.add(t)
                    self.update_grid_status(t, "online")
                else:
                    with scan_lock:
                        self.online_targets.discard(t)
                    self.update_grid_status(t, "offline")

            with ThreadPoolExecutor(max_workers=20) as executor:
                for _ in executor.map(ping_check, raw_targets):
                    pass

            if self.cancel_task_flag:
                self.ui(self._set_progress_text_only, "Task Status: Aborted")
                return

            if not online_list:
                self.log("[PRE-SCAN] No PCs are online! Task aborted.")
                self.ui(self._set_progress_text_only, "Task Status: Aborted (No PCs Online)")
                return

            self.log(f"[PRE-SCAN] Found {len(online_list)} online PCs out of {len(raw_targets)}.")
            targets = online_list

            if not bypass_confirm:
                proceed = [False]
                done_event = threading.Event()

                def ask():
                    res = messagebox.askyesno(
                        "Confirm WinRM Task",
                        f"Pre-scan complete. {len(targets)} out of {len(raw_targets)} PCs are online.\n\n"
                        f"Execute this WinRM task across these {len(targets)} active PCs concurrently?"
                    )
                    proceed[0] = res
                    done_event.set()

                self.ui(ask)
                done_event.wait()

                if not proceed[0]:
                    self.log("[SYSTEM] Task cancelled by user after pre-scan.")
                    self.ui(self._set_progress_text_only, "Task Status: Cancelled")
                    return

            self.log("==================================================")
            self.log(f" Starting Concurrent WinRM Task Across {len(targets)} Active Targets...")
            self.log("==================================================")

            total_count = len(targets)
            completed_count = 0
            exec_lock = threading.Lock()

            self.ui(self._set_progress, 0, f"Task Status: Running | 0 / {total_count} Completed (0%)")

            def task_wrapper(target):
                nonlocal completed_count
                if self.cancel_task_flag:
                    return
                if needs_temp_hosts:
                    target_worker_fn(target, user, password, temp_hosts_file)
                else:
                    target_worker_fn(target, user, password)

                with exec_lock:
                    completed_count += 1
                    pct = completed_count / total_count
                    self.ui(self._set_progress, pct, f"Task Status: Running | {completed_count} / {total_count} Completed ({int(pct * 100)}%)")

            with ThreadPoolExecutor(max_workers=15) as executor:
                futures = [executor.submit(task_wrapper, t) for t in targets]
                for f in futures:
                    if self.cancel_task_flag:
                        break
                    try:
                        f.result()
                    except Exception:
                        pass

            if temp_hosts_file and os.path.exists(temp_hosts_file):
                try:
                    os.remove(temp_hosts_file)
                except Exception:
                    pass

            if self.cancel_task_flag:
                self.ui(self._set_progress_text_only, "Task Status: Aborted / Reset")
                self.log("\n==================================================")
                self.log(" Task Aborted / Stopped by Administrator.")
                self.log("==================================================")
            else:
                self.ui(self._set_progress, 1.0, f"Task Status: Finished | {total_count} / {total_count} Completed (100%)")
                self.log("\n==================================================")
                self.log(" Concurrent WinRM Task Completed for All Targets!")
                self.log("==================================================")

        threading.Thread(target=prescan_and_execute, daemon=True).start()


def _write_crash_log(where, exc):
    try:
        import traceback
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        path = os.path.join(EXE_DIR, f"CrashLog_{ts}.txt")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(f"Crash in {where} on {ts}\n\n")
            fh.write("".join(traceback.format_exception(type(exc), exc, exc.__traceback__)))
        print(f"[CRASH] Details written to {path}")
    except Exception:
        pass


if __name__ == "__main__":
    import threading as _threading
    def _thread_exhook(args):
        _write_crash_log(f"thread {args.thread.name}", args.exc_value)
    _threading.excepthook = _thread_exhook

    try:
        app = ModernAdminApp()
        if not app.show_login():
            sys.exit(0)
        app.start_daemons()
        app.mainloop()
    except SystemExit:
        raise
    except Exception as _exc:
        _write_crash_log("main", _exc)
        raise
