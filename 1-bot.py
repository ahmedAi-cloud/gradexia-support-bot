import hashlib, hmac, json, os, re, subprocess, sys, time, urllib.request, urllib.error, urllib.parse

TOKEN = os.environ["TELEGRAM_BOT_TOKEN"]
API = "https://api.telegram.org/bot" + TOKEN + "/"
RUN_SECONDS = int(os.environ.get("RUN_SECONDS", str(5 * 3600 + 40 * 60)))
OWNER_FILE = "owner.json"
OWNER_BACKUP = "owner.verified.json"  # only ever written by a successful pairing; never overwritten by a new pairing window
ID_RE = re.compile(r"\A#id(\d+)\n")

WELCOME = "أهلاً بك في دعم Gradexia.\nاكتب رسالتك أو اقتراحك هنا وسيصلك الرد في هذه المحادثة."
NOT_READY = "الدعم غير جاهز بعد. حاول لاحقاً."
SENT = "وصلت رسالتك. سيصلك الرد هنا."
OWNER_HINT = "للرد على طالب، اضغط Reply على رسالته."
UNSUPPORTED = "لم أستطع إرسال هذا النوع من الرسائل. اكتب رسالة نصية."


def call(method, **params):
    data = urllib.parse.urlencode(
        {k: (json.dumps(v) if isinstance(v, (dict, list)) else v) for k, v in params.items()}
    ).encode()
    req = urllib.request.Request(API + method, data=data)
    try:
        with urllib.request.urlopen(req, timeout=params.get("timeout", 0) + 30) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        try:
            return json.load(e)
        except Exception:
            return {"ok": False, "description": str(e)}
    except Exception as e:
        return {"ok": False, "description": str(e)}


def read_cfg():
    try:
        with open(OWNER_FILE) as f:
            return json.load(f)
    except Exception:
        return {}


def owner_mask():
    key = os.environ.get("STATE_KEY", "")
    if not key:
        return None
    return int.from_bytes(hmac.new(key.encode(), b"owner-id-mask", hashlib.sha256).digest()[:8], "big")


def read_file_cfg(path):
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return {}


def read_remote_cfg(path):
    """Latest committed copy on origin/main, so a run that checked out an older commit still sees the binding."""
    try:
        out = subprocess.run(["git", "show", "origin/main:" + path], capture_output=True, text=True, timeout=30)
        return json.loads(out.stdout) if out.returncode == 0 else {}
    except Exception:
        return {}


def load_owner(remote=False):
    """Owner id is stored masked with a secret key (STATE_KEY), so the public repo never holds the raw id.
    Only valid when verified by pairing. Looks in owner.json and in owner.verified.json (a copy that a new
    pairing window cannot overwrite), in the working tree and optionally on origin/main."""
    mask = owner_mask()
    if mask is None:
        return None
    cfgs = [read_cfg(), read_file_cfg(OWNER_BACKUP)]
    if remote:
        cfgs += [read_remote_cfg(OWNER_FILE), read_remote_cfg(OWNER_BACKUP)]
    for cfg in cfgs:
        if cfg.get("verified") is True and "enc" in cfg:
            try:
                return int(cfg["enc"], 16) ^ mask
            except Exception:
                continue
    return None


def refresh_owner(state):
    """Self-heal: if this run has no owner, fetch origin/main and look again (at most every 20 s)."""
    now = time.time()
    if now - state.get("last_refresh", 0) < 20:
        return
    state["last_refresh"] = now
    try:
        subprocess.run(["git", "fetch", "--quiet", "origin", "main"], timeout=60)
    except Exception as e:
        print("fetch failed:", e)
    found = load_owner(remote=True)
    if found is not None:
        state["owner"] = found
        print("owner binding restored from repo")


def write_cfg(cfg):
    with open(OWNER_FILE, "w") as f:
        json.dump(cfg, f)
    files = [OWNER_FILE]
    if cfg.get("verified") is True:
        with open(OWNER_BACKUP, "w") as f:
            json.dump(cfg, f)
        files.append(OWNER_BACKUP)
    try:
        subprocess.run(["git", "config", "user.name", "support-bot"], check=True)
        subprocess.run(["git", "config", "user.email", "support-bot@users.noreply.github.com"], check=True)
        subprocess.run(["git", "add"] + files, check=True)
        subprocess.run(["git", "commit", "-m", "Update owner pairing"], check=True)
        subprocess.run(["git", "pull", "--rebase", "origin", "main"], check=True)
        subprocess.run(["git", "push"], check=True)
        return True
    except Exception as e:
        print("could not commit owner file:", e)
        return False


def try_pair(code, chat_id, state):
    """One-time pairing. The code lives only in the PAIR_CODE Actions secret (never in the repo).
    Works only while owner.json has no verified owner and an unexpired pending window."""
    cfg = read_cfg()
    if load_owner(remote=True) is not None:
        return False
    pend = cfg.get("pending")
    expected = os.environ.get("PAIR_CODE", "").strip()
    mask = owner_mask()
    if cfg.get("verified") is True or not pend or not expected or mask is None:
        return False
    if time.time() > pend.get("expires", 0):
        return False
    if state["fails"].get(chat_id, 0) >= 5 or sum(state["fails"].values()) >= 50:
        return False
    if not hmac.compare_digest(code.strip().upper().encode(), expected.upper().encode()):
        state["fails"][chat_id] = state["fails"].get(chat_id, 0) + 1
        return False
    if not write_cfg({"verified": True, "enc": format(chat_id ^ mask, "x")}):
        return False
    state["owner"] = chat_id
    return True


def who(user, chat_id):
    name = " ".join(x for x in [user.get("first_name"), user.get("last_name")] if x) or "بدون اسم"
    name = " ".join(name.split())[:60]
    if user.get("username"):
        name += " (@" + user["username"] + ")"
    return name


def handle(msg, state):
    chat = msg.get("chat", {})
    if chat.get("type") != "private":
        return
    chat_id = chat["id"]
    user = msg.get("from", {})
    text = msg.get("text") or ""
    if state["owner"] is None:
        refresh_owner(state)
    owner = state["owner"]

    if text.startswith("/pair"):
        if chat.get("type") == "private" and try_pair(text[len("/pair"):], chat_id, state):
            call("sendMessage", chat_id=chat_id,
                 text="تم الربط. رسائل الطلاب ستصلك هنا. للرد اضغط Reply على رسالة الطالب.")
        return

    if text.startswith("/start"):
        if owner == chat_id:
            call("sendMessage", chat_id=chat_id, text=OWNER_HINT)
        else:
            call("sendMessage", chat_id=chat_id, text=WELCOME if owner else NOT_READY)
        return

    if owner is None:
        call("sendMessage", chat_id=chat_id, text=NOT_READY)
        return

    if chat_id == owner:
        replied = msg.get("reply_to_message")
        src = ""
        if replied:
            src = (replied.get("text") or replied.get("caption") or "")
        m = ID_RE.search(src)
        if not m:
            call("sendMessage", chat_id=chat_id, text=OWNER_HINT)
            return
        student = int(m.group(1))
        if text:
            r = call("sendMessage", chat_id=student, text="رد الدعم:\n" + text)
        else:
            r = call("copyMessage", chat_id=student, from_chat_id=chat_id, message_id=msg["message_id"])
        call("sendMessage", chat_id=chat_id,
             text="تم الإرسال." if r.get("ok") else "فشل الإرسال: " + str(r.get("description")),
             reply_to_message_id=msg["message_id"])
        return

    header = "#id" + str(chat_id) + "\nرسالة من " + who(user, chat_id)
    if text:
        r = call("sendMessage", chat_id=owner, text=header + "\n\n" + text)
    else:
        cap = msg.get("caption") or ""
        r = call("copyMessage", chat_id=owner, from_chat_id=chat_id,
                 message_id=msg["message_id"], caption=(header + ("\n\n" + cap if cap else ""))[:1024])
    call("sendMessage", chat_id=chat_id, text=SENT if r.get("ok") else UNSUPPORTED)


def main():
    state = {"owner": load_owner(), "fails": {}}
    end = time.time() + RUN_SECONDS
    offset = None
    me = call("getMe")
    print("bot:", me.get("result", {}).get("username"), "ok:", me.get("ok"))
    if not me.get("ok"):
        sys.exit(1)
    call("deleteWebhook")
    while time.time() < end:
        params = {"timeout": 50, "allowed_updates": ["message"]}
        if offset is not None:
            params["offset"] = offset
        r = call("getUpdates", **params)
        if not r.get("ok"):
            print("getUpdates error:", r.get("description"))
            time.sleep(5)
            continue
        for u in r["result"]:
            offset = u["update_id"] + 1
            if "message" in u:
                try:
                    handle(u["message"], state)
                except Exception as e:
                    print("handler error:", e)
    if offset is not None:
        call("getUpdates", offset=offset, timeout=0)
    print("done")


if __name__ == "__main__":
    main()

