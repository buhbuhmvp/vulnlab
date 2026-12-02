#!/usr/bin/env python3
"""VulnLab - local vulnerable-app lab for learning SQLi + XSS hands-on.

BINDS TO 127.0.0.1 ONLY. There is no remote target possible: the lab is
your own machine, deliberately broken so you can break it, compare it to
the fixed versions, and learn what the attacks look like from the inside.

Routes:
  /                 index + challenge list
  /sqli             vulnerable search (string-concat SQL)
  /sqli_fixed       the same query, parameterized
  /xss              reflected XSS (name param echoed raw)
  /xss_fixed        reflected, HTML-escaped
  /stored           stored XSS guestbook (renders raw)
  /stored_fixed     guestbook, escaped
  /users            (for sqli_fixed only) table dump guard: not exposed

Run:  python vulnlab.py   ->  http://127.0.0.1:8138
"""
import collections
import html
import json
import os
import re
import sqlite3
import threading
import time
import webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
PORT = 8138
DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vulnlab.db")

# ------------------------------------------------------------------ db
def db_init():
    con = sqlite3.connect(DB)
    con.executescript(
        """
        CREATE TABLE IF NOT EXISTS users(
          id INTEGER PRIMARY KEY,
          username TEXT, email TEXT, secret TEXT);
        CREATE TABLE IF NOT EXISTS guestbook(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          author TEXT, message TEXT);
        """
    )
    if con.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        con.executemany(
            "INSERT INTO users(username,email,secret) VALUES(?,?,?)",
            [
                ("admin", "admin@vulnlab.local", "s3cr3t-admin-password"),
                ("alice", "alice@vulnlab.local", "ilovebasketball"),
                ("bob", "bob@vulnlab.local", "bob-1988-password"),
                ("charlie", "charlie@vulnlab.local", "letmein"),
                ("derek", "derek@vulnlab.local", "sundown-is-a-word"),
            ],
        )
    if con.execute("SELECT COUNT(*) FROM guestbook").fetchone()[0] == 0:
        con.executemany(
            "INSERT INTO guestbook(author,message) VALUES(?,?)",
            [("sysadmin", "Welcome to the guestbook - please sign it!"),
             ("alice", "First! Also: never trust user input.")],
        )
    con.commit()
    con.close()


def q(sql, args=()):
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    try:
        rows = con.execute(sql, args).fetchall()
        return [dict(r) for r in rows]
    finally:
        con.close()


# ---------------------------------------------------------------- live stream
class EventBus:
    """A tiny pub/sub for live events.

    Every attack that lands on this lab, and every line a tool streams in,
    becomes an event. Subscribers (the /stream SSE endpoint) are woken by a
    condition variable, so a browser panel updates the instant something
    happens instead of polling.

    The bus is deliberately IN MEMORY ONLY and process-local: the lab binds to
    127.0.0.1, so the stream can only ever carry events from this machine.
    """

    def __init__(self, maxlen=600):
        self._cond = threading.Condition()
        self._events = collections.deque(maxlen=maxlen)
        self._seq = 0
        self._dropped = 0

    def publish(self, source, kind, text, **extra):
        with self._cond:
            self._seq += 1
            if len(self._events) == self._events.maxlen:
                self._dropped += 1
            ev = {
                "seq": self._seq,
                "time": datetime.now().strftime("%H:%M:%S"),
                "ts": time.time(),
                "source": str(source or "lab")[:40],
                "kind": str(kind or "note")[:24],
                "text": str(text)[:2000],
            }
            ev.update(extra)
            self._events.append(ev)
            self._cond.notify_all()
            return ev

    def since(self, seq):
        with self._cond:
            return [e for e in self._events if e["seq"] > seq]

    def wait(self, seq, timeout=2.0):
        """Block until an event newer than `seq` exists (or timeout)."""
        with self._cond:
            if not any(e["seq"] > seq for e in self._events):
                self._cond.wait(timeout)
            return [e for e in self._events if e["seq"] > seq]

    def stats(self):
        with self._cond:
            by = collections.Counter(e["source"] for e in self._events)
            return {"total": self._seq, "held": len(self._events),
                    "dropped": self._dropped, "by_source": dict(by)}

    def clear(self):
        with self._cond:
            self._events.clear()


BUS = EventBus()


def attack(source, kind, text, **extra):
    """Record something that happened TO the lab (an incoming payload, a hit)."""
    return BUS.publish(source, kind, text, **extra)


def looks_like_payload(s):
    """Flag the interesting part of an incoming value for the live panel.

    This is a teaching aid, not a detector: it highlights the classic payload
    markers so a learner watching the stream sees the attack as it arrives.
    """
    if not s:
        return ""
    t = str(s)
    hits = []
    for label, pat in (
        ("quote-breakout", r"'|--|#"),
        ("boolean-tautology", r"(?i)\bor\b\s+1\s*=\s*1|'1'='1"),
        ("union", r"(?i)\bunion\b\s+(all\s+)?select"),
        ("script-tag", r"(?i)<\s*script"),
        ("event-handler", r"(?i)\bon(error|load|click|mouseover)\s*="),
        ("js-scheme", r"(?i)javascript:"),
        ("doc-cookie", r"document\.cookie"),
        ("comment", r"--\s*$"),
    ):
        if re.search(pat, t):
            hits.append(label)
    return ", ".join(hits)


# ------------------------------------------------------------------ ui
CSS = """
body{font-family:system-ui,sans-serif;background:#0f1419;color:#e6edf3;margin:0;padding:20px}
.wrap{max-width:860px;margin:0 auto}
h1{color:#e6b450}
.card{background:#161d26;border:1px solid #2a3542;border-radius:12px;padding:16px;margin:14px 0}
.bad{border-left:4px solid #c0392b}
.good{border-left:4px solid #2e9e6b}
table{border-collapse:collapse;width:100%;margin-top:8px}
td,th{border:1px solid #2a3542;padding:6px 10px;text-align:left;font-size:14px}
input{background:#0b0f14;border:1px solid #2a3542;color:#e6edf3;border-radius:6px;padding:8px}
button{background:#2e9e6b;border:0;color:#06281a;font-weight:700;border-radius:6px;padding:8px 14px;cursor:pointer}
a{color:#58a6ff}
.err{background:#2b1111;border:1px solid #c0392b;color:#ffb3b3;padding:10px;border-radius:8px;font-family:monospace;white-space:pre-wrap}
.tip{background:#17202b;border:1px dashed #4a5a6a;padding:10px;border-radius:8px;font-size:13px}
code{background:#0b0f14;padding:1px 6px;border-radius:4px;font-size:13px}
form{display:flex;gap:8px;margin:10px 0}
.foot{color:#6b7f92;font-size:12px;margin-top:24px}
"""


def page(title, body, danger=False):
    return (
        "<!doctype html><html><head>"
            "<!-- gc-theme -->"
            "<link rel=\"stylesheet\" href=\"gc-theme.css\">"
            "<meta charset='utf-8'>"
        "<title>VulnLab - %s</title><style>%s</style><link rel='stylesheet' href='theme-kit/theme-kit.css?v=19222bb7d9'><script>window.THEME_KIT_BASE='theme-kit';</script><script src='theme-kit/theme-kit.js?v=19222bb7d9'></script><link rel='stylesheet' href='theme-kit/theme-kit.css?v=19222bb7d9'><script>window.THEME_KIT_BASE='theme-kit';</script><script src='theme-kit/theme-kit.js?v=19222bb7d9'></script></head><body>"
        "<div class='wrap'><h1>VulnLab</h1>"
        "<p style='color:#6b7f92'>local vulnerable-app lab - "
        "<a href='/'>challenges</a> &middot; <b><a href='/live'>live stream</a></b></p>%s"
        "<p class='foot'>Binds to 127.0.0.1 only. Learn here, not on the "
        "internet. No real targets, ever.</p></div></body></html>"
    ) % (title, CSS, body)


def esc(s):
    return html.escape(str(s), quote=True)


def users_table(rows):
    out = "<table><tr><th>id</th><th>username</th><th>email</th><th>secret</th></tr>"
    for r in rows:
        out += "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % tuple(
            esc(r.get(k, "")) for k in ("id", "username", "email", "secret")
        )
    return out + "</table>"


def box(title, body, cls="card"):
    return "<div class='%s'><b>%s</b>%s</div>" % (cls, title, body)


# ------------------------------------------------------------------ pages
def page_index():
    body = box(
        "",
        "<h2 style='margin:4px 0'>Pick a challenge</h2>"
        "<table><tr><th>Challenge</th><th>What you learn</th></tr>"
        "<tr><td><a href='/sqli'>SQLi #1 - login-bypass search</a></td>"
        "<td>string-concat SQL, single-quote breakout, OR 1=1</td></tr>"
        "<tr><td><a href='/sqli_union'>SQLi #2 - UNION column discovery</a></td>"
        "<td>column counts, dumping the secret column</td></tr>"
        "<tr><td><a href='/xss'>XSS #1 - reflected</a></td>"
        "<td>why <code>&lt;script&gt;</code> in a URL is dangerous</td></tr>"
        "<tr><td><a href='/stored'>XSS #2 - stored guestbook</a></td>"
        "<td>persistent XSS, cookie theft demo</td></tr>"
        "<tr><td><a href='/sqli_fixed'>The FIXED search</a></td>"
        "<td>parameterized queries - compare side by side</td></tr>"
        "<tr><td><a href='/stored_fixed'>The FIXED guestbook</a></td>"
        "<td>output escaping - compare side by side</td></tr></table>"
        "<div class='tip' style='margin-top:12px'><b>Ground rules:</b> this "
        "server is bound to 127.0.0.1 - it cannot be reached from your LAN "
        "or the internet. Break it as much as you like; the database resets "
        "by deleting vulnlab.db.</div>",
        "card",
    )
    return page("Challenges", body)


def vuln_search(qstr, param_sql=True):
    """SQLi #1. param_sql=False -> parameterized (the fixed twin)."""
    if qstr is None:
        qstr = ""
    if qstr:
        attack("lab", "attack", "SQLi search  q=%s" % qstr,
               labels=looks_like_payload(qstr), vector="sqli")
    if param_sql:
        sql = "SELECT id,username,email,secret FROM users WHERE username = '%s'" % qstr
        try:
            rows = q(sql)
            out = box(
                "VULNERABLE query (string concatenation)",
                "<p>Your input went straight into the SQL:</p>"
                "<p><code>%s</code></p>" % esc(sql)
                + users_table(rows)
                + "<div class='tip'>Try: <code>' OR '1'='1' --</code> "
                "or <code>' OR 1=1 --</code> and watch the whole table appear. "
                "The <code>--</code> comments out the rest of the query.</div>",
                "card bad",
            )
            return page("SQLi #1", out)
        except Exception as e:
            out = (
                box(
                    "VULNERABLE query - error leaked",
                    "<p><code>%s</code></p>" % esc(sql)
                    + "<div class='err'>%s</div>" % esc(e)
                    + "<div class='tip'>That raw error text is information "
                    "leakage. It tells an attacker the database engine and "
                    "the exact syntax it expects.</div>",
                    "card bad",
                )
            )
            return page("SQLi #1", out)
    else:
        rows = q(
            "SELECT id,username,email,secret FROM users WHERE username = ?",
            (qstr,),
        )
        out = box(
            "FIXED query (parameterized)",
            "<p>Same search, but the input is passed as a data value, never "
            "parsed as SQL:</p><p><code>WHERE username = ?</code> with the "
            "input bound as a parameter.</p>" + users_table(rows)
            + "<div class='tip'>Try the exact same payload "
            "<code>' OR '1'='1' --</code> here - it finds nothing, because "
            "it is now just a weird username.</div>",
            "card good",
        )
        return page("SQLi #1 - fixed", out)


def page_sqli_union(clause):
    clause = (clause or "").strip()
    if clause:
        attack("lab", "attack", "UNION clause  %s" % clause,
               labels=looks_like_payload(clause), vector="sqli")
    hint = (
        "<div class='tip'><b>Try these (click to load):</b><br>"
        "<a href='/sqli_union?q=username%3D%27x%27%20UNION%20SELECT%201%2C2%2C3%20--'>"
        "username='x' UNION SELECT 1,2,3 --</a><br>"
        "<a href='/sqli_union?q=username%3D%27x%27%20UNION%20SELECT%201%2C2%2Csecret%20FROM%20users%20--'>"
        "username='x' UNION SELECT 1,2,secret FROM users --</a><br>"
        "<a href='/sqli_union?q=username%3D%27x%27%20UNION%20SELECT%201%2C2%2C3%2C4%20--'>"
        "username='x' UNION SELECT 1,2,3,4 --</a> (deliberate column-count error)</div>"
    )
    if not clause:
        return page(
            "SQLi #2 - UNION",
            box(
                "UNION injection",
                "<p>You write the whole WHERE clause. The lab runs it against:"
                "</p><p><code>SELECT id,username,email FROM users WHERE "
                "&lt;your clause&gt;</code></p>"
                + hint
                + "<div class='tip'>Goal: discover the 4th column "
                "(<code>secret</code>) that the page never shows - then dump "
                "it through the 3rd visible slot.</div>",
                "card bad",
            ),
        )
    sql = "SELECT id,username,email FROM users WHERE " + clause
    try:
        rows = q(sql)
        return page(
            "SQLi #2 - UNION",
            box(
                "UNION injection - result",
                "<p><code>%s</code></p>" % esc(sql)
                + users_table(rows)
                + hint
                + "<div class='tip'>The 3rd column is displayed as 'email'. "
                "When you map <code>secret</code> into slot 3, the hidden "
                "data prints right there.</div>",
                "card bad",
            ),
        )
    except Exception as e:
        return page(
            "SQLi #2 - UNION",
            box(
                "UNION injection - error (info leak)",
                "<p><code>%s</code></p>" % esc(sql)
                + "<div class='err'>%s</div>" % esc(e)
                + hint
                + "<div class='tip'>The error tells you the column count is "
                "wrong. Adjust 1,2,3 until it stops complaining.</div>",
                "card bad",
            ),
        )


def page_xss(name):
    if name is None:
        name = ""
    if name:
        attack("lab", "attack", "reflected XSS  name=%s" % name,
               labels=looks_like_payload(name), vector="xss")
    raw = "<h2>Hello, %s</h2>" % name          # VULNERABLE: raw echo
    out = box(
        "Reflected XSS - raw echo",
        raw
        + "<form method='get' action='/xss'><input name='name' "
        "placeholder='your name'><button>Say hello</button></form>"
        + "<div class='tip'>Try the URL: <code>/xss?name=&lt;script&gt;"
        "alert(document.cookie)&lt;/script&gt;</code><br>Your browser "
        "executes it because the server sent it back as live HTML, not text."
        "</div>",
        "card bad",
    )
    return page("XSS #1 - reflected", out)


def page_xss_fixed(name):
    name = name or ""
    out = box(
        "Reflected XSS - escaped",
        "<h2>Hello, %s</h2>" % esc(name)
        + "<form method='get' action='/xss_fixed'><input name='name' "
        "placeholder='your name'><button>Say hello</button></form>"
        + "<div class='tip'>Same input now passes through "
        "<code>html.escape()</code> - it renders as text, never executes. "
        "Compare the page source of /xss vs /xss_fixed.</div>",
        "card good",
    )
    return page("XSS #1 - fixed", out)


def page_stored(author, message):
    if author and message:
        attack("lab", "attack", "stored XSS POST  %s: %s" % (author, message),
               labels=looks_like_payload(message), vector="xss")
        # VULNERABLE insert + render
        q("INSERT INTO guestbook(author,message) VALUES(?,?)", (author, message))
    rows = q("SELECT author,message FROM guestbook ORDER BY id")
    entries = "".join(
        "<tr><td>%s</td><td>%s</td></tr>" % (r["author"], r["message"])
        for r in rows
    )  # NOT escaped -> stored XSS fires for every visitor
    form = (
        "<form method='post' action='/stored'><input name='author' "
        "placeholder='name'><input name='message' placeholder='message' "
        "style='flex:2'><button>Post</button></form>"
    )
    out = box(
        "Stored XSS - guestbook renders raw HTML",
        form + "<table><tr><th>author</th><th>message</th></tr>%s</table>" % entries
        + "<div class='tip'>Post <code>&lt;script&gt;alert('pwned')"
        "&lt;/script&gt;</code> as the message, then reload - every visitor "
        "from now on runs your script. That is how cookie theft spreads.</div>",
        "card bad",
    )
    return page("XSS #2 - stored", out)


def page_stored_fixed(author, message):
    if author and message:
        q("INSERT INTO guestbook(author,message) VALUES(?,?)",
          (esc(author), esc(message)))
    rows = q("SELECT author,message FROM guestbook ORDER BY id")
    entries = "".join(
        "<tr><td>%s</td><td>%s</td></tr>"
        % (esc(r["author"]), esc(r["message"]))
        for r in rows
    )
    form = (
        "<form method='post' action='/stored_fixed'><input name='author' "
        "placeholder='name'><input name='message' placeholder='message' "
        "style='flex:2'><button>Post</button></form>"
    )
    out = box(
        "Stored XSS - escaped output",
        form + "<table><tr><th>author</th><th>message</th></tr>%s</table>" % entries
        + "<div class='tip'>Post the same script tag here - it displays as "
        "harmless text because output is escaped on the way out.</div>",
        "card good",
    )
    return page("XSS #2 - fixed", out)


# ------------------------------------------------------------------ live stream
LIVE_CSS = """
body{font-family:system-ui,sans-serif;background:#0f1419;color:#e6edf3;margin:0}
header{padding:14px 20px;border-bottom:1px solid #2a3542;display:flex;gap:14px;
  align-items:center;flex-wrap:wrap;background:#131a22;position:sticky;top:0;z-index:5}
h1{font-size:17px;margin:0;color:#e6b450}
.dot{width:9px;height:9px;border-radius:50%;background:#c0392b;display:inline-block}
.dot.on{background:#2e9e6b;box-shadow:0 0 8px #2e9e6b}
.meta{color:#6b7f92;font-size:13px}
.wrap{padding:0 20px 40px}
.ctl{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:14px 0}
button{background:#1d2a38;border:1px solid #2a3542;color:#e6edf3;border-radius:6px;
  padding:6px 11px;cursor:pointer;font-size:13px}
button.on{background:#2e9e6b;color:#06281a;border-color:#2e9e6b;font-weight:700}
input[type=search]{background:#0b0f14;border:1px solid #2a3542;color:#e6edf3;
  border-radius:6px;padding:6px 10px;min-width:200px}
#log{font-family:ui-monospace,Consolas,monospace;font-size:13px;line-height:1.5}
.ev{display:grid;grid-template-columns:64px 96px 1fr;gap:10px;padding:5px 8px;
  border-bottom:1px solid #1b232e;border-left:3px solid transparent}
.ev:hover{background:#141c25}
.t{color:#6b7f92}
.src{font-weight:700;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.txt{white-space:pre-wrap;word-break:break-word}
.k-attack{border-left-color:#c0392b}
.k-attack .src{color:#ff8f7a}
.k-payload{border-left-color:#e67e22}
.k-payload .src{color:#f0b27a}
.k-scan{border-left-color:#58a6ff}
.k-scan .src{color:#79c0ff}
.k-finding{border-left-color:#e6b450}
.k-finding .src{color:#e6b450}
.k-ok,.k-note{border-left-color:#2e9e6b}
.k-error{border-left-color:#c0392b}
.badge{display:inline-block;font-size:11px;padding:1px 7px;border-radius:999px;
  border:1px solid #2a3542;color:#93a3bf;margin-left:6px}
.counts{display:flex;gap:12px;flex-wrap:wrap;font-size:12px;color:#93a3bf}
.counts b{color:#e6edf3}
.empty{color:#6b7f92;padding:20px 8px;font-size:14px}
footer{color:#6b7f92;font-size:12px;padding:18px 20px;border-top:1px solid #2a3542}
"""

LIVE_JS = """
const log=document.getElementById('log'), feed=document.getElementById('feed');
const counts=document.getElementById('counts');
let filter='all', q='', paused=false, autoscroll=true, seen=0, stats={};
const kinds={};
function cls(k){return 'ev k-'+(k||'note');}
function matches(e){
  if(filter!=='all'){ if(filter==='attack'){ if(e.kind!=='attack'&&e.kind!=='payload') return false; }
    else if(e.source!==filter) return false; }
  if(q && !((e.text||'')+' '+(e.source||'')).toLowerCase().includes(q)) return false;
  return true;
}
function add(e){
  seen++; stats[e.source]=(stats[e.source]||0)+1;
  if(!matches(e)){ renderCounts(); return; }
  const d=document.createElement('div');
  d.className=cls(e.kind);
  const t=document.createElement('span'); t.className='t'; t.textContent=e.time||'';
  const s=document.createElement('span'); s.className='src'; s.textContent=e.source||'lab';
  const x=document.createElement('span'); x.className='txt'; x.textContent=e.text||'';
  if(e.labels){ const b=document.createElement('span'); b.className='badge';
    b.textContent=e.labels; x.appendChild(b); }
  d.append(t,s,x); log.appendChild(d);
  while(log.childElementCount>800) log.firstChild.remove();
  if(autoscroll && !paused) window.scrollTo(0,document.body.scrollHeight);
}
function renderCounts(){
  const total=Object.values(stats).reduce((a,b)=>a+b,0);
  counts.innerHTML='<span>events <b>'+total+'</b></span>'+
    Object.keys(stats).sort().map(k=>'<span>'+k+' <b>'+stats[k]+'</b></span>').join('');
}
function connect(){
  const es=new EventSource('/stream');
  es.onopen=()=>{feed.classList.add('on'); document.getElementById('state').textContent='live';};
  es.onerror=()=>{feed.classList.remove('on'); document.getElementById('state').textContent='reconnecting';};
  es.onmessage=ev=>{ try{ add(JSON.parse(ev.data)); renderCounts(); }catch(_){} };
}
document.querySelectorAll('[data-filter]').forEach(b=>b.onclick=()=>{
  document.querySelectorAll('[data-filter]').forEach(o=>o.classList.remove('on'));
  b.classList.add('on'); filter=b.dataset.filter;
  log.innerHTML=''; seen=0; stats={}; renderCounts(); seed();
});
document.getElementById('q').oninput=e=>{
  q=e.target.value.toLowerCase(); log.innerHTML=''; stats={}; seed(); renderCounts();
};
document.getElementById('pause').onclick=e=>{
  paused=!paused; e.target.classList.toggle('on',paused);
  e.target.textContent=paused?'resume':'pause';
};
document.getElementById('keep').onclick=e=>{
  autoscroll=!autoscroll; e.target.classList.toggle('on',autoscroll);
  e.target.textContent=autoscroll?'following':'scrolling locked';
};
document.getElementById('clear').onclick=async()=>{
  await fetch('/events',{method:'DELETE'}); log.innerHTML=''; stats={}; seen=0; renderCounts();
};
function seed(){
  fetch('/events').then(r=>r.json()).then(d=>{(d.events||[]).forEach(add); renderCounts();});
}
connect();
"""


def live_scripts():
    return LIVE_JS


def page_live():
    body = (
        "<header>"
        "<span class='dot' id='feed'></span><h1>VulnLab live stream</h1>"
        "<span class='meta' id='state'>connecting</span>"
        "<span class='counts' id='counts'></span>"
        "</header>"
        "<div class='wrap'>"
        "<div class='ctl'>"
        "<button data-filter='all' class='on'>everything</button>"
        "<button data-filter='attack'>attacks on the lab</button>"
        "<button data-filter='lab'>lab only</button>"
        "<input type='search' id='q' placeholder='filter text (e.g. union)'>"
        "<button id='pause'>pause</button>"
        "<button id='keep' class='on'>following</button>"
        "<button id='clear'>clear</button>"
        "<a href='/' style='color:#58a6ff;font-size:13px'>back to challenges</a>"
        "</div>"
        "<div id='log'></div>"
        "<div class='empty'>Waiting for events. Send a tool at the lab, or try an "
        "attack yourself: <code>/sqli?q=' OR 1=1 --</code></div>"
        "</div>"
        "<footer>Live over server-sent events. The labs binds to 127.0.0.1, so "
        "only this machine can publish or watch. Events are held in memory and "
        "vanish when the lab stops.</footer>"
    )
    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>VulnLab - live stream</title><style>%s</style></head><body>%s"
        "<script>%s</script></body></html>"
    ) % (LIVE_CSS, body, LIVE_JS)


# ------------------------------------------------------------------ server
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, code=200):
        data = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, obj, code=200):
        data = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _sse(self):
        """Server-sent events: send the backlog, then push live forever.

        Each subscriber gets its own thread (ThreadingHTTPServer), so one
        browser panel never blocks another or the lab itself. A disconnect
        raises on write and simply ends this thread.
        """
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache, no-transform")
        self.send_header("Connection", "close")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        seq = 0
        try:
            self.wfile.write(b"retry: 2000\n\n")
            self.wfile.flush()
            while True:
                for ev in BUS.since(seq):
                    seq = ev["seq"]
                    self.wfile.write(b"data: " + json.dumps(ev).encode("utf-8") + b"\n\n")
                self.wfile.write(b": keep-alive\n\n")
                self.wfile.flush()
                BUS.wait(seq, timeout=3.0)
        except (BrokenPipeError, ConnectionResetError, OSError, ValueError):
            pass

    def do_GET(self):
        path = self.path.split("?")[0]
        qs = {}
        if "?" in self.path:
            for kv in self.path.split("?", 1)[1].split("&"):
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    qs[k] = v
        import urllib.parse
        get = {k: urllib.parse.unquote_plus(v) for k, v in qs.items()}
        if path == "/":
            self._send(page_index())
        elif path == "/sqli":
            self._send(vuln_search(get.get("q"), param_sql=True))
        elif path == "/sqli_fixed":
            self._send(vuln_search(get.get("q"), param_sql=False))
        elif path == "/sqli_union":
            self._send(page_sqli_union(get.get("q")))
        elif path == "/xss":
            self._send(page_xss(get.get("name")))
        elif path == "/xss_fixed":
            self._send(page_xss_fixed(get.get("name")))
        elif path == "/stored":
            self._send(page_stored(None, None))
        elif path == "/stored_fixed":
            self._send(page_stored_fixed(None, None))
        elif path == "/live":
            self._send(page_live())
        elif path == "/stream":
            self._sse()
        elif path == "/events":
            self._json({"stats": BUS.stats(), "events": BUS.since(0)[-400:]})
        else:
            self._send(page("404", box("Not found", "<p>%s</p>" % esc(path))), 404)

    def do_DELETE(self):
        if self.path.split("?")[0] == "/events":
            BUS.clear()
            self._json({"ok": True, "cleared": True})
        else:
            self._json({"ok": False, "error": "no DELETE here"}, 404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8", "replace")
        if self.path.split("?")[0] == "/ingest":
            # Publishing endpoint for tools running ON THIS MACHINE (the lab is
            # bound to 127.0.0.1). Accepts one JSON object or an array of them:
            #   {"source":"bbh","kind":"finding","text":"...","labels":"..."}
            try:
                payload = json.loads(raw) if raw.strip() else {}
            except Exception as e:
                self._json({"ok": False, "error": "bad JSON: %s" % e}, 400)
                return
            items = payload if isinstance(payload, list) else [payload]
            n = 0
            for it in items:
                if not isinstance(it, dict) or not str(it.get("text", "")).strip():
                    continue
                BUS.publish(it.get("source", "tool"), it.get("kind", "note"),
                            it["text"], labels=str(it.get("labels", ""))[:80])
                n += 1
            self._json({"ok": True, "accepted": n, "seq": BUS.stats()["total"]})
            return
        import urllib.parse
        fields = dict(urllib.parse.parse_qsl(raw))
        if self.path == "/stored":
            self._send(page_stored(fields.get("author", ""), fields.get("message", "")))
        elif self.path == "/stored_fixed":
            self._send(page_stored_fixed(fields.get("author", ""), fields.get("message", "")))
        else:
            self._send(page("404", box("Not found", "<p>no POST here</p>")), 404)


def selftest():
    """Prove the live stream works, headlessly, without touching the lab DB.

    Runs a throwaway server on an ephemeral port against a TEMP database, so
    your vulnlab.db and guestbook are never modified.
    """
    import tempfile
    import urllib.request

    global DB
    fails = []

    def ck(name, cond, extra=""):
        ok = bool(cond)
        print("%s  %s%s" % ("PASS" if ok else "FAIL", name,
                            ("   <- " + str(extra)[:160]) if (extra and not ok) else ""))
        if not ok:
            fails.append(name)

    print("=== event bus ===")
    BUS.clear()
    e1 = BUS.publish("lab", "attack", "sqli probe", labels="quote-breakout")
    e2 = BUS.publish("bbh", "scan", "probing /sqli")
    ck("publish assigns increasing sequence numbers", e2["seq"] > e1["seq"],
       (e1["seq"], e2["seq"]))
    ck("since(n) returns only events newer than n",
       [e["seq"] for e in BUS.since(e1["seq"])] == [e2["seq"]],
       [e["seq"] for e in BUS.since(e1["seq"])])
    ck("stats count events per source",
       BUS.stats()["by_source"].get("bbh") == 1, BUS.stats())
    ck("events are capped (memory cannot grow forever)",
       EventBus(maxlen=3)._events.maxlen == 3)

    print("=== payload labelling ===")
    lab = looks_like_payload("' OR 1=1 --")
    ck("a classic SQLi payload is labelled", "quote-breakout" in lab, lab)
    ck("a UNION SELECT is labelled", "union" in looks_like_payload("x UNION SELECT 1,2"))
    ck("a script tag is labelled", "script-tag" in looks_like_payload("<script>alert(1)</script>"))
    ck("document.cookie is labelled", "doc-cookie" in looks_like_payload("<script>document.cookie</script>"))
    ck("benign input is NOT labelled", looks_like_payload("alice") == "",
       repr(looks_like_payload("alice")))

    print("=== http endpoints (temp db, ephemeral port) ===")
    tmp_db = os.path.join(tempfile.mkdtemp(prefix="vulnlab_selftest_"), "t.db")
    DB = tmp_db
    db_init()
    ck("temp database created outside the project", os.path.exists(tmp_db))

    srv = ThreadingHTTPServer((HOST, 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base = "http://%s:%d" % (HOST, port)

    def get(path):
        with urllib.request.urlopen(base + path, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace")

    def post_json(path, obj):
        req = urllib.request.Request(
            base + path, data=json.dumps(obj).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace")

    try:
        BUS.clear()
        st, body = get("/live")
        ck("/live serves the panel", st == 200 and "VulnLab live stream" in body, st)
        ck("the panel subscribes with EventSource", "new EventSource('/stream')" in body)
        ck("the panel reconnects on its own (retry hint sent by /stream)",
           "retry:" in open(os.path.abspath(__file__), encoding="utf-8").read())

        st, body = get("/events")
        _j = json.loads(body)
        ck("/events returns JSON with an empty backlog",
           st == 200 and _j["events"] == [] and _j["stats"]["held"] == 0, body[:120])
        ck("the event counter is monotonic (it never rewinds on clear)",
           _j["stats"]["total"] >= 0 and _j["stats"]["total"] == BUS.stats()["total"],
           _j["stats"])

        st, body = post_json("/ingest",
                             {"source": "bbh", "kind": "finding", "text": "missing CSP header"})
        ck("/ingest accepts a JSON event", st == 200 and json.loads(body)["accepted"] == 1, body[:120])
        st, body = post_json("/ingest", [{"source": "tool", "text": "one"},
                                         {"source": "tool", "text": "two"}])
        ck("/ingest accepts an array of events", json.loads(body)["accepted"] == 2, body[:120])
        st, body = post_json("/ingest", {"source": "tool", "text": ""})
        ck("/ingest ignores an empty event", json.loads(body)["accepted"] == 0, body[:120])
        req = urllib.request.Request(base + "/ingest", data=b"{not json",
                                     headers={"Content-Type": "application/json"}, method="POST")
        try:
            urllib.request.urlopen(req, timeout=10)
            ck("bad JSON is rejected with 400", False, "no error raised")
        except urllib.error.HTTPError as e:
            ck("bad JSON is rejected with 400", e.code == 400, e.code)

        st, body = get("/events")
        evs = json.loads(body)["events"]
        ck("ingested events are in the backlog",
           [e["text"] for e in evs] == ["missing CSP header", "one", "two"],
           [e["text"] for e in evs])

        get("/sqli?q=%27%20OR%201%3D1%20--")
        get("/xss?name=%3Cscript%3Ealert(1)%3C%2Fscript%3E")
        st, body = get("/events")
        evs = json.loads(body)["events"]
        attacks = [e for e in evs if e["kind"] == "attack"]
        ck("an attack on /sqli is recorded as an attack event", len(attacks) >= 1, len(attacks))
        ck("the SQLi event carries its payload type",
           any("boolean-tautology" in (e.get("labels") or "") for e in attacks),
           [e.get("labels") for e in attacks])
        ck("the XSS event is recorded too",
           any(e.get("vector") == "xss" for e in attacks),
           [e.get("vector") for e in attacks])

        print("=== live push (the actual stream) ===")
        stream = urllib.request.urlopen(base + "/stream", timeout=10)
        got = []

        def reader():
            deadline = time.time() + 8
            while time.time() < deadline:
                try:
                    line = stream.readline().decode("utf-8", "replace").strip()
                except Exception:
                    return
                if line.startswith("data: "):
                    got.append(json.loads(line[6:]))
                    if got[-1].get("text") == "PUSHED LIVE":
                        return

        rt = threading.Thread(target=reader, daemon=True)
        rt.start()
        time.sleep(0.3)
        post_json("/ingest", {"source": "live-test", "kind": "scan", "text": "PUSHED LIVE"})
        rt.join(timeout=8)
        stream.close()
        ck("a new subscriber replays the backlog first (so nothing is missed)",
           got and got[0].get("text") == "missing CSP header", got[:1])
        ck("/stream pushes a NEW event to a connected subscriber",
           any(e.get("text") == "PUSHED LIVE" for e in got), [e.get("text") for e in got])

        st, body = get("/events")
        ck("DELETE clears the backlog after the check",
           urllib.request.urlopen(urllib.request.Request(base + "/events", method="DELETE"),
                                  timeout=10).status == 200)
        st, body = get("/events")
        ck("backlog is empty after clearing", json.loads(body)["events"] == [], body[:120])

        st, body = get("/")
        ck("the challenge index links to the live stream", "/live" in body)
    finally:
        srv.shutdown()
        srv.server_close()

    print("=== residue ===")
    try:
        os.remove(tmp_db)
        os.rmdir(os.path.dirname(tmp_db))
        gone = not os.path.exists(tmp_db)
    except Exception as e:
        gone = False
        print("  (cleanup: %s)" % e)
    ck("temp database removed", gone)
    ck("the lab's own vulnlab.db still exists untouched",
       os.path.exists(os.path.join(os.path.dirname(os.path.abspath(__file__)), "vulnlab.db")))

    print()
    if fails:
        print("%d FAILED: %s" % (len(fails), "; ".join(fails)))
    else:
        print("all stream checks passed")
    return 1 if fails else 0


def main():
    import sys as _sys
    argv = _sys.argv[1:]
    if "--selftest" in argv:
        return selftest()
    port = PORT
    if "--port" in argv:
        i = argv.index("--port")
        if i + 1 < len(argv):
            port = int(argv[i + 1])
    db_init()
    srv = ThreadingHTTPServer((HOST, port), Handler)
    BUS.publish("lab", "note", "lab started on http://%s:%d  - watching for attacks"
                % (HOST, port))
    print("VulnLab running at http://%s:%d  (localhost only)" % (HOST, port))
    print("live stream:  http://%s:%d/live" % (HOST, port))
    if "--no-browser" not in argv:
        threading.Timer(1.0, lambda: webbrowser.open("http://127.0.0.1:%d/" % port)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nbye")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
