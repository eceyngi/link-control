"""Link Kontrol - ilk prototip.  Calistir: python link_control.py  ->  http://127.0.0.1:8000
Istege bagli: SAFE_BROWSING_KEY ortam degiskenine Google API anahtari (yalnizca ticari olmayan kullanim)."""
import base64, json, os, re, ipaddress, socket, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

KEY = os.environ.get("SAFE_BROWSING_KEY")
FORM_PATH = re.compile(r"/forms/d/e/[A-Za-z0-9_-]+/viewform")
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "forms.gle"}

def listed(url):
    """True: tehdit listesinde. False: listede yok. None: kontrol edilemedi."""
    if not KEY:
        return None
    body = {"client": {"clientId": "link-kontrol", "clientVersion": "0.1"},
            "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                           "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                           "threatEntries": [{"url": url}]}}
    req = urllib.request.Request("https://safebrowsing.googleapis.com/v4/threatMatches:find?key=" + KEY,
                                 json.dumps(body).encode(), {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            return bool(json.load(r).get("matches"))
    except Exception:
        return None

VIDEOS = [  # yalnizca resmi gomme adresleri; kimlik disinda her sey atilir
    (("www.instagram.com", "instagram.com"), r"/(?:[\w.]+/)?reels?/([\w-]+)/?", "https://www.instagram.com/reel/{}/embed"),
    (("www.tiktok.com",), r"/@[\w.-]+/video/(\d+)/?", "https://www.tiktok.com/player/v1/{}"),
    (("www.youtube.com", "youtube.com"), r"/shorts/([\w-]{11})/?", "https://www.youtube-nocookie.com/embed/{}"),
    (("youtu.be",), r"/([\w-]{11})", "https://www.youtube-nocookie.com/embed/{}"),
]

def video(p):
    for hosts, path, target in VIDEOS:
        m = re.fullmatch(path, p.path, re.ASCII)
        if p.netloc in hosts and m:
            return target.format(m[1])
    if p.netloc in ("www.youtube.com", "youtube.com") and p.path == "/watch":
        m = re.fullmatch(r"(?:.*&)?v=([A-Za-z0-9_-]{11})(?:&.*)?", p.query)
        if m:
            return "https://www.youtube-nocookie.com/embed/" + m[1]
    return None

POPULAR = """google.com google.com.tr youtube.com facebook.com instagram.com whatsapp.com tiktok.com twitter.com x.com
linkedin.com snapchat.com telegram.org discord.com reddit.com pinterest.com twitch.tv netflix.com spotify.com apple.com icloud.com
microsoft.com live.com outlook.com office.com gmail.com yahoo.com github.com gitlab.com openai.com claude.ai wikipedia.org zoom.us
dropbox.com paypal.com amazon.com amazon.com.tr ebay.com aliexpress.com temu.com shein.com trendyol.com hepsiburada.com n11.com
sahibinden.com yemeksepeti.com getir.com ciceksepeti.com steampowered.com steamcommunity.com roblox.com epicgames.com devpost.com
turkiye.gov.tr ziraatbank.com.tr isbank.com.tr garantibbva.com.tr akbank.com yapikredi.com.tr""".split()

def distance(a, b):
    d = [[i + j if not i * j else 0 for j in range(len(b) + 1)] for i in range(len(a) + 1)]
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            d[i][j] = min(d[i-1][j] + 1, d[i][j-1] + 1, d[i-1][j-1] + (a[i-1] != b[j-1]))
            if i > 1 and j > 1 and a[i-1] == b[j-2] and a[i-2] == b[j-1]:
                d[i][j] = min(d[i][j], d[i-2][j-2] + 1)
    return d[-1][-1]

def lookalike(host):
    if any(host == d or host.endswith("." + d) for d in POPULAR):
        return None
    labels = host.split(".")
    n = 3 if len(labels) > 2 and labels[-2] in ("com", "gov", "org", "edu") else 2
    site = ".".join(labels[-n:])
    plain = lambda t: t.replace("0", "o").replace("1", "l").replace("rn", "m").replace("vv", "w").replace("-", "")
    for d in POPULAR:
        name = d.split(".")[0]
        if len(name) >= 5 and (distance(site, d) <= 1 or plain(site) == plain(d) or distance(labels[-n], name) == 1
                               or name in labels[:-1]):
            return d
    return None

def remote(url):
    """Ayri sunucudaki deneme sonucu. Ayarlanmamissa None."""
    server = os.environ.get("CHECK_SERVER")
    if not server:
        return None
    req = urllib.request.Request(server, json.dumps({"url": url}).encode(), {"X-Token": os.environ.get("CHECK_TOKEN", "")})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.load(r)
    except Exception:
        return {"ok": False, "final": None}

def public(url):
    """Yalnizca internetteki adresler; ev agi ve bu bilgisayar engellenir."""
    try:
        p = urlsplit(url)
        ips = [x[4][0] for x in socket.getaddrinfo(p.hostname, None)]
        return p.scheme in ("http", "https", "ws", "wss") and all(ipaddress.ip_address(i).is_global for i in ips)
    except Exception:
        return False

def screenshot(url):
    """Gorunmez, bos profilli bir tarayici siteyi acar; kullaniciya yalnizca resim gider."""
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True, chromium_sandbox=not os.environ.get("NO_SANDBOX"))
            page = browser.new_context(accept_downloads=False, service_workers="block",
                                       viewport={"width": 1280, "height": 800}, locale="tr-TR").new_page()
            page.route("**/*", lambda r: r.continue_() if public(r.request.url) else r.abort())
            page.goto(url, wait_until="domcontentloaded", timeout=25000)
            page.wait_for_timeout(4000)
            if check(page.url, visit=False)["reasons"]:
                browser.close()
                return "blocked"
            image = page.screenshot(type="jpeg", quality=70)
            browser.close()
        return "data:image/jpeg;base64," + base64.b64encode(image).decode()
    except Exception as e:
        print("Onizleme hatasi:", e)
        return None

def check(url, visit=True):
    # Hedef siteye ASLA baglanilmaz; yalnizca adresin metni incelenir.
    url = url.strip()
    if len(url) > 2000 or any(c <= " " or c == "\\" for c in url):
        return {"verdict": "Geçersiz link", "reasons": [], "embed": None}
    try:
        p = urlsplit(url); host = (p.hostname or "").rstrip("."); port = p.port
    except ValueError:
        host = ""
    if not host or p.scheme not in ("http", "https"):
        return {"verdict": "Geçersiz link", "reasons": ["http veya https ile başlamalı"], "embed": None}
    reasons = []
    if p.scheme != "https": reasons.append("Bağlantı şifresiz (http)")
    if "@" in p.netloc: reasons.append("Adreste @ var: gerçek site gizlenmiş olabilir")
    if not host.isascii() or "xn--" in host: reasons.append("Alan adında taklit için kullanılabilen karakterler var")
    if host in SHORTENERS: reasons.append("Kısaltılmış link: gerçek adres görünmüyor")
    try:
        ipaddress.ip_address(host); reasons.append("Alan adı yerine IP adresi kullanılmış")
    except ValueError:
        pass
    real = lookalike(host)
    if real: reasons.append(f"Dikkat: {host} adresi {real} sitesine benziyor ama o değil")
    hit = listed(url)
    embed = None
    if hit:
        verdict = "TEHLİKELİ: açmayın"; reasons.insert(0, "Google tehdit listesinde")
    elif reasons:
        verdict = "Şüpheli"
    else:
        verdict = "Bilinen tehdit bulunamadı" if hit is False else "Tehdit listesi kontrol EDİLEMEDİ"
        # Yalnizca Google Forms ve videolar gomulur; adres sifirdan yeniden kurulur.
        if p.netloc == "docs.google.com" and FORM_PATH.fullmatch(p.path):
            embed = "https://docs.google.com" + p.path + "?embedded=true"
        else:
            embed = video(p)
    result = {"verdict": verdict, "reasons": reasons, "embed": embed}
    test = remote(url) if visit and not hit else None
    if test:
        if not test.get("ok"):
            result.update(verdict="Sunucu denemesi başarısız: açmayın", embed=None)
        elif test["final"] != url:
            last = check(test["final"], visit=False)
            reasons.append("Link başka adrese yönlendiriyor: " + test["final"])
            reasons.extend(last["reasons"])
            if last["reasons"]:
                result.update(verdict=last["verdict"], embed=None)
    return result

PAGE = """<!doctype html><html lang="tr"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Link Kontrol</title>
<style>
body{font:16px/1.5 system-ui;max-width:760px;margin:24px auto;padding:28px;background:#f8fafc;color:#0f172a;border-top:6px solid #4f46e5;border-radius:14px;box-shadow:0 8px 30px #0002}
html{background:linear-gradient(135deg,#1e1b4b,#4f46e5);min-height:100%;padding:1px 12px}
h1{margin:0 0 16px;color:#3730a3}input:not([type=file]){width:100%;box-sizing:border-box;padding:14px;border:2px solid #c7d2fe;border-radius:10px;font:inherit}
button{margin-top:10px;padding:12px 24px;border:0;border-radius:10px;background:#4f46e5;color:#fff;font:inherit;font-weight:600;cursor:pointer}button:hover{background:#3730a3}
#v{padding:14px 16px;border-radius:10px;font-size:1.05rem}#v:empty{display:none}
.green{background:#dcfce7;border-left:6px solid #16a34a}.yellow{background:#fef9c3;border-left:6px solid #ca8a04}
.red{background:#fee2e2;border-left:6px solid #dc2626}.gray{background:#e2e8f0}
iframe{width:100%;height:75vh;border:0;margin-top:12px}img{margin-top:12px;border:1px solid #cbd5e1;border-radius:10px}
</style>
<h1>🛡️ Link Kontrol</h1><input id="u" placeholder="Linki yapıştır"><button id="b">Kontrol et</button>
<p><b>%100 güvenlik garantisi veremeyiz.</b> Şifre, kart veya kişisel bilgi yazmadan önce iyi düşün. Tanıdığından gelse bile beklemediğin bir linki ona başka yoldan sor.</p><p><label>veya QR kod resmi seç: <input type="file" id="q" accept="image/*"></label></p><h2 id="v" role="status"></h2><ul id="r"></ul><div id="f"></div><div id="s"></div>
<script src="https://cdn.jsdelivr.net/npm/jsqr@1.4.0/dist/jsQR.js" integrity="sha384-b5Ya4Bq3qCyz39m2ISh+4DxjAIljdeFwK/BsXLuj9gugaNwAcj/ia15fxNZL9Nlx" crossorigin="anonymous"></script>
<script>
q.onchange = async () => {
  try {
    const bmp = await createImageBitmap(q.files[0]), k = Math.min(1, 1200 / Math.max(bmp.width, bmp.height));
    const c = document.createElement("canvas"); c.width = bmp.width * k; c.height = bmp.height * k;
    const x = c.getContext("2d"); x.drawImage(bmp, 0, 0, c.width, c.height);
    const code = jsQR(x.getImageData(0, 0, c.width, c.height).data, c.width, c.height);
    if (code) { u.value = code.data; b.click(); } else paint("QR kod okunamadı");
  } catch { paint("Resim açılamadı"); }
};
function paint(t, level) {
  v.textContent = t;
  v.className = level || "gray";
}
b.onclick = async () => {
  f.replaceChildren(); r.replaceChildren(); paint("Kontrol ediliyor...");
  try {
    const d = await (await fetch("/api/check", {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({url:u.value})})).json();
    paint(d.verdict, d.level);
    for (const t of d.reasons) r.appendChild(document.createElement("li")).textContent = t;
    s.replaceChildren();
    if (d.shot) { const img = new Image(); img.style.width = "100%"; img.src = d.shot; s.appendChild(img); }
    else if (d.level !== "red") s.textContent = "Önizleme alınamadı.";
    if (!d.embed) return;
    const open = document.createElement("button");
    open.textContent = "İçeriği burada aç";
    open.onclick = () => {
      const i = document.createElement("iframe");
      i.sandbox = "allow-scripts allow-same-origin" + (d.embed.startsWith("https://docs.google.com/") ? " allow-forms" : "");
      i.referrerPolicy = d.embed.includes("youtube") ? "strict-origin-when-cross-origin" : "no-referrer"; i.src = d.embed; f.replaceChildren(i);
    };
    f.replaceChildren(open);
  } catch { paint("Kontrol yapılamadı"); }
};
</script></html>"""

MESSAGES = {
    "green": "Bilinen bir tehdit görmedik. Güvenli olduğunu düşünüyoruz, ancak garanti veremeyiz.",
    "yellow": "Bu siteden emin değiliz. Önizlemeye bakın, bilgi girmeden önce iyi düşünün.",
    "red": "Bu site güvenli olmayabilir. Sizin için açmıyoruz.",
}

def level(url, out):
    if out["reasons"] or "açmayın" in out["verdict"] or out["verdict"] == "Geçersiz link":
        return "red"
    host = urlsplit(url).hostname or ""
    known = any(host in (d, "www." + d, "m." + d) for d in POPULAR)
    return "green" if known or out["verdict"] == "Bilinen tehdit bulunamadı" else "yellow"

class H(BaseHTTPRequestHandler):
    def send(self, code, body, kind):
        self.send_response(code)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline' https://cdn.jsdelivr.net/npm/jsqr@1.4.0/; style-src 'unsafe-inline'; "
                         "connect-src 'self'; img-src data:; frame-src https://docs.google.com https://www.instagram.com https://www.tiktok.com https://www.youtube-nocookie.com; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body.encode())
    def do_GET(self):
        self.send(200, PAGE, "text/html") if self.path == "/" else self.send(404, "Yok", "text/plain")
    def do_POST(self):
        try:
            n = int(self.headers.get("Content-Length", 0))
            assert self.path == "/api/check" and 0 < n < 5000 and self.headers.get("Content-Type") == "application/json"
            url = json.loads(self.rfile.read(n))["url"].strip()
            out = check(url)
            out["level"] = level(url, out)
            if out["level"] != "red":
                out["shot"] = screenshot(url)
                if out["shot"] == "blocked":
                    out.update(level="red", shot=None, embed=None, reasons=["Link şüpheli bir adrese yönlendiriyor"])
            out["verdict"] = MESSAGES[out["level"]]
        except Exception:
            return self.send(400, "{}", "application/json")
        self.send(200, json.dumps(out), "application/json")

if __name__ == "__main__":
    print("http://127.0.0.1:8000")
    ThreadingHTTPServer(("127.0.0.1", 8000), H).serve_forever()
