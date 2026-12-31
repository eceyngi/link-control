"""Dogruluk olcumu: yalnizca adres metni incelenir, hicbir site ziyaret EDILMEZ."""
import os, random, urllib.request
os.environ.pop("SAFE_BROWSING_KEY", None)
from link_control import check

FEED = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
SAFE = """google.com youtube.com facebook.com instagram.com wikipedia.org reddit.com amazon.com apple.com microsoft.com
netflix.com spotify.com github.com gitlab.com stackoverflow.com python.org mozilla.org bbc.com cnn.com nytimes.com
theguardian.com coursera.org edx.org khanacademy.org duolingo.com udemy.com trendyol.com hepsiburada.com sahibinden.com
n11.com yemeksepeti.com coderspace.io devpost.com linkedin.com medium.com dev.to npmjs.com pypi.org docker.com
cloudflare.com mit.edu stanford.edu metu.edu.tr itu.edu.tr boun.edu.tr turkiye.gov.tr who.int un.org nasa.gov imdb.com
booking.com""".split()

bad = [l.strip() for l in urllib.request.urlopen(FEED, timeout=30).read().decode().splitlines() if l.strip()]
bad = random.Random(1).sample(bad, 50)
flag = lambda u: bool(check(u, visit=False)["reasons"])
tp = sum(map(flag, bad))
fp = sum(flag("https://" + d + "/") for d in SAFE)
print(f"Phishing caught: {tp}/{len(bad)}")
print(f"Safe sites wrongly flagged: {fp}/{len(SAFE)}")
print(f"Accuracy: {(tp + len(SAFE) - fp) / (len(bad) + len(SAFE)):.0%}")
