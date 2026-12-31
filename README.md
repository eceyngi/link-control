# Link Control

A small prototype that helps you inspect a link **before** opening it. The interface is in Turkish and English. On the first visit the browser asks api.country.is for the visitor's country (which shares the IP address with that service) to pick the language; the choice can be changed.

![Screenshot](image-1.png)

## Problem
A link from a friend's hacked account, or a domain such as `yuutube.com`, is easy to click without noticing.

## Features
- Warns about lookalike domains, shorteners, IP addresses, `@` tricks and plain `http`
- Green, yellow or red result; screenshot preview by a headless browser (never for red)
- Reads links from QR code images
- Plays YouTube, TikTok and Instagram videos and shows Google Forms inside the page
- Optional Google Safe Browsing lookup (`SAFE_BROWSING_KEY`)

## Run
```
pip install playwright
python -m playwright install --with-deps chromium
python link_control.py
```
Open port 8000. GitHub Codespaces is recommended, so pages are not opened on your own computer.
If the browser sandbox fails there, `NO_SANDBOX=1 python link_control.py` turns it off (weaker protection).

## Tests
```
python -m unittest -v
```

## Accuracy
`python evaluate.py`, address-text rules only (no Safe Browsing), December 2026:

| Set | Result |
|---|---|
| 50 phishing URLs sampled from the OpenPhish public feed | 12 caught (24%) |
| 50 well-known safe sites (hand-picked) | 0 wrongly flagged |
| Overall | 62% |

The rules miss most phishing links. The safe list is mostly popular home pages, so real false positives are likely higher. The feed changes over time, so results will differ.

## Limitations
- A result of "no known threat" does not mean a site is safe.
- The preview visits the link; do not paste password reset or one-time links.
- The private network filter does not cover every attack (for example DNS rebinding).
- Not hardened for public hosting: no rate limiting or login.
- Google Safe Browsing v4, used here, ends on 31 March 2027.

## AI assistance
This project was built with help from an AI assistant (Claude), which wrote most of the code.
