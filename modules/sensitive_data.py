from modules.base_module import BaseModule
from utils.http_client import HTTP_CLIENT
from termcolor import colored
from bs4 import BeautifulSoup
import re
from urllib.parse import urljoin, urlparse
import time
from collections import deque
from tqdm import tqdm
import heapq
import mimetypes


class SensitiveData(BaseModule):
    """
    Crawler com:
    - throttle (anti-ban)
    - progress bar
    - limite de URLs
    - deduplicação agressiva
    - heurística inteligente por tipo de página (prioritization)
    - testes leves: reflected XSS detection (non-destructive), JS scan for keys
    """

    SENSITIVE_REGEX = {
        "AWS_KEY": r'AKIA[0-9A-Z]{16}',
        "PRIVATE_KEY": r'-----BEGIN (RSA|DSA|EC) PRIVATE KEY-----',
        "PASSWORD_FIELD": r'(password|passwd|pwd|token)',
        "INJECTION_PARAM": r'(\?id=|\?q=|\?cat=|\?page=|\?item=)',
        "BASIC_AUTH": r'Authorization: Basic ([A-Za-z0-9+/]{4,})'
    }

    API_KEY_REGEXES = {
        "google_api": r'AIza[0-9A-Za-z\-_]{35}',
        "stripe": r'sk_live_[0-9a-zA-Z]{24}',
        "slack": r'xox[baprs]-[0-9A-Za-z]{10,48}',
        "firebase": r'AIza[0-9A-Za-z\-_]{35}',
        "mapbox": r'pk\.[A-Za-z0-9]{20,40}',
        "aws_ak": r'AKIA[0-9A-Z]{16}',
    }

    DEPTH_MAP = {
        "recon": 1,
        "purple": 2,
        "spider": 3
    }

    def score_url(self, url):
        lower = url.lower()
        ignore_ext = [
            ".jpg", ".jpeg", ".png", ".gif", ".svg",
            ".pdf", ".zip", ".rar", ".7z",
            ".css", ".ico", ".woff", ".woff2", ".ttf"
        ]
        if any(lower.endswith(ext) for ext in ignore_ext):
            return 0

        if re.search(r"(page=\d+|offset=\d+|start=\d+)", lower):
            return 5

        score = 10

        if any(x in lower for x in ["/api/", "/graphql", "/rest/", "/v1/", "/v2/"]):
            score += 100

        if any(x in lower for x in ["/admin", "/login", "/auth", "/dashboard"]):
            score += 70

        if any(x in lower for x in ["/cart", "/checkout", "/order", "/payment"]):
            score += 50

        if "?" in url:
            score += 30

        if any(x in lower for x in ["/blog", "/post", "/article", "/artigos"]):
            score += 10

        return score

    def __init__(self, target, args):
        super().__init__(target, args)

        self.max_depth = self.DEPTH_MAP.get(args.sD, 2)
        self.delay = getattr(args, "crawl_delay", 0.5)
        self.max_urls = getattr(args, "max_urls", 300)
        self.use_progress = getattr(args, "progress", False)
        self.domain = urlparse(self.base_url).netloc

        self.queue = []
        heapq.heappush(self.queue, (-999, self.base_url, 0))
        self.processed = set()
        self.found_endpoints = []
        self.js_files_scanned = set()

        print(colored(f"     [+] SensitiveData mode: {args.sD} (Depth={self.max_depth})", "magenta"))

    def log_line(self, text):
        print("\033[1A\033[2K" + text)

    def analyze_forms(self, soup):
        forms = []
        for form in soup.find_all('form'):
            f = {
                "method": form.get("method", "GET").upper(),
                "action": form.get("action", "self"),
                "inputs": []
            }
            for inp in form.find_all("input"):
                f["inputs"].append({
                    "type": inp.get("type", ""),
                    "name": inp.get("name", "")
                })
            forms.append(f)
        return forms

    def analyze_injection_params(self, url):
        params = urlparse(url).query
        if not params:
            return []
        inj = []
        for p in params.split("&"):
            if "=" in p:
                if re.search(self.SENSITIVE_REGEX["INJECTION_PARAM"], "?" + p):
                    inj.append(p.split("=")[0])
        return inj

    def scan_content_for_secrets(self, content):
        secrets = []
        for name, pattern in self.SENSITIVE_REGEX.items():
            if name in ["PASSWORD_FIELD", "INJECTION_PARAM"]:
                continue
            matches = re.findall(pattern, content)
            for m in matches:
                snippet = m if len(str(m)) < 80 else str(m)[:80] + "..."
                secrets.append({"type": name, "snippet": snippet})
        # api keys
        for kname, kre in self.API_KEY_REGEXES.items():
            for m in re.findall(kre, content):
                snippet = m if len(m) < 80 else m[:80] + "..."
                secrets.append({"type": f"API_KEY_{kname.upper()}", "snippet": snippet})
        return secrets

    def test_reflected_xss(self, url):
        """Non-destructive reflected XSS heuristic: busca payload simples e vê se é refletido."""
        payload = "<svg/onload=alert(1337)>"
        test_url = url + ("&" if "?" in url else "?") + f"xsstest={payload}"
        try:
            resp = HTTP_CLIENT.request("GET", test_url)
            if resp and payload in resp.text:
                return True
        except Exception:
            pass
        return False

    def extract_and_scan_js(self, soup, base_url):
        js_urls = set()
        for tag in soup.find_all("script", src=True):
            src = tag.get("src")
            full = urljoin(base_url, src)
            if full not in self.js_files_scanned:
                js_urls.add(full)

        found_keys = []
        for js in js_urls:
            try:
                resp = HTTP_CLIENT.request("GET", js)
                if resp and resp.status_code == 200:
                    self.js_files_scanned.add(js)
                    txt = resp.text
                    # procura por chaves/strings
                    for kname, kre in self.API_KEY_REGEXES.items():
                        for m in re.findall(kre, txt):
                            found_keys.append({"type": f"JS_{kname.upper()}", "snippet": m[:120]})
            except Exception:
                continue
        return found_keys

    def run(self):
        print(colored(f"  -> SensitiveData Analysis ({self.target})", "cyan"))

        pbar = tqdm(
            total=self.max_urls,
            disable=not self.use_progress,
            desc="Crawling",
            colour="cyan"
        )

        while self.queue:
            if len(self.processed) >= self.max_urls:
                print(colored(f"[!] Limite de {self.max_urls} URLs atingido.", "red"))
                break

            neg_score, current_url, depth = heapq.heappop(self.queue)
            score = -neg_score

            self.log_line(
                colored(
                    f"        [+] D{depth} | Score={score} | Processadas={len(self.processed)} | "
                    f"Fila={len(self.queue)} | {current_url}",
                    "cyan"
                )
            )

            if depth > self.max_depth:
                continue

            normalized = current_url.split("#")[0].rstrip("/")
            if normalized in self.processed:
                continue

            if self.domain not in normalized:
                continue

            self.processed.add(normalized)
            pbar.update(1)

            time.sleep(self.delay)

            try:
                response = HTTP_CLIENT.request("GET", current_url)
            except Exception:
                response = None

            if not response or response.status_code != 200:
                continue

            soup = BeautifulSoup(response.text, "html.parser")

            # análise
            forms = self.analyze_forms(soup)
            injection_params = self.analyze_injection_params(current_url)
            secrets = self.scan_content_for_secrets(response.text)

            # test reflected xss (non-destructive)
            xss_reflected = False
            try:
                xss_reflected = self.test_reflected_xss(current_url)
            except Exception:
                xss_reflected = False

            # scan JS files for keys
            js_keys = self.extract_and_scan_js(soup, current_url)

            entry = {
                "url": current_url,
                "status": response.status_code,
                "forms": forms,
                "injection_params": injection_params,
                "secret_matches": secrets + js_keys,
                "priority_score": score,
                "xss_reflection": xss_reflected
            }

            self.found_endpoints.append(entry)

            # coletar links + push com prioridade
            for link in soup.find_all("a", href=True):
                new_url = urljoin(current_url, link["href"])
                clean = new_url.split("#")[0].rstrip("/")

                if self.domain in clean and clean not in self.processed:
                    s = self.score_url(clean)
                    if s > 0:
                        heapq.heappush(self.queue, (-s, clean, depth + 1))

        pbar.close()

        print(colored(f"     [>] Endpoints analisados: {len(self.found_endpoints)}", "green"))
        return {"crawled_analysis": self.found_endpoints}
