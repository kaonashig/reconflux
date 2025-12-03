"""
HTTP client melhorado: sessão, retries, backoff, UA rotation, proxies e jitter.
"""
import requests
from requests.adapters import HTTPAdapter, Retry
from requests.exceptions import Timeout, RequestException
import random
import time
from typing import Optional

DEFAULT_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
]

class HTTPClient:
    def __init__(
        self,
        timeout: int = 10,
        verify_ssl: bool = False,
        max_retries: int = 2,
        backoff_factor: float = 0.3,
        proxies: Optional[dict] = None,
        user_agents: Optional[list] = None,
        jitter: float = 0.15
    ):
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.session = requests.Session()
        self.jitter = jitter

        self.user_agents = user_agents or DEFAULT_USER_AGENTS

        # Retry strategy
        retries = Retry(
            total=max_retries,
            backoff_factor=backoff_factor,
            status_forcelist=(429, 500, 502, 503, 504),
            allowed_methods=frozenset(['GET', 'POST', 'HEAD', 'OPTIONS'])
        )
        adapter = HTTPAdapter(max_retries=retries)
        self.session.mount('https://', adapter)
        self.session.mount('http://', adapter)

        # Proxy support (ex: {"http": "http://127.0.0.1:8080", "https": "http://127.0.0.1:8080"})
        self.proxies = proxies or {}

        # disable warnings if verify_ssl False (useful em pentest)
        if not verify_ssl:
            requests.packages.urllib3.disable_warnings(
                requests.packages.urllib3.exceptions.InsecureRequestWarning
            )

    def _get_random_user_agent(self):
        return random.choice(self.user_agents)

    def _sleep_with_jitter(self, base_delay: float):
        jitter = random.uniform(-self.jitter, self.jitter) * base_delay
        to_sleep = max(0, base_delay + jitter)
        time.sleep(to_sleep)

    def request(self, method, url, **kwargs):
        method = method.upper()
        headers = kwargs.pop('headers', {}) or {}
        headers['User-Agent'] = headers.get('User-Agent', self._get_random_user_agent())
        kwargs.setdefault('timeout', self.timeout)
        kwargs.setdefault('verify', self.verify_ssl)
        kwargs.setdefault('allow_redirects', True)

        # support proxies passed per-request or default to client proxies
        proxies = kwargs.pop("proxies", None) or self.proxies
        if proxies:
            kwargs["proxies"] = proxies

        # optional delay
        delay = kwargs.pop("_delay", None)
        if delay:
            self._sleep_with_jitter(delay)

        try:
            resp = self.session.request(method, url, headers=headers, **kwargs)
            return resp
        except Timeout:
            return None
        except RequestException:
            return None
        except Exception:
            return None

# Exported singleton (usado globalmente)
HTTP_CLIENT = HTTPClient(timeout=10, verify_ssl=False, max_retries=2, backoff_factor=0.3)
