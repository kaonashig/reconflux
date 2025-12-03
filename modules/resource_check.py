from modules.base_module import BaseModule
from utils.http_client import HTTP_CLIENT
from termcolor import colored
import concurrent.futures
from typing import Dict, Any, List

class ResourceCheck(BaseModule):
    COMMON_PATHS = [
        "/robots.txt",
        "/sitemap.xml",
        "/.git/config",
        "/.git/HEAD",
        "/.env",
        "/backup.zip",
        "/backup.tar.gz",
        "/admin/",
        "/administrator/",
        "/login.php",
        "/wp-login.php",
        "/config.inc.php",
        "/manager/",
        "/test/",
        "/.well-known/security.txt",
        "/.DS_Store",
        "/.htpasswd",
    ]

    def check_path(self, path) -> Dict[str, Any]:
        full_url = self.base_url.rstrip('/') + path
        response = HTTP_CLIENT.request('HEAD', full_url)
        if response is None or response.status_code >= 500:
            response = HTTP_CLIENT.request('GET', full_url)
        if response and response.status_code in (200, 301, 302):
            return {
                "path": path,
                "status_code": response.status_code,
                "url": full_url,
                "content_length": response.headers.get('Content-Length', 'N/A')
            }
        return None

    def run(self) -> Dict[str, Any]:
        print(colored(f"  -> ResourceCheck ({self.target})", "yellow"))
        found = []
        max_workers = self.args.threads if hasattr(self.args, 'threads') and self.args.threads > 0 else 5
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(self.check_path, p): p for p in self.COMMON_PATHS}
            for fut in concurrent.futures.as_completed(futures):
                r = fut.result()
                if r:
                    found.append(r)
                    print(colored(f"     [+] FOUND: {r['path']} ({r['status_code']})", "green"))
        self.results['common_resources_found'] = found
        print(f"     [>] Recursos encontrados: {len(found)}")
        return self.results
