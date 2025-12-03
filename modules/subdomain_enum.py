import json
from urllib.parse import urlparse
from modules.base_module import BaseModule
from utils.http_client import HTTP_CLIENT
from termcolor import colored
import dns.resolver
from typing import Dict, Any, List, Set
import threading
import itertools


class SubdomainEnum(BaseModule):
    CRT_SH_URL = "https://crt.sh/?q=%25.{domain}&output=json"
    CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names"

    def enum_via_crtsh(self, domain) -> List[str]:
        url = self.CRT_SH_URL.format(domain=domain)
        result = []
        try:
            resp = HTTP_CLIENT.request('GET', url)
            if resp and resp.status_code == 200:
                data = resp.json()
                subdomains = set()
                for entry in data:
                    nv = entry.get('name_value', '')
                    for name in nv.split('\n'):
                        name = name.strip()
                        if name and name.endswith(domain):
                            subdomains.add(name)
                result = sorted(list(subdomains))
        except Exception:
            pass
        return result

    def enum_via_certspotter(self, domain) -> List[str]:
        url = self.CERTSPOTTER_URL.format(domain=domain)
        result = []
        try:
            r = HTTP_CLIENT.request("GET", url)
            if r and r.status_code == 200:
                for entry in r.json():
                    for n in entry.get("dns_names", []):
                        if n.endswith(domain):
                            result.append(n)
            result = sorted(set(result))
        except Exception:
            result = []
        return result

    def resolve_subdomains(self, subs: List[str]) -> Dict[str, List[str]]:
        resolved = {}
        resolver = dns.resolver.Resolver()
        resolver.lifetime = 3.0
        resolver.timeout = 3.0
        for s in subs:
            try:
                answers = resolver.resolve(s, 'A')
                ips = [str(r) for r in answers]
                resolved[s] = ips
            except Exception:
                # tenta CNAME -> A fallback
                try:
                    answers = resolver.resolve(s, 'CNAME')
                    cnames = [str(r.target).rstrip('.') for r in answers]
                    resolved[s] = cnames
                except Exception:
                    resolved[s] = []
        return resolved

    def brute_force_subdomains(self, domain: str, wordlist_path: str, threads: int = 10) -> List[str]:
        found = set()
        try:
            with open(wordlist_path, "r", encoding="utf-8") as f:
                words = [w.strip() for w in f if w.strip()]
        except Exception:
            return []

        # simples e sequencial (evita dependências); threads limitado para simplicidade
        resolver = dns.resolver.Resolver()
        resolver.lifetime = 2.0
        resolver.timeout = 2.0
        for w in words:
            candidate = f"{w}.{domain}"
            try:
                answers = resolver.resolve(candidate, "A")
                if answers:
                    found.add(candidate)
            except Exception:
                continue
        return sorted(found)

    def run(self) -> Dict[str, Any]:
        print(colored(f"  -> SubdomainEnum ({self.target})", "yellow"))
        self.results = {}
        domain = urlparse(self.base_url).netloc.split(':')[0]

        found = set()

        # crt.sh
        try:
            crt = self.enum_via_crtsh(domain)
            found.update(crt)
            print(colored(f"     [>] crt.sh: {len(crt)}", "cyan"))
        except Exception:
            pass

        # certspotter
        try:
            cs = self.enum_via_certspotter(domain)
            found.update(cs)
            print(colored(f"     [>] certspotter: {len(cs)}", "cyan"))
        except Exception:
            pass

        found_list = sorted(found)

        # optional brute-force (via args)
        brute_results = []
        if getattr(self.args, "bruteforce_subs", False) and getattr(self.args, "wordlist", None):
            try:
                brute_results = self.brute_force_subdomains(domain, self.args.wordlist, threads=getattr(self.args, "threads", 10))
                if brute_results:
                    found_list = sorted(set(found_list) | set(brute_results))
                print(colored(f"     [>] brute-force subs: {len(brute_results)}", "cyan"))
            except Exception:
                pass

        resolved = self.resolve_subdomains(found_list) if found_list else {}
        self.results['found_subdomains'] = found_list
        self.results['resolved_subdomains'] = resolved

        print(f"     [>] Subdomínios encontrados: {len(found_list)} (resolvidos: {sum(1 for x in resolved if resolved[x])})")
        return self.results
