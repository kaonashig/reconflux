from modules.base_module import BaseModule
from utils.http_client import HTTP_CLIENT
from termcolor import colored
from typing import Dict, Any
import nmap
from urllib.parse import urlparse
import re
import socket
import ipaddress
import time


class ActiveScan(BaseModule):
    """
    ActiveScan ampliado:
    - HTTP fingerprinting (headers completos)
    - checagem de WAF
    - tentativa de descobrir origin IPs a partir de subdomains map fornecido em shared_data
    - nmap (se disponível)
    - banner grabbing básico (socket)
    """

    COMMON_PORTS = [21, 22, 23, 25, 80, 135, 139, 443, 445, 3389, 8080, 8443]

    def check_http_fingerprint(self) -> Dict[str, Any]:
        print(colored("     -> [Fingerprint HTTP] Coletando headers...", "yellow"))
        resp = HTTP_CLIENT.request('GET', self.base_url)
        if not resp:
            return {"status": "Request failed or timed out"}
        headers = dict(resp.headers)
        server = headers.get('Server') or headers.get('server') or 'N/A'
        x_powered_by = headers.get('X-Powered-By') or headers.get('x-powered-by') or 'N/A'
        cookies = list(resp.cookies.keys())
        potential_waf = self.check_for_waf(headers)
        return {
            "status_code": resp.status_code,
            "headers": headers,
            "server": server,
            "x_powered_by": x_powered_by,
            "cookies_set": cookies,
            "potential_waf": potential_waf
        }

    def check_for_waf(self, headers: Dict[str, str]):
        waf_signatures = {
            "Cloudflare": ["cloudflare", "__cfduid", "cf-ray"],
            "Incapsula": ["incap_ses", "visid_incap"],
            "Sucuri": ["sucuri", "x-sucuri-cache", "X-Sucuri-Cache"],
            "ModSecurity": ["mod_security", "mod_security"],
        }
        detected = []
        for name, sigs in waf_signatures.items():
            for sig in sigs:
                # checa chaves e valores
                if any(sig.lower() in k.lower() for k in headers.keys()) or any(sig.lower() in str(v).lower() for v in headers.values()):
                    detected.append(name)
                    break
        return detected if detected else []

    def run_nmap_scan(self, host_or_ip: str) -> Dict[str, Any]:
        print(colored("     -> [Nmap Scan] Executando Nmap (se disponível)...", "yellow"))
        try:
            nm = nmap.PortScanner()
        except Exception as e:
            return {"error": "nmap python lib not available or nmap not installed: " + str(e)}

        common_ports = ",".join(str(p) for p in self.COMMON_PORTS)
        try:
            nm.scan(host_or_ip, ports=common_ports, arguments='-sV -T4')
            results = {}
            hosts = nm.all_hosts()
            if not hosts:
                return {"port_scan": []}
            host = hosts[0]
            results['host_ip'] = host
            results['port_scan'] = []
            if 'tcp' in nm[host]:
                for port, pdata in nm[host]['tcp'].items():
                    results['port_scan'].append({
                        "port": port,
                        "state": pdata.get('state'),
                        "service": pdata.get('name'),
                        "version": pdata.get('version')
                    })
            return results
        except Exception as e:
            return {"error": f"Nmap scan failed: {e}"}

    def grab_banner(self, ip: str, port: int, timeout: float = 3.0) -> str:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            s.connect((ip, port))
            try:
                # tenta receber algo
                banner = s.recv(2048).decode(errors="ignore").strip()
            except Exception:
                banner = ""
            s.close()
            return banner or None
        except Exception:
            return None

    def discover_origin_candidates(self, subdomains_map: Dict[str, list]) -> Dict[str, list]:
        """
        Tenta descobrir IPs que NÃO sejam Cloudflare (origem) a partir de subdomínios resolvidos.
        Recebe um mapa {sub: [ips]} e retorna candidatos com ips públicas distintas.
        Heurística:
         - remove IPs conhecidos da Cloudflare/Ranges comuns
         - mantém IPs que parecem de hosts reais (não 104/172/141/2606:: Cloudflare)
        """
        candidates = {}
        if not subdomains_map:
            return candidates

        for sub, ips in subdomains_map.items():
            filtered = []
            for ip in ips:
                try:
                    # se for IPv6 - deixar para análise mas ignorar como CF heurístico básico
                    if ":" in ip:
                        # manter IPv6, mas marca-lo
                        filtered.append(ip)
                        continue

                    # heurística Cloudflare (melhor do que startswith simples)
                    if ip.startswith("104.") or ip.startswith("172.") or ip.startswith("141.") or ip.startswith("2606:"):
                        # provável Cloudflare -> ignorar
                        continue
                    # ignora RFC1918
                    addr = ipaddress.ip_address(ip)
                    if addr.is_private:
                        continue
                    filtered.append(ip)
                except Exception:
                    continue
            if filtered:
                candidates[sub] = filtered
        return candidates

    def check_direct_ip(self, ip: str) -> Dict[str, Any]:
        """
        Tenta conexão direta ao IP usando o Host original no header.
        Pode revelar origin se servidor responder sem Cloudflare.
        """
        parsed = urlparse(self.base_url)
        host_header = parsed.netloc.split(":")[0]
        result = {"ip": ip, "direct_probe": None}
        try:
            url = f"http://{ip}/"
            # include Host header to try acesso virtual-hosted
            resp = HTTP_CLIENT.request("GET", url, headers={"Host": host_header})
            if resp:
                result["direct_probe"] = {
                    "status_code": resp.status_code,
                    "server": resp.headers.get("Server"),
                    "x_powered_by": resp.headers.get("X-Powered-By"),
                    "content_snippet": (resp.text[:300] if hasattr(resp, "text") else "")
                }
            else:
                result["direct_probe"] = {"status_code": "no-response"}
        except Exception as e:
            result["direct_probe"] = {"error": str(e)}
        return result

    def run(self) -> Dict[str, Any]:
        print(colored(f"  -> ActiveScan ({self.target})", "cyan"))

        self.results = {}

        # fingerprint
        fingerprint = self.check_http_fingerprint()
        self.results['http_fingerprint'] = fingerprint

        # nmap scan: tenta usar hostname (pode estar protegido por CDN)
        parsed = urlparse(self.base_url)
        host = parsed.netloc.split(':')[0] if parsed.netloc else parsed.path

        # origin discovery via shared_data (se disponível)
        origin_candidates = {}
        shared = getattr(self, "shared", {}) or {}
        sub_map = shared.get("resolved_subdomains") or shared.get("subdomains_map")
        if sub_map:
            origin_candidates = self.discover_origin_candidates(sub_map)

        # se detectado Cloudflare no fingerprint, tentamos sondar os origins encontrados
        potential_waf = fingerprint.get('potential_waf') or []
        direct_checks = []
        if isinstance(potential_waf, list) and "Cloudflare" in potential_waf:
            # se houver candidatos, testa conexão direta
            for sub, ips in origin_candidates.items():
                for ip in ips:
                    # checa rapidamente banner nas portas comuns 8080/8443/80/443
                    for p in [80, 443, 8080, 8443]:
                        banner = None
                        try:
                            if ":" not in str(ip):
                                banner = self.grab_banner(str(ip), p)
                        except Exception:
                            banner = None
                        if banner:
                            # armazena banner (pode revelar servidor)
                            direct_checks.append({
                                "subdomain": sub,
                                "ip": ip,
                                "port": p,
                                "banner": banner[:500]
                            })
                    # também tenta GET simples com Host header
                    probe = self.check_direct_ip(ip)
                    direct_checks.append(probe)

        # nmap (tenta no host; pode retornar vazio se host for CDN)
        nmap_results = self.run_nmap_scan(host)
        self.results['network_ports'] = nmap_results
        self.results['origin_candidates'] = origin_candidates
        self.results['direct_checks'] = direct_checks

        # se não detectamos WAF, adicionamos tentativa de nmap direto no IP (se for IP fornecido)
        # (mantemos padrão seguro: não executamos scans agressivos sem permissão)
        return self.results
