import dns.resolver
import socket
from modules.base_module import BaseModule
from termcolor import colored
from typing import Dict, Any

try:
    import whois as whois_lib
    WHOIS_AVAILABLE = True
except Exception:
    WHOIS_AVAILABLE = False

class PassiveScan(BaseModule):
    def resolve_ips(self, host):
        ips = set()
        try:
            answers = dns.resolver.resolve(host, 'A')
            for r in answers:
                ips.add(str(r))
        except Exception:
            pass
        try:
            answers = dns.resolver.resolve(host, 'AAAA')
            for r in answers:
                ips.add(str(r))
        except Exception:
            pass
        # fallback socket
        try:
            addr_info = socket.gethostbyname_ex(host)
            for ip in addr_info[2]:
                ips.add(ip)
        except Exception:
            pass
        return sorted(list(ips))

    def get_dns_records(self, host):
        records = {}
        for rtype in ['A','AAAA','MX','NS','TXT','CNAME']:
            try:
                answers = dns.resolver.resolve(host, rtype, lifetime=5)
                records[rtype] = [str(r).strip() for r in answers]
            except Exception:
                records[rtype] = []
        return records

    def get_whois(self, host):
        if not WHOIS_AVAILABLE:
            return {"status": "whois library not installed"}
        try:
            info = whois_lib.whois(host)
            return {"parsed": info}
        except Exception as e:
            return {"error": str(e)}

    def run(self) -> Dict[str, Any]:
        print(colored(f"  -> PassiveScan ({self.target})", "yellow"))
        host = self.hostname.split(':')[0]
        ips = self.resolve_ips(host)
        dns_records = self.get_dns_records(host)
        whois_info = self.get_whois(host)

        self.results['ip_addresses'] = ips
        self.results['dns_records'] = dns_records
        self.results['whois_info'] = whois_info

        print(f"     [>] IPs encontrados: {', '.join(ips) if ips else 'Nenhum'}")
        print(f"     [>] Registros DNS coletados: {', '.join([k for k,v in dns_records.items() if v])}")

        return self.results
