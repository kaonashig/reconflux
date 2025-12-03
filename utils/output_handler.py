import json
from datetime import datetime
from urllib.parse import urlparse
from termcolor import colored
import threading
from typing import Dict, Any

def default_converter(o):
    if isinstance(o, datetime):
        return o.isoformat() + "Z"
    return str(o)

class OutputHandler:
    def __init__(self, output_filename="reconflux_report.json"):
        self.output_filename = output_filename
        self.full_report: Dict[str, Any] = {}
        self.lock = threading.Lock()

    def _format_target_output(self, target: str, module_results: Dict[str, Any]):
        parsed = urlparse(target)
        host = parsed.netloc or parsed.path
        scheme = parsed.scheme or "http/https"

        return {
            "target_url": target,
            "scan_finished": datetime.utcnow().isoformat() + "Z",
            "scope": {
                "host": host,
                "scheme": scheme
            },
            "results": module_results
        }

    def add_target_result(self, target: str, results: Dict[str, Any]):
        with self.lock:
            self.full_report[target] = self._format_target_output(target, results)

    def save_report(self, all_targets_results: Dict[str, Any]):
        final_report = {
            "reconflux_version": "1.1",
            "report_generation_date": datetime.utcnow().isoformat() + "Z",
            "targets_scanned": len(all_targets_results),
            "targets": all_targets_results,
        }

        with open(self.output_filename, "w", encoding="utf-8") as f:
            json.dump(final_report, f, indent=4, ensure_ascii=False, default=default_converter)

        print(colored(f"\n[+] Relatório salvo: {self.output_filename}", "green", attrs=["bold"]))
