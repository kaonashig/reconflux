#!/usr/bin/env python3
"""
ReconFlux - ADVANCED Reconnaissance Tool
$> kaonashi@kali > 2025 
""" 
#ReconFlux is an automated reconnaissance and OSINT framework designed to map digital footprints, enumerate assets, and detect potential attack vectors with precision.
#Powered by modular architecture, ReconFlux combines passive intelligence, subdomain discovery, active probing, service fingerprinting, and sensitive-data analysis into a unified workflow—without aiming to exploit targets directly.
#The tool’s purpose is not to provide an instant path to vulnerabilities, but rather to highlight the value of structured recon and information correlation.
#“The most rewarding part is when you extend ReconFlux with your own modules and watch the intelligence unfold.”

import sys
import os
from termcolor import colored
from utils.cli_parser import build_arg_parser
from utils.output_handler import OutputHandler
from utils.http_client import HTTP_CLIENT


ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.append(ROOT)


from modules.passive_scan import PassiveScan
from modules.subdomain_enum import SubdomainEnum
from modules.resource_check import ResourceCheck
from modules.active_scan import ActiveScan
from modules.sensitive_data import SensitiveData

try:
    from modules.censys_scan import CensysScan
    HAS_CENSYS = True
except Exception:
    HAS_CENSYS = False

MODULE_MAP = {
    "passive_scan": PassiveScan,
    "subdomain_enum": SubdomainEnum,
    "resource_check": ResourceCheck,
    "active_scan": ActiveScan,
    "sensitive_data": SensitiveData,
}
if HAS_CENSYS:
    MODULE_MAP["censys_scan"] = CensysScan


def normalize_module_list(module_names):
    """Resolve nomes (case insensitive) e 'all' keyword."""
    if not module_names:
        return []
    lowered = [m.lower() for m in module_names]
    if "all" in lowered:
        return list(MODULE_MAP.values())

    resolved = []
    for name in module_names:
        key = name.lower()
        if key in MODULE_MAP:
            resolved.append(MODULE_MAP[key])
        else:
            print(colored(f"[-] AVISO: Módulo desconhecido ignorado: {name}", "yellow"))
    return resolved


def read_targets_from_file(path):
    with open(path, "r", encoding="utf-8") as f:
        return [line.strip() for line in f if line.strip()]


def main():
    parser = build_arg_parser()
    args = parser.parse_args()

    output_handler = OutputHandler(args.output)

    modules_to_run = normalize_module_list(args.modules)
    if not modules_to_run:
        print(colored("[-] ERRO: Nenhum módulo válido selecionado.", "red"))
        sys.exit(1)

    if args.target:
        targets = [args.target.strip()]
    elif args.input_list:
        targets = read_targets_from_file(args.input_list)
    else:
        print(colored("[-] ERRO: Nenhum alvo fornecido.", "red"))
        sys.exit(1)

    print(colored("--- ReconFlux Framework v1.1 ---", "blue", attrs=["bold"]))
    print(colored("██████╗░███████╗░█████╗░░█████╗░███╗░░██╗███████╗██╗░░░░░██╗░░░██╗██╗░░██╗", "blue", attrs=["bold"]))
    print(colored("██╔══██╗██╔════╝██╔══██╗██╔══██╗████╗░██║██╔════╝██║░░░░░██║░░░██║╚██╗██╔╝", "blue", attrs=["bold"]))
    print(colored("██████╔╝█████╗░░██║░░╚═╝██║░░██║██╔██╗██║█████╗░░██║░░░░░██║░░░██║░╚███╔╝░", "blue", attrs=["bold"]))
    print(colored("██╔══██╗██╔══╝░░██║░░██╗██║░░██║██║╚████║██╔══╝░░██║░░░░░██║░░░██║░██╔██╗░", "blue", attrs=["bold"]))
    print(colored("██║░░██║███████╗╚█████╔╝╚█████╔╝██║░╚███║██║░░░░░███████╗╚██████╔╝██╔╝╚██╗", "blue", attrs=["bold"]))
    print(colored("╚═╝░░╚═╝╚══════╝░╚════╝░░╚════╝░╚═╝░░╚══╝╚═╝░░░░░╚══════╝░╚═════╝░╚═╝░░╚═╝", "blue", attrs=["bold"]))
    print(f"- Alvos: {len(targets)} | Módulos: {[m.__name__ for m in modules_to_run]}")
    print(f"- Threads: {args.threads} | Relatório: {args.output}\n")


    for target in targets:
        print(colored("=" * 60, "cyan"))
        print(colored(f"[*] INICIANDO RECON: {target}", "cyan", attrs=["bold"]))
        print(colored("=" * 60, "cyan"))

        target_results = {}
        shared_data = {}  


        names = [m.__name__ for m in modules_to_run]
        ordered = []
        if "SubdomainEnum" in names and "ActiveScan" in names:
            for m in modules_to_run:
                if m.__name__ == "ActiveScan":
                    continue
                ordered.append(m)

            for m in modules_to_run:
                if m.__name__ == "ActiveScan":
                    ordered.append(m)
        else:
            ordered = modules_to_run

        for ModuleClass in ordered:
            try:
                module_instance = ModuleClass(target, args)
             
                setattr(module_instance, "shared", shared_data)
                results = module_instance.run()

             
                target_results[ModuleClass.__name__] = results

                
                if ModuleClass.__name__ == "SubdomainEnum":
                    
                    resolved = results.get("resolved_subdomains") or {}
                    found = results.get("found_subdomains") or []
                    shared_data["resolved_subdomains"] = resolved
                    shared_data["found_subdomains"] = found

           
                if ModuleClass.__name__ == "PassiveScan":
                    passive = results or {}
                    
                    if "dns_records" in passive.get("results", {}):
                        shared_data["dns_records"] = passive["results"]["dns_records"]

                print(colored(f"  [V] {ModuleClass.__name__} COMPLETO.", "green"))
            except Exception as e:
                print(colored(f"  [X] ERRO em {ModuleClass.__name__}: {e}", "red"))
                target_results[ModuleClass.__name__] = {"error": str(e)}
            print("-" * 40)

        output_handler.add_target_result(target, target_results)

    output_handler.save_report(output_handler.full_report)
    print(colored("[+] ReconFlux finalizado.", "green"))


if __name__ == "__main__":
    main()
