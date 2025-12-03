import argparse

def build_arg_parser():
    parser = argparse.ArgumentParser(
        description="ReconFlux - OSINT, Enumeração e Scan Automatizado"
    )

    parser.add_argument("-t", "--target", help="URL/host alvo")

    parser.add_argument("-l", "--input-list", help="Lista de alvos")

    parser.add_argument(
        "-m", "--modules",
        nargs="+",
        required=True,
        help="Módulos a executar (ex: passive_scan sensitive_data censys_scan)"
    )

    parser.add_argument(
        "-o", "--output",
        default="reconflux_report.json",
        help="Arquivo de saída JSON"
    )

    parser.add_argument(
        "--threads",
        type=int,
        default=10,
        help="Threads para módulos paralelizáveis"
    )

    # profundidade do SensitiveData
    parser.add_argument(
        "-sD", "--sensitive-depth",
        dest="sD",
        default="purple",
        choices=["recon", "purple", "spider"],
        help="Profundidade do módulo SensitiveData"
    )

    # throttle
    parser.add_argument(
        "--crawl-delay",
        type=float,
        default=0.6,
        help="Delay entre requisições (default: 0.6s)"
    )

    # limite de URLs
    parser.add_argument(
        "--max-urls",
        type=int,
        default=350,
        help="Número máximo de URLs a visitar"
    )

    # progress bar
    parser.add_argument(
        "--progress",
        action="store_true",
        help="Mostrar barra de progresso"
    )

    # novas flags
    parser.add_argument(
        "--no-cdn",
        action="store_true",
        help="Ativa heurísticas para descoberta de origin (testes diretos em IPs detectados)"
    )

    parser.add_argument(
        "--bruteforce-subs",
        action="store_true",
        help="Ativa brute-force de subdomínios usando wordlist (se fornecida via --wordlist)"
    )

    parser.add_argument(
        "--wordlist",
        help="Caminho para wordlist de subdomínios (usada com --bruteforce-subs)"
    )

    parser.add_argument(
        "--danger-mode",
        action="store_true",
        help="Ativa testes mais agressivos (ex: testes de XSS leve). Use com permissão."
    )

    return parser
