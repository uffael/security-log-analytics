#!/usr/bin/env python3
"""Analisador defensivo de logs de acesso web (formato Apache/Nginx combined).

Detecta sinais comuns de abuso em logs que você possui:
- força bruta / credential stuffing (muitos 401/403 do mesmo IP)
- varredura de caminhos (muitos 404 do mesmo IP)
- padrões de SQL injection e XSS na URL
- user-agents de scanners conhecidos

Gera um resumo no terminal e, opcionalmente, relatório JSON ou CSV.
Somente leitura: nunca altera o log nem faz requisições de rede.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import unquote

LOG_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" '
    r'(?P<status>\d{3}) \S+ "[^"]*" "(?P<ua>[^"]*)"'
)

SQLI_PATTERNS = [
    r"union\s+(all\s+)?select",
    r"'\s*or\s+'?\d+'?\s*=\s*'?\d+",
    r"\bor\s+1\s*=\s*1\b",
    r"sleep\s*\(",
    r"benchmark\s*\(",
    r"information_schema",
    r";\s*(drop|delete|update|insert)\b",
]
XSS_PATTERNS = [
    r"<script",
    r"on(error|load|click)\s*=",
    r"javascript:",
    r"<svg",
    r"<img[^>]+onerror",
]
SCANNER_UAS = ["sqlmap", "nikto", "nmap", "masscan", "zgrab", "dirbuster",
               "gobuster", "hydra", "nessus", "acunetix", "wpscan"]


@dataclass
class Finding:
    tipo: str
    ip: str
    detalhe: str
    ocorrencias: int


def parse_line(line: str) -> dict | None:
    m = LOG_RE.match(line.strip())
    if not m:
        return None
    d = m.groupdict()
    d["status"] = int(d["status"])
    return d


def analyze(entries: list[dict], brute_threshold: int = 10,
            scan_threshold: int = 20) -> list[Finding]:
    findings: list[Finding] = []
    auth_fail: Counter = Counter()
    not_found: Counter = Counter()
    pattern_hits: dict[tuple[str, str], int] = defaultdict(int)
    scanner_hits: Counter = Counter()

    sqli = [re.compile(p, re.I) for p in SQLI_PATTERNS]
    xss = [re.compile(p, re.I) for p in XSS_PATTERNS]

    for e in entries:
        ip, status = e["ip"], e["status"]
        path = unquote(e["path"]).lower()
        ua = e["ua"].lower()

        if status in (401, 403):
            auth_fail[ip] += 1
        if status == 404:
            not_found[ip] += 1
        if any(p.search(path) for p in sqli):
            pattern_hits[("sql_injection", ip)] += 1
        if any(p.search(path) for p in xss):
            pattern_hits[("xss", ip)] += 1
        if any(s in ua for s in SCANNER_UAS):
            scanner_hits[ip] += 1

    for ip, n in auth_fail.items():
        if n >= brute_threshold:
            findings.append(Finding(
                "possivel_forca_bruta", ip,
                f"{n} respostas 401/403 do mesmo IP", n))
    for ip, n in not_found.items():
        if n >= scan_threshold:
            findings.append(Finding(
                "possivel_varredura", ip,
                f"{n} respostas 404 do mesmo IP", n))
    for (tipo, ip), n in pattern_hits.items():
        findings.append(Finding(tipo, ip,
                                f"padrão de {tipo} na URL", n))
    for ip, n in scanner_hits.items():
        findings.append(Finding("scanner_conhecido", ip,
                                "user-agent de ferramenta de varredura", n))

    return sorted(findings, key=lambda f: (-f.ocorrencias, f.tipo, f.ip))


def summarize(entries: list[dict]) -> dict:
    return {
        "total_requisicoes": len(entries),
        "ips_unicos": len({e["ip"] for e in entries}),
        "status": dict(Counter(str(e["status"]) for e in entries)),
        "top_ips": Counter(e["ip"] for e in entries).most_common(10),
        "top_caminhos": Counter(e["path"] for e in entries).most_common(10),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("log", help="arquivo de log (Apache/Nginx combined)")
    ap.add_argument("--brute-threshold", type=int, default=10,
                    help="401/403 por IP para sinalizar força bruta (padrão: 10)")
    ap.add_argument("--scan-threshold", type=int, default=20,
                    help="404 por IP para sinalizar varredura (padrão: 20)")
    ap.add_argument("--json", metavar="ARQUIVO", help="salvar relatório JSON")
    ap.add_argument("--csv", metavar="ARQUIVO", help="salvar achados em CSV")
    args = ap.parse_args(argv)

    path = Path(args.log)
    if not path.is_file():
        print(f"arquivo não encontrado: {path}", file=sys.stderr)
        return 2

    entries, ignored = [], 0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        parsed = parse_line(line)
        if parsed:
            entries.append(parsed)
        elif line.strip():
            ignored += 1

    summary = summarize(entries)
    findings = analyze(entries, args.brute_threshold, args.scan_threshold)

    print(f"Requisições analisadas: {summary['total_requisicoes']} "
          f"({ignored} linhas ignoradas)")
    print(f"IPs únicos: {summary['ips_unicos']}")
    print(f"Status: {summary['status']}")
    if findings:
        print(f"\nAchados ({len(findings)}):")
        for f in findings:
            print(f"  [{f.tipo}] {f.ip} — {f.detalhe} (x{f.ocorrencias})")
    else:
        print("\nNenhum padrão suspeito acima dos limites definidos.")

    if args.json:
        Path(args.json).write_text(json.dumps(
            {"resumo": summary, "achados": [asdict(f) for f in findings]},
            ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\nRelatório JSON salvo em {args.json}")
    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(
                fh, fieldnames=["tipo", "ip", "detalhe", "ocorrencias"])
            writer.writeheader()
            writer.writerows(asdict(f) for f in findings)
        print(f"Achados CSV salvos em {args.csv}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
