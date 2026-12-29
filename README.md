# Security Log Analytics

Ferramenta defensiva em Python (somente biblioteca padrão) que analisa logs
de acesso web no formato Apache/Nginx *combined* e sinaliza padrões de abuso:

- **Possível força bruta** — muitos `401/403` vindos do mesmo IP
- **Possível varredura** — muitos `404` vindos do mesmo IP
- **Padrões de SQL injection e XSS** presentes na URL
- **User-agents de scanners** conhecidos (sqlmap, nikto, gobuster etc.)

É um projeto de **dados aplicados à segurança**: transformar log bruto em
achados priorizados, com saída em JSON/CSV para cruzar com outras fontes
(SQL, Power BI, planilha).

> Uso defensivo, em logs dos seus próprios sistemas. A ferramenta é somente
> leitura: não altera o log e não faz requisições de rede.

## Como usar

Requer Python 3.10+. Sem dependências externas.

```bash
git clone https://github.com/uffael/security-log-analytics.git
cd security-log-analytics

# análise rápida com o log de exemplo
python3 log_analyzer.py sample/access.log

# relatório completo
python3 log_analyzer.py /var/log/nginx/access.log \
  --json relatorio.json --csv achados.csv

# ajustar a sensibilidade
python3 log_analyzer.py access.log --brute-threshold 5 --scan-threshold 50
```

Saída de exemplo:

```text
Requisições analisadas: 43 (0 linhas ignoradas)
IPs únicos: 4
Status: {'200': 6, '401': 12, '404': 25}

Achados (5):
  [possivel_varredura] 198.51.100.23 — 25 respostas 404 do mesmo IP (x25)
  [possivel_forca_bruta] 203.0.113.50 — 12 respostas 401/403 do mesmo IP (x12)
  ...
```

## Testes

```bash
python3 -m unittest discover -s tests -v
```

## Limitações honestas

- Detecção por regra gera **pistas, não veredito**: cada achado precisa de
  análise humana antes de bloquear alguém.
- IPs atrás de NAT/proxy agrupam vários usuários; ajuste os limites.
- Formatos de log diferentes do *combined* precisam de novo parser.
