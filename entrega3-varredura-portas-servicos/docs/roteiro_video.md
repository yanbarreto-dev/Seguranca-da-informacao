# Roteiro do vídeo de evidência (cerca de 3 a 4 minutos)

Grave a tela do terminal e leia/improvise o texto de cada passo.

1. **(0:00) Apresentação.** Nomes, disciplina, Entrega 3: varredura de portas e serviços.
2. **(0:20) Escopo.** Abra `escopo.json`: alvo `127.0.0.1`, portas 1-10000, scripts permitidos, serviços necessários (8080 e 2223).
3. **(0:45) Trava de escopo.** Rode `python varrer.py --fase antes --alvo 8.8.8.8` e mostre o "RECUSADO".
4. **(1:00) Laboratório ANTES.** `docker compose -f lab/docker-compose.antes.yml up -d --build` e `ps`.
5. **(1:20) Varredura.** `python varrer.py --fase antes`. Explique `-sT`, `-sV` e os scripts NSE.
6. **(2:00) Análise.** `python analisar.py --fase antes` e mostre `tabela_riscos.md`: Redis crítico, SSH 2222 com senha, PostgreSQL exposto, nginx com versão.
7. **(2:30) SSH na prática.** Os três comandos `ssh` do README: chave entra, senha é recusada no 2223, senha entra no 2222.
8. **(3:00) Correção.** `down` do antes, `up` do depois, `python varrer.py --fase depois`.
9. **(3:30) Comparativo.** `python analisar.py --comparar`: 5 portas → 2, riscos residuais (HTTP sem TLS).
10. **(3:50) Encerramento.** Limitações (loopback, só TCP) e referências (OWASP, ASVS, ISO 27002, NIST CSF).
