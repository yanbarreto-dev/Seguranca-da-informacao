# Termo de autorização e escopo — Entrega 3

**Projeto:** Projeto Integrador · Segurança Aplicada ao Desenvolvimento
**Equipe:** Ian Saulo Barros Fioravante, Yan Felizola, Gustavo Oliveira

## Declaração

Os integrantes da equipe são os proprietários do ambiente descrito abaixo e autorizam, para fins didáticos, a descoberta de portas e serviços aqui especificada.

| Item | Definição |
|---|---|
| Alvo autorizado | `127.0.0.1` (máquina própria; contêineres do laboratório publicados apenas em loopback) |
| Portas | 1 a 10000, protocolo TCP |
| Ferramenta | Nmap |
| Scripts NSE | `ssh-auth-methods`, `ssh2-enum-algos`, `ssh-hostkey`, `http-title`, `http-headers`, `redis-info` |
| Período | 25/11/2026 a 02/12/2026 |

## Proibido

- Varrer qualquer endereço fora do alvo autorizado.
- Força bruta, exploração de vulnerabilidades ou negação de serviço.
- Usar dados ou credenciais reais.

## Aplicação no código

`varrer.py` lê `escopo.json` e **recusa** qualquer alvo que não seja um IP único da lista `alvos_permitidos`, além de usar somente os scripts permitidos.
