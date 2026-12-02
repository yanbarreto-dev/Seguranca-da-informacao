# =====================================================================
#  Entrega 3 - roteiro AUTOMÁTICO do vídeo de evidência (Windows)
#
#  1) Uma vez, antes de gravar:   powershell -ExecutionPolicy Bypass -File .\gravar_video_e3.ps1 -Preparar
#  2) Comece a gravar a tela (Win+Alt+R na Xbox Game Bar, ou OBS)
#  3) Rode:                        powershell -ExecutionPolicy Bypass -File .\gravar_video_e3.ps1
#  4) Pare a gravação quando aparecer "FIM".
#
#  Requisitos: Docker Desktop aberto, Nmap e Python instalados.
#  Tudo roda só em 127.0.0.1 (escopo autorizado em escopo.json).
# =====================================================================
param(
    [switch]$Preparar,          # gera a chave SSH e baixa/constrói as imagens (fora da gravação)
    [int]$Pausa = 4             # segundos de pausa entre os passos (aumente se for narrar)
)

$ErrorActionPreference = "Continue"
Set-Location -Path $PSScriptRoot
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$env:PYTHONIOENCODING = "utf-8"

# Python: "python" ou o lançador "py"
$PY = "python"
if (-not (Get-Command python -ErrorAction SilentlyContinue)) { $PY = "py" }

$ANTES  = "lab/docker-compose.antes.yml"
$DEPOIS = "lab/docker-compose.depois.yml"
$CHAVE  = "lab/ssh/chaves/lab"
# Evita o aviso "REMOTE HOST IDENTIFICATION HAS CHANGED" ao recriar contêineres
$SSHOPT = @("-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=NUL", "-o", "LogLevel=ERROR")

function Titulo($n, $texto) {
    Write-Host ""
    Write-Host ("=" * 78) -ForegroundColor DarkCyan
    Write-Host ("  PASSO {0}  |  {1}" -f $n, $texto) -ForegroundColor Cyan
    Write-Host ("=" * 78) -ForegroundColor DarkCyan
}
function Legenda($texto) { Write-Host ("  >> " + $texto) -ForegroundColor Yellow }
function Cmd($texto)     { Write-Host ""; Write-Host ("PS> " + $texto) -ForegroundColor Green }
function Espera([int]$s = $Pausa) { Start-Sleep -Seconds $s }

function Checar-Requisitos {
    $ok = $true
    foreach ($c in @("docker", "nmap", "ssh", "ssh-keygen", $PY)) {
        if (-not (Get-Command $c -ErrorAction SilentlyContinue)) {
            Write-Host "FALTA: $c (instale e abra um NOVO terminal)" -ForegroundColor Red; $ok = $false
        }
    }
    docker info *> $null
    if ($LASTEXITCODE -ne 0) { Write-Host "O Docker Desktop não está aberto/rodando." -ForegroundColor Red; $ok = $false }
    return $ok
}

# ---------------------------------------------------------------------
if ($Preparar) {
    if (-not (Checar-Requisitos)) { exit 1 }
    if (-not (Test-Path $CHAVE)) {
        Write-Host "Gerando a chave do SSH endurecido. Aperte ENTER duas vezes (sem senha, só laboratório)." -ForegroundColor Yellow
        ssh-keygen -t ed25519 -f $CHAVE -C "lab-entrega3"
    }
    Write-Host "Baixando e construindo as imagens (pode levar alguns minutos na primeira vez)..." -ForegroundColor Yellow
    docker compose -f $ANTES build
    docker compose -f $ANTES pull --ignore-buildable
    docker compose -f $DEPOIS build
    docker compose -f $DEPOIS pull --ignore-buildable
    docker compose -f $ANTES down 2>$null
    docker compose -f $DEPOIS down 2>$null
    Remove-Item -Recurse -Force evidencias/antes/*.xml, evidencias/antes/*.nmap, evidencias/antes/*.gnmap -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force evidencias/depois/*.xml, evidencias/depois/*.nmap, evidencias/depois/*.gnmap -ErrorAction SilentlyContinue
    Write-Host "`nPronto. Agora comece a gravar a tela e rode o script SEM -Preparar." -ForegroundColor Green
    exit 0
}

if (-not (Checar-Requisitos)) { exit 1 }
if (-not (Test-Path $CHAVE)) { Write-Host "Rode primeiro com -Preparar (falta a chave SSH)." -ForegroundColor Red; exit 1 }

Clear-Host
# ---------------------------------------------------------------------
Titulo 1 "Apresentação"
Legenda "Projeto Integrador - Segurança da Informação - UNIT"
Legenda "Equipe: Ian Saulo Barros Fioravante, Yan Felizola e Gustavo Oliveira"
Legenda "Entrega 3: varredura de portas e serviços em laboratório próprio (Docker + Nmap)"
Legenda ("Data/hora da execução: " + (Get-Date -Format "dd/MM/yyyy HH:mm:ss") + "  |  máquina: " + $env:COMPUTERNAME)
Cmd "nmap --version ; docker --version"
nmap --version | Select-Object -First 1
docker --version
Espera 6

# ---------------------------------------------------------------------
Titulo 2 "Autorização e escopo (escopo.json)"
Legenda "Único alvo autorizado: 127.0.0.1 | portas 1-10000 | só TCP | scripts NSE em lista fechada"
Legenda "Serviços NECESSÁRIOS: 8080 (aplicação web) e 2223 (SSH de administração, só chave)"
Cmd "Get-Content escopo.json"
Get-Content escopo.json -Encoding UTF8
Espera 8

# ---------------------------------------------------------------------
Titulo 3 "Trava de escopo: alvo fora da autorização é recusado"
Legenda "Tentativa de varrer 8.8.8.8 (Internet) -> o próprio programa recusa e sai com código 3"
Cmd "$PY varrer.py --fase antes --alvo 8.8.8.8"
& $PY varrer.py --fase antes --alvo 8.8.8.8
Write-Host ("código de saída: " + $LASTEXITCODE) -ForegroundColor Magenta
Espera

# ---------------------------------------------------------------------
Titulo 4 "Laboratório no estado ANTES (superfície de ataque ampla, de propósito)"
Legenda "5 serviços publicados apenas em 127.0.0.1: SSH fraco, SSH admin, nginx, Redis, PostgreSQL"
Cmd "docker compose -f $ANTES up -d --build"
docker compose -f $ANTES up -d --build
Legenda "Aguardando 20 s para o PostgreSQL iniciar..."
Start-Sleep -Seconds 20
Cmd "docker compose -f $ANTES ps"
docker compose -f $ANTES ps
Espera 6

# ---------------------------------------------------------------------
Titulo 5 "Varredura controlada com Nmap (ANTES)"
Legenda "-sT: connect scan, sem privilégios | -Pn -n: sem ping e sem DNS | -p 1-10000: faixa do escopo"
Legenda "-sV: produto e versão | NSE só de inventário: ssh-auth-methods, ssh2-enum-algos, ssh-hostkey,"
Legenda "http-title, http-headers, redis-info  (nenhum script de força bruta ou exploração)"
Cmd "$PY varrer.py --fase antes"
& $PY varrer.py --fase antes
Espera

# ---------------------------------------------------------------------
Titulo 6 "Análise: tabela porta / protocolo / serviço / risco / recomendação"
Cmd "$PY analisar.py --fase antes"
& $PY analisar.py --fase antes
Cmd "Get-Content evidencias/antes/tabela_riscos.md"
Get-Content evidencias/antes/tabela_riscos.md -Encoding UTF8
Legenda "Redis sem senha e PostgreSQL expostos sem necessidade; SSH 2222 aceita senha; nginx mostra versão"
Espera 10

# ---------------------------------------------------------------------
Titulo 7 "SSH na prática: boas práticas de autenticação remota"
Legenda "a) Porta 2223 (endurecido): entra com CHAVE"
Cmd "ssh -i $CHAVE -p 2223 lab@127.0.0.1 hostname"
ssh @SSHOPT -i $CHAVE -p 2223 lab@127.0.0.1 hostname
Espera 3
Legenda "b) Porta 2223 (endurecido): login por SENHA é recusado -> 'Permission denied (publickey)'"
Cmd "ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no -p 2223 lab@127.0.0.1"
ssh @SSHOPT -o BatchMode=yes -o PreferredAuthentications=password -o PubkeyAuthentication=no -p 2223 lab@127.0.0.1 hostname
Espera 3
Legenda "c) Porta 2222 (fraco): ACEITA senha -> esse é o achado."
Legenda "   Quando pedir a senha, digite:  lab123   (o comando 'hostname' roda e a sessão fecha sozinha)"
Cmd "ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no -p 2222 lab@127.0.0.1 hostname"
ssh @SSHOPT -o PreferredAuthentications=password -o PubkeyAuthentication=no -p 2222 lab@127.0.0.1 hostname
Espera 3
Legenda "Diferenças de configuração (fraco x endurecido):"
Cmd "Select-String sshd_config.* (PasswordAuthentication, PermitRootLogin, AuthenticationMethods, AllowUsers, MaxAuthTries)"
Select-String -Path lab/ssh/sshd_config.fraco, lab/ssh/sshd_config.endurecido `
    -Pattern '^(PasswordAuthentication|PermitRootLogin|AuthenticationMethods|AllowUsers|MaxAuthTries)' |
    ForEach-Object { "{0,-24} {1}" -f $_.Filename, $_.Line }
Espera 8

# ---------------------------------------------------------------------
Titulo 8 "Correção: redução da superfície de ataque (estado DEPOIS)"
Legenda "Remove SSH com senha, deixa Redis e PostgreSQL só na rede interna, nginx sem versão + cabeçalhos"
Cmd "docker compose -f $ANTES down"
docker compose -f $ANTES down
Cmd "docker compose -f $DEPOIS up -d --build"
docker compose -f $DEPOIS up -d --build
Start-Sleep -Seconds 10
Cmd "docker compose -f $DEPOIS ps"
docker compose -f $DEPOIS ps
Cmd "$PY varrer.py --fase depois"
& $PY varrer.py --fase depois
Espera

# ---------------------------------------------------------------------
Titulo 9 "Reteste e comparativo ANTES x DEPOIS"
Cmd "$PY analisar.py --fase depois"
& $PY analisar.py --fase depois
Cmd "$PY analisar.py --comparar"
& $PY analisar.py --comparar
Legenda "Portas expostas caíram de 5 para 2 (só as necessárias). Risco residual: HTTP ainda sem TLS."
Espera 10

# ---------------------------------------------------------------------
Titulo 10 "Testes automatizados e encerramento"
Cmd "$PY -m unittest"
& $PY -m unittest 2>&1 | Select-Object -Last 4
Cmd "docker compose -f $DEPOIS down"
docker compose -f $DEPOIS down
Legenda "Limitações: varredura em loopback, só TCP, versão do Nmap é estimativa por banner."
Legenda "Referências: OWASP Top 10:2025 (A02), ASVS 5.0 (V13, 12.1.1), ISO/IEC 27002 (8.8, 8.20, 8.21), NIST CSF 2.0"
Legenda "Evidências reais salvas em .\evidencias\ (antes, depois e comparativo_antes_depois.md)"
Write-Host ""
Write-Host "  FIM - pode parar a gravação." -ForegroundColor Cyan
