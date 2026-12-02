"""
Painel web de demonstração (usado no vídeo de evidência).

    python painel_demo.py      ->  http://127.0.0.1:8000

Sobe as DUAS versões da NotasAPI no mesmo servidor, cada uma com seu próprio banco temporário:
    /antes/api/...   -> app_antes  (vulnerável)
    /depois/api/...  -> app_depois (corrigida)
A página faz requisições HTTP reais a essas rotas e mostra a resposta do servidor.
Só escuta em 127.0.0.1. Ferramenta de laboratório: não faz parte da aplicação publicada.
"""
import importlib.util
import json
import os
import secrets
import sqlite3
import tempfile
import time
from pathlib import Path

import jwt
from flask import Flask, jsonify
from werkzeug.middleware.dispatcher import DispatcherMiddleware
from werkzeug.serving import run_simple

RAIZ = Path(__file__).resolve().parent
CHAVE_VAZADA = "notas-api-chave-super-secreta-2026"   # literal que estava em app_antes/app.py


def carregar(versao):
    spec = importlib.util.spec_from_file_location(f"app_{versao}", RAIZ / f"app_{versao}" / "app.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


os.environ.setdefault("NOTAS_SECRET_KEY", secrets.token_urlsafe(48))
TMP = tempfile.mkdtemp(prefix="notas_demo_")
BANCOS = {v: os.path.join(TMP, f"{v}.db") for v in ("antes", "depois")}
APPS = {v: carregar(v).create_app(BANCOS[v]) for v in ("antes", "depois")}

painel = Flask(__name__)


@painel.get("/")
def index():
    return PAGINA


@painel.get("/painel/banco/<versao>")
def banco(versao):
    con = sqlite3.connect(BANCOS[versao])
    linhas = con.execute("SELECT id, usuario, senha_hash FROM usuarios ORDER BY id").fetchall()
    con.close()
    return jsonify([{"id": i, "usuario": u, "senha_hash": h} for i, u, h in linhas])


@painel.get("/painel/token-forjado")
def token_forjado():
    agora = int(time.time())
    return jsonify(token=jwt.encode({"sub": "1", "papel": "admin", "iat": agora, "exp": agora + 600},
                                    CHAVE_VAZADA, algorithm="HS256"))


@painel.get("/painel/arquivo/<nome>")
def arquivo(nome):
    permitidos = {"auditoria_antes": "evidencias/1_auditoria_antes.txt",
                  "auditoria_depois": "evidencias/4_auditoria_depois.txt",
                  "req_antes": "app_antes/requirements.txt", "req_depois": "app_depois/requirements.txt"}
    p = RAIZ / permitidos[nome]
    return jsonify(texto=p.read_text(encoding="utf-8") if p.exists() else "(rode python executar_tudo.py)")


PAGINA = """<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><title>NotasAPI · painel</title>
<style>
 body{font-family:Arial,Helvetica,sans-serif;color:#222b3a;margin:0;background:#fff}
 main{max-width:980px;margin:0 auto;padding:28px 24px 190px}
 nav a{color:#0b3fd6;margin-right:18px;font-size:22px;cursor:pointer;text-decoration:underline}
 h1{font-size:38px;margin:22px 0 6px} h2{font-size:26px;margin:18px 0 8px}
 .selo{display:inline-block;padding:4px 14px;border-radius:6px;color:#fff;font-weight:bold;font-size:20px;vertical-align:middle;margin-left:10px}
 .antes{background:#c0262d}.depois{background:#1d8a3a}
 label{display:block;font-size:22px;margin:12px 0 6px}
 input{width:100%;box-sizing:border-box;font-size:22px;padding:10px;border:1px solid #888;border-radius:3px}
 button{margin-top:16px;background:#3a77d8;color:#fff;border:0;border-radius:5px;font-size:21px;padding:11px 22px;cursor:pointer}
 .linha{display:flex;gap:16px}.linha>div{flex:1}
 #resp{margin-top:20px;border:1px solid #d5d9e0;border-radius:6px;padding:14px 16px;background:#f6f8fb;display:none}
 #status{font-size:22px;font-weight:bold} .ok{color:#1d8a3a}.erro{color:#c0262d}
 pre{white-space:pre-wrap;word-break:break-all;font-size:18px;margin:8px 0 0;max-height:300px;overflow:hidden}
 .sec{display:none} .muted{color:#5b6472;font-size:19px}
 #escuro{display:none;position:fixed;inset:0;background:#101624;color:#e6e9ef;padding:40px 60px 190px;font-family:Arial}
 #escuro h2{color:#f4b400;font-size:30px} #escuro pre{font-size:15.5px;line-height:1.35;color:#e6e9ef;max-height:none}
 table{border-collapse:collapse;width:100%;font-size:19px;font-family:monospace;margin-top:12px}
 td,th{border:1px solid #6b7486;padding:6px 8px;text-align:left} th{background:#263049}
 .verde{color:#6ad07a}.vermelho{color:#ff7a7a}
 #leg{position:fixed;left:0;right:0;bottom:0;min-height:120px;background:#1b2130;border-top:6px solid #f4b400;
      color:#fff;font-weight:bold;font-size:34px;display:none;align-items:center;justify-content:center;text-align:center;padding:14px 60px;box-sizing:border-box}
</style></head><body>
<main>
 <nav><a onclick="ir('inicio')">Início</a><a onclick="ir('cadastro')">Cadastro</a><a onclick="ir('login')">Login</a><a onclick="ir('notas')">Notas</a><a onclick="ir('nota')">Ler nota</a></nav>
 <h1 id="titulo">NotasAPI</h1>
 <div id="sec-inicio" class="sec"><p class="muted" style="font-size:22px">Painel de testes. Cada botão faz uma requisição HTTP real à versão selecionada da API.</p></div>
 <div id="sec-cadastro" class="sec"><label>Usuário</label><input id="c-u"><label>Senha</label><input id="c-s" type="password">
   <button onclick="cadastrar()">Cadastrar</button></div>
 <div id="sec-login" class="sec"><label>Usuário</label><input id="l-u"><label>Senha</label><input id="l-s" type="password">
   <button onclick="entrar()">Entrar</button> <span id="logado" class="muted" style="margin-left:14px"></span></div>
 <div id="sec-notas" class="sec"><div class="linha"><div><label>Título</label><input id="n-t"></div><div><label>Texto</label><input id="n-x"></div></div>
   <button onclick="criar()">Criar nota</button>
   <label style="margin-top:22px">Buscar nas minhas notas</label><input id="b-q"><button onclick="buscar()">Buscar</button></div>
 <div id="sec-nota" class="sec"><label>Id da nota</label><input id="i-id"><button onclick="ler()">Abrir nota</button></div>
 <div id="resp"><div id="status"></div><pre id="corpo"></pre><pre id="cab" class="muted"></pre></div>
</main>
<div id="escuro"><h2 id="e-tit"></h2><div id="e-sub" class="muted" style="font-size:18px"></div><div id="e-corpo"></div></div>
<div id="leg"></div>
<script>
let V='antes', TOKEN=null, QUEM='';
function versao(v){V=v;TOKEN=null;QUEM='';document.getElementById('logado').textContent='';
  document.getElementById('titulo').innerHTML='NotasAPI <span class="selo '+v+'">versão '+v.toUpperCase()+'</span>';}
function ir(s){document.getElementById('escuro').style.display='none';
  document.querySelectorAll('.sec').forEach(e=>e.style.display='none');
  document.getElementById('sec-'+s).style.display='block';document.getElementById('resp').style.display='none';}
function legenda(t){const l=document.getElementById('leg');if(!t){l.style.display='none';return}l.textContent=t;l.style.display='flex';}
async function chamar(m,rota,corpo,tok){
  const h={'Content-Type':'application/json'}; if(tok) h['Authorization']='Bearer '+tok;
  const r=await fetch('/'+V+rota,{method:m,headers:h,body:corpo===undefined?undefined:JSON.stringify(corpo)});
  const txt=await r.text(); let j=null; try{j=JSON.parse(txt)}catch(e){}
  const cab=[]; for(const k of ['access-control-allow-origin','x-content-type-options','content-security-policy','x-frame-options','cache-control'])
     cab.push(k+': '+(r.headers.get(k)??'(ausente)'));
  mostrar(r.status,j??txt,cab); return {s:r.status,j};
}
function mostrar(st,j,cab){const b=document.getElementById('resp');b.style.display='block';
  const s=document.getElementById('status');s.textContent='Resposta do servidor: HTTP '+st;s.className=st<300?'ok':'erro';
  document.getElementById('corpo').textContent=typeof j==='string'?j:JSON.stringify(j,null,2);
  document.getElementById('cab').textContent=cab?('Cabeçalhos:\\n'+cab.join('\\n')):'';}
async function cadastrar(){await chamar('POST','/api/cadastro',{usuario:val('c-u'),senha:val('c-s')});}
async function cadastrarVazio(){await chamar('POST','/api/cadastro',{});}
async function entrar(){const r=await chamar('POST','/api/login',{usuario:val('l-u'),senha:val('l-s')});
  if(r.s==200){TOKEN=r.j.token;QUEM=val('l-u');document.getElementById('logado').textContent='logado como '+QUEM;}}
async function criar(){await chamar('POST','/api/notas',{titulo:val('n-t'),texto:val('n-x')},TOKEN);}
async function buscar(){await chamar('GET','/api/notas?busca='+encodeURIComponent(val('b-q')),undefined,TOKEN);}
async function ler(){await chamar('GET','/api/notas/'+val('i-id'),undefined,TOKEN);}
async function tokenForjado(){const f=await (await fetch('/painel/token-forjado')).json();
  return await chamar('GET','/api/notas',undefined,f.token);}
function decodificar(){const p=JSON.parse(atob(TOKEN.split('.')[1].replace(/-/g,'+').replace(/_/g,'/')));
  mostrar(200,{token_de:QUEM,campos_do_token:p,expira:p.exp?new Date(p.exp*1000).toLocaleTimeString('pt-BR'):'NUNCA (sem exp)'});
  document.getElementById('status').textContent='Conteúdo do token (decodificado no navegador)';}
function val(id){return document.getElementById(id).value}
async function escuro(tit,sub,html){const e=document.getElementById('escuro');e.style.display='block';
  document.getElementById('e-tit').textContent=tit;document.getElementById('e-sub').textContent=sub;document.getElementById('e-corpo').innerHTML=html;}
async function banco(){const d=await (await fetch('/painel/banco/'+V)).json();
  let h='<table><tr><th>id</th><th>usuario</th><th>senha_hash</th></tr>';
  for(const r of d) h+='<tr><td>'+r.id+'</td><td>'+r.usuario+'</td><td>'+r.senha_hash.slice(0,72)+(r.senha_hash.length>72?'…':'')+'</td></tr>';
  escuro('O que fica no banco de dados ('+V+')','SELECT id, usuario, senha_hash FROM usuarios',h+'</table>');}
async function arquivo(nome,tit){const d=await (await fetch('/painel/arquivo/'+nome)).json();
  const t=d.texto.split('\\n').filter(l=>!l.startsWith('# Executado')&&!l.startsWith('[código')).join('\\n')
    .replace(/(\\[Crítica\\][^\\n]*)/g,'<span class="vermelho">$1</span>').replace(/(Total: 0[^\\n]*)/g,'<span class="verde">$1</span>');
  escuro(tit,'',"<pre>"+t+"</pre>");}
function quadro(html){escuro('','',html);}
versao('antes');ir('inicio');
</script></body></html>"""

aplicacao = DispatcherMiddleware(painel.wsgi_app, {"/antes": APPS["antes"], "/depois": APPS["depois"]})

if __name__ == "__main__":
    print("Painel em http://127.0.0.1:8000  (bancos temporários em", TMP, ")")
    run_simple("127.0.0.1", int(os.environ.get("PORTA", "8000")), aplicacao, threaded=True)
