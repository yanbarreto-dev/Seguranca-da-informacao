#!/bin/sh
set -e

# chaves do servidor (host keys) geradas na primeira execução do contêiner
ssh-keygen -A

if [ -n "$LAB_SENHA" ]; then
  # perfil fraco: senha conhecida, SOMENTE para o laboratório
  echo "lab:${LAB_SENHA}" | chpasswd
  echo "root:${LAB_SENHA}" | chpasswd
else
  # perfil endurecido: senha aleatória e desconhecida; o acesso é só por chave
  SENHA_ALEATORIA=$(head -c 32 /dev/urandom | base64)
  echo "lab:${SENHA_ALEATORIA}" | chpasswd
fi

if [ -f /keys/lab.pub ]; then
  install -d -m 700 -o lab -g lab /home/lab/.ssh
  install -m 600 -o lab -g lab /keys/lab.pub /home/lab/.ssh/authorized_keys
fi

exec /usr/sbin/sshd -D -e
