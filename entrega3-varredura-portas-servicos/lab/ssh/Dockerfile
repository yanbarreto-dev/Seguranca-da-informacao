FROM ubuntu:24.04

# fraco = configuração padrão insegura (laboratório); endurecido = boas práticas
ARG SSHD_PROFILE=fraco

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd \
 && useradd -m -s /bin/bash lab \
 && sed -i 's@session\s*required\s*pam_loginuid.so@session optional pam_loginuid.so@' /etc/pam.d/sshd

COPY sshd_config.${SSHD_PROFILE} /etc/ssh/sshd_config
COPY entrypoint.sh /entrypoint.sh

# remove CRLF caso o repositório tenha sido clonado no Windows
RUN sed -i 's/\r$//' /etc/ssh/sshd_config /entrypoint.sh && chmod 755 /entrypoint.sh

EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
