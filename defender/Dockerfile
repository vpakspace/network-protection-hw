FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
        suricata \
        fail2ban \
        openssh-server \
        rsyslog \
        iproute2 \
        iputils-ping \
        net-tools \
        iptables \
        curl \
        ca-certificates \
        python3-pyinotify \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Тестовый пользователь, чтобы hydra мог найти валидную пару из словаря
RUN useradd -m -s /bin/bash netologyuser \
    && echo 'netologyuser:weakpass123' | chpasswd

# SSH: разрешить парольный вход
RUN mkdir -p /var/run/sshd \
    && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config \
    && sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config

# Suricata: слушать на eth0 (контейнерный интерфейс), писать в /var/log/suricata
RUN sed -i 's/^\(\s*-\s*interface:\s*\).*/\1eth0/' /etc/suricata/suricata.yaml

# Конфиг Fail2Ban
COPY jail.local /etc/fail2ban/jail.local

# Дополнительные правила Suricata для гарантированного срабатывания на nmap.
# Кладём в default-rule-path (/var/lib/suricata/rules/), подключаем флагом -S.
RUN mkdir -p /var/lib/suricata/rules
COPY local.rules /var/lib/suricata/rules/local.rules

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 22
CMD ["/entrypoint.sh"]
