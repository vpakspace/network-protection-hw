#!/bin/bash
# Не используем set -e: один опциональный сбой не должен ронять контейнер.

echo "[*] Starting rsyslogd (direct binary, no init script)..."
mkdir -p /var/spool/rsyslog
/usr/sbin/rsyslogd
sleep 1

echo "[*] Starting SSH..."
service ssh start

# Создать каталоги для Suricata, если ещё нет
mkdir -p /var/log/suricata
touch /var/log/auth.log /var/log/fail2ban.log /var/log/suricata/fast.log

# Suricata-update (если есть интернет — подтягиваем ET Open ruleset)
if command -v suricata-update >/dev/null 2>&1; then
    echo "[*] Updating Suricata rules (ET Open)..."
    suricata-update --no-test 2>&1 | tail -5 || echo "[!] suricata-update failed, продолжаем с local.rules"
fi

echo "[*] Starting Suricata in IDS mode on eth0..."
# -s подключает наши правила ДОПОЛНИТЕЛЬНО к suricata.rules из yaml (ET Open).
# Uppercase -S — replace, lowercase -s — append.
suricata -c /etc/suricata/suricata.yaml -i eth0 -s /var/lib/suricata/rules/local.rules -D
sleep 5

if pgrep -f "suricata -c" >/dev/null; then
    echo "[+] Suricata запущена (PID $(pgrep -f 'suricata -c'))"
    grep -E 'signatures processed|Engine started' /var/log/suricata/suricata.log | tail -3
else
    echo "[!] Suricata НЕ запустилась, см. /var/log/suricata/suricata.log"
fi

echo "[*] Starting Fail2Ban..."
service fail2ban start
sleep 2

if pgrep -f fail2ban-server >/dev/null; then
    echo "[+] Fail2Ban запущен"
    fail2ban-client status sshd 2>&1 || true
else
    echo "[!] Fail2Ban НЕ запустился"
fi

echo "[*] ============================================="
echo "[*] Defender готов. Слушает SSH:22, Suricata IDS на eth0."
echo "[*] Logs: /var/log/suricata/fast.log, /var/log/fail2ban.log, /var/log/auth.log"
echo "[*] ============================================="

# Держим контейнер живым и стримим интересные логи
exec tail -F /var/log/suricata/fast.log /var/log/fail2ban.log /var/log/auth.log
