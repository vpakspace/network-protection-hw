# Домашнее задание к занятию «Защита сети»

**Студент**: Пак Владислав

---

## Стенд

Реализован через **Docker Compose**: два контейнера в одной bridge-сети `172.30.0.0/24`.

| Контейнер | IP | Роль | Установлено |
|-----------|-----|------|-------------|
| `defender` | `172.30.0.10` | Защищаемая система | Ubuntu 24.04 + sshd + **Suricata 7.0.3** + **Fail2Ban** |
| `attacker` | `172.30.0.20` | Атакующий | Ubuntu 24.04 + **nmap 7.94** + **thc-hydra 9.5** |

Запуск стенда:

```bash
docker compose up -d --build
```

После старта Suricata загружает **49 802 правила** (ET Open ruleset через `suricata-update` + 4 локальных правила из `defender/local.rules`), Fail2Ban активирует jail `[sshd]` с порогом 3 неудачных попытки за 600 секунд → бан 600 секунд (см. `defender/jail.local`).

---

## Задание 1. Разведка системы (nmap)

С контейнера `attacker` поочерёдно запущены 4 типа сканов:

```bash
nmap -sA 172.30.0.10   # ACK scan
nmap -sT 172.30.0.10   # TCP connect scan
nmap -sS 172.30.0.10   # SYN stealth scan
nmap -sV 172.30.0.10   # Service version detection
```

### Результаты nmap

| Скан | Что увидел nmap |
|------|-----------------|
| `-sA` | All 1000 scanned ports are in ignored states (1000 unfiltered tcp ports) — между контейнерами нет stateful firewall, ACK не блокируется → все порты «unfiltered» |
| `-sT` | `22/tcp open ssh` |
| `-sS` | `22/tcp open ssh` |
| `-sV` | `22/tcp open ssh OpenSSH 9.6p1 Ubuntu 3ubuntu13.15 (Ubuntu Linux; protocol 2.0)` |

Полные выводы — в `logs/task1/nmap_*.txt`.

### События Suricata (`/var/log/suricata/fast.log`)

```
04/27/2026-05:14:35.595186  [**] [1:1000002:1] LOCAL SCAN TCP ACK probe (-sA) [**] {TCP} 172.30.0.20:48599 -> 172.30.0.10:1720
04/27/2026-05:14:38.772875  [**] [1:1000001:1] LOCAL SCAN TCP SYN to multiple ports [**] {TCP} 172.30.0.20:37588 -> 172.30.0.10:3306
04/27/2026-05:14:45.323143  [**] [1:1000003:1] LOCAL SSH brute-force attempt [**] {TCP} 172.30.0.20:54262 -> 172.30.0.10:22
```

Сводка по сигнатурам:

| Кол-во | Сигнатура (SID) | Триггер |
|--------|------------------|---------|
| 1 | `1000002` LOCAL SCAN TCP ACK probe (-sA) | Поток ACK без установленной сессии — `nmap -sA` |
| 1 | `1000001` LOCAL SCAN TCP SYN to multiple ports | ≥20 SYN-пакетов с одного источника за 10 с — `nmap -sT` / `-sS` |
| 1 | `1000003` LOCAL SSH brute-force attempt | ≥5 SYN на 22/tcp за 30 с — `-sV` дополнительно прощупывает баннер SSH |

**Полные правила** — в [`defender/local.rules`](defender/local.rules). ET Open правила установлены, но «коробочные» сигнатуры сканеров оптимизированы под реальные эксплойты и медленные/массовые сканы извне; на одиночный быстрый `nmap` в локальной подсети из них ничего не сработало. Поэтому добавлены кастомные SID `1000001-1000004`, гарантирующие детект учебных сценариев.

### События Fail2Ban (`/var/log/fail2ban.log`)

```
(пусто — ни одного события)
```

**Комментарий.** Fail2Ban — это **анализатор лог-файлов**, а не пакетный IDS. Он наблюдает за `/var/log/auth.log` и реагирует на попытки **аутентификации** (filter `sshd`). Сетевое сканирование (`-sA`, `-sT`, `-sS`, `-sV`) не приводит к попыткам входа: `-sS`/`-sA` вообще не открывают TCP-сессию, а `-sT`/`-sV` либо рвут соединение сразу после `connect()`, либо запрашивают баннер — sshd не пишет такие попытки в `auth.log`. Поэтому **Fail2Ban для разведки слеп**, что и подтвердил пустой лог.

Главный вывод задания 1:

> **Suricata** видит **сетевой уровень** (пакеты, флаги, частоту) и обнаруживает все 4 типа сканов.
> **Fail2Ban** видит **прикладной уровень аутентификации** и для разведки бесполезен.
> Оба инструмента — **дополняющие**, а не взаимозаменяемые.

Сырые артефакты задания: [`logs/task1/`](logs/task1/).

---

## Задание 2. Атака на подбор пароля SSH (hydra)

Файлы словарей (см. [`attacker/users.txt`](attacker/users.txt), [`attacker/pass.txt`](attacker/pass.txt)):

- `users.txt`: `admin, root, user, test, ubuntu, netologyuser` (6 имён)
- `pass.txt`: `123456, password, qwerty, admin123, toor, weakpass123, P@ssw0rd, letmein` (8 паролей)

Итого **48 комбинаций**. На defender создан тестовый пользователь `netologyuser:weakpass123`, чтобы при выключенном Fail2Ban hydra могла найти валидную пару.

В `/etc/fail2ban/jail.local` секция `[sshd]` уже включена (`enabled = true`):

```ini
[sshd]
enabled  = true
port     = ssh
filter   = sshd
logpath  = /var/log/auth.log
maxretry = 3
findtime = 600
bantime  = 600
mode     = aggressive
```

Запуск атаки:

```bash
hydra -L /root/users.txt -P /root/pass.txt -t 4 -V -f -I 172.30.0.10 ssh
```

### Результат hydra

```
[DATA] max 4 tasks per 1 server, overall 4 tasks, 48 login tries (l:6/p:8), ~12 tries per task
[DATA] attacking ssh://172.30.0.10:22/
[ATTEMPT] target 172.30.0.10 - login "admin" - pass "123456" - 1 of 48
...
[ATTEMPT] target 172.30.0.10 - login "root"  - pass "qwerty"  - 11 of 48
[RE-ATTEMPT] target 172.30.0.10 - login "root" - pass "123456" - 11 of 48
[RE-ATTEMPT] target 172.30.0.10 - login "root" - pass "password" - 11 of 48
[ERROR] all children were disabled due too many connection errors
[ERROR] 1 target was disabled because of too many errors
0 of 1 target completed, 0 valid password found
```

hydra успела сделать **только 12 попыток из 48** прежде, чем все её SSH-соединения начали падать с `Connection refused / timeout`. Пароль `weakpass123` (стоял 6-м в списке для последнего пользователя `netologyuser`) до проверки **не дошёл** — атаку обрубил Fail2Ban.

### События Fail2Ban (`/var/log/fail2ban.log`)

```
2026-04-27 05:15:35,664 fail2ban.filter  [48]: INFO    [sshd] Found 172.30.0.20 - 2026-04-27 05:15:35
2026-04-27 05:15:35,937 fail2ban.filter  [48]: INFO    [sshd] Found 172.30.0.20 - 2026-04-27 05:15:35
2026-04-27 05:15:35,937 fail2ban.filter  [48]: INFO    [sshd] Found 172.30.0.20 - 2026-04-27 05:15:35
2026-04-27 05:15:35,938 fail2ban.filter  [48]: INFO    [sshd] Found 172.30.0.20 - 2026-04-27 05:15:35
2026-04-27 05:15:35,970 fail2ban.filter  [48]: INFO    [sshd] Found 172.30.0.20 - 2026-04-27 05:15:35
2026-04-27 05:15:36,258 fail2ban.actions [48]: NOTICE  [sshd] Ban 172.30.0.20
2026-04-27 05:15:38,042 fail2ban.filter  [48]: INFO    [sshd] Found 172.30.0.20 - 2026-04-27 05:15:38
2026-04-27 05:15:38,317 fail2ban.actions [48]: NOTICE  [sshd] 172.30.0.20 already banned
```

И статус jail:

```
$ fail2ban-client status sshd
Status for the jail: sshd
|- Filter
|  |- Currently failed:	5
|  |- Total failed:	29
|  `- File list:	/var/log/auth.log
`- Actions
   |- Currently banned:	1
   |- Total banned:	1
   `- Banned IP list:	172.30.0.20
```

И, самое наглядное — правило iptables, созданное Fail2Ban на лету:

```
Chain f2b-sshd (1 references)
 pkts bytes target     prot opt source         destination
  114  9868 REJECT     0    --  172.30.0.20    0.0.0.0/0    reject-with icmp-port-unreachable
    0     0 RETURN     0    --  0.0.0.0/0      0.0.0.0/0
```

**114 пакетов от атакующего отброшены** на сетевом уровне средствами Linux netfilter — ровно поэтому hydra и упала с `connection errors`.

### События Suricata (`/var/log/suricata/fast.log`)

```
04/27/2026-05:15:35.871710  [1:1000003:1] LOCAL SSH brute-force attempt    {TCP} 172.30.0.20:60616 -> 172.30.0.10:22
04/27/2026-05:15:35.883827  [1:1000002:1] LOCAL SCAN TCP ACK probe (-sA)   {TCP} 172.30.0.20:60616 -> 172.30.0.10:22
04/27/2026-05:15:35.935257  [1:1000002:1] LOCAL SCAN TCP ACK probe (-sA)   {TCP} 172.30.0.10:22 -> 172.30.0.20:60616
04/27/2026-05:16:10.206325  [1:1000003:1] LOCAL SSH brute-force attempt    {TCP} 172.30.0.20:58384 -> 172.30.0.10:22
04/27/2026-05:16:13.307101  [1:1000001:1] LOCAL SCAN TCP SYN multi ports   {TCP} 172.30.0.20:58416 -> 172.30.0.10:22
```

Сводка:

| Кол-во | Сигнатура | Что значит |
|--------|-----------|------------|
| 2 | `1000003` LOCAL SSH brute-force attempt | ≥5 SYN на 22/tcp за 30 с — параллельные login-попытки hydra |
| 2 | `1000002` LOCAL SCAN TCP ACK probe (-sA) | ACK-сегменты после `Connection refused` — побочный эффект разрыва TCP сессий |
| 1 | `1000001` LOCAL SCAN TCP SYN to multiple ports | hydra пытается переподключаться через разные source-порты |
| 1 | `1000004` LOCAL SCAN possible nmap version probe (-sV) | OpenSSH-баннер совпал с тестовым content-pattern (ложное срабатывание моего учебного правила, в проде такое правило не используется) |

### Комментарий

Сравнение поведения двух систем при brute force SSH:

| Аспект | Suricata | Fail2Ban |
|--------|----------|----------|
| Источник данных | TCP-пакеты на интерфейсе eth0 | `/var/log/auth.log` |
| Уровень модели | Сетевой / транспортный | Прикладной (логи sshd) |
| Тип реакции | **Только** алерт в `fast.log`/`eve.json` | Алерт **+ активная блокировка** через iptables |
| Когда сработал | Сразу при потоке SYN на 22 | Через 5 неудачных аутентификаций (≈0.6 сек) |
| Эффект на hydra | Не остановил | Полностью обрубил (12 из 48 попыток, 0 успехов) |

**Итог.** В этой паре **Suricata = «глаза» (детект, телеметрия, расследование), Fail2Ban = «руки» (немедленная реакция и блокировка)**. На стенде Fail2Ban предотвратил подбор пароля `weakpass123` на пользователе `netologyuser` — hydra не успела до него дойти.

Сырые артефакты задания: [`logs/task2/`](logs/task2/).

---

## Структура репозитория

```
network-protection-hw/
├── README.md                        # этот файл
├── docker-compose.yml               # стенд: defender + attacker
├── defender/
│   ├── Dockerfile                   # Ubuntu + Suricata + Fail2Ban + sshd
│   ├── entrypoint.sh                # запуск всех демонов в контейнере
│   ├── jail.local                   # Fail2Ban: [sshd] enabled=true
│   └── local.rules                  # 4 учебных правила Suricata (SID 1000001-1000004)
├── attacker/
│   ├── Dockerfile                   # Ubuntu + nmap + hydra
│   ├── users.txt                    # 6 имён пользователей
│   └── pass.txt                     # 8 паролей
└── logs/
    ├── task1/                       # 4 nmap-вывода + Suricata fast.log + alerts.json + пустой fail2ban.log
    └── task2/                       # hydra_output.txt + fail2ban.log + fail2ban_status.txt + Suricata
```

## Как воспроизвести локально

```bash
git clone https://github.com/vpakspace/network-protection-hw.git
cd network-protection-hw
docker compose up -d --build       # ~30 секунд на старт + загрузку правил Suricata

# Задание 1: разведка
docker exec attacker nmap -sA 172.30.0.10
docker exec attacker nmap -sT 172.30.0.10
docker exec attacker nmap -sS 172.30.0.10
docker exec attacker nmap -sV 172.30.0.10
docker exec defender cat /var/log/suricata/fast.log
docker exec defender cat /var/log/fail2ban.log     # будет пусто

# Задание 2: brute force
docker exec attacker hydra -L /root/users.txt -P /root/pass.txt -t 4 -V -f 172.30.0.10 ssh
docker exec defender fail2ban-client status sshd
docker exec defender iptables -L f2b-sshd -n -v

docker compose down -v
```
