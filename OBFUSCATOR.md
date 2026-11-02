# AmneziaWG + wg-obfuscator

Форк [amneziawg-android](https://github.com/amnezia-vpn/amneziawg-android), в который встроен протокол
[ClusterM/wg-obfuscator](https://github.com/ClusterM/wg-obfuscator) v1.6. Приложение подключается к
серверу wg-obfuscator напрямую: отдельное приложение-обфускатор и локальный прокси на `127.0.0.1` не нужны.

Ставится рядом с официальным AmneziaWG (идентификатор `org.amnezia.awg.obfs`).

## Конфиг

Три новые строки в секции `[Interface]`:

```ini
[Interface]
PrivateKey = ...
Address = 10.8.0.6/24
MTU = 1380
ObfuscatorKey = ключ_с_сервера       # пусто или нет строки — обфускация выключена
ObfuscatorMasking = STUN             # NONE (по умолчанию) или STUN
ObfuscatorMaxDummy = 4               # 0..1024, по умолчанию 4

[Peer]
PublicKey = ...
Endpoint = 203.0.113.5:17379         # порт ОБФУСКАТОРА на сервере, не WireGuard
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
```

Те же поля есть в редакторе туннеля, блок «wg-obfuscator».

Можно импортировать (файлом или QR) и склейку из двух конфигов, которые выдаёт сервер:
WireGuard-конфиг с `Endpoint = 127.0.0.1:13255` и конфиг обфускатора с секцией `[main]`
(`source-lport`, `target`, `key`, `masking`). Приложение само перенесёт `key`, `masking`,
`max-dummy` в поля Obfuscator* и заменит локальный Endpoint на `target` сервера.

Два QR-кода WireGuard Obfuscator Easy сканируются по очереди, в любом порядке:
- сначала WireGuard, потом обфускатор — настройки обфускатора добавятся в уже сохранённый туннель,
  у которого Endpoint указывает на `127.0.0.1:<source-lport>`;
- сначала обфускатор, потом WireGuard — приложение запомнит первый код (на 15 минут) и объединит
  его со вторым при сохранении.

- `ObfuscatorKey` — тот же ключ, что `key` на сервере. 1–255 символов, без `#` и `=`.
- `ObfuscatorMasking` — `STUN` работает с сервером в режиме `STUN` или `AUTO`; `NONE` — с `AUTO` или `NONE`.
- `ObfuscatorMaxDummy` — сколько случайных байтов добавлять к пакетам данных (`max-dummy` на сервере
  влияет только на его собственные ответы, совпадать не обязано).

Обфускация AmneziaWG (`Jc`, `S1`–`S4`, `H1`–`H4`, `I1`–`I5`, `HeaderProtectionKey` и т. п.) с
wg-obfuscator несовместима: серверный обфускатор распознаёт только стандартные заголовки WireGuard.
Приложение не даст сохранить конфиг, где включено и то и другое. Нейтральные значения
(`Jc = 0`, `H1 = 1` … `H4 = 4`) допустимы.

Работает только userspace-бэкенд (режим без root, он по умолчанию).

## Как это устроено

`tunnel/tools/libwg-go/obfs` — порт `obfuscation.h`/`masking_stun.c` на Go в виде обёртки над
`conn.Bind` из amneziawg-go: исходящие пакеты кодируются (XOR-поток от ключа, байт версии, случайная
добавка, при `STUN` — обёртка в STUN Data Indication и Binding Request перед рукопожатием и каждые 10 с),
входящие — раскодируются. Java передаёт настройки строками `obfuscator_*` в UAPI-конфиге, Go вырезает
их до `IpcSet`.

Совместимость проверена против настоящего wg-obfuscator v1.6 (C): рукопожатие и TCP-трафик через
сервер в режимах NONE/AUTO, STUN/AUTO, STUN/STUN, NONE/NONE; неверный ключ и NONE против
принудительного STUN корректно не подключаются; на проводе нет ни одного пакета с заголовком WireGuard.

## Лицензия

Код wg-obfuscator распространяется под GPL-3.0, поэтому этот форк в целом — GPL-3.0
(исходный amneziawg-android — Apache-2.0, совместим с GPL-3.0).
