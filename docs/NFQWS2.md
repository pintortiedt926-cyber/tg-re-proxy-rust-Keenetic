# Совместимость `tg-re-proxy-rs` с NFQWS2, PBR и fastpath на KeeneticOS

Этот документ описывает совместную работу `tg-re-proxy-rs` и `nfqws/nfqws2-keenetic` (проверено по коду `fb0f1a65a930d4d5e4873e2b2203826fa97d5e32`, MIT) **без автоматического изменения чужих правил или конфигураций**.

## 1. Почему правила не конфликтуют по умолчанию

| Компонент | Таблицы / цепочки | Хук NDM | Метки `fwmark`/`connmark` |
|---|---|---|---|
| `nfqws2-keenetic` | `mangle`: `nfqws_post` (`POSTROUTING`), `nfqws_pre` (`INPUT`, `FORWARD`); `nat`: `nfqws_nat` (`POSTROUTING` UDP) | `100-nfqws2.sh` (`mangle`, `nat`) | `0x20000000` (exclude), `0x40000000` (processed), `0x0fffffff` (Keenetic PBR mask) |
| `tg-re-proxy-rs` | `nat`: `TG_RE_PROXY_PRE` (`PREROUTING -i <LAN>`); `filter`: `TG_RE_PROXY_IN` (`INPUT --dport 1444`) | `110-tg-re-proxy-rs.sh` (`nat`, `filter`) | `0x10000000` (`SO_MARK` на исходящих сокетах прокси) |

Ключевые свойства:
1. **Разные цепочки и хуки**: `tg-re-proxy-rs` работает в `nat/PREROUTING` (только входящий трафик с LAN-интерфейсов) и `filter/INPUT` (только защита порта `1444` от WAN). `nfqws2` работает в `mangle/POSTROUTING`, `mangle/INPUT`, `mangle/FORWARD` и `nat/POSTROUTING`.
2. **Непересекающиеся биты `SO_MARK`**:
   - Keenetic PBR (политики маршрутизации): младшие 28 бит (`0x0fffffff`).
   - `tg-re-proxy-rs`: бит `0x10000000` (`TG_RE_PROXY_SO_MARK=0x10000000`).
   - `nfqws2`: биты `0x20000000` (exclude) и `0x40000000` (processed).
3. **Идемпотентная очистка**: `scripts/firewall.sh stop` и `scripts/uninstall.sh` удаляют **только** переходы на `TG_RE_PROXY_*` и сами цепочки `TG_RE_PROXY_*` (или таблицу `inet tg_re_proxy`). Команды `iptables -F` и очистка чужих таблиц запрещены.
4. **Нет петли перенаправления (redirect loop)**: исходящие TCP-соединения самого `tg-re-proxy-rs` (к `149.154.167.220:443`, к CF-шлюзам или при прямом TCP fallback) проходят цепочку `OUTPUT`, а не `PREROUTING -i <LAN>`, и дополнительно помечаются `SO_MARK=0x10000000`.

## 2. Поток пакета при совместной работе с NFQWS2

1. **Обычный сайт (не подсеть Telegram)**: проходит `TG_RE_PROXY_PRE` без совпадения → маршрутизируется как обычно → обрабатывается `nfqws2` в `mangle/POSTROUTING` без изменений.
2. **Telegram MTProto с LAN-клиента**:
   - В `nat/PREROUTING -i br0` попадает в `TG_RE_PROXY_PRE` и перенаправляется (`REDIRECT`) на локальный порт `1444` (`tg-re-proxy-rs`).
   - Поскольку соединение локально терминируется на роутере (не уходит на WAN через `FORWARD`), клиентский MTProto-поток **не** попадает в `nfqws_post` на `-o <WAN>`.
   - Далее сам `tg-re-proxy-rs` открывает исходящее TLS/WebSocket-соединение к `149.154.167.220:443` (SNI `kws2.web.telegram.org` / `kws4.web.telegram.org`) или к явно настроенному CF-шлюзу.
   - **Внимание**: это *исходящее* TLS-соединение самого роутера проходит `mangle/POSTROUTING -o <WAN>` и *может* попасть под `nfqws2` (как обычный порт 443).

## 3. Когда и какие узкие исключения нужны для NFQWS2

**Не отключайте NFQWS2 глобально.** Если на вашем провайдере агрессивная стратегия desync в `nfqws2` ломает TLS handshake прокси к `kws*.web.telegram.org` или к вашему CF Worker:

1. **Рекомендуемое узкое исключение по доменам** — добавить вручную в `/opt/etc/nfqws2/lists/exclude.list` (без правки чужих конфигов скриптами `tg-re-proxy-rs`):
   ```text
   web.telegram.org
   # и при использовании личного CF Worker / домена:
   # your-worker.example.org
   ```
   После добавления перезапустите `nfqws2`: `/opt/etc/init.d/S51nfqws2 restart`.
2. **Альтернатива по метке `SO_MARK` (только при необходимости и ручной проверке)**: если нужно исключить из `nfqws2` *исключительно* исходящие пакеты процесса `tg-re-proxy-rs` (оставив весь остальной трафик LAN и роутера под NFQWS2), убедитесь, что `TG_RE_PROXY_SO_MARK=0x10000000` включён, и проверьте поведение до/после:
   - `tg-re-proxy-rs` метит свои исходящие сокеты до `connect()`, начиная с самого первого `SYN`.
   - Если `nfqws2` наоборот *помогает* пробивать TLS до `149.154.167.220:443` на вашем провайдере — исключение добавлять **не нужно**.

## 4. Политики маршрутизации (PBR / VPN) на KeeneticOS

- Входящий TCP-трафик Telegram от LAN-клиента, перехваченный `nat/PREROUTING`, завершается локально на роутере (`tg-re-proxy-rs`).
- Исходящее соединение от `tg-re-proxy-rs` идёт по **основной таблице маршрутизации роутера** (обычно основной WAN), если на роутере не задана отдельная политика для локального трафика.
- Если у вас есть устройства в отдельной VPN-политике, для которых Telegram уже работает через VPN и перехватывать их не нужно:
  - ограничьте перехват конкретным LAN-мостом (`LAN_IFACES="br0"`), или
  - на этапе пилотной проверки используйте `TEST_CLIENT_IPS="<ip-устройства>"`.

## 5. Fastpath / аппаратное ускорение (PPE / HWNAT / Software Flow Offload)

- На KeeneticOS аппаратное ускорение (HWNAT/PPE/ntce) ускоряет *транзитные* (`FORWARD`) потоки, прошедшие начальную установку `conntrack`.
- `REDIRECT` в `nat/PREROUTING` переводит первый `SYN`-пакет Telegram в локальный стек (`INPUT`), поэтому перехваченные TCP-сессии Telegram терминируются на CPU роутера и не сбрасываются в транзитный HWNAT-bypass.
- Остальные потоки (обычные сайты, IPTV, торренты, локальный трафик) продолжают работать с прежним ускорением.
- Тем не менее на реальном Keenetic после включения сервиса **обязательно** проверьте, что пакеты Telegram реально попадают в счётчики `iptables -t nat -L TG_RE_PROXY_PRE -nv` (если на конкретной прошивке FastPath/SFE обходит `nat/PREROUTING` для уже установленных соединений, закройте/перезапустите клиент Telegram или выполните проверку с нового подключения).

## 6. IPv6 и риск обхода прокси

- По умолчанию `IPV6_REDIRECT=0`: если провайдер выдаёт IPv6, а на роутере отсутствует `ip6table_nat` / `xt_REDIRECT`, клиенты Telegram (особенно Android/iOS) могут подключаться к адресам `2001:67c:4e8::/48`, `2001:b28:f23c::/48` и т. д. в обход IPv4-прокси.
- `tg-re-proxy-rs` **никогда** не отключает IPv6 глобально на роутере.
- Если `scripts/doctor.sh` показывает `ip6tables_nat_readable: yes`, включите `TG_RE_PROXY_HOST_V6=::` и `IPV6_REDIRECT=1` в `/opt/etc/tg-re-proxy-rs/config.env`.
- Если ядро KeeneticOS не поддерживает `ip6table_nat`, это явно фиксируется предупреждением при запуске `firewall.sh`.
