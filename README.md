# pcapng ⇄ TSV: выгрузка полей трафика и пересборка pcapng

Проект превращает захват трафика (pcap/pcapng) в таблицу полей (TSV) и обратно собирает из таблицы синтетический pcapng. Набор полей основан на том, что использует Kitsune, плюс поля для корректной сборки TCP.

## Требования

- Python 3.10+ и [uv](https://docs.astral.sh/uv/)
- `tshark` (Wireshark CLI): `sudo apt install tshark` (Linux) или `brew install --cask wireshark` (macOS)
- `scapy` ставится автоматически через uv

```bash
uv sync        # создаёт .venv и ставит зависимости из pyproject.toml / uv.lock
```

## Структура

```
data/                         # входные и выходные файлы
scripts/
  pcap_to_tsv.py              # pcap/pcapng -> TSV, все пакеты и все поля
  pcap_to_tsv_only_tcp.py     # pcap/pcapng -> TSV, только Ethernet/IPv4/TCP
main.py                       # TSV -> pcapng (синтетическая сборка)
```

## Скрипты

| Скрипт | Что делает |
|---|---|
| `pcap_to_tsv.py` | Запускает tshark и сохраняет в `<pcap>.tsv` время, размеры, MAC/IP, порты TCP/UDP, ICMP, ARP, IPv6, VLAN и TCP-поля (флаги, seq/ack, окно, `tcp.hdr_len`, `tcp.len`). |
| `pcap_to_tsv_only_tcp.py` | То же, но фильтр `-Y` оставляет только пакеты со стеком Ethernet → IPv4 → TCP (без ARP, ICMP, UDP, IPv6, VLAN) и только нужные для них колонки. |
| `main.py` | Читает TSV и собирает пакеты через scapy: слои Ether/IP/TCP/UDP/ICMP/ARP, длина добивается до `frame.len`, время берётся из `frame.time_epoch`. Контрольные суммы считаются заново. |

## Использование

```bash
# 1) pcapng -> TSV
uv run scripts/pcap_to_tsv_only_tcp.py data/full.pcapng          # -> data/full.pcapng.tsv
uv run scripts/pcap_to_csv_filter.py data/full.pcapng -o out.tsv --tshark /usr/bin/tshark

# 2) TSV -> pcapng
uv run main.py data/full.pcapng.tsv                              # -> data/full_rebuilt.pcapng
uv run main.py in.tsv -o out.pcapng --payload zero --seed 1
```

## Что восстанавливается, а что нет

- Сохраняется: размеры кадров, MAC/IP, порты, TTL, IP ID, флаги TCP, seq/ack, окно, длина заголовка и payload TCP, порядок и время пакетов (до микросекунды).
- Не сохраняется: содержимое payload (подставляются случайные байты), опции TCP (MSS, window scale, Timestamp и т. п., вместо них NOP), флаги IP (DF/MF).
