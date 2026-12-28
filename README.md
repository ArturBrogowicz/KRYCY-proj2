# KRYCY-proj2

Narzędzie do analizy ruchu sieciowego (NTA). Wczytuje plik PCAP, dzieli ruch na przepływy i szuka w nich zagrożeń na dwa sposoby: regułami w formacie Sigma oraz modelem uczenia maszynowego. Alerty uzupełnia o kraj i reputację adresu źródłowego, a wynik zapisuje jako raport HTML z interaktywną mapą.

Repozytorium zawiera też generator syntetycznego ruchu, który tworzy dane do treningu i testów.

## Jak to działa

```mermaid
flowchart LR
    G["Generator ruchu"] --> P["Plik PCAP"]
    G --> C["CSV z etykietami"]
    C --> T["Trening modelu"]
    P --> N["Przepływy<br/>(NFStream)"]
    N --> S["Reguły Sigma"]
    N --> M["Model Random Forest"]
    T --> M
    S --> E["Geolokalizacja<br/>i reputacja IP"]
    M --> E
    E --> R["Raport HTML"]
```

1. **Generator** tworzy plik PCAP z normalnymi sesjami HTTP, skanami SYN i atakami webowymi (XSS, SQL injection). Pakiety trafiają tylko do pliku, nie są wysyłane do sieci.
2. **Trening** uczy klasyfikator Random Forest na cechach przepływów, takich jak czas trwania, liczba pakietów i bajtów, porty, protokół i rozmiary pakietów.
3. **Analiza** sprawdza przepływy z pliku PCAP regułami i modelem.
4. **Wzbogacanie** dodaje do alertów kraj i współrzędne z bazy GeoLite2 oraz ocenę adresu z AbuseIPDB.
5. **Raport** pokazuje liczbę przepływów i alertów, mapę źródeł oraz tabelę alertów.

## Struktura repozytorium

```text
KRYCY-proj2/
├── generator/
│   ├── config.py            # parametry symulacji i pule adresów IP
│   ├── packet_builder.py    # budowanie pakietów (Scapy)
│   └── data_generator.py    # zapis PCAP i CSV z etykietami
├── system/
│   ├── main.py              # interfejs wiersza poleceń
│   ├── config.py            # ścieżki i klucz API
│   ├── sigma_detector.py    # detekcja na podstawie reguł
│   ├── ml_model.py          # trening i użycie modelu
│   ├── enrichment.py        # geolokalizacja i reputacja IP
│   └── report_generator.py  # raport HTML
├── resources/
│   ├── rules.yml            # reguły detekcji
│   └── report_template.html # szablon raportu
└── requirements.txt
```

## Instalacja

Potrzebny jest Python 3.11 lub nowszy. W systemie Windows zainstaluj wcześniej sterownik [Npcap](https://npcap.org), którego wymaga NFStream. Jest on też instalowany razem z Wiresharkiem.

```bash
git clone https://github.com/ArturBrogowicz/KRYCY-proj2.git
cd KRYCY-proj2
python3 -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### Geolokalizacja (opcjonalnie)

Pobierz bazę [GeoLite2 City](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data) w formacie MMDB (wymaga darmowego konta MaxMind) i zapisz ją jako `resources/GeoLite2-City.mmdb`. Bez niej kraj w raporcie to „Unknown”, a mapa jest pusta.

### Reputacja adresów IP (opcjonalnie)

Załóż klucz API w serwisie [AbuseIPDB](https://www.abuseipdb.com/) i ustaw go w zmiennej środowiskowej:

```bash
export ABUSEIPDB_KEY="twój_klucz"        # Linux, macOS
$env:ABUSEIPDB_KEY = "twój_klucz"        # Windows PowerShell
```

Klucza nie zapisuj w kodzie. Bez ważnego klucza ocena każdego adresu wynosi 0%.

## Użycie

Wszystkie polecenia uruchamiaj z głównego katalogu repozytorium.

**1. Wygeneruj dane**

```bash
python generator/data_generator.py
```

W katalogu `simulation_data/` powstaną pliki `training_traffic.pcap` i `training_data.csv`.

**2. Wytrenuj model**

```bash
python system/main.py retrain --train-data simulation_data/training_data.csv
```

Polecenie wypisuje macierz pomyłek i zapisuje model w pliku `rf_model.pkl`. Jeśli pominiesz ten krok, analiza użyje tylko reguł.

**3. Przeanalizuj ruch**

```bash
python system/main.py analyze --pcap simulation_data/training_traffic.pcap --rules resources/rules.yml
```

Wynik zostanie zapisany w pliku `report.html`. Do wyświetlenia mapy i stylów potrzebny jest dostęp do internetu.

| Opcja | Znaczenie | Domyślnie |
| --- | --- | --- |
| `--pcap` | plik PCAP do analizy | wymagana |
| `--rules` | plik z regułami; podawaj zawsze, bo domyślna ścieżka nie wskazuje na `resources/` | `rules.yml` |
| `--threshold` | próg prawdopodobieństwa, od którego model zgłasza alert | `0.8` |

## Własne reguły

Reguły dodaje się w `resources/rules.yml`, rozdzielając je linią `---`. Dołączona reguła wykrywa przepływy typowe dla skanowania TCP:

```yaml
title: Suspicious TCP Scan Pattern
detection:
  selection:
    Protocol: 6
    PacketCount|lte: 3
    Bytes|lte: 200
  condition: selection
```

Obsługiwany jest wycinek formatu Sigma:

- pola `SourceIp`, `DestinationIp`, `SourcePort`, `DestinationPort`, `Protocol`, `PacketCount`, `Bytes` oraz nazwy kolumn NFStream,
- równość i modyfikatory liczbowe `lt`, `lte`, `gt`, `gte`,
- jeden blok `selection`, w którym muszą być spełnione wszystkie warunki. Pole `condition` nie jest interpretowane.

Reguła z błędem jest pomijana bez komunikatu.

## Parametry generatora

W `generator/config.py` można zmienić adres atakowanego hosta, liczbę normalnych sesji (600), długość symulacji (1 godzina) oraz pule adresów. Każdy adres z puli atakujących wykonuje jeden atak.

Adresy w pulach są publiczne, dzięki czemu można ustalić ich lokalizację i reputację. Ruch jest w całości sztuczny i nie opisuje rzeczywistych działań z tych adresów.

## Znane ograniczenia

- Model jest uczony wyłącznie na ruchu syntetycznym, więc bardzo dobre wyniki treningu nie mówią o skuteczności na prawdziwym ruchu.
- Treść pakietów nie jest analizowana. Ataki webowe mogą zostać wykryte tylko po cechach przepływu.
- Przepływ wykryty przez regułę i przez model jest liczony jako dwa alerty.
- Tabela w raporcie pokazuje do 3000 ostatnich alertów, choć jej nagłówek mówi o 200.

## Prywatność i bezpieczeństwo

- Analizuj tylko ruch, do którego przechwycenia i badania masz prawo.
- Po ustawieniu klucza adresy źródłowe z alertów są wysyłane do AbuseIPDB.
- Plik `rf_model.pkl` wczytuj tylko z zaufanego źródła, bo format ten może uruchomić dowolny kod.

## Technologie

[NFStream](https://www.nfstream.org/) · [Scapy](https://scapy.net/) · [scikit-learn](https://scikit-learn.org/) · [pandas](https://pandas.pydata.org/) · [Folium](https://python-visualization.github.io/folium/) · [Jinja2](https://jinja.palletsprojects.com/) · [Click](https://click.palletsprojects.com/) · [GeoLite2](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data) · [AbuseIPDB](https://www.abuseipdb.com/)
