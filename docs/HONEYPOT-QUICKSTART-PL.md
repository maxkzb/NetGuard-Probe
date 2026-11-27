# NetGuard: pierwsza sesja SSH od połączenia do dowodu

Odbiorca: administrator lub analityk analizujący zdarzenia własnego honeypota.
Narzędzie odpowiada na pytanie: które sesje zawierały tylko połączenie, które
próby logowania, a które przesłane polecenia? Pokazuje uzasadnienie, oryginalne
zdarzenia, notatki i raport. Nie ustala automatycznie, czy przejęto system
produkcyjny. Projekt nie jest powiązany z NASK ani CERT Polska.

## Windows: pobierz, rozpakuj, uruchom

W paczce przenośnej znajdują się `NetGuard.exe` i dwa pliki uruchamiające.
Nie trzeba instalować Pythona, Wiresharka, Dockera ani Npcap.

1. Rozpakuj całą paczkę do katalogu, do którego możesz zapisywać dane.
2. Uruchom `Start-Honeypot-Lab.cmd`. Otworzy się panel i wykona 15 rzeczywistych
   sesji SSH do lokalnego czujnika. Dane nie są wpisywane bezpośrednio do bazy:
   klient SSH komunikuje się z usługą, usługa zapisuje log, a kolektor go odczytuje.
3. Wybierz **Commands submitted** w filtrze wyników i otwórz sesję.
4. Kliknij zdarzenie polecenia, żeby zobaczyć oryginalny JSON, offset pliku i SHA-256.
5. Dodaj notatkę, zmień status, wybierz polski raport i kliknij **View session report**.

Pozostaw okno konsoli otwarte. `Ctrl+C` zatrzymuje usługę, kolektor i panel.
Jeżeli port 8765 jest zajęty, program wybierze wolny port i otworzy właściwy adres.
Nie zamyka innych usług. Wyniki i notatki przetrwają ponowne uruchomienie.

`Start-NetGuard.cmd` otwiera sam panel, bez uruchamiania laboratorium ani
podstawiania demonstracyjnych danych. Podłącz w nim rzeczywisty log Cowrie
przyciskiem **Connect log source**. Podaj pełną ścieżkę do pliku na tym komputerze.
Można też zaimportować istniejący plik JSONL przyciskiem **Import Cowrie log**.

## Co dokładnie jest uruchamiane w wariancie bez Dockera?

Wbudowane laboratorium używa niewielkiego czujnika referencyjnego NetGuard
opartego na bibliotece Paramiko. **To nie jest implementacja Cowrie.** Czujnik
prowadzi rzeczywistą komunikację SSH i emituje zgodny schemat zdarzeń JSON.
Każdy rekord zawiera `producer=netguard-reference-ssh/1.0`.

Czujnik nasłuchuje wyłącznie na `127.0.0.1`, przyjmuje laboratoryjne dane logowania
i udostępnia emulowaną powłokę. Nie wykonuje poleceń systemowych ani pobrań.
Nie udostępnia produkcyjnego konta. Osobne 20 zapytań HTTP to ruch kontrolny
do innej lokalnej usługi; nie jest liczony jako 20 poprawnych odrzuceń klasyfikatora SSH.

Powstają po trzy sesje każdego typu:

| Scenariusz | Wynik | Priorytet |
| --- | --- | --- |
| Połączenie i rozłączenie bez logowania | Connection only | Informacyjny |
| Jedno błędne hasło | Rejected login | Niski |
| Sześć odrzuconych logowań w jednej sesji | Repeated login attempts | Średni |
| Przyjęte logowanie, bez poleceń | Authentication accepted | Średni |
| Przyjęte logowanie i trzy polecenia | Commands submitted | Wysoki |

Przyjęte logowanie oznacza zachowanie honeypota, nie przejęcie prawdziwego
serwera. Reguła powtarzających się prób wymaga pięciu odrzuceń w jednej sesji;
nie wykrywa rozłożonych prób pomiędzy wieloma sesjami.

## Uruchomienie ze źródeł

Panel potrzebuje tylko Pythona 3.10+ i przeglądarki:

```powershell
python run_triage.py --open-browser
```

Wariant SSH wymaga dodatkowo Paramiko:

```powershell
python -m pip install -r requirements-honeypot.txt
python -m lab.run --open-browser
```

Same pomiary, bez pozostawienia działającego serwera:

```powershell
python -m lab.run --check --port 0 --data-dir data/measurement-01
```

Używaj nowego katalogu pomiaru do niezależnej próby. Wynik jest w
`lab-results.json`; oryginalne logi w `sensor/cowrie.json`. Dane z laboratorium
są oddzielone od głównego katalogu dochodzeń. Archiwizuj katalog danych po
zatrzymaniu programu. Rekordy źródłowe mogą zawierać przesłane hasła.

## Właściwy Cowrie

Jeżeli masz już działający sensor Cowrie, wystarczy jego lokalny log JSON:

```powershell
python run_triage.py --cowrie-log "C:\sensors\cowrie.json" --open-browser
```

Opcjonalne środowisko z oficjalnym obrazem Cowrie wymaga uruchomionego Docker Engine:

```powershell
python -m lab.cowrie --open-browser
```

Obraz jest przypięty do konkretnego digestu wersji 3.1.8. SSH udostępniany jest
tylko na losowym porcie localhost, w wewnętrznej sieci Dockera. Skrypt pokazuje
port i przenosi niezmienione bajty logów do kolektora. Konto testowe:
`root`, hasło `netguard-lab-only`. Nie używaj tych danych na prawdziwych systemach.

**Status walidacji:** na komputerze deweloperskim Docker Engine nie uruchomił
się. Konfigurację Compose sprawdzono, ale przebieg z oficjalnym kontenerem
Cowrie nie został lokalnie wykonany. Pomiary wariantu referencyjnego nie są
przedstawiane jako wyniki Cowrie.

## Zakres widoczności i trwałość

Panel odświeża widok sesji co trzy sekundy; kolektor sprawdza pliki co sekundę.
Pauza zachowuje offset, a restart wznawia kolekcję. Odczytywane są kompletne
wiersze zakończone nową linią. Błędne rekordy mają licznik i uzasadnienie;
brak pliku, nadmiarowy rekord lub limit zdarzeń jest widoczny jako stan źródła.

Zmiana pliku lub rotacja rozpoczyna nową generację od offsetu 0. Nieodczytane
rekordy w zastąpionym pliku mogą być poza zakresem kolekcji. Obecny limit to
100 000 przyjętych zdarzeń na bazę, 256 KiB na rekord i 20 MiB na eksport sesji.
Nie ma automatycznego kasowania danych. SHA-256 pozwala sprawdzić zachowane
bajty; nie tworzy podpisanego, odpornego na manipulację łańcucha dowodowego.

To monitor sesji z dostarczonego sensora, a nie automatyczny podsłuch całej sieci
Wi-Fi. Wcześniejsze funkcje analizy PCAP pozostają w zakładce Investigation inbox.
