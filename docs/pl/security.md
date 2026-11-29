# Model bezpieczeństwa

Ten dokument podsumowuje model bezpieczeństwa. Instrukcje zgłaszania są w
[`SECURITY.md`](../../SECURITY.md) w katalogu głównym.

**Ten projekt nie jest powiązany, wspierany ani sponsorowany przez Fortinet.**

## Podział procesów

| Proces | Uprawnienia | Rola |
| ------ | ----------- | ---- |
| GUI | Nieuprzywilejowany użytkownik | UI, intencje, przeglądarka systemowa |
| VpnBackend | Ten sam użytkownik | Żądania do pomocnika, SAML, ocenzurowane logi |
| Pomocnik | Root przez polkit | Start/stop wybranego backendu VPN |
| openfortivpn | Własność pomocnika | Tunel SSL VPN i listener SAML |
| strongSwan charon | Własność pomocnika, pakiety dystrybucji | IPsec IKE/ESP; nie w paczce |
| Przeglądarka | Nieuprzywilejowany użytkownik | Strony Entra ID / FortiGate SAML |

GUI nigdy nie działa jako root. Odmawia startu przy UID 0. Dodatkowe prawa do
PPP, tras i DNS należą do pomocnika, nie do procesu Qt.

Akcja polkit: `com.fortigate-vpn-linux-gui.manage-vpn`. Domyślne wartości
paczki to `allow_any=no`, `allow_inactive=no` i `allow_active=yes`.
**Aktywny lokalny** użytkownik pulpitu może uruchomić pomocnika przez
`pkexec` bez hasła administratora. Sesje nieaktywne i wywołania nietlokalne
są odmową. Pomocnik nadal wykonuje uprzywilejowane operacje sieciowe (tunele,
trasy, DNS); to nie jest VPN bez uprawnień. Tę zgodę otrzymują wszyscy
aktywni lokalni użytkownicy stacji. Instalacja i aktualizacja paczki nadal
wymagają uprawnień administratora. GUI nie jest uruchamiane przez pkexec.
Brak reguł sudoers, brak pliku JavaScript `.rules` polkit; openfortivpn nie
jest setuid.

## Budowa polecenia

Argumenty to **lista** z `shell=False`. Brak hasła, ciasteczka i tokenu.
`--trusted-cert` dodawane jest tylko z zwalidowanym SHA-256 jako osobny
element argv. Opt-in Split DNS SSL dodaje wyłącznie dozwolone flagi
`--set-dns=0` i `--pppd-use-peerdns=0`. `--set-dns=1` i `--pppd-use-peerdns=1`
są odrzucane. Pomocnik nie przyjmuje surowego polecenia ani dowolnej ścieżki
wykonywalnej.

Walidacja bramy, portu, odcisku i operacji jest po stronie GUI **oraz** w
pomocniku.

## Przeglądarka i URL

Wyjście procesu jest niewiarygodne. Przed otwarciem URL backend wymaga
http/https i odrzuca javascript/file/data/loopback. Pomocnik emituje
zweryfikowane zdarzenie URL SAML. Nieuprzywilejowane GUI otwiera przeglądarkę.

## Sekrety

Hasła SSL, tokeny SAML i SVPNCOOKIE nie są przechowywane w `profiles.json`.
PSK IPsec i hasło XAuth mogą być zapisane w Secret Service tylko po zgodzie
użytkownika; nigdy w `profiles.json` i bez zapisu jawnego. Skopiowane raporty
diagnostyczne są ocenzurowane i nie mogą zawierać haseł, tokenów, ciasteczek
ani ładunków SAML. Eksport profilu nigdy nie zawiera sekretów. Import odrzuca
pliki z hasłami. Szyfrowany **Backup** (`.fvbackup`) może zawierać zapisany
PSK IPsec i hasło XAuth tylko wewnątrz Argon2id + AES-256-GCM. Hasła SSL,
ciasteczka SAML, tokeny, tokenid i FCT UID nigdy nie są kopiowane. Zobacz
[`backup.md`](backup.md). Otwarcie Diagnostics nie uruchamia pkexec.
`trusted_cert_sha256` to publiczny pin certyfikatu, nie hasło.
Poświadczenia IPsec aplikacji ładują się tylko do prywatnego charon przez
`/run/charon.fvl.vici`, nigdy do systemowego `/run/charon.vici`. Odzyskiwanie
pozostałości nie zabija obcego charon i nie usuwa `/run/charon.pid`.

## Zaufanie

Walidacja certyfikatu nigdy nie jest po cichu wyłączana. Nieznany certyfikat
FortiGate wymaga jawnego **Zaufaj temu certyfikatowi dla tego profilu VPN**.
Anuluj nie zapisuje pinu. Zmiana odcisku nigdy nie jest przyjmowana
automatycznie.

## Czego to wydanie nie robi

- Brak sudo i sudoers.
- Brak dowolnego wykonywania poleceń root przez pomocnika.
- Brak automatycznej instalacji pakietów z GUI. Ubuntu 24.04 używa pakietu
  `.deb` `fortigate-vpn-linux-gui` albo `apt` z repozytorium projektu.
  About pokazuje dostępność GitHub Releases i lokalny kontekst Debian/APT.
  GUI nigdy nie uruchamia `apt`, `sudo` ani `pkexec`, żeby się zaktualizować.
  Kopiowalne polecenia aktualizacji są do uruchomienia przez użytkownika.
- Sprawdzenie aktualizacji używa HTTPS do publicznego API GitHub Releases.
  Nie wysyła tokenów, profili, bram ani telemetrii. Awaria nie oznacza
  dostępnej aktualizacji.
- Klienci APT ufają osobnemu keyringowi z `signed-by=`. `apt-key add` nie jest
  używane. Prywatny klucz podpisu repozytorium nie jest w git.
- GUI samo nie zmienia zapory, tras ani DNS. Pomocnik może nałożyć
  tymczasowy overlay systemd-resolved dla IPsec i opt-in Split DNS SSL;
  nigdy nie edytuje `/etc/resolv.conf`. Split DNS jest fail-closed: błąd
  overlay rozłącza tunel zamiast wycieku zapytań do resolvera LAN. Serwery
  DNS bez trasy przez VPN nie są instalowane na łączu PPP. GUI wysyła
  addytywny obiekt `dns` tylko gdy helper ogłasza `ssl_resolved_dns`.
- Brak sekretów w `profiles.json`. Opcjonalny zapis PSK/XAuth tylko przez
  Secret Service; bez zapisu jawnego.
- Logi są tylko w pamięci; nie są zapisywane na dysk.
- Brak automatycznego zaufania i wyłączania TLS.
- Auto-ponawianie nigdy nie pomija SAML ani walidacji certyfikatu.
- Autostart jest tylko na poziomie użytkownika (`~/.config/autostart/`);
  brak autostartu systemowego i brak automatycznego łączenia VPN przy
  logowaniu.
- Paczka nie zatrzymuje, nie wyłącza i nie rekonfiguruje obcej instalacji
  strongSwan. IPsec aplikacji używa prywatnego gniazda VICI i kończy się
  błędem, gdy UDP/500 lub UDP/4500 jest już zajęte.
