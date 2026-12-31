# User List — alpha-0.3.9

**Etap dostarczony w alpha-0.3.12:** [Limits](LIMITS.md) dodaje konfigurowalne limity sesji/użytkowników wspólne dla ADC/ADCS, ograniczone limitem połączeń. SessionManager transakcyjnie sprawdza pojemność; LoginHub odrzuca pełny rejestr przed przygotowaniem powitania/listy przez ISTA 211 i własne IQUI. Rezerwacje closing liczą się aż do sprzątania. Starsze opisy zachowują zakres historyczny.

Etap powstał z main `b191141ad1cfa5a6a915945b5a934fe82640340e` po scaleniu alpha-0.3.8 User Login. Poprzednie etapy są już obecne. Gałąź alpha-0.3.9 zachowuje main/historię i nie jest scalana automatycznie.

## Synchronizacja początkowa

`adc::UserList` przygotowuje samodzielny `InitialUserList`: IINF huba, BINF każdego aktualnie publicznego użytkownika w rosnącej kolejności lokalnego SessionId i własny BINF dołączającego na końcu. Pożycza SessionManager i zaufany callback zwracający zwalidowane ClientInfo danego połączenia. Nie posiada trwałego rejestru, gniazd, kolejki, zegara ani poświadczeń. Wywołujący pozostaje w wątku reaktora i nie modyfikuje stanu przez callback. Manager/źródła muszą istnieć przez czas przygotowania; plan posiada własne komunikaty i przeżywa zmianę źródeł.

[Protokół ADC](https://adc.sourceforge.io/ADC.html) używa publicznych INF i QUI do informacji o użytkownikach i odejściach. Własny INF jako znacznik i kolejność FIFO zachowują dotychczasowe logowanie gości; nie dodano polecenia ani rozszerzenia resynchronizacji. UserLogin nadal odpowiada za rejestrację/gotowość, LoginHub za rzeczywiste wysyłanie.

`SessionManager::public_users(after, limit)` zwraca tylko identyfikatory identified/ready w kolejności rosnącej, ściśle za kursorem. Nie kopiuje User/profilu. Limit wynosi 1–256 (domyślnie 64); błędny rzuca invalid_argument. Pomija accepted/negotiating/closing/closed. UserRegistry nadal rezerwuje klucze closing/closed do usunięcia; publiczne członkostwo i liczba rezerwacji są różne. Strony są niezależnymi odczytami jednego właściciela, nie transakcją między wątkami.

UserList odczytuje strony po 256 ID aż do końca listy. Każda strona scala indeksy sesji zidentyfikowanych i gotowych według rosnących ID, zaczynając tuż za kursorem. Hub tworzy wpis podczas identyfikacji, przenosi ten sam węzeł do indeksu gotowych sesji po zakończeniu powitania i usuwa go przy zamykaniu. Lista administracyjna odczytuje bezpośrednio indeks gotowych sesji. Hub zwalnia rezerwacje SID, CID i nicka później, podczas sprzątania.

## Walidacja i limity

`prepare(joining, client, lookup, available_wire_bytes)` wymaga negocjującego modelu, stanu protokołu SYNCHRONIZING po zatwierdzeniu tożsamości, poprawnego niezerowego SID i zweryfikowanego publicznego CID oraz nicka. Własny SID/CID/nick nie może być już zarezerwowany. Źródłowy SID, CID i nick w zwalidowanych metadanych istniejącego wpisu muszą odpowiadać tożsamości w rejestrze. Brakujące, nieaktualne lub obce metadane powodują odrzucenie całego planu.

Publiczne ramki pochodzą z ClientInfo::public_message. Zachowują zwalidowane pola ADC, np. adresy i deklaracje połączeń, a pomijają PID i nieznane pola. Sam profil User utraciłby te dane. Lista nie zawiera surowych buforów, haseł/PAS ani uprawnień kont. Nadal obowiązują limity tekstu/pól i serializacja ADC.

Builder serializuje każdy komunikat i liczy bajty UTF-8 po ucieczce znaków, wraz z LF. Budżet obejmuje cały zestaw ramek INF aż do własnego INF klienta. Obejmuje także INF huba, chyba że trafił do kolejki podczas negocjacji PING, oraz INF bota poleceń, gdy jest włączony. Dokładny rozmiar mieści się w budżecie, a limit o bajt mniejszy powoduje odrzucenie planu. Właściciel wyjścia podaje mniejszą z wartości pozostałego budżetu klienta i huba. Przygotowanie nie zmienia kolejek, rezerwacji ani modeli sesji. Błędy to invalid_state, invalid_identity, inconsistent_source i output_limit. Błąd alokacji przekazuje bad_alloc i niszczy częściowy plan.

Komunikaty i ID w samodzielnym planie są ograniczone limitem sesji (najwyżej 65535) i przekazanym budżetem. Plan zachowuje zmierzone kodowanie. Obiekty, ciągi i wektory zajmują dodatkową pamięć poza zakodowanymi bajtami.

## Synchronizacja i publikacja

LoginHub przygotowuje komplet ramek INF powitania z uwzględnieniem pozostałego budżetu wyjścia klienta i huba oraz ramki INF bota, gdy jest włączony. Umieszcza zakodowane ramki w kolejce, rejestruje sesję przez UserLogin, nalicza zajęte bajty i publikuje dołączenie. Przekroczenie budżetu zamyka połączenie przed rejestracją i publikacją. Jeśli zapis do kolejki lub rejestracja się nie powiedzie, hub usuwa dodane ramki.

Dołączenia, aktualizacje i odejścia po przygotowaniu listy trafiają za własny INF odbiorcy w kolejności FIFO. Odbiorca widzi zwolnienie nicka przed jego ponownym użyciem. Lista pomija sesję, która była już w trakcie zamykania w momencie przygotowania. Jej późniejszy IQUI dostają tylko sesje przyjęte wcześniej. Częściowy zapis zachowuje początek kolejki. UserLogin oznacza gotowość po zapisaniu końcowego LF własnego INF. Następnie hub podejmuje próbę wysłania opcjonalnych wiadomości powitalnych.

Nie dodano zależności, migracji SQL, pól JSON API, funkcji WebAdmin ani tłumaczeń runtime. Domyślny EN/US UTF-8 i istniejące languages/us/languages/pl pozostają. Konta, zdalne API list, polecenia resynchronizacji, rozproszone snapshoty i czat/wyszukiwanie/transfery pozostają planami.

## Weryfikacja

`users.list` sprawdza wybór identified/ready, pomijanie pending/closing/closed, kursory/limity ID, deterministyczną kolejność, własny INF na końcu, brak pól prywatnych, zachowanie pól ADC, dokładny budżet, brakujące/nieaktualne źródła, własność komunikatów i więcej niż jedną stronę (260 użytkowników). Ograniczona kampania alokacji C++ potwierdza brak zmian modeli/rejestrów i możliwość ponowienia; nie wstrzykuje błędów alokatora C ani systemu. Testy UserLogin nadal sprawdzają ochronę przed publikacją i sprzątanie przy błędzie/przepełnieniu.

`users.list.process` porównuje rzeczywiste mapy klientów przy nakładających się dołączeniach ADC/ADCS, uporządkowanych znacznikach aktualizacji, polskiej zmianie nicka, anulowaniu pola, liście późniejszego gościa, odejściu i reconnect z tym samym CID/nowym SID. Oba kierunki transportów osiągają zgodność bez starego SID i powtórzonego CID. Rzeczywisty ncdc ADC/ADCS loguje się przy działającym obserwatorze, pokazuje dwóch użytkowników i dostaje go na początkowej liście; przy reconnect obserwator odbiera właściwe quit/join z niezmienionym CID. Lokalne wyniki i ograniczenia opisuje [TESTING.md](TESTING.md).
