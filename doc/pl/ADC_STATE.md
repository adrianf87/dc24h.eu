# ADC State — alpha-0.2.3

alpha-0.9.2 wywołuje profil poleceń huba przez [Bezpieczeństwo ADC](ADC_SECURITY.md) przed sprawdzeniem stanu i sekwencji. `control_message` jest tą samą bramą kierunku, typu i komendy. Składnia argumentów zostaje w parserze.

**Bieżący etap — alpha-0.4.10:** [Chat Configuration](CHAT_CONFIGURATION.md) grupuje startowe ustawienia czatu i dodaje limit odkodowanego tekstu, niezależne przełączniki publicznego/prywatnego/akcji i opcjonalne własne powitanie. Domyślne wartości zachowują działanie; odwracalne odmowy nie omijają walidacji ani Anti-Flood.

**Etap dostarczony w alpha-0.4.9:** [Anti-Flood](ANTI_FLOOD.md) dodaje włączone budżety liczby i odkodowanych bajtów B/D/E dla połączenia, konfigurowane w `[chat]`. Nadmiarowe wiadomości są odrzucane przed rozsyłaniem z ograniczoną odwracalną diagnostyką; walidacja i ogólne limity pozostają.

**Etap dostarczony w alpha-0.4.8:** [Chat Validation](CHAT_VALIDATION.md) centralizuje sprawdzanie tekstu, SID i gotowości/własności nadawcy w obu adapterach. Wybór życia odbiorcy i ponowna kontrola dispatch pozostają obowiązkowe; systemowe IMSG jest oddzielone.

**Etap dostarczony w alpha-0.4.7:** [Hub Messages](HUB_MESSAGES.md) dodaje zaufane systemowe IMSG powiązane z życiem sesji i stałe powitanie po własnym BINF. Klient nie może nadawać komunikatów systemowych; zachowano limity kolejek i gotowość przy końcowym LF.

**Etap dostarczony w alpha-0.4.6:** [Message Flags](MESSAGE_FLAGS.md) centralizuje dekodowanie PM/ME i kanoniczne wyjście kodeka oraz obu adapterów czatu. Brak ME, ME0 i ME1 pozostają rozróżniane; PM nie nadaje uprawnień do dostarczania.

**Etap dostarczony w alpha-0.4.5:** [Message Routing](MESSAGE_ROUTING.md) centralizuje wybór zakresu MSG i dostarczanie do ograniczonych kolejek. Plany są powiązane z domeną macierzystego Chat Core i ID życia sesji; prywatne wiadomości nigdy nie trafiają zastępczo na czat publiczny.

**Etap dostarczony w alpha-0.4.4:** [Private Chat](PRIVATE_CHAT.md) dodaje DMSG tylko do celu i EMSG do celu oraz nadawcy, pojedyncze wiadomości do siebie, powiązanie celu z ID życia i kontrolę PM. Czat publiczny pozostaje oddzielony; grupy/historia/moderacja to kolejne etapy.

**Etap dostarczony w alpha-0.4.3:** [Public Chat](PUBLIC_CHAT.md) dodaje osobny adapter polityki i rozsyłania BMSG oraz jedną wspólną niemutowalną ramkę na publikację. Offsety i logiczne budżety odbiorców pozostają niezależne; zachowano bramki źródła/stanu/prywatności i FIFO.

**Etap dostarczony w alpha-0.4.2:** [Chat Core](CHAT_CORE.md) dodaje osobny silnik wiadomości niezależny od protokołu oraz publiczne BMSG, z kopią dla nadawcy i /me. Czat prywatny/grupowy/feature/hub, moderacja i historia pozostają osobnymi etapami.

**Etap dostarczony w alpha-0.4.1:** [ADC MSG](ADC_MSG.md) dodaje kodek MSG z typowanymi polami PM/ME, sprawdzanym budowaniem komunikatów, ograniczoną serializacją i walidacją w maszynie stanów. Dostarczanie czatu i polityka rozmów pozostają kolejnymi etapami.

**Etap dostarczony w alpha-0.3.12:** [Limits](LIMITS.md) dodaje konfigurowalne limity sesji/użytkowników wspólne dla ADC/ADCS, ograniczone limitem połączeń. SessionManager transakcyjnie sprawdza pojemność; LoginHub odrzuca pełny rejestr przed przygotowaniem powitania/listy przez ISTA 211 i własne IQUI. Rezerwacje closing liczą się aż do sprzątania. Starsze opisy zachowują zakres historyczny.

**Etap dostarczony w alpha-0.2.10:** [Bezpieczeństwo negocjacji](NEGOTIATION_SECURITY.md) dodaje limity oczekujących sesji, łączne budżety wejścia do gotowości i wspólne limity prób przed INF/Tiger. Opisy historyczne poniżej zachowują pierwotny zakres.

**Etap dostarczony w alpha-0.2.9:** [STA/QUI](ADC_STATUS.md) dodaje walidację semantyki statusów/rozłączeń, kontrolowany routing B/D/E/F, dokładniejsze błędy i ograniczone końcowe ISTA/własne IQUI. Opisy historyczne poniżej zachowują zachowanie pierwotnych wersji.

**Integracja dostarczona w alpha-0.2.8:** [Logowanie gości](ADC_LOGIN.md) podłącza state/SUP/SID/INF/Tiger do rzeczywistego reaktora C++ TCP/TLS, z ograniczonym uporządkowanym wyjściem, unikalnością nick/CID, listą obecności i pełnymi testami ncdc NORMAL/reconnect. Historyczne opisy poniżej zachowują pierwotny zakres; wzmianki o planowanym podłączeniu/wyjściu/logowaniu dotyczą wcześniejszych wersji. Konta/hasła, czat, wyszukiwanie i przekazywanie transferów pozostają planowane.

Od alpha-0.2.7 [weryfikacja CID/PID](ADC_IDENTITY.md) jest osobnym wspólnym modułem z TigerCid/VerifiedIdentity, bezpośrednimi czyszczonymi buforami i stałoczasowym końcowym porównaniem skrótu. Snapshot INF zachowuje wyłącznie publiczny wynik weryfikacji. Podstawowa obsługa z alpha-0.2.6 pozostaje zgodna; transport i polityka kont/rejestru są osobne.

Od alpha-0.2.6 [ADC INF](ADC_INF.md) udostępnia ClientSession, łączący niższe warstwy z walidacją INF i weryfikacją Tiger PID/CID. Wymaga poprawnych metadanych przed zewnętrzną decyzją dopuszczenia i nie zachowuje/eksportuje PD. Unikalność w rejestrze i podłączenie Network pozostają planowane; wcześniejsze API/fixture zachowują swój zakres.

Od alpha-0.2.5 [ADC SID](ADC_SID.md) udostępnia wspólną pulę huba i SidSession z kontrolą własności ISID oraz automatycznym zwalnianiem rezerwacji. Parser/automat używają tego samego kodera SID; AAAA nadal jest poprawną składnią, ale pula rezerwuje go jako lokalną politykę. Pierwotne API niższego poziomu i historyczne fixture pozostają dostępne. Network nadal używa samego parsera.

Od alpha-0.2.4 [ADC SUP](ADC_SUP.md) udostępnia `ProtocolConnection`, łączący ten automat z negocjacją funkcji/hash i automatycznym zatwierdzeniem protokołu wyłącznie po poprawnym SUP. Tożsamość/hasło nadal wymagają zewnętrznych decyzji. Ten dokument opisuje pierwotne API automatu; podłączenie Network nadal wymaga uporządkowanego wyjścia.

## Zakres i własność w RC.2 Build 75

`dc24h/adc/state.hpp` definiuje automat `ConnectionStateMachine` po stronie huba. Przyjmuje sparsowane wiadomości i jawne decyzje aplikacji. Reaktor TCP/TLS korzysta z niego przez `LoginHub` i `ClientSession`. Ten ostatni łączy automat z rezerwacją SID, negocjacją funkcji i walidacją tożsamości klienta.

Model zachowuje kolejność logowania huba z ADC 1.0.4. Lokalna faza `synchronizing` obejmuje wysłanie pierwszej listy klientów opisanej na początku NORMAL. Lokalna faza `closing` pozwala wysłać jedno końcowe własne IQUI po fatalnym statusie huba dla połączenia z przydzielonym SID. [ADC 1.0.4 §5.1](https://adc.sourceforge.io/ADC.html#_state_management)

Każde połączenie ma jedną niekopiowalną i nieprzenoszalną instancję na wątku reaktora. Przechowuje fazę, SID i flagi negocjacji. `sid()` zwraca widok powiązany z czasem życia instancji i przypisaniem SID.

## Uporządkowane przejścia

| Stan bieżący | Zdarzenie / decyzja | Wynik |
| --- | --- | --- |
| PROTOCOL | HSUP klienta | Oczekiwanie na zatwierdzenie negocjacji; nadal PROTOCOL |
| PROTOCOL | `approve_protocol()` po zewnętrznej walidacji | Zezwolenie na odpowiedź huba; nadal PROTOCOL |
| PROTOCOL | Ukończone wysłanie ISUP, następnie ISID | Powiązanie SID i przejście do IDENTIFY |
| IDENTIFY | Opcjonalny IINF huba | Nadal IDENTIFY |
| IDENTIFY | BINF klienta z przypisanym SID | Oczekiwanie na zatwierdzenie tożsamości; nadal IDENTIFY |
| IDENTIFY | `approve_identity(guest)` | Przejście do SYNCHRONIZING |
| IDENTIFY | `approve_identity(password_required)` | Przejście do VERIFY |
| VERIFY | Ukończone wysłanie IGPA, następnie HPAS klienta | Oczekiwanie na wynik sprawdzenia hasła; nadal VERIFY |
| VERIFY | `approve_password()` po poprawnej zewnętrznej weryfikacji | Przejście do SYNCHRONIZING |
| SYNCHRONIZING | IINF huba i BINF pozostałych klientów | Nadal SYNCHRONIZING |
| SYNCHRONIZING | Ukończone BINF z własnym SID | Przejście do NORMAL i udostępnienie sesji do routingu |
| Stan aktywny | Keepalive albo niefatalny STA huba/klienta | Bez zmiany stanu |
| Stan aktywny z SID | Ukończone fatalne ISTA | Przejście do CLOSING |
| IDENTIFY / VERIFY / SYNCHRONIZING / NORMAL / CLOSING | Ukończony IQUI wskazujący SID tego połączenia | Przejście do DISCONNECTED |
| Stan aktywny | Fatalny HSTA, fatalne ISTA przed przypisaniem SID albo `disconnect()` | Przejście do DISCONNECTED |

Zatwierdzenia to zaufane decyzje aplikacji, nie walidatory. Wywołujący musi sprawdzić zgodność funkcji/hash przed zatwierdzeniem protokołu, PID/CID, wymagane pola/IP i unikalność nicku/CID przed tożsamością oraz odpowiedź na wyzwanie względem wybranego konta przed zatwierdzeniem hasła. Zatwierdzenie w teście nie jest usługą uwierzytelniania. Błędne sprawdzenie wymaga oczyszczonej odpowiedzi, gdy wyjście będzie dostępne, i rozłączenia. Brak ścieżki od odrzucenia do NORMAL, odnawiania terminów, automatycznego ponawiania i resetu. Nowe połączenie wymaga nowej instancji.

Powtórzenia SUP, zatwierdzenia, odpowiedzi, pierwszego INF, wyzwania i hasła są odrzucane w trakcie/po danym kroku. Sam INF/PAS nie awansuje stanu. Sukces STA nie zastępuje zatwierdzenia. Aktualizacje SUP i INF w NORMAL przechodzą kontrolę kolejności, ale wymagają osobnego konsumenta semantycznego. IQUI innej osoby i przekazywany fatalny STA nie zamykają tego połączenia.

## Obsługiwany profil komend

`check_outbound(const Message&)` i `observe(Direction, const Message&)` zwracają `StateResult` (`optional<StateError>`). Pusty wynik oznacza przyjęcie. Kody błędów obejmują m.in. `invalid_type`, `invalid_state`, `invalid_sequence`, `wrong_source` i `wrong_target`. Po odrzuceniu ramki automat zachowuje dotychczasowy stan i SID.

| Stan | Komendy |
| --- | --- |
| PROTOCOL | STA, SUP, wychodzący SID |
| IDENTIFY | STA, INF, wychodzący QUI |
| VERIFY | STA, wychodzący GPA, przychodzący PAS, wychodzący QUI |
| SYNCHRONIZING | HSTA, ISTA, wychodzące INF i QUI |
| NORMAL | STA, SUP, INF, MSG, SCH, RES, CTM, RCM, wychodzący QUI |
| CLOSING | Tylko własne wychodzące IQUI |
| DISCONNECTED | Żadne, także keepalive i zatwierdzenia |

Polityka kierunków/typów jest jawnym podzbiorem huba BASE, nie pełną autoryzacją rozszerzeń:

- Przychodzące SUP/PAS używają H; wychodzący SUP używa I. SID/GPA/QUI są wyłącznie wychodzące I; PAS wyłącznie przychodzący.
- Przychodzący INF używa B; wychodzący I lub B. Przed zatwierdzeniem tożsamości dozwolony jest jedynie wychodzący IINF.
- STA/MSG dopuszczają B/D/E/F oraz H przychodzący lub I wychodzący. Przed NORMAL status używa jedynie HSTA/ISTA.
- Profil komend SCH/RES/CTM/RCM dopuszcza B/D/E/F. Dispatcher egzekwuje obsługiwane formy routingu, uprawnienia, dostępność odbiorców i reguły danej komendy.
- Automat wiąże źródło przychodzącego B/D/E/F z SID połączenia. D wysyła tylko do wskazanego SID, a E do wskazanego SID i do źródła. Dispatcher wybiera gotowe sesje i dopasowuje selektory F do pola SU z INF każdego odbiorcy.
- Nieznane komendy i GET/GFI/SND zwracają unsupported_command bez skutków ubocznych. Parser nadal zachowuje ich składnię; obsługa negocjowanych rozszerzeń i ramek binarnych wymaga osobnego projektu.

Ścieżka odbioru przekazuje do automatu wiadomości z parsera. Ścieżka wysyłki przekazuje zakodowane wiadomości. Automat dodatkowo sprawdza zgodność nazwy z typem komendy i parametry pozycyjne SID, STA oraz QUI. `KeepAlive` trafia do `keepalive()`, a `ParseError` do obsługi błędnych ramek.

## Kolejność zapisu TCP i TLS

`LoginHub::output_for_write` sprawdza pierwszą zakodowaną ramkę z kolejki przed przekazaniem bajtów do TCP lub TLS. Używa tych samych reguł stanu i kolejności co `observe(Direction::to_client, ...)`. Reaktor zachowuje ramkę i zakres bajtów podczas ponowienia TLS. Zatwierdza przejście po wysłaniu końcowego LF. Po odrzuceniu ramki lub błędzie zapisu zamyka połączenie. Rezerwację SID zwalnia podczas sprzątania połączenia.

## Weryfikacja

`adc.state` sprawdza każdy typ nagłówka parsera dla 15 komend BASE i nieznanej komendy w obu kierunkach. Porównuje konkretne kody błędów przed wysyłką i przy zatwierdzeniu zapisu. Testy logowania pokrywają ścieżki gościa i hasła, częściowe własne BINF oraz gotowość po jego LF. Testy procesowe obejmują awarię po częściowym zapisie, kolejność TCP/TLS i logowanie ncdc. [Instrukcja testów](TESTING.md)
