# Polski

`messages.tsv` tłumaczy komunikaty generowane przez hub. Skopiuj go do `<HUB_HOME>/hub/language/pl/messages.tsv` i wybierz `pl` w profilu huba w WebAdmin lub poleceniem `!webadmin set język pl`. W każdym wierszu znajduje się tekst angielski, tabulator i tłumaczenie w UTF-8. Wiersze zaczynające się od `#` są komentarzami. W powitaniu zachowaj znaczniki `<user-login>` i `<hub-name>`. Dla brakujących wpisów hub używa tekstu angielskiego.

`messages.hpp` to wbudowany katalog poleceń CLI i logów dla `--language pl`. Zachowuj w nim kolejność zgodną z `us/messages.hpp`.
