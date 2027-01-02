export const enUS = {
  language: "Language",
  refresh: "Refresh",
  saved: "Change saved.",
  loading: "Loading…",
  invalid: "Check the command name, role range, and message source. Server files must exist in the messages folder.",
  expired: "Session expired. Sign in again.",
  stale: "The message actions changed. Refresh the list before trying again.",
  limited: "Request limit reached. Wait a minute.",
  unknown: "The result is unknown. Refresh the list before trying again.",
  denied: "Access denied or invalid request.",
  unavailable: "Message actions are unavailable.",
  missingFile: "The server file is unavailable. Restore it and reload the hub configuration.",
  groups: { user: "User", hub: "Hub", command: "Command", time: "Date and time (UTC)" },
};

export const plPL = {
  language: "Język",
  refresh: "Odśwież",
  saved: "Zapisano zmianę.",
  loading: "Wczytywanie…",
  invalid: "Sprawdź nazwę komendy, zakres rang i źródło wiadomości. Pliki serwera muszą istnieć w folderze messages.",
  expired: "Sesja wygasła. Zaloguj się ponownie.",
  stale: "Reguły wiadomości się zmieniły. Odśwież listę przed ponowną próbą.",
  limited: "Osiągnięto limit żądań. Poczekaj minutę.",
  unknown: "Nie można potwierdzić wyniku. Odśwież listę przed ponowną próbą.",
  denied: "Odmowa dostępu lub nieprawidłowe żądanie.",
  unavailable: "Reguły wiadomości są niedostępne.",
  missingFile: "Plik serwera jest niedostępny. Przywróć go i wczytaj ponownie konfigurację huba.",
  groups: { user: "Użytkownik", hub: "Hub", command: "Komenda", time: "Data i czas (UTC)" },
};
import { ApiError } from "./shared.tsx";


export function messageActionError(error: unknown, writes: boolean, labels: typeof enUS) {
  if (error instanceof ApiError) {
    if (error.code === "invalid_message_action") return labels.invalid;
    if (error.status === 401) return labels.expired;
    if (error.status === 409) return labels.stale;
    if (error.status === 429) return labels.limited;
    if (error.outcomeUnknown) return labels.unknown;
    if ([400, 403, 404].includes(error.status)) return labels.denied;
  }
  return writes ? labels.unknown : labels.unavailable;
}
