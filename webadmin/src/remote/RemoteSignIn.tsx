import type { FormEvent } from "react";
import { type RemoteCopy } from "./remote-copy.ts";
import { type Status } from "./remote-client.ts";

export function RemoteSignIn({ t, state, actor, password, otp, setActor, setPassword, setOtp, login, passkeyLogin }: {
  t: RemoteCopy;
  state: Status;
  actor: string;
  password: string;
  otp: string;
  setActor: (value: string) => void;
  setPassword: (value: string) => void;
  setOtp: (value: string) => void;
  login: (event: FormEvent) => Promise<void>;
  passkeyLogin: () => Promise<void>;
}) {
  return (
    <form onSubmit={(event) => { void login(event); }}>
      <label>{t.id}<input name="actor" inputMode="numeric" autoComplete="username"
        autoFocus={state === "expired" || state === "forbidden"}
        required pattern="[1-9][0-9]*" value={actor} onChange={(event) => setActor(event.target.value)} /></label>
      <label>{t.password}<input name="password" type="password" autoComplete="current-password"
        required value={password} onChange={(event) => setPassword(event.target.value)} /></label>
      <label>{t.otp}<input name="otp" type="text" inputMode="numeric" autoComplete="one-time-code"
        required pattern="[0-9]{6}" maxLength={6} value={otp} onChange={(event) => setOtp(event.target.value)} /></label>
      <p className="remote-hint">{t.loginHint}</p>
      <button type="submit">{t.signIn}</button>
      <button type="button" onClick={() => void passkeyLogin()} disabled={!actor || !password}>{t.passkeySignIn}</button>
    </form>
  );
}
