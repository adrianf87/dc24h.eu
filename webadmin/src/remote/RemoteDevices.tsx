import { type RemoteCopy } from "./remote-copy.ts";
import { type Device } from "./remote-client.ts";

export function RemoteDevices({ t, devices, deviceLabels, deviceMutationBusy, pendingRevoke, actionMessage,
  displayTime, loadDevices, enroll, changeDevice, setPendingRevoke, changeLabel }: {
  t: RemoteCopy;
  devices: Device[] | null;
  deviceLabels: Record<string, string>;
  deviceMutationBusy: string | null;
  pendingRevoke: string | null;
  actionMessage: string;
  displayTime: (value: number | null) => string;
  loadDevices: () => Promise<void>;
  enroll: () => Promise<void>;
  changeDevice: (id: string, revoke: boolean) => Promise<void>;
  setPendingRevoke: (id: string | null) => void;
  changeLabel: (id: string, value: string) => void;
}) {
  return (
    <section className="remote-devices">
      <h2>{t.devices}</h2>
      <p className="remote-hint">{t.passkeyHelp}</p>
      <div className="remote-actions">
        <button type="button" onClick={() => void loadDevices()}>{t.loadDevices}</button>
        <button type="button" onClick={() => void enroll()}>{t.addPasskey}</button>
      </div>
      {devices && (devices.length ? <ul>{devices.map(device => <li key={device.id}>
        <strong>{device.name}</strong> ({device.device_type}, {device.backed_up ? "backup" : "local"})
        <span className="remote-hint">{t.created}: {displayTime(device.created_at)} · {t.lastUsed}: {displayTime(device.last_used_at)}</span>
        <label>{t.deviceName}<input value={deviceLabels[device.id] ?? ""} maxLength={64}
          onChange={event => changeLabel(device.id, event.target.value)} /></label>
        <div className="remote-actions">
          <button type="button" onClick={() => void changeDevice(device.id, false)}
            disabled={!!deviceMutationBusy || !!pendingRevoke || !(deviceLabels[device.id] ?? "").trim()}>{t.rename}</button>
          {pendingRevoke !== device.id && <button type="button" onClick={() => setPendingRevoke(device.id)}
            disabled={!!deviceMutationBusy}>{t.remove}</button>}
        </div>
        {pendingRevoke === device.id && <div className="remote-confirm" role="group" aria-label={t.confirmRevoke}>
          <p role="alert">{t.revokeWarning}</p>
          <div className="remote-actions">
            <button type="button" disabled={!!deviceMutationBusy}
              onClick={() => { setPendingRevoke(null); void changeDevice(device.id, true); }}>{t.confirmRevoke}</button>
            <button type="button" disabled={!!deviceMutationBusy} onClick={() => setPendingRevoke(null)}>{t.cancel}</button>
          </div>
        </div>}
      </li>)}</ul> : <p>{t.noDevices}</p>)}
      {actionMessage && <p role="status">{actionMessage}</p>}
    </section>
  );
}
