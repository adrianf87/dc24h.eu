import { Activity, ArrowRight, LockKeyhole, MessageSquare, ShieldCheck } from "lucide-react";
import type { Copy } from "../languages/us";
import type { HubSnapshot } from "../lib/status";
import { Metric } from "./Metric";

export function ChatStatistics({ snapshot, t, number }: {
  snapshot: HubSnapshot | null;
  t: Copy;
  number: (value: number | string | undefined) => string;
}) {
  const chat = snapshot?.chat;
  const settings = snapshot?.chat_configuration;
  const flood = settings?.anti_flood;
  const slowMode = settings?.guest_slow_mode;
  const slowModeLabels = { off: t.disabled, observe: t.chatSlowModeObserve, enforce: t.chatSlowModeEnforce };
  const switchLabel = (enabled: boolean) => enabled ? t.enabled : t.disabled;
  const fields = settings ? [
    [t.chatTextLimit, number(settings.max_text_bytes)],
    [t.publicChat, switchLabel(settings.public_enabled)],
    [t.privateChat, switchLabel(settings.private_enabled)],
    [t.chatActions, switchLabel(settings.actions_enabled)],
    [t.chatWelcome, switchLabel(settings.welcome_enabled)],
    [t.chatMotd, switchLabel(settings.motd_enabled)],
    [t.chatAntiFlood, switchLabel(Boolean(flood))],
    ...(slowMode ? [[t.chatSlowMode, slowMode.mode === "off" ? slowModeLabels.off :
      `${slowModeLabels[slowMode.mode]} (${number(slowMode.interval_seconds)} s)`]] : []),
    ...(flood ? [
      [t.chatMessagesPerSecond, number(flood.max_messages_per_second)],
      [t.chatMessageBurst, number(flood.message_burst)],
      [t.chatBytesPerSecond, number(flood.max_bytes_per_second)],
      [t.chatByteBurst, number(flood.byte_burst)],
    ] : []),
  ] : [];
  return (
    <div className="chat-statistics" data-testid="chat-details">
      <p className="chat-scope">{t.chatScope}</p>
      <section aria-labelledby="chat-messages-title">
        <div className="section-heading"><h2 id="chat-messages-title">{t.chatMessagesTitle}</h2></div>
        <div className="metrics-grid" data-testid="chat-message-statistics">
          <Metric icon={MessageSquare} label={t.chatReceived} value={number(chat?.received)} hint={t.chatReceivedHint} />
          <Metric icon={Activity} label={t.publicChat} value={number(chat?.public_dispatches)} hint={t.chatPublicHint} />
          <Metric icon={LockKeyhole} label={t.privateChat} value={number(chat?.private_dispatches)} hint={t.chatPrivateHint} color="violet" />
          <Metric icon={ShieldCheck} label={t.chatRejected} value={number(chat?.rejected)} hint={t.chatRejectedHint} color="amber" />
          <Metric icon={ShieldCheck} label={t.chatFlood} value={number(chat?.flood_limited)} hint={t.chatFloodHint} color="amber" />
          <Metric icon={Activity} label={t.chatErrors} value={number(chat?.errors)} hint={t.chatErrorsHint} color="amber" />
          {chat?.slow_mode_observed !== undefined &&
            <Metric icon={Activity} label={t.chatSlowModeObserved} value={number(chat.slow_mode_observed)} hint={t.chatSlowModeObservedHint} />}
          {chat?.slow_mode_limited !== undefined &&
            <Metric icon={ShieldCheck} label={t.chatSlowModeLimited} value={number(chat.slow_mode_limited)} hint={t.chatSlowModeLimitedHint} color="amber" />}
        </div>
      </section>
      <section aria-labelledby="chat-queues-title">
        <div className="section-heading"><h2 id="chat-queues-title">{t.chatQueuesTitle}</h2></div>
        <p className="chat-scope">{t.chatQueuesNote}</p>
        <div className="metrics-grid" data-testid="chat-queue-statistics">
          <Metric icon={ArrowRight} label={t.chatQueued} value={number(chat?.queued)} hint={t.chatQueuedHint} color="teal" />
          <Metric icon={Activity} label={t.chatUnavailable} value={number(chat?.unavailable)} hint={t.chatUnavailableHint} color="violet" />
          <Metric icon={ShieldCheck} label={t.chatRefused} value={number(chat?.refused)} hint={t.chatRefusedHint} color="amber" />
        </div>
      </section>
      {snapshot && <section aria-labelledby="chat-settings-title" data-testid="chat-configuration">
        <div className="section-heading"><h2 id="chat-settings-title">{t.chatSettingsTitle}</h2></div>
        {settings ? <div className="card search-configuration">
          {flood && <p className="chat-scope">{t.chatFloodSettingsNote}</p>}
          <dl>{fields.map(([label, value]) => <div className="search-setting" key={label}>
            <dt>{label}</dt><dd>{value}</dd>
          </div>)}</dl>
        </div> : <p>{t.chatSettingsUnavailable}</p>}
      </section>}
    </div>
  );
}
