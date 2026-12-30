# WebAdmin Users

## RC.2 Build 96

WebAdmin checks the directory age as soon as the tab resumes. A directory at least 15 seconds old expires along with its command previews, including when the browser paused the expiry timer.

## RC.2 Build 87

The local Users page refreshes its directory after each status check. While the directory is loading, the page hides the previous rows and their command previews. A directory older than 15 seconds is replaced by a message asking for a refresh. The hub returns HTTP 503 for Users reads during shutdown. [Build 87 upgrade files](SERVER_UPGRADE.md#build-87-upgrade-metadata-and-path)

## RC.2 Build 86

The directory can return all 64 eligible rows even when every nickname needs JSON escaping. The local adapter and Users page accept up to 20 KiB for this response. Nicknames must follow the hub's ADC rules, including NFC and the 64-byte limit. The local adapter returns the directory fields listed below. The Stage IV gateway continues to use the hub instance reference for its authenticated live moderation flow.

The local Users page refreshes after each manual or automatic status check, even when the counters are identical. Its kick, mute and unmute commands remain text for use in a Direct Connect client. Update the hub and WebAdmin from the same commit.

## Alpha 0.8.12 contract

alpha-0.8.12 adds a read-only directory of ready hub sessions and a bilingual WebAdmin page for moderation decisions. Create the branch from main. Do not merge it automatically.

`GET /api/v1/users` is bearer-only, like status and health. It does not require `X-DC24H-Admin-Grant`. The maintenance process does not publish this route. Schema v9 is unchanged.

The reactor copies at most 64 ready sessions into a plain directory before the API thread reads that copy. Session models stay on the reactor thread. The sample follows the reactor loop, so a login can appear on the next loop rather than in the same instant as the welcome. A later ready session, a SID that is not four ADC characters, or a nickname outside 1..64 bytes without controls sets `truncated` and is omitted.

Each row has `session`, `sid`, `nickname`, `transport` (`adc` or `adcs`), `role`, `public_muted` and `private_muted`. `session` is the process-local lifetime id as a decimal string. The role is `guest` until the session is authenticated. The directory does not contain a CID, IP address, account id, email, description, shared size, password, proof or kick reason. Those fields also stay out of `GET /api/v1/status`.

The Users page lists the rows and evaluates kick, mute and unmute with the same lower-role rule as Moderation Rules, for a role selected in the browser. The decision does not know whether that role owns the row. The page shows the client command text and does not send it. `+kick`, `+mute` and `+unmute` still run from an authenticated Direct Connect session. Account, CID and IP bans stay on the Bans page. An older API that omits the route shows the directory as unavailable instead of an empty list.

No production deployment, schema migration or account mutation is part of this increment.
