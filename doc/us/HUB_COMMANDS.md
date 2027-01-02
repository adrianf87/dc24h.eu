# Hub commands and Web API

Enter commands in the main chat of an ADC or ADCS client. Send any `!` command directly to the bot in a private message as well. The bot rejects other messages addressed to it. The Owner bot, named `dc24h.eu` by default, sends replies to `!` commands in a private message to the person who entered them. `!help` lists commands available to your role. `!help webadmin` shows the syntax for editing settings, and `!help +ban` describes a moderation command.

## Commands

| Command | Behavior and access | Web API equivalent |
| --- | --- | --- |
| `!help [command]` | List commands or read help for one command. Available to everyone. | Help is available in hub chat. |
| `!hubinfo` | Hub name, description, topic, version, uptime, users and declared share. Available to everyone. | `GET /stage4/v1/hub/status` exposes the hub profile and metrics. |
| `!hubinfo motd` | Show the current message of the day privately. Available to everyone. | Available in hub chat. |
| `!hubinfo limits` | Show your role, declared share and effective minimum and maximum share in bytes. Available to everyone. | Available in hub chat. |
| `!hubinfo session` | Show your protocol, TLS version, session duration, client and declared files and transfer slots. Available to everyone. | Available in hub chat. |
| `!hubinfo network` | Privately shows the observed TCP address, IP family, ADC/ADCS transport, client TCP mode, advertised UDP port, and available search reply path from accepted INF. External reachability is unverified. | This command runs in hub chat. |
| `!hubinfo chat` | Show whether your session can send public and private messages, whether the hub enables `/me` messages and the message size limit. Available to everyone. | Available in hub chat. |
| `!hubinfo capacity` | Show hub and role slot reservations and headroom under the session, hub and role limits. Available to everyone. | Available in hub chat. |
| `!hubinfo peaks` | Show current and peak online users and declared share, plus the current declared file count. Peaks are tracked since the instance started. Available to everyone. | Available in hub chat. |
| `!hubinfo notices` | Read your session's preference for optional announcements. Available to everyone. | Available in hub chat. |
| `!hubinfo notices list` | Show the optional announcements for your role and their current state. Available to everyone. | Available in hub chat. |
| `!hubinfo notices on\|off [command]` | Turn all optional announcements or an individual announcement on or off for this session. Available to everyone. | Available in hub chat. |
| `!hubinfo notices snooze <minutes>` | Suppress optional announcements for 1 to 1440 minutes during the current session. | Available in hub chat. |
| `!hubinfo notices preview <command>` | Read a private preview of an optional announcement available to your role. | Available in hub chat. |
| `!hubinfo notices reset` | Enable optional announcements and clear individual mutes for the current session. | Available in hub chat. |
| `!hubinfo display [plain\|standard]` | Read or change the hub notice format for the current session. | Available in hub chat. |
| `!sysinfo` | Operating system, kernel, architecture, logical CPUs, RAM, system uptime and process memory. Owner only. | `GET /stage4/v1/hub/status` exposes hub process metrics. Host information is available in hub chat. |
| `!webadmin get config` or `!webadmin` | Show the current values of editable WebAdmin settings. Owner only. | `GET /stage4/v1/hub/status`, the `hublist.status` and `certificates.status` operations, `session.idle.get` and `GET /stage4/v1/tls/renewal`. |
| `!webadmin get <key>` | Read one setting. Owner only. | Same reads as `!webadmin get config`. |
| `!webadmin set <key> [value]` | Save a setting. Omit the value to clear an optional field. Owner only. | `hub.name.set`, `hub.profile.set`, `hublist.set`, `certificates.set` and `session.idle.set`, plus `POST /stage4/v1/tls/renewal`. |
| `!reload` | Reapply live settings from saved configuration. Owner only. | The hub command reloads files. WebAdmin saves profile and hublist settings directly through the API. |
| `!restart` | Stop and start the hub instance with saved configuration. Disconnects ADC and ADCS sessions. Owner only. | For the legacy `dc24h.service` unit, maintenance API `POST /api/v1/management/hub/restart`. The integrated installation exposes the hub command. |
| `!banlist` | Show every stored ban, including expired and revoked records. Requires `users.ban`. Long lists arrive in successive private messages. | `bans.list` with `state=all`. |
| `+kick <nick> [reason]` | Disconnect a user. Requires `users.kick` and a lower-role target. | `kick.live` takes the session and instance from `GET /stage4/v1/hub/users`. |
| `+mute <nick> [public\|private\|all]` | Mute chat for the target session. Requires `users.mute` and a lower-role target. Defaults to `all`. | `GET /stage4/v1/hub/users` reads the state. Apply the mute in hub chat. |
| `+unmute <nick> [public\|private\|all]` | Lift a mute. The rules for `+mute` apply. | `GET /stage4/v1/hub/users` reads the state. Lift the mute in hub chat. |
| `+ban <target> [reason]` | Create a permanent ban. Requires ban moderation permissions. | `bans.create` with `expiry` set to `permanent`. |
| `+tempban <target> <seconds> [reason]` | Create a ban for 1 to 31536000 seconds. The rules for `+ban` apply. | `bans.create` with `expiry` in `duration:<seconds>` format. |
| `+unban <ban-id>` | Revoke a ban by ID. Requires ban moderation permissions. | `bans.revoke` takes the `id` and `revision` from `bans.list`. |

Each login starts with optional announcements enabled. Turning them off for the entire session takes precedence over individual preferences. A snooze temporarily suppresses optional announcements and keeps individual preferences. `!hubinfo notices on` ends a snooze early. A preview uses your session and country variant even if the announcement is muted.

`!hubinfo display plain` removes the borders from complete ASCII `+---+` boxes with vertical bars and Unicode `┌───┐` boxes with at least three horizontal strokes. It applies to `!hubinfo motd`, message actions and optional announcement previews. It preserves the text and line order. Each login starts in `standard` mode.

Targets for `+ban` and `+tempban` can be a nickname, `account:<id>`, `cid:<CID>` or `ip:<address>`. Web API takes a `kind` of `account`, `cid` or `ip` and the value in `subject`. Moderation role and target rules apply. [Live bans](LIVE_BANS.md)

The Owner can edit `bot.nickname` and `bot.description` with `!webadmin set` or in **Settings → Hub profile**. The nickname accepts 1 to 64 UTF-8 bytes without spaces. The description accepts up to 256 bytes and can be empty. If a connected user holds the new nickname, the bot adopts it when the user releases it.

## Hub language

Use `!webadmin set język pl` to switch hub messages to Polish or `!webadmin set język us` for US English. `!webadmin get język` shows the current code. Use `!webadmin set język us pl` to change to `pl` only if the current language is `us`. In WebAdmin, open **Settings → Hub profile → Hub language** for the same setting. Changes take effect immediately and persist in the hub profile.

The installer puts the `us` and `pl` catalogs in `<HUB_HOME>/hub/language`. The usual location is `/var/lib/dc24h.eu/<hub-name>/hub/language`. Set `HUB_HOME` to place the hub elsewhere, or set `language_directory` under `[hub]` in the hub INI to load catalogs from another directory. To add a language, copy its `messages.tsv` from the repository's `languages/<code>` into `language/<code>` and refresh the list in WebAdmin. Use two lowercase ASCII letters. Missing lines use US English. [Catalog format](../../languages/us/README.md)

## Welcome by role

Open **WebAdmin → Settings → Hub profile → Welcome by role** as an Owner or Administrator. Select a role, enter a line of up to 1024 UTF-8 bytes and save. Everyone with that role receives the same text on their next login. Clear the field to use the hub’s general welcome.

The hub saves these messages under `welcome.<role>` in the file configured by `[hub] profile_file`. After editing that file by hand, apply it using `!reload` before making further changes in WebAdmin. The chat setting `welcome_enabled=off` disables the general welcome and all role welcomes.

## Hub message actions

Open **Settings → Message actions** in the authenticated WebAdmin. Staff with the configuration permission can list, add, edit, and delete actions on a hub with an editable profile. In hub chat, the Owner can run the commands below. Changes apply while the hub is running and survive a restart.

| Owner command | Purpose |
| --- | --- |
| `!messages list` | List commands and administrator notes |
| `!messages get +rules` | Show a full definition as JSON |
| `!messages add <JSON>` | Create a definition |
| `!messages set <JSON>` | Update the definition for its command |
| `!messages delete +rules` | Delete the definition |
| `!messages copy +rules +draft` | Save a paused copy under a new command name |
| `!messages pause +rules` | Pause manual, event-driven and scheduled runs |
| `!messages resume +rules` | Resume the action |
| `!messages status [command]` | Show live state, next scheduled runs and execution counters |
| `!messages preview +rules [arguments]` | Privately preview the rendered text as Owner |
| `!messages preview-timer +rules` | Preview the scheduled message using its actorless context |
| `!messages preview-topic +rules [topic]` | Preview the announcement with a sample topic or the current topic |
| `!messages preview-country +rules PL` | Preview the country variant of a localized broadcast using hub context |
| `!messages run-timer +rules` | Send a scheduled message immediately and show how many deliveries were queued |
| `!messages check +rules` | Check variables in the saved text, sender label and loaded files |
| `!messages check-draft <JSON>` | Check a rule definition and its files before saving |
| `!messages reload-source +rules` | Reload the server files for one saved action |
| `!messages help` | Show flags and variables |

The manual preview uses the Owner's session and the sample arguments supplied with the command. The topic preview lets you see the announcement before saving a new topic. Broadcast previews apply the same data filtering as live broadcasts. Previews work for paused actions and the bot sends the result privately.

A pause is saved with the profile and survives a restart. Paused actions disappear from `!help`. After a resume, the first scheduled run waits one full interval. In WebAdmin you can pause or resume a saved action and create a new action in the paused state.

The new-action form offers templates for rules on request, hourly hub statistics and topic announcements. A template fills a paused draft that you can edit and check before saving.

Use **Download saved rule** to export one rule as JSON. In the new-action form, **Import a rule from JSON** loads the file as a paused draft and picks an available command name. For a file-backed rule, place the corresponding `.txt` files in the destination hub's `messages` folder.

A copy inherits the saved rule's text, roles, schedule and delivery settings. A file-backed copy references the same file name. Give it a new command name, check its preview, then resume it.

`!messages check` and **Check saved template** in WebAdmin flag issues such as misspelled variables, disabled substitution, variables omitted from broadcasts and missing fallback files. Warnings for file variants include the country code or `XX` for the fallback file.

Use **Check draft** in WebAdmin or `!messages check-draft` in hub chat to review unsaved text, sender labels and server file sources. The WebAdmin check lists available country codes and the `XX` fallback. **Preview draft** renders the unsaved rule with live hub data and displays the file variant it used. Draft operations read the files currently on disk. A saved template check reports the versions already loaded by the hub.

Use **Reload server files** or `!messages reload-source` to update one action after editing its files on the server. The hub replaces the loaded text once the new files pass validation. You can reload a copy of the action independently.

`!messages status` shows counters for the current hub instance. Executions count attempts to prepare the message. Queued deliveries count each recipient for whom the hub accepted a message into its output queue. Selecting one command also shows whether its source is available, how long ago it last ran and the remaining broadcast cooldown. For a broadcast, it counts current sessions matching the delivery settings and eligible sessions that muted the announcement.

Open **Live status and preview** for a saved action in WebAdmin to read the current schedule, delivery counters, audience and last execution. The latest run counts skipped deliveries by cause, including missing files, rendering failures, chat policy and output rejection. The preview renders the saved rule with hub data. You can enter a sample topic and, for eligible file rules, a country code.

`!messages run-timer` uses an enabled schedule, the configured roles, recipient preferences and the broadcast cooldown. When at least one delivery is queued, the next scheduled run starts one interval later.

Command names start with **+** or **!**, followed by up to 31 ASCII letters, digits, underscores, or hyphens. Names are case-insensitive. The minimum and maximum roles apply to both the caller and the audience. Timed actions can be invoked manually by operators and higher roles within that range. Custom commands can also be sent privately to the hub bot.

Add the values to combine options. A value of **0** sends an individual main-chat message using a server text file.

| Value | Behavior |
| --- | --- |
| 2 | Send a private message from the hub bot |
| 4 | Send when a session finishes logging in |
| 8 | Send with !help or +help |
| 16 | Store message text in the definition |
| 32 | Substitute variables in the text |
| 64 | Send to every online user within the role range |
| 128 | Pause the action until it is resumed |
| 256 | Let recipients mute the announcement with `!hubinfo notices off`. Requires flag 64 |
| 512 | Announce a change to the hub topic. Requires flag 64 |
| 1024 | Choose a broadcast file by each recipient's country. Requires flag 64 and `%[CC]` in the server file name |

Topic changes use the new `%[HUBTOPIC]` and the hub context. Caller variables stay as written. The configured role range selects the recipients.

Give **interval_seconds** a value from 10 to 604800 to repeat a broadcast. Use 0 for no timer. The first message is due one interval after the hub starts or the schedule changes. The hub resumes the cadence after a restart without replaying missed deliveries. Manual and event-driven broadcasts have a 10-second cooldown per action.

Use **Limit scheduled sends to UTC hours** or set **schedule_window** to a range such as `08:00-22:00`. By default the window opens every day. Add weekdays after `@` to select specific days, for example `22:00-03:00@MO,TU,WE,TH,FR`. An overnight window belongs to the day it opens, so Friday's window stays open until 03:00 Saturday. A timer that expires outside the window waits until the next opening, sends once and resumes its interval. The opening time is included and the closing time is excluded. On-demand sends and other triggers can run at any hour.

This creates a private response that shows the caller's nickname.

    !messages add {"command":"+rules","definition":"Welcome %[NICK]. Please read the hub rules.","description":"Rules shown on request","sender":"","minimum":"guest","maximum":"owner","flags":50,"interval_seconds":0}

Use **Server text file** for a UTF-8 .txt file in the **messages** folder beside the saved profile. Place public content there and give the hub read access. A definition can use a bare file name or the %[CFG]/ prefix for that public folder. For example, **rules_%[CC].txt** can use **rules_PL.txt** and **rules_XX.txt**. The XX variant is the fallback for an unknown country or a missing country-specific file. The hub reads files at startup, when adding or editing a definition, and on `!reload`. If a previously saved file becomes unavailable, the hub can still start. Its rule returns a source error on manual invocation until the file becomes available again. One hub can store up to 16 actions. Inline text and each file can contain up to 1,024 UTF-8 bytes after line-ending conversion. WebAdmin can also import the content of a local file into an inline message.

With flag 32, write variable names as **%[NAME]**. Unknown names are left as written. Sender labels can substitute **%[NICK]** and **%[PAR1]** without flag 32. The label appears in the message and private messages use the hub bot's protocol identity.

| Data | Available variables |
| --- | --- |
| Caller | NICK, CLASS, CLASSNAME, IP, HOST, CC, CN, CITY, TLS, CLI_TLS, CLI_NAT, MODE, SHARE, SHARE_EXACT |
| Hub | HUBNAME, HUBTOPIC, HUBDESC, USERS, MAX_USERS, FREE_USER_SLOTS, USERS_ACTIVE, USERS_PASSIVE, USERSPEAK, TOTAL_SHARE, TOTAL_FILES, SHAREPEAK, UPTIME, VERSION, VERSION_DATE |
| Chat input | PARALL for all arguments, PAR1 for the first argument, END1 for the full input |
| UTC date and time | DD, MM, YY, HH, mm, ss |

CLASS uses the hub's role rank. HOST returns the numeric address known to the hub. Country and city use the installed GeoLite2 databases. VERSION_DATE is the build date. A timer has no caller, so caller and chat-input variables stay as written. Broadcasts initiated by a login or command omit the caller's IP, location, connection TLS version, and chat arguments.

A broadcast from `rules_%[CC].txt` uses `rules_XX.txt` by default. Enable flag 1024 or select **Choose a message file for each recipient's country** to send `rules_PL.txt` to recipients with a GeoLite2 country of PL. Recipients with an unknown country or no matching file get `rules_XX.txt` when it is available. If XX is missing, only recipients with a matching file receive the announcement. Country selection affects the file used for rendering. The contents follow the same variable rules and recipient preferences as other broadcasts.

MAX_USERS is the current global user limit. FREE_USER_SLOTS counts the slots left after accounting for identified session reservations. TOTAL_FILES sums file counts declared by online users.

The [Verlihub 2.0 Triggers reference](https://github.com/verlihub/verlihub/wiki/Triggers) documents the message behaviors that inspired these actions. Flag 1 is reserved.

## Connection details after login

The Owner can enable the private message with `!webadmin set hub.send_user_info 1` and disable it with `!webadmin set hub.send_user_info 0`. The setting is off by default and applies to subsequent logins. The same switch is in **WebAdmin → Settings → Hub profile**. [Web API](API.md)

The bot sends the user their nickname, IP, country, city, negotiated hub TLS version and advertised client TLS and NAT traversal support. Country and city come from the GeoLite2 databases managed under **Settings → MaxMindDB**. If the databases have no match, the message marks the location as unavailable.

## Share limits

`users.min_share` and `users.max_share` set the global bounds. Set a role's bounds by adding `.guest`, `.registered`, `.vip`, `.moderator`, `.operator`, `.administrator` or `.owner`. The hub applies the higher minimum and the lower enabled maximum. Zero disables a bound. Enter a byte count or a whole number with an IEC unit such as `10GiB`.

```text
!webadmin get config
!webadmin set users.min_share 1GiB
!webadmin set users.max_share 250GiB
!webadmin set users.max_share.guest 20GiB
!webadmin set users.max_share.administrator 200GiB
```

The hub checks the advertised share on login and on share updates. The limits are also editable in **WebAdmin → Settings → Hub profile → Share limits**. [Web API](API.md)

## User count limits

`users.max_users` sets the shared hub ceiling from 1 to 65535. Keys `users.max_users_0` through `users.max_users_6` apply to Guest, Registered, VIP, Moderator, Operator, Administrator and Owner in that order. Zero disables a role's additional cap. The global user, session and connection limits apply to all roles.

```text
!webadmin set users.max_users 100
!webadmin set users.max_users_0 25
!webadmin set users.max_users_5 10
!webadmin set users.max_users_0 default
```

Use `default` to remove the override for that key and restore the startup setting. Changes apply to subsequent logins. `!webadmin get config` shows the selected setting values. **WebAdmin → Settings → Hub profile → User count limits** supports editing and shows the effective capacity from the last refresh. [Web API](API.md)

## Pinger accounts

Select **Pinger (-1)** when changing an account's role in **WebAdmin → Accounts**. The account API uses the role key `pinger`. Moving to or from Pinger disables the account and clears its previous ADC credential. Activate the account before enrolling its ADC password.

Enroll a separate ADC password with the maintenance configuration. Both password files must be owned by the CLI user with mode `0600`. The hub reads the credential at the next account refresh.

```bash
dc24h-owner --config maintenance.ini --hub-enroll-pinger PingerTest \
  --adc-key-file "$HUB_HOME/hub/state/adc.key" \
  --password-file pinger-account.password \
  --adc-password-file pinger-adc.password
```

After password verification the hub sends the configured Hublist `IINF` fields and closes the connection after delivery. Pingers can obtain the snapshot with a full public user list. Connection, login and rate limits still bound their requests.

## Numbered hublist entries

The Owner can use `!hublist` or `!hublist list` to see positions up to the configured limit. Change the limit with `!hublist set max_entries <limit>` or in **Settings → Hub directories**. It starts at 5 and accepts values from 1 through 50. Remove any occupied positions above the proposed limit before lowering it.

Add a position by number, or supply `address` or `port` to set that field. Delete an entire position by number, or supply a field and its saved value to clear only that field.

```text
!hublist set max_entries 12
!hublist add 1
!hublist add 1 address hublist.dc24h.eu
!hublist add 1 port 2501
!hublist del 1 address hublist.dc24h.eu
!hublist del 1 port 2501
!hublist del 1
!hublist set max_entries 7
!help hublist.network=
!help api hublist.website=
!help api hublist.max_entries=
```

An entry becomes a registration destination when it has an address and port and registration is enabled. A bare host uses ADC. To select a different protocol, use `adcs://`, `http://` or `https://` in the address and supply the port separately. Deleting a position leaves the other positions at their existing numbers.

`!help api` lists the purpose of each WebAdmin setting. Look up one key with `!help api <key>` or `!help <key>`. The trailing `=` from `!webadmin get config` is optional.

The `hublist.targets` key lists complete registration URLs. A bulk write to that key assigns the supplied URLs to positions starting at 1. `hublist.address` is the public address of your own hub, and `hublist.published` chooses the optional fields sent to directories.

## ADCS failover addresses

Set `[hub] failover_addresses` to up to five comma-separated `adcs://` addresses in retry order. The hub rejects duplicate endpoints and the primary endpoint configured in `[hublist.identity] address`. DNS names, IPv4 and bracketed IPv6 are supported. The hub publishes the list in the session's `FO` field. Clients that implement FO choose when to try the fallback addresses. `!reload` publishes changes to connected users. Removing the list sends an empty `FO` field. [ADC-EXT FO](https://adc.sourceforge.io/ADC-EXT.html#_fo_failover_hub_addresses)

## Reload and restart

`!reload` reads the hub profile, failover addresses, share and user count limits, hublist settings, welcome and MOTD, chat policy including guest slow mode, and `network.idle_timeout`. New logins see the updated welcome and MOTD. Connected users can read the updated MOTD with `!hubinfo motd`. The hub validates the files before applying changes and retains active settings if validation fails.

`!restart` also applies startup settings such as listen ports, session limits and profile and hublist file paths. The hub checks the saved configuration before disconnecting users. If the new instance fails to start, the hub attempts to resume with the previous settings. WebAdmin and the account service keep running. The restart has a `hub.restart` audit entry.

Applying the ADCS certificate source selected in WebAdmin requires restarting `dc24h.eu.service`, which reads the files managed by systemd.

## Web API calls

The named operations are JSON `operation` values for `POST /stage4/v1/admin`. Mutations require a WebAdmin session, CSRF and the appropriate role. For `POST /stage4/v1/tls/renewal`, send the boolean `enabled` from an active Owner session. [Editable `!webadmin` settings](STAGE_IV_DEDICATED_SERVICE.md#edit-webadmin-settings-from-the-hub) · [Legacy maintenance API](SERVICE_OPERATIONS.md)
