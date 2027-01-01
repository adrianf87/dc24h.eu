const SYSTEM_DATABASES = new Set(["mysql", "sys", "information_schema", "performance_schema"]);
export const IMPORTABLE_ROLES = new Set(["pinger", "registered", "vip", "moderator", "operator", "administrator"]);
export const VALID_STATUSES = new Set(["disabled", "active"]);
export const VALID_BAN_KINDS = new Set(["account", "cid", "ip"]);

export const escaped = (identifier: string) => "`" + identifier.replace(/`/g, "``") + "`";
export const asString = (value: string | Buffer | null | undefined): string =>
  value == null ? "" : Buffer.isBuffer(value) ? value.toString("utf8") : String(value);

export type DatabaseInspection = {
  exists: boolean;
  is_same_installation: boolean;
  table_count: number;
  view_count: number;
  routine_count: number;
  event_count: number;
  has_dc24h_accounts: boolean;
  non_owner_accounts: number;
};

export type ExportedAccount = {
  old_id: string;
  name: string;
  role: string;
  status: string;
  created_at: number;
  updated_at: number;
  last_login_at: number | null;
  revision: number;
};

export type ExportedCredential = {
  old_account_id: string;
  verifier_base64: string;
  created_at: number;
};

export type ExportedEmail = {
  old_account_id: string;
  email: string;
  verified_at: number | null;
};

export type ExportedIdentity = {
  old_account_id: string;
  nickname: string;
  cid: string;
  created_at: number;
};

export type ExportedBan = {
  kind: string;
  subject: string;
  reason: string;
  created_at: number;
  expires_at: number | null;
  old_created_by: string;
  revoked_at: number | null;
  old_revoked_by: string | null;
  revision: number;
};

export type ExportedUserData = {
  accounts: ExportedAccount[];
  credentials: ExportedCredential[];
  emails: ExportedEmail[];
  identities: ExportedIdentity[];
  bans: ExportedBan[];
};

export type ClearDatabaseResult = {
  dropped_tables: number;
  dropped_views: number;
  dropped_routines: number;
  dropped_events: number;
};

export type ImportUsersResult = {
  imported_accounts: number;
  skipped_accounts: number;
  imported_credentials: number;
  imported_emails: number;
  skipped_emails: number;
  imported_identities: number;
  skipped_identities: number;
  imported_bans: number;
  skipped_bans: number;
};

export function assertSafeDatabaseName(database: string) {
  if (!/^[a-z][a-z0-9_]{0,26}$/.test(database) || SYSTEM_DATABASES.has(database))
    throw Error("Invalid database name");
}
