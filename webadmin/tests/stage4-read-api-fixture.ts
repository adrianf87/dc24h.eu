export const sessionToken = "a".repeat(64);
export const host = "127.0.0.1:4278";
export const origin = "https://stage4.example.test";
export const csrf = "b".repeat(64);
export const user = { token: sessionToken, issued: Date.now(),
  identity: { id: "7", role: "owner", status: "active", revision: "1" } };
