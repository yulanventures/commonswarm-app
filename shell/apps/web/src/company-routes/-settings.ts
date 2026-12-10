export const companySettings = [
  { to: "/settings/workspace", title: "Workspace", searchTerms: ["name", "rename"] },
  { to: "/settings/accounts", title: "Accounts", searchTerms: ["sign in", "sign out", "login"] },
  { to: "/settings/hosts", title: "Hosts & devices", searchTerms: ["machine", "device", "host", "pair", "mac"] },
  { to: "/settings/control-keys", title: "Control keys", searchTerms: ["installation", "verification", "device", "revoke"] },
  { to: "/settings/debug", title: "Debug", searchTerms: ["telemetry", "diagnostics", "logs", "connection", "pairing", "status"] },
] as const;
