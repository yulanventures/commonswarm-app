export const companySettings = [
  { to: "/settings/workspace", title: "Workspace", searchTerms: ["name", "rename"] },
  { to: "/settings/accounts", title: "Accounts", searchTerms: ["sign in", "sign out", "login"] },
  { to: "/settings/hosts", title: "Hosts & pairing", searchTerms: ["machine", "device", "pair"] },
  { to: "/settings/control-keys", title: "Control keys", searchTerms: ["installation", "verification"] },
] as const;
