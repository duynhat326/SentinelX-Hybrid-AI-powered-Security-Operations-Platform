// Only the techniques the SentinelX rules assign are named here (ATT&CK names and tactics as published); any other id is
// shown as "Unmapped" with its id, never guessed. There is no bundled ATT&CK data set.
export const TECHNIQUES: Record<string, { name: string; tactics: string[] }> = {
  T1110: { name: "Brute Force", tactics: ["Credential Access"] },
  "T1059.001": { name: "Command and Scripting Interpreter: PowerShell", tactics: ["Execution"] },
  "T1136.001": { name: "Create Account: Local Account", tactics: ["Persistence"] },
  T1098: { name: "Account Manipulation", tactics: ["Persistence", "Privilege Escalation"] },
  "T1547.001": { name: "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder", tactics: ["Persistence", "Privilege Escalation"] },
  T1071: { name: "Application Layer Protocol", tactics: ["Command and Control"] },
  "T1204.002": { name: "User Execution: Malicious File", tactics: ["Execution"] },
  T1105: { name: "Ingress Tool Transfer", tactics: ["Command and Control"] },
  "T1543.003": { name: "Create or Modify System Process: Windows Service", tactics: ["Persistence", "Privilege Escalation"] },
  "T1569.002": { name: "System Services: Service Execution", tactics: ["Execution"] },
  "T1053.005": { name: "Scheduled Task/Job: Scheduled Task", tactics: ["Execution", "Persistence", "Privilege Escalation"] },
  "T1562.001": { name: "Impair Defenses: Disable or Modify Tools", tactics: ["Defense Evasion"] },
  T1490: { name: "Inhibit System Recovery", tactics: ["Impact"] },
  "T1070.001": { name: "Indicator Removal: Clear Windows Event Logs", tactics: ["Defense Evasion"] },
  "T1567.002": { name: "Exfiltration Over Web Service: Exfiltration to Cloud Storage", tactics: ["Exfiltration"] },
  "T1021.006": { name: "Remote Services: Windows Remote Management", tactics: ["Lateral Movement"] },
  T1033: { name: "System Owner/User Discovery", tactics: ["Discovery"] },
  T1087: { name: "Account Discovery", tactics: ["Discovery"] },
  T1082: { name: "System Information Discovery", tactics: ["Discovery"] },
  T1016: { name: "System Network Configuration Discovery", tactics: ["Discovery"] },
  T1078: { name: "Valid Accounts", tactics: ["Initial Access", "Persistence", "Privilege Escalation", "Defense Evasion"] },
  T1190: { name: "Exploit Public-Facing Application", tactics: ["Initial Access"] },
  "T1505.003": { name: "Server Software Component: Web Shell", tactics: ["Persistence"] },
  "T1059.004": { name: "Command and Scripting Interpreter: Unix Shell", tactics: ["Execution"] },
  "T1053.003": { name: "Scheduled Task/Job: Cron", tactics: ["Execution", "Persistence", "Privilege Escalation"] },
  "T1543.002": { name: "Create or Modify System Process: Systemd Service", tactics: ["Persistence", "Privilege Escalation"] },
  "T1098.004": { name: "Account Manipulation: SSH Authorized Keys", tactics: ["Persistence", "Privilege Escalation"] },
  "T1070.002": { name: "Indicator Removal: Clear Linux or Mac System Logs", tactics: ["Defense Evasion"] },
  "T1070.003": { name: "Indicator Removal: Clear Command History", tactics: ["Defense Evasion"] },
  "T1070.006": { name: "Indicator Removal: Timestomp", tactics: ["Defense Evasion"] },
  "T1003.008": { name: "OS Credential Dumping: /etc/passwd and /etc/shadow", tactics: ["Credential Access"] },
};

export const TACTIC_ORDER = ["Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery",
  "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact", "Unmapped"];

export interface TechniqueCount { id: string; name: string; alerts: number }
export interface TacticColumn { tactic: string; techniques: TechniqueCount[] }

/** Alerts per technique, grouped under each tactic it belongs to (a technique can sit in several). Empty tactics are omitted. */
export function groupByTactic(alerts: { mitre: string[] }[]): TacticColumn[] {
  const counts = new Map<string, number>();
  for (const a of alerts) for (const t of new Set(a.mitre)) counts.set(t, (counts.get(t) ?? 0) + 1);
  const cols = new Map<string, TechniqueCount[]>();
  for (const [id, n] of counts) {
    const known = TECHNIQUES[id];
    for (const tactic of known ? known.tactics : ["Unmapped"]) cols.set(tactic, [...(cols.get(tactic) ?? []), { id, name: known?.name ?? "Not in the dashboard's technique list", alerts: n }]);
  }
  return TACTIC_ORDER.filter((t) => cols.has(t)).map((tactic) => ({ tactic, techniques: cols.get(tactic)!.sort((a, b) => b.alerts - a.alerts || a.id.localeCompare(b.id)) }));
}

export const techniqueUrl = (id: string) => `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
