export interface AttackTechnique {
  id: string;
  name: string;
  tactics: string[];
  url: string;
  description: string;
}

// Curated Enterprise ATT&CK v17.1 reference set. This catalog enriches IDs
// explicitly asserted by OTX; it never infers techniques from indicator data.
export const ATTACK_VERSION = "enterprise-17.1-curated";

const curated = [
  [
    "T1003",
    "OS Credential Dumping",
    ["credential-access"],
    "Collect credentials from operating-system stores or memory.",
  ],
  [
    "T1005",
    "Data from Local System",
    ["collection"],
    "Collect files and data from a local system.",
  ],
  [
    "T1018",
    "Remote System Discovery",
    ["discovery"],
    "Identify other systems reachable from the current environment.",
  ],
  [
    "T1021",
    "Remote Services",
    ["lateral-movement"],
    "Use remote services to move between systems.",
  ],
  [
    "T1027",
    "Obfuscated Files or Information",
    ["defense-evasion"],
    "Obfuscate files or information to hinder analysis.",
  ],
  [
    "T1036",
    "Masquerading",
    ["defense-evasion"],
    "Make a file, process, or activity appear legitimate.",
  ],
  [
    "T1041",
    "Exfiltration Over C2 Channel",
    ["exfiltration"],
    "Send collected data over an established command-and-control channel.",
  ],
  [
    "T1047",
    "Windows Management Instrumentation",
    ["execution"],
    "Use Windows Management Instrumentation to execute commands or payloads.",
  ],
  [
    "T1053",
    "Scheduled Task/Job",
    ["execution", "persistence", "privilege-escalation"],
    "Schedule tasks or jobs to execute code at a later time.",
  ],
  [
    "T1055",
    "Process Injection",
    ["defense-evasion", "privilege-escalation"],
    "Run code inside the address space of another process.",
  ],
  [
    "T1056",
    "Input Capture",
    ["collection", "credential-access"],
    "Capture user input, including credentials or other sensitive data.",
  ],
  [
    "T1059",
    "Command and Scripting Interpreter",
    ["execution"],
    "Execute commands through a shell or scripting interpreter.",
  ],
  [
    "T1071",
    "Application Layer Protocol",
    ["command-and-control"],
    "Communicate with systems using application-layer protocols.",
  ],
  [
    "T1078",
    "Valid Accounts",
    ["defense-evasion", "initial-access", "persistence", "privilege-escalation"],
    "Use legitimate account credentials to access systems or services.",
  ],
  [
    "T1082",
    "System Information Discovery",
    ["discovery"],
    "Gather information about the operating system and hardware.",
  ],
  [
    "T1083",
    "File and Directory Discovery",
    ["discovery"],
    "Enumerate files and directories on a system.",
  ],
  [
    "T1090",
    "Proxy",
    ["command-and-control"],
    "Relay network traffic through an intermediary system.",
  ],
  [
    "T1105",
    "Ingress Tool Transfer",
    ["command-and-control"],
    "Transfer tools or files into a compromised environment.",
  ],
  [
    "T1110",
    "Brute Force",
    ["credential-access"],
    "Attempt to discover credentials through repeated guesses or reuse.",
  ],
  [
    "T1112",
    "Modify Registry",
    ["defense-evasion"],
    "Modify the Windows Registry to support adversary activity.",
  ],
  [
    "T1133",
    "External Remote Services",
    ["initial-access", "persistence"],
    "Use externally reachable remote services to access a network.",
  ],
  [
    "T1190",
    "Exploit Public-Facing Application",
    ["initial-access"],
    "Exploit a vulnerability in an internet-facing application.",
  ],
  [
    "T1195",
    "Supply Chain Compromise",
    ["initial-access"],
    "Compromise software or services before they reach the target.",
  ],
  [
    "T1204",
    "User Execution",
    ["execution"],
    "Rely on a user to run or open a malicious file or link.",
  ],
  [
    "T1486",
    "Data Encrypted for Impact",
    ["impact"],
    "Encrypt data to disrupt access or operations.",
  ],
  ["T1490", "Inhibit System Recovery", ["impact"], "Prevent or impair recovery mechanisms."],
  [
    "T1547",
    "Boot or Logon Autostart Execution",
    ["persistence", "privilege-escalation"],
    "Configure code to run automatically at boot or logon.",
  ],
  [
    "T1548",
    "Abuse Elevation Control Mechanism",
    ["defense-evasion", "privilege-escalation"],
    "Abuse mechanisms that control privilege elevation.",
  ],
  [
    "T1555",
    "Credentials from Password Stores",
    ["credential-access"],
    "Obtain credentials from password stores or credential managers.",
  ],
  [
    "T1562",
    "Impair Defenses",
    ["defense-evasion"],
    "Disable or modify security tools and defensive controls.",
  ],
  ["T1566", "Phishing", ["initial-access"], "Use phishing messages or attachments to gain access."],
  [
    "T1567",
    "Exfiltration Over Web Service",
    ["exfiltration"],
    "Transfer stolen data through a web service.",
  ],
  [
    "T1569",
    "System Services",
    ["execution"],
    "Abuse system services to execute or control processes.",
  ],
  [
    "T1570",
    "Lateral Tool Transfer",
    ["lateral-movement"],
    "Transfer tools between systems in a compromised environment.",
  ],
  [
    "T1573",
    "Encrypted Channel",
    ["command-and-control"],
    "Encrypt command-and-control communications.",
  ],
  [
    "T1583",
    "Acquire Infrastructure",
    ["resource-development"],
    "Obtain infrastructure for later adversary operations.",
  ],
  [
    "T1588",
    "Obtain Capabilities",
    ["resource-development"],
    "Acquire tools, malware, or other operational capabilities.",
  ],
  [
    "T1595",
    "Active Scanning",
    ["reconnaissance"],
    "Probe target infrastructure to identify exposed systems or services.",
  ],
] as const;

export const CURATED_TECHNIQUES: Readonly<Record<string, AttackTechnique>> = Object.fromEntries(
  curated.map(([id, name, tactics, description]) => [
    id,
    {
      id,
      name,
      tactics: [...tactics],
      url: `https://attack.mitre.org/techniques/${id}/`,
      description,
    },
  ]),
);

export interface AttackAssertion {
  id: string;
  sourceRef: string | null;
}

export interface AttackMapping {
  techniqueId: string;
  name: string;
  tactics: string[];
  url: string;
  source: "OTX_PULSE";
  sourceRef: string | null;
  confidence: "LOW";
  assertedAt: string;
}

export const MAX_ATTACK_MAPPINGS = 10;

export function mapAssertedTechniques(
  assertions: Array<string | AttackAssertion>,
  assertedAt: string,
): AttackMapping[] {
  const seen = new Set<string>();
  const mapped: AttackMapping[] = [];

  for (const assertion of assertions) {
    const id = typeof assertion === "string" ? assertion : assertion.id;
    const technique = CURATED_TECHNIQUES[id];
    if (!technique || seen.has(id)) continue;
    seen.add(id);
    mapped.push({
      techniqueId: technique.id,
      name: technique.name,
      tactics: technique.tactics,
      url: technique.url,
      source: "OTX_PULSE",
      sourceRef: typeof assertion === "string" ? null : assertion.sourceRef,
      confidence: "LOW",
      assertedAt,
    });
    if (mapped.length === MAX_ATTACK_MAPPINGS) break;
  }

  return mapped;
}
