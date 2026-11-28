export interface AttackTechnique {
  id: string;
  name: string;
  tactics: string[];
  url: string;
  description: string;
}

export const ATTACK_VERSION = "enterprise-17.1-curated";

export const CURATED_TECHNIQUES: Readonly<Record<string, AttackTechnique>> = {
  T1071: {
    id: "T1071",
    name: "Application Layer Protocol",
    tactics: ["command-and-control"],
    url: "https://attack.mitre.org/techniques/T1071/",
    description:
      "Adversaries may communicate using application layer protocols to avoid detection/network filtering.",
  },
  T1566: {
    id: "T1566",
    name: "Phishing",
    tactics: ["initial-access"],
    url: "https://attack.mitre.org/techniques/T1566/",
    description: "Adversaries may send phishing messages to gain access to victim systems.",
  },
};

export interface AttackMapping {
  techniqueId: string;
  name: string;
  tactics: string[];
  url: string;
  source: "OTX_PULSE";
  sourceRef: string | null;
  assertedAt: string;
}

export function mapAssertedTechniques(ids: string[], assertedAt: string): AttackMapping[] {
  return [...new Set(ids)].flatMap((id) => {
    const technique = CURATED_TECHNIQUES[id];
    if (!technique) return [];
    return [
      {
        techniqueId: technique.id,
        name: technique.name,
        tactics: technique.tactics,
        url: technique.url,
        source: "OTX_PULSE" as const,
        sourceRef: null,
        assertedAt,
      },
    ];
  });
}
