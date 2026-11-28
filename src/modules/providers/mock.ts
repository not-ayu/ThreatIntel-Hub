import type { NormalizedIoc } from "../validation/ioc.js";
import type { ProviderSignal } from "../scoring/risk.js";
import type { ProviderResult, ThreatProvider } from "./types.js";

const hashOf = (value: string): number =>
  [...value].reduce((sum, char) => (sum + char.charCodeAt(0)) % 997, 0);

function fixtureValue(ioc: NormalizedIoc, provider: "virustotal" | "otx"): number {
  const key = ioc.value.toLowerCase();
  if (key === "185.220.101.1") return provider === "virustotal" ? 0.72 : 0.65;
  if (key === "example.com") return 0;
  if (key === "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f") {
    return provider === "virustotal" ? 0.94 : 0.81;
  }
  return provider === "virustotal" ? (hashOf(key) % 60) / 100 : (hashOf(`${key}:otx`) % 45) / 100;
}

export class MockProvider implements ThreatProvider {
  readonly key: "virustotal" | "otx" | "abuseipdb";

  constructor(key: "virustotal" | "otx" | "abuseipdb") {
    this.key = key;
  }

  supports(type: import("../validation/ioc.js").IocType): boolean {
    return this.key === "abuseipdb" ? type === "IP" : true;
  }

  async fetch(ioc: NormalizedIoc): Promise<ProviderResult> {
    const observedAt = new Date().toISOString();
    const signal: ProviderSignal =
      this.key === "virustotal"
        ? {
            key: "vt_detection_ratio",
            provider: "virustotal",
            value: fixtureValue(ioc, "virustotal"),
            label: "VirusTotal detection ratio",
            observedAt,
          }
        : this.key === "otx"
          ? {
              key: "otx_pulse_pressure",
              provider: "otx",
              value: fixtureValue(ioc, "otx"),
              label: "OTX pulse pressure",
              observedAt,
            }
          : {
              key: "abuse_confidence",
              provider: "abuseipdb",
              value: ioc.type === "IP" ? 0.44 : 0,
              label: "AbuseIPDB abuse confidence",
              observedAt,
            };
    const attackIds = this.key === "otx" && ioc.value === "185.220.101.1" ? ["T1566", "T1071"] : [];
    return {
      provider: this.key,
      status: "OK_WITH_DATA",
      sourceMode: "DEMO",
      fetchedAt: observedAt,
      latencyMs: 1,
      errorCode: null,
      signals: [signal],
      attackIds,
      attribution: "Synthetic DEMO fixture; not live provider intelligence.",
    };
  }
}
