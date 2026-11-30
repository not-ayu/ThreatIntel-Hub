import { CURATED_TECHNIQUES, type AttackTechnique } from "./techniques.js";

interface AttackTechniqueStore {
  attackTechnique: {
    upsert(args: {
      where: { id: string };
      create: AttackTechnique;
      update: Omit<AttackTechnique, "id">;
    }): Promise<unknown>;
  };
}

/** Idempotently create or refresh the curated Enterprise ATT&CK reference rows. */
export async function seedAttackTechniques(store: AttackTechniqueStore): Promise<number> {
  const techniques = Object.values(CURATED_TECHNIQUES);
  for (const technique of techniques) {
    const { id, ...update } = technique;
    await store.attackTechnique.upsert({
      where: { id },
      create: technique,
      update,
    });
  }
  return techniques.length;
}
