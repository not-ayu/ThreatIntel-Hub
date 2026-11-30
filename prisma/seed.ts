import { prisma } from "../src/db/prisma.js";
import { seedAttackTechniques } from "../src/modules/attack/seed.js";

try {
  const count = await seedAttackTechniques(prisma);
  console.log(`Seeded ${count} curated ATT&CK techniques.`);
} catch (error) {
  console.error("ATT&CK technique seed failed.", error);
  process.exitCode = 1;
} finally {
  await prisma.$disconnect();
}
