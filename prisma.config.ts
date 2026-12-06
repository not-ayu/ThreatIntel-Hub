import "dotenv/config";
import { defineConfig, env } from "prisma/config";

// Client generation does not connect to the database. Some deploy builders run
// it before runtime secrets are available, so use a harmless placeholder only
// for `prisma generate`; migrations still require the real DATABASE_URL.
const datasourceUrl =
  process.env.DATABASE_URL ??
  (process.argv.includes("generate")
    ? "postgresql://placeholder:placeholder@127.0.0.1:5432/placeholder"
    : env("DATABASE_URL"));

export default defineConfig({
  schema: "prisma/schema.prisma",
  migrations: {
    path: "prisma/migrations",
    seed: "tsx prisma/seed.ts",
  },
  datasource: {
    url: datasourceUrl,
  },
});
