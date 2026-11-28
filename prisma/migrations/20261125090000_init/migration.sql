CREATE TABLE "investigations" (
    "id" UUID NOT NULL,
    "ioc_value" VARCHAR(2048) NOT NULL,
    "ioc_normalised" VARCHAR(2048) NOT NULL,
    "ioc_type" VARCHAR(16) NOT NULL,
    "status" VARCHAR(24) NOT NULL DEFAULT 'COMPLETE',
    "data_mode" VARCHAR(16) NOT NULL,
    "risk_score" INTEGER,
    "risk_band" VARCHAR(24),
    "confidence" DOUBLE PRECISION,
    "confidence_label" VARCHAR(16),
    "source_count" INTEGER NOT NULL DEFAULT 0,
    "verdict" VARCHAR(24) NOT NULL,
    "verdict_qualifier" VARCHAR(24),
    "scoring_version" VARCHAR(24) NOT NULL,
    "attack_version" VARCHAR(24) NOT NULL,
    "score_breakdown" JSONB,
    "missing_signals" JSONB NOT NULL DEFAULT '[]',
    "attack_mappings" JSONB NOT NULL DEFAULT '[]',
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "completed_at" TIMESTAMPTZ(3),
    CONSTRAINT "investigations_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "provider_results" (
    "id" UUID NOT NULL,
    "investigation_id" UUID NOT NULL,
    "provider_key" VARCHAR(32) NOT NULL,
    "status" VARCHAR(24) NOT NULL,
    "source_mode" VARCHAR(16) NOT NULL,
    "latency_ms" INTEGER,
    "fetched_at" TIMESTAMPTZ(3),
    "error_code" VARCHAR(48),
    "signals" JSONB NOT NULL DEFAULT '[]',
    "raw_payload" JSONB,
    "raw_expires_at" TIMESTAMPTZ(3),
    "attribution" VARCHAR(200) NOT NULL,
    CONSTRAINT "provider_results_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "provider_results_investigation_id_fkey" FOREIGN KEY ("investigation_id") REFERENCES "investigations"("id") ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE TABLE "provider_cache" (
    "id" UUID NOT NULL,
    "ioc_type" VARCHAR(16) NOT NULL,
    "ioc_normalised" VARCHAR(2048) NOT NULL,
    "provider_key" VARCHAR(32) NOT NULL,
    "payload" JSONB NOT NULL,
    "fetched_at" TIMESTAMPTZ(3) NOT NULL,
    "expires_at" TIMESTAMPTZ(3) NOT NULL,
    CONSTRAINT "provider_cache_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "provider_usage" (
    "provider_key" VARCHAR(32) NOT NULL,
    "window_type" VARCHAR(16) NOT NULL,
    "window_start" TIMESTAMPTZ(3) NOT NULL,
    "used" INTEGER NOT NULL DEFAULT 0,
    "limit" INTEGER NOT NULL,
    CONSTRAINT "provider_usage_pkey" PRIMARY KEY ("provider_key", "window_type", "window_start")
);

CREATE TABLE "attack_techniques" (
    "id" VARCHAR(16) NOT NULL,
    "name" VARCHAR(200) NOT NULL,
    "tactics" TEXT[] NOT NULL,
    "url" VARCHAR(500) NOT NULL,
    "description" TEXT NOT NULL,
    CONSTRAINT "attack_techniques_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "audit_events" (
    "id" UUID NOT NULL,
    "action" VARCHAR(40) NOT NULL,
    "target_type" VARCHAR(40) NOT NULL,
    "target_id" VARCHAR(64) NOT NULL,
    "metadata" JSONB NOT NULL DEFAULT '{}',
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "audit_events_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "investigations_ioc_normalised_created_at_idx" ON "investigations"("ioc_normalised", "created_at" DESC);
CREATE INDEX "investigations_created_at_idx" ON "investigations"("created_at" DESC);
CREATE UNIQUE INDEX "provider_results_investigation_id_provider_key_key" ON "provider_results"("investigation_id", "provider_key");
CREATE UNIQUE INDEX "provider_cache_ioc_type_ioc_normalised_provider_key_key" ON "provider_cache"("ioc_type", "ioc_normalised", "provider_key");
CREATE INDEX "provider_cache_expires_at_idx" ON "provider_cache"("expires_at");
CREATE INDEX "audit_events_created_at_idx" ON "audit_events"("created_at" DESC);
