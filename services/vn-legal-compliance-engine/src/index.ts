import { createVnLegalServer } from "./server.js";

/**
 * MÁY 3 (QUÂN) — ENTRYPOINT VN LEGAL COMPLIANCE & DENUNCIATION ENGINE (:4010)
 */

const PORT = Number(process.env.VN_LEGAL_PORT ?? process.env.PORT ?? 4010) || 4010;
const RATE_LIMIT = Number(process.env.VN_LEGAL_RATE_LIMIT ?? 0) || undefined;
const { server } = createVnLegalServer({ port: PORT, rateLimitMax: RATE_LIMIT });

server.listen(PORT, () => {
  console.log(
    `[vn-legal-compliance-engine] Listening on http://localhost:${PORT} | docs=/docs | metrics=/metrics | openapi=/openapi.json`,
  );
});
