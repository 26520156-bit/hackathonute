import { createVnLegalServer } from "./server.js";

/**
 * MÁY 3 (QUÂN) — ENTRYPOINT VN LEGAL COMPLIANCE & DENUNCIATION ENGINE (:4010)
 */

const PORT = Number(process.env.VN_LEGAL_PORT ?? process.env.PORT ?? 4010) || 4010;
const { server } = createVnLegalServer({ port: PORT });

server.listen(PORT, () => {
  console.log(
    `[vn-legal-compliance-engine] Listening on http://localhost:${PORT} | docs=/docs | metrics=/metrics | openapi=/openapi.json`,
  );
});
