import { createThreatExchangeServer } from "./taxii-server.js";

/**
 * MÁY 3 (QUÂN) — ENTRYPOINT SÀN TRAO ĐỔI TÌNH BÁO LIÊN NGÂN HÀNG QUỐC GIA (:4007)
 * OASIS TAXII 2.1 / STIX 2.1 · Byzantine Weighted Quorum · Webhook Fan-Out + DLQ
 */

const PORT = Number(process.env.THREAT_EXCHANGE_PORT ?? process.env.PORT ?? 4007) || 4007;
const { server, store } = createThreatExchangeServer({ port: PORT });

server.listen(PORT, () => {
  const stats = store.getStats();
  console.log(
    `[threat-intel-exchange] OASIS TAXII 2.1 Exchange listening on http://localhost:${PORT} | indicators=${stats.totalIndicators} | confirmed=${stats.byStatus.CONFIRMED_MALICIOUS} | docs=/docs | metrics=/metrics`,
  );
});
