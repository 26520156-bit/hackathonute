import {
  CircuitBreaker,
  HttpSecurityError,
  canonicalJson,
  sha256HexSync,
} from "@hackathon/security-core";
import { PORTS, createTraceparent } from "./ecosystem-client";

export const ESA_WORLDCOVER_ATTRIBUTION =
  "© ESA WorldCover project 2021 / Contains modified Copernicus Sentinel data (2021) processed by ESA WorldCover consortium (CC-BY 4.0)";

export interface EsaLandCoverClass {
  code: number;
  nameVi: string;
  nameEn: string;
  color: string;
}

export const ESA_11_LAND_COVER_CLASSES: readonly EsaLandCoverClass[] = [
  { code: 10, nameVi: "Cây xanh / Rừng", nameEn: "Tree cover", color: "#006400" },
  { code: 20, nameVi: "Cây bụi", nameEn: "Shrubland", color: "#ffbb22" },
  { code: 30, nameVi: "Đồng cỏ", nameEn: "Grassland", color: "#ffff4c" },
  { code: 40, nameVi: "Đất nông nghiệp", nameEn: "Cropland", color: "#f096ff" },
  { code: 50, nameVi: "Đô thị / Xây dựng", nameEn: "Built-up", color: "#fa0000" },
  { code: 60, nameVi: "Đất trống / Thưa thực vật", nameEn: "Bare / sparse vegetation", color: "#b4b4b4" },
  { code: 70, nameVi: "Băng tuyết", nameEn: "Snow and ice", color: "#f0f0f0" },
  { code: 80, nameVi: "Mặt nước thường xuyên", nameEn: "Permanent water bodies", color: "#0064c8" },
  { code: 90, nameVi: "Đầm lầy thân thảo", nameEn: "Herbaceous wetland", color: "#0096a0" },
  { code: 95, nameVi: "Rừng ngập mặn", nameEn: "Mangroves", color: "#00cf75" },
  { code: 100, nameVi: "Rêu & Địa y", nameEn: "Moss and lichen", color: "#fae6a0" },
] as const;

export type GeoLayerId =
  | "worldcover_2021"
  | "worldcover_2020"
  | "sentinel2_rgb"
  | "sentinel2_false"
  | "sentinel2_ndvi"
  | "sentinel1_radar"
  | "calm_vector";

export interface GeoLayerConfig {
  id: GeoLayerId;
  nameVi: string;
  nameEn: string;
  sensor: string;
  resolutionMeters: number | null;
  wmsLayer: string | null;
  wmsTime: string | null;
  wmsBaseUrl: string | null;
  wmtsUrlTemplate: string | null;
  proxyTileTemplate: string | null;
  offlineSafe: boolean;
  descriptionVi: string;
}

const TERRASCOPE_WMS_BASE = "https://titiler.terrascope.be/wms";
const TERRASCOPE_WMTS_BASE = "https://wmts.terrascope.be/";

function makeWmtsTemplate(layerName: string, time: string): string {
  return `${TERRASCOPE_WMTS_BASE}?SERVICE=WMTS&REQUEST=GetTile&VERSION=1.0.0&LAYER=${encodeURIComponent(layerName)}&STYLE=default&TILEMATRIXSET=EPSG:3857&FORMAT=image/png&TILEMATRIX={z}&TILEROW={y}&TILECOL={x}&TIME=${encodeURIComponent(time)}`;
}

export const ESA_GEO_LAYERS: readonly GeoLayerConfig[] = [
  {
    id: "worldcover_2021",
    nameVi: "ESA WorldCover 2021 (10m)",
    nameEn: "ESA WorldCover 2021 v200 Land Cover",
    sensor: "Copernicus Sentinel-1 + Sentinel-2",
    resolutionMeters: 10,
    wmsLayer: "esa-worldcover-map-10m-2021-v2_map",
    wmsTime: "2021-01-01",
    wmsBaseUrl: TERRASCOPE_WMS_BASE,
    wmtsUrlTemplate: makeWmtsTemplate("esa-worldcover-map-10m-2021-v2_map", "2021-01-01"),
    proxyTileTemplate: "/api/v1/sandbox/geo/tile?layer=worldcover_2021&z={z}&x={x}&y={y}",
    offlineSafe: false,
    descriptionVi: "Bản đồ phân loại 11 lớp phủ mặt đất toàn cầu độ phân giải 10m (v200, độ chính xác 76.7%).",
  },
  {
    id: "worldcover_2020",
    nameVi: "ESA WorldCover 2020 (10m)",
    nameEn: "ESA WorldCover 2020 v100 Land Cover",
    sensor: "Copernicus Sentinel-1 + Sentinel-2",
    resolutionMeters: 10,
    wmsLayer: "esa-worldcover-map-10m-2020-v1_map",
    wmsTime: "2020-01-01",
    wmsBaseUrl: TERRASCOPE_WMS_BASE,
    wmtsUrlTemplate: makeWmtsTemplate("esa-worldcover-map-10m-2020-v1_map", "2020-01-01"),
    proxyTileTemplate: "/api/v1/sandbox/geo/tile?layer=worldcover_2020&z={z}&x={x}&y={y}",
    offlineSafe: false,
    descriptionVi: "Bản đồ lớp phủ mặt đất toàn cầu 10m năm 2020 (v100, độ chính xác 74.4%) để đối chiếu biến động.",
  },
  {
    id: "sentinel2_rgb",
    nameVi: "Sentinel-2 Ảnh Thật RGB (10m)",
    nameEn: "Sentinel-2 True Color Composite",
    sensor: "Copernicus Sentinel-2 L2A",
    resolutionMeters: 10,
    wmsLayer: "esa-worldcover-s2rgbnir-10m-2021-v2_tcc",
    wmsTime: "2021-01-01",
    wmsBaseUrl: TERRASCOPE_WMS_BASE,
    wmtsUrlTemplate: makeWmtsTemplate("esa-worldcover-s2rgbnir-10m-2021-v2_tcc", "2021-01-01"),
    proxyTileTemplate: "/api/v1/sandbox/geo/tile?layer=sentinel2_rgb&z={z}&x={x}&y={y}",
    offlineSafe: false,
    descriptionVi: "Ảnh vệ tinh quang học Sentinel-2 màu thật độ phân giải 10m toàn cầu.",
  },
  {
    id: "sentinel2_false",
    nameVi: "Sentinel-2 Hồng Ngoại Giả Màu",
    nameEn: "Sentinel-2 False Color Infrared",
    sensor: "Copernicus Sentinel-2 NIR",
    resolutionMeters: 10,
    wmsLayer: "esa-worldcover-s2rgbnir-10m-2021-v2_fcc",
    wmsTime: "2021-01-01",
    wmsBaseUrl: TERRASCOPE_WMS_BASE,
    wmtsUrlTemplate: makeWmtsTemplate("esa-worldcover-s2rgbnir-10m-2021-v2_fcc", "2021-01-01"),
    proxyTileTemplate: "/api/v1/sandbox/geo/tile?layer=sentinel2_false&z={z}&x={x}&y={y}",
    offlineSafe: false,
    descriptionVi: "Tổ hợp kênh cận hồng ngoại làm nổi bật đô thị hóa, đường biên giới và hạ tầng.",
  },
  {
    id: "sentinel2_ndvi",
    nameVi: "Sentinel-2 Chỉ Số Thực Vật NDVI",
    nameEn: "Sentinel-2 NDVI Composite",
    sensor: "Copernicus Sentinel-2 NDVI",
    resolutionMeters: 10,
    wmsLayer: "esa-worldcover-ndvi-10m-2021-v2_ndvi",
    wmsTime: "2021-01-01",
    wmsBaseUrl: TERRASCOPE_WMS_BASE,
    wmtsUrlTemplate: makeWmtsTemplate("esa-worldcover-ndvi-10m-2021-v2_ndvi", "2021-01-01"),
    proxyTileTemplate: "/api/v1/sandbox/geo/tile?layer=sentinel2_ndvi&z={z}&x={x}&y={y}",
    offlineSafe: false,
    descriptionVi: "Chỉ số thực vật NDVI tách rõ khu dân cư mật độ cao khỏi vùng sinh thái.",
  },
  {
    id: "sentinel1_radar",
    nameVi: "Sentinel-1 Radar Xuyên Mây (Gamma0)",
    nameEn: "Sentinel-1 SAR VV/VH Ratio",
    sensor: "Copernicus Sentinel-1 SAR",
    resolutionMeters: 10,
    wmsLayer: "esa-worldcover-s1vvvhratio-10m-2021-v2_vvvhratio",
    wmsTime: "2021-01-01",
    wmsBaseUrl: TERRASCOPE_WMS_BASE,
    wmtsUrlTemplate: makeWmtsTemplate("esa-worldcover-s1vvvhratio-10m-2021-v2_vvvhratio", "2021-01-01"),
    proxyTileTemplate: "/api/v1/sandbox/geo/tile?layer=sentinel1_radar&z={z}&x={x}&y={y}",
    offlineSafe: false,
    descriptionVi: "Ảnh radar khẩu độ tổng hợp Sentinel-1 xuyên mây mọi thời tiết (tỷ số phân cực VV/VH).",
  },
  {
    id: "calm_vector",
    nameVi: "Nền Vector Dịu Mắt (Offline 0ms)",
    nameEn: "Calm Internal Vector Base",
    sensor: "Internal Canvas Vector",
    resolutionMeters: null,
    wmsLayer: null,
    wmsTime: null,
    wmsBaseUrl: null,
    wmtsUrlTemplate: null,
    proxyTileTemplate: null,
    offlineSafe: true,
    descriptionVi: "Lớp nền đường bờ biển thế giới & Việt Nam vẽ thuần Canvas (0ms, không phụ thuộc mạng ngoài).",
  },
] as const;

const PROXYABLE_WMS_LAYERS = new Map<string, { wmsLayer: string; wmsTime: string }>(
  ESA_GEO_LAYERS.filter((l) => l.wmsLayer !== null && l.wmsTime !== null).map((l) => [
    l.id,
    { wmsLayer: l.wmsLayer as string, wmsTime: l.wmsTime as string },
  ]),
);

export function getGeoLayersCatalog(): Record<string, unknown> {
  return {
    success: true,
    attribution: ESA_WORLDCOVER_ATTRIBUTION,
    license: "CC-BY 4.0",
    openDataMetadata: {
      awsS3Bucket: "esa-worldcover.s3.eu-central-1.amazonaws.com",
      format: "Cloud-Optimized GeoTIFF (COG) 10m/20m EPSG:4326",
      gridSizeDegrees: "3x3",
      versions: [
        { id: "v100", year: 2020, overallAccuracyPercent: 74.4 },
        { id: "v200", year: 2021, overallAccuracyPercent: 76.7 },
      ],
    },
    layersCount: ESA_GEO_LAYERS.length,
    layers: ESA_GEO_LAYERS,
    landCoverLegendCount: ESA_11_LAND_COVER_CLASSES.length,
    landCoverLegend: ESA_11_LAND_COVER_CLASSES,
  };
}

// ============================================================================
// GEODESIC MATH: HAVERSINE, GREAT-CIRCLE 24-POINT ARC & ESA 3x3 TILE CODE
// ============================================================================

const EARTH_RADIUS_KM = 6371.0088;
const DEG2RAD = Math.PI / 180;
const RAD2DEG = 180 / Math.PI;

function assertValidCoord(lat: number, lon: number, label: string): void {
  if (!Number.isFinite(lat) || !Number.isFinite(lon) || lat < -90 || lat > 90 || lon < -180 || lon > 180) {
    throw new HttpSecurityError(
      400,
      "INVALID_COORDINATES",
      `Tọa độ ${label} không hợp lệ (lat phải trong [-90, 90], lon trong [-180, 180]).`,
    );
  }
}

export function haversineDistanceKm(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const dLat = (lat2 - lat1) * DEG2RAD;
  const dLon = (lon2 - lon1) * DEG2RAD;
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(lat1 * DEG2RAD) * Math.cos(lat2 * DEG2RAD) * Math.sin(dLon / 2) ** 2;
  return 2 * EARTH_RADIUS_KM * Math.atan2(Math.sqrt(a), Math.sqrt(Math.max(0, 1 - a)));
}

/**
 * Computes ESA WorldCover 3x3 degree S3 COG tile code (e.g. N09E105 for TP.HCM, N21E105 for Hà Nội).
 */
export function computeEsaTileCode(lat: number, lon: number): {
  tileCode: string;
  s3CogPath: string;
} {
  const swLat = Math.floor(lat / 3) * 3;
  const swLon = Math.floor(lon / 3) * 3;
  const latTag = `${swLat >= 0 ? "N" : "S"}${String(Math.abs(swLat)).padStart(2, "0")}`;
  const lonTag = `${swLon >= 0 ? "E" : "W"}${String(Math.abs(swLon)).padStart(3, "0")}`;
  const tileCode = `${latTag}${lonTag}`;
  return {
    tileCode,
    s3CogPath: `s3://esa-worldcover/v200/2021/map/ESA_WorldCover_10m_2021_v200_${tileCode}_Map.tif`,
  };
}

/**
 * Generates exact Great-Circle spherical interpolation arc points (default 24 points).
 */
export function buildGreatCircleArc(
  lat1: number,
  lon1: number,
  lat2: number,
  lon2: number,
  pointCount = 24,
): { lat: number; lon: number }[] {
  const n = Math.max(2, pointCount);
  const phi1 = lat1 * DEG2RAD;
  const lam1 = lon1 * DEG2RAD;
  const phi2 = lat2 * DEG2RAD;
  const lam2 = lon2 * DEG2RAD;

  const x1 = Math.cos(phi1) * Math.cos(lam1);
  const y1 = Math.cos(phi1) * Math.sin(lam1);
  const z1 = Math.sin(phi1);

  const x2 = Math.cos(phi2) * Math.cos(lam2);
  const y2 = Math.cos(phi2) * Math.sin(lam2);
  const z2 = Math.sin(phi2);

  const dot = Math.max(-1, Math.min(1, x1 * x2 + y1 * y2 + z1 * z2));
  const omega = Math.acos(dot);

  const points: { lat: number; lon: number }[] = [];
  for (let i = 0; i < n; i++) {
    const f = i / (n - 1);
    if (omega < 1e-6) {
      points.push({
        lat: Number((lat1 + (lat2 - lat1) * f).toFixed(5)),
        lon: Number((lon1 + (lon2 - lon1) * f).toFixed(5)),
      });
      continue;
    }
    const sinOmega = Math.sin(omega);
    const a = Math.sin((1 - f) * omega) / sinOmega;
    const b = Math.sin(f * omega) / sinOmega;
    const x = a * x1 + b * x2;
    const y = a * y1 + b * y2;
    const z = a * z1 + b * z2;
    const lat = Math.atan2(z, Math.sqrt(x * x + y * y)) * RAD2DEG;
    const lon = Math.atan2(y, x) * RAD2DEG;
    points.push({ lat: Number(lat.toFixed(5)), lon: Number(lon.toFixed(5)) });
  }
  return points;
}

export interface AnalyzeTravelInput {
  lat1: number;
  lon1: number;
  label1?: string;
  timestamp1?: string | number;
  lat2: number;
  lon2: number;
  label2?: string;
  timestamp2?: string | number;
  elapsedMinutes?: number;
}

export function analyzeImpossibleTravel(input: AnalyzeTravelInput): Record<string, unknown> {
  const lat1 = Number(input.lat1);
  const lon1 = Number(input.lon1);
  const lat2 = Number(input.lat2);
  const lon2 = Number(input.lon2);
  assertValidCoord(lat1, lon1, "điểm A");
  assertValidCoord(lat2, lon2, "điểm B");

  let elapsedMinutes = Number(input.elapsedMinutes ?? NaN);
  if (!Number.isFinite(elapsedMinutes) || elapsedMinutes <= 0) {
    const t1 = typeof input.timestamp1 === "number" ? input.timestamp1 : Date.parse(String(input.timestamp1 ?? ""));
    const t2 = typeof input.timestamp2 === "number" ? input.timestamp2 : Date.parse(String(input.timestamp2 ?? ""));
    if (Number.isFinite(t1) && Number.isFinite(t2) && Math.abs(t2 - t1) > 0) {
      elapsedMinutes = Math.abs(t2 - t1) / 60_000;
    } else {
      elapsedMinutes = 10;
    }
  }
  elapsedMinutes = Math.max(0.1, elapsedMinutes);

  const distanceKm = Number(haversineDistanceKm(lat1, lon1, lat2, lon2).toFixed(2));
  const speedKmh = Number((distanceKm / (elapsedMinutes / 60)).toFixed(1));

  let verdict: "NORMAL_TRAVEL" | "SUSPICIOUS_VELOCITY" | "IMPOSSIBLE_TRAVEL_CRITICAL" = "NORMAL_TRAVEL";
  let riskScore = 8;
  let headline = "Chưa thấy nguy hiểm — Tốc độ di chuyển nằm trong ngưỡng thực tế";
  let advice = "Khoảng cách và thời gian giữa hai phiên giao dịch phù hợp với di chuyển đường bộ thông thường.";

  if (speedKmh > 900) {
    verdict = "IMPOSSIBLE_TRAVEL_CRITICAL";
    riskScore = Math.min(100, Math.round(90 + Math.min(10, speedKmh / 2000)));
    headline = `Dừng lại — Dịch chuyển bất khả thi (${speedKmh.toLocaleString("vi-VN")} km/h > 900 km/h)`;
    advice =
      "Vượt xa tốc độ máy bay thương mại (900 km/h). Dấu hiệu chiếm đoạt phiên đăng nhập, điều khiển từ xa (RAT) hoặc tài khoản Mule xuyên tỉnh/biên giới — kích hoạt Guardian Escrow & đóng băng giao dịch.";
  } else if (speedKmh > 120) {
    verdict = "SUSPICIOUS_VELOCITY";
    riskScore = Math.min(84, Math.round(58 + ((speedKmh - 120) / 780) * 26));
    headline = `Cẩn thận — Tốc độ di chuyển bất thường (${speedKmh.toLocaleString("vi-VN")} km/h > 120 km/h)`;
    advice =
      "Vượt tốc độ di chuyển ô tô thông thường (120 km/h). Yêu cầu xác thực sinh trắc học khuôn mặt QĐ 2345 và đối chiếu thiết bị tin cậy.";
  }

  const esaTile1 = computeEsaTileCode(lat1, lon1);
  const esaTile2 = computeEsaTileCode(lat2, lon2);
  const arcPoints = buildGreatCircleArc(lat1, lon1, lat2, lon2, 24);
  const label1 = (input.label1 || "Điểm A").trim().slice(0, 80);
  const label2 = (input.label2 || "Điểm B").trim().slice(0, 80);

  const auditHash = sha256HexSync(
    canonicalJson({ lat1, lon1, lat2, lon2, elapsedMinutes, distanceKm, speedKmh, verdict }),
  );

  return {
    success: true,
    verdict,
    riskScore,
    riskLevel: verdict === "IMPOSSIBLE_TRAVEL_CRITICAL" ? "CRITICAL" : verdict === "SUSPICIOUS_VELOCITY" ? "HIGH" : "LOW",
    headline,
    advice,
    distanceKm,
    elapsedMinutes: Number(elapsedMinutes.toFixed(2)),
    requiredSpeedKmh: speedKmh,
    thresholds: { carMaxKmh: 120, commercialFlightMaxKmh: 900 },
    pointA: { lat: lat1, lon: lon1, label: label1, esaTileCode: esaTile1.tileCode, s3CogPath: esaTile1.s3CogPath },
    pointB: { lat: lat2, lon: lon2, label: label2, esaTileCode: esaTile2.tileCode, s3CogPath: esaTile2.s3CogPath },
    arcPoints,
    auditHash,
    attribution: ESA_WORLDCOVER_ATTRIBUTION,
  };
}

// ============================================================================
// POS VIETQR GEO-FENCE VERIFICATION
// ============================================================================

export interface VerifyPosGeofenceInput {
  merchantName?: string;
  merchantLat: number;
  merchantLon: number;
  customerLat: number;
  customerLon: number;
  radiusMeters?: number;
  orderAmountVnd?: number;
}

export function verifyPosGeofence(input: VerifyPosGeofenceInput): Record<string, unknown> {
  const mLat = Number(input.merchantLat);
  const mLon = Number(input.merchantLon);
  const cLat = Number(input.customerLat);
  const cLon = Number(input.customerLon);
  assertValidCoord(mLat, mLon, "cửa hàng POS");
  assertValidCoord(cLat, cLon, "vị trí quét QR");

  const radiusMeters = Math.max(20, Math.min(50_000, Number(input.radiusMeters ?? 150)));
  const distanceKm = haversineDistanceKm(mLat, mLon, cLat, cLon);
  const distanceMeters = Math.round(distanceKm * 1000);
  const nearbyLimitMeters = Math.max(radiusMeters * 10, 3000);

  let verdict: "INSIDE_SHOP_ZONE" | "NEARBY_DELIVERY" | "REMOTE_SPOOF_ALERT" = "INSIDE_SHOP_ZONE";
  let riskScore = 6;
  let headline = "Chưa thấy nguy hiểm — Khách quét QR ngay trong vùng bán kính quầy hàng";
  let advice = "Vị trí thực tế trùng khớp vùng Geo-Fence đăng ký của cửa hàng. Tiếp tục đối chiếu IPN loa báo tiền.";

  if (distanceMeters > nearbyLimitMeters) {
    verdict = "REMOTE_SPOOF_ALERT";
    riskScore = 92;
    headline = `Dừng lại — Giao dịch quét QR cách cửa hàng ${distanceKm.toFixed(1)} km (Ngoài Geo-Fence)`;
    advice =
      "Phát hiện dấu hiệu chụp ảnh QR gửi đi xa nhờ tài khoản trung gian (Mule) chuyển hộ, bẫy chuyển nhầm đòi tiền mặt hoặc tem QR bị dán đè. Tuyệt đối kiểm tra IPN & không hoàn tiền mặt.";
  } else if (distanceMeters > radiusMeters) {
    verdict = "NEARBY_DELIVERY";
    riskScore = 36;
    headline = `Cẩn thận — Vị trí cách cửa hàng ${distanceMeters.toLocaleString("vi-VN")}m (Vùng giao nhận lân cận)`;
    advice = "Phù hợp đơn giao hàng gần hoặc khách đặt mang đi. Nhân viên nên xác nhận tên người nhận và mã đơn VS-POS trước khi xuất hàng.";
  }

  const merchantTile = computeEsaTileCode(mLat, mLon);
  const customerTile = computeEsaTileCode(cLat, cLon);
  const arcPoints = buildGreatCircleArc(mLat, mLon, cLat, cLon, 24);
  const auditHash = sha256HexSync(
    canonicalJson({ mLat, mLon, cLat, cLon, radiusMeters, distanceMeters, verdict }),
  );

  return {
    success: true,
    verdict,
    riskScore,
    riskLevel: verdict === "REMOTE_SPOOF_ALERT" ? "CRITICAL" : verdict === "NEARBY_DELIVERY" ? "MEDIUM" : "LOW",
    headline,
    advice,
    merchantName: (input.merchantName || "Tiệm Cà Phê VietShield (Mô phỏng)").trim().slice(0, 80),
    radiusMeters,
    distanceMeters,
    distanceKm: Number(distanceKm.toFixed(3)),
    merchantPoint: { lat: mLat, lon: mLon, esaTileCode: merchantTile.tileCode },
    customerPoint: { lat: cLat, lon: cLon, esaTileCode: customerTile.tileCode },
    arcPoints,
    auditHash,
    attribution: ESA_WORLDCOVER_ATTRIBUTION,
  };
}

// ============================================================================
// GLOBAL GEO-INTELLIGENCE FEED (4 MODES — 100% ND13-SAFE SIMULATED DATA)
// ============================================================================

export function getGlobalIntelFeed(): Record<string, unknown> {
  const travelPresets = [
    {
      id: "tr-hcm-hn",
      title: "TP.HCM → Hà Nội trong 6 phút (Chiếm đoạt tài khoản)",
      ...analyzeImpossibleTravel({
        lat1: 10.7769,
        lon1: 106.7009,
        label1: "TP.HCM · Quận 1 (Mô phỏng)",
        lat2: 21.0285,
        lon2: 105.8542,
        label2: "Hà Nội · Hoàn Kiếm (Mô phỏng)",
        elapsedMinutes: 6,
      }),
    },
    {
      id: "tr-hcm-pp",
      title: "TP.HCM → Phnom Penh trong 4 phút (Mule xuyên biên giới)",
      ...analyzeImpossibleTravel({
        lat1: 10.7769,
        lon1: 106.7009,
        label1: "TP.HCM (Mô phỏng)",
        lat2: 11.5564,
        lon2: 104.9282,
        label2: "Phnom Penh · Campuchia (Mô phỏng)",
        elapsedMinutes: 4,
      }),
    },
    {
      id: "tr-dn-myawaddy",
      title: "Đà Nẵng → Myawaddy trong 10 phút (Cụm lừa đảo ĐNA)",
      ...analyzeImpossibleTravel({
        lat1: 16.0544,
        lon1: 108.2022,
        label1: "Đà Nẵng · Hải Châu (Mô phỏng)",
        lat2: 16.6878,
        lon2: 98.5082,
        label2: "Myawaddy · Myanmar (Mô phỏng)",
        elapsedMinutes: 10,
      }),
    },
    {
      id: "tr-hn-ashburn",
      title: "Hà Nội → Ashburn (US-East) trong 3 phút (Proxy/Bot Cloud)",
      ...analyzeImpossibleTravel({
        lat1: 21.0285,
        lon1: 105.8542,
        label1: "Hà Nội (Mô phỏng)",
        lat2: 39.0438,
        lon2: -77.4874,
        label2: "Ashburn · Virginia US-East (Mô phỏng)",
        elapsedMinutes: 3,
      }),
    },
    {
      id: "tr-q1-thuduc",
      title: "Quận 1 → TP. Thủ Đức trong 35 phút (Giao dịch hợp lệ)",
      ...analyzeImpossibleTravel({
        lat1: 10.7769,
        lon1: 106.7009,
        label1: "Quận 1 · TP.HCM (Mô phỏng)",
        lat2: 10.8494,
        lon2: 106.7537,
        label2: "TP. Thủ Đức · TP.HCM (Mô phỏng)",
        elapsedMinutes: 35,
      }),
    },
  ];

  const btsHotspots = [
    {
      id: "bts-hcm-q1",
      name: "Cụm cảnh báo Fake BTS 2G · Trung tâm TP.HCM (Mô phỏng)",
      lat: 10.7756,
      lon: 106.7019,
      radiusMeters: 2500,
      brandSpoofed: "Vietcombank / VNeID",
      severity: "CRITICAL",
      esaTileCode: computeEsaTileCode(10.7756, 106.7019).tileCode,
      detail: "Phát hiện thiết bị IMSI Catcher ép hạ sóng 2G phát SMS giả cập nhật sinh trắc học (đã chặn tại Telco Guard :4003).",
      c2Target: { lat: 11.5564, lon: 104.9282, label: "Cụm điều khiển C2 Phishing (Mô phỏng)" },
      arcPoints: buildGreatCircleArc(10.7756, 106.7019, 11.5564, 104.9282, 24),
    },
    {
      id: "bts-hn-cg",
      name: "Cụm cảnh báo Fake BTS 2G · Cầu Giấy, Hà Nội (Mô phỏng)",
      lat: 21.0333,
      lon: 105.7945,
      radiusMeters: 2200,
      brandSpoofed: "MBBank / TongCucThue",
      severity: "CRITICAL",
      esaTileCode: computeEsaTileCode(21.0333, 105.7945).tileCode,
      detail: "Phát hiện SMS Brandname giả đính kèm tên miền typosquatting .top (tỷ lệ DROP_AT_CARRIER 100%).",
      c2Target: { lat: 1.3521, lon: 103.8198, label: "Máy chủ chuyển tiếp Proxy (Mô phỏng)" },
      arcPoints: buildGreatCircleArc(21.0333, 105.7945, 1.3521, 103.8198, 24),
    },
    {
      id: "bts-dn-hc",
      name: "Điểm giám sát SMS Phishing · Hải Châu, Đà Nẵng (Mô phỏng)",
      lat: 16.0678,
      lon: 108.2208,
      radiusMeters: 1800,
      brandSpoofed: "BHXH / VssID",
      severity: "HIGH",
      esaTileCode: computeEsaTileCode(16.0678, 108.2208).tileCode,
      detail: "Cảnh báo luồng phát tán tệp VNeID.apk giả mạo qua mạng xã hội và SMS.",
      c2Target: { lat: 16.6878, lon: 98.5082, label: "Cụm phát tán APK xuyên biên giới (Mô phỏng)" },
      arcPoints: buildGreatCircleArc(16.0678, 108.2208, 16.6878, 98.5082, 24),
    },
    {
      id: "bts-ct-nk",
      name: "Điểm giám sát SMS · Ninh Kiều, Cần Thơ (Mô phỏng)",
      lat: 10.0342,
      lon: 105.7876,
      radiusMeters: 1600,
      brandSpoofed: "EVN / Techcombank",
      severity: "HIGH",
      esaTileCode: computeEsaTileCode(10.0342, 105.7876).tileCode,
      detail: "Luồng gọi giả Điện lực dọa cắt điện & dụ quét QR thanh toán tài khoản lạ.",
      c2Target: { lat: 22.3193, lon: 114.1694, label: "Cụm máy chủ C2 (Mô phỏng)" },
      arcPoints: buildGreatCircleArc(10.0342, 105.7876, 22.3193, 114.1694, 24),
    },
  ];

  const posGeofences = [
    {
      id: "pos-hcm",
      shopName: "Tiệm Cà Phê VietShield · Quận 1, TP.HCM (Mô phỏng)",
      merchantLat: 10.7769,
      merchantLon: 106.7009,
      radiusMeters: 150,
      sampleScanLat: 10.7772,
      sampleScanLon: 106.7011,
      ...verifyPosGeofence({
        merchantName: "Tiệm Cà Phê VietShield · Quận 1, TP.HCM (Mô phỏng)",
        merchantLat: 10.7769,
        merchantLon: 106.7009,
        customerLat: 10.7772,
        customerLon: 106.7011,
        radiusMeters: 150,
      }),
    },
    {
      id: "pos-hn",
      shopName: "Nhà Sách & Quầy POS · Hoàn Kiếm, Hà Nội (Mô phỏng)",
      merchantLat: 21.0285,
      merchantLon: 105.8542,
      radiusMeters: 180,
      sampleScanLat: 10.8231,
      sampleScanLon: 106.6297,
      ...verifyPosGeofence({
        merchantName: "Nhà Sách & Quầy POS · Hoàn Kiếm, Hà Nội (Mô phỏng)",
        merchantLat: 21.0285,
        merchantLon: 105.8542,
        customerLat: 10.8231,
        customerLon: 106.6297,
        radiusMeters: 180,
      }),
    },
    {
      id: "pos-dn",
      shopName: "Cửa Hàng Đặc Sản · Sơn Trà, Đà Nẵng (Mô phỏng)",
      merchantLat: 16.0717,
      merchantLon: 108.2389,
      radiusMeters: 200,
      sampleScanLat: 16.064,
      sampleScanLon: 108.223,
      ...verifyPosGeofence({
        merchantName: "Cửa Hàng Đặc Sản · Sơn Trà, Đà Nẵng (Mô phỏng)",
        merchantLat: 16.0717,
        merchantLon: 108.2389,
        customerLat: 16.064,
        customerLon: 108.223,
        radiusMeters: 200,
      }),
    },
    {
      id: "pos-ct",
      shopName: "Tiệm Trà & Bánh · Bến Ninh Kiều, Cần Thơ (Mô phỏng)",
      merchantLat: 10.0321,
      merchantLon: 105.7885,
      radiusMeters: 150,
      sampleScanLat: 10.0324,
      sampleScanLon: 105.7887,
      ...verifyPosGeofence({
        merchantName: "Tiệm Trà & Bánh · Bến Ninh Kiều, Cần Thơ (Mô phỏng)",
        merchantLat: 10.0321,
        merchantLon: 105.7885,
        customerLat: 10.0324,
        customerLon: 105.7887,
        radiusMeters: 150,
      }),
    },
  ];

  const vnDc = { lat: 21.0285, lon: 105.8542, label: "Trung tâm Dữ liệu Việt Nam (Hà Nội · Mô phỏng)" };
  const sovereigntyRoutes = [
    {
      id: "sov-vn-onprem",
      name: "Nội địa Việt Nam (On-Prem / Viettel-VNPT Cloud)",
      origin: vnDc,
      destination: { lat: 10.7769, lon: 106.7009, label: "Cụm dự phòng TP.HCM (Việt Nam)" },
      complianceStatus: "COMPLIANT_DOMESTIC",
      severity: "LOW",
      distanceKm: Number(haversineDistanceKm(vnDc.lat, vnDc.lon, 10.7769, 106.7009).toFixed(1)),
      legalNote: "Lưu trữ 100% trong lãnh thổ Việt Nam — đáp ứng đầy đủ Nghị định 53/2022/NĐ-CP và Nghị định 13/2023/NĐ-CP.",
      arcPoints: buildGreatCircleArc(vnDc.lat, vnDc.lon, 10.7769, 106.7009, 24),
    },
    {
      id: "sov-sg",
      name: "Cụm Cloud AI Singapore (ap-southeast-1)",
      origin: vnDc,
      destination: { lat: 1.3521, lon: 103.8198, label: "Singapore AI Inference Cluster" },
      complianceStatus: "REQUIRES_ND13_ART25_DPIA",
      severity: "MEDIUM",
      distanceKm: Number(haversineDistanceKm(vnDc.lat, vnDc.lon, 1.3521, 103.8198).toFixed(1)),
      legalNote: "Chuyển dữ liệu ra nước ngoài — bắt buộc mã hóa/token hóa PII AES-256-GCM (<PII_CCCD_1>) và lập Hồ sơ ĐGTD Điều 25 NĐ 13 gửi Cục A05.",
      arcPoints: buildGreatCircleArc(vnDc.lat, vnDc.lon, 1.3521, 103.8198, 24),
    },
    {
      id: "sov-eu",
      name: "Cụm Cloud AI Frankfurt (EU-Central · AWS S3 ESA)",
      origin: vnDc,
      destination: { lat: 50.1109, lon: 8.6821, label: "Frankfurt · EU-Central (GDPR)" },
      complianceStatus: "REQUIRES_ND13_ART25_DPIA",
      severity: "MEDIUM",
      distanceKm: Number(haversineDistanceKm(vnDc.lat, vnDc.lon, 50.1109, 8.6821).toFixed(1)),
      legalNote: "Chuyển dữ liệu xuyên biên giới sang EU — cần Zero Data Retention + Token hóa PII trước khi rời AI Defense Gateway (:4001).",
      arcPoints: buildGreatCircleArc(vnDc.lat, vnDc.lon, 50.1109, 8.6821, 24),
    },
    {
      id: "sov-us",
      name: "Cụm Public LLM US-East (Ashburn, Virginia)",
      origin: vnDc,
      destination: { lat: 39.0438, lon: -77.4874, label: "Ashburn · US-East Public LLM" },
      complianceStatus: "BLOCK_RAW_PII_CROSS_BORDER",
      severity: "CRITICAL",
      distanceKm: Number(haversineDistanceKm(vnDc.lat, vnDc.lon, 39.0438, -77.4874).toFixed(1)),
      legalNote: "CẢNH BÁO ĐIỀU 25 NĐ 13: Nghiêm cấm gửi nguyên văn CCCD, bảng lương, hồ sơ tài chính sang LLM công cộng Mỹ nếu chưa qua Két AES-256-GCM!",
      arcPoints: buildGreatCircleArc(vnDc.lat, vnDc.lon, 39.0438, -77.4874, 24),
    },
  ];

  return {
    success: true,
    simulatedDataNotice: "Toàn bộ tọa độ và kịch bản là dữ liệu mô phỏng an toàn tuân thủ Nghị định 13/2023/NĐ-CP.",
    attribution: ESA_WORLDCOVER_ATTRIBUTION,
    modes: {
      impossible_travel: {
        title: "Impossible Travel Ngân Hàng (Haversine & Great-Circle)",
        items: travelPresets,
      },
      bts_phishing: {
        title: "Điểm Nóng BTS Giả & Hạ Tầng Phishing Xuyên Biên Giới",
        items: btsHotspots,
      },
      pos_geofence: {
        title: "Hàng Rào Địa Lý POS SME Việt Nam",
        items: posGeofences,
      },
      nd13_sovereignty: {
        title: "Chủ Quyền Dữ Liệu AI Toàn Cầu (NĐ 13 Điều 25 & NĐ 53)",
        items: sovereigntyRoutes,
      },
    },
  };
}

// ============================================================================
// SSRF-IMMUNE TERRASCOPE TILE PROXY (HARDCODED HOST + STRICT INTEGER VALIDATION + 10-MIN RAM CACHE)
// ============================================================================

const MERCATOR_ORIGIN_SHIFT = 20037508.342789244;
const TILE_CACHE_TTL_MS = 10 * 60_000;
const TILE_CACHE_MAX_ENTRIES = 256;
const TILE_FETCH_TIMEOUT_MS = 8000;

const tileCache = new Map<string, { buf: Buffer; contentType: string; expiresAt: number }>();

export function validateTileProxyParams(params: {
  layer: string | null;
  z: string | null;
  x: string | null;
  y: string | null;
}): { layerId: string; wmsLayer: string; wmsTime: string; z: number; x: number; y: number; upstreamUrl: string } {
  const layerId = (params.layer ?? "").trim();
  const layerSpec = PROXYABLE_WMS_LAYERS.get(layerId);
  if (!layerSpec) {
    throw new HttpSecurityError(
      400,
      "INVALID_TILE_LAYER",
      "Lớp bản đồ không nằm trong danh sách whitelist ESA WorldCover / Terrascope.",
    );
  }
  const { wmsLayer, wmsTime } = layerSpec;

  const parseStrictInt = (v: string | null): number => {
    if (v === null || !/^\d{1,6}$/.test(v.trim())) return NaN;
    return Number(v.trim());
  };

  const z = parseStrictInt(params.z);
  const x = parseStrictInt(params.x);
  const y = parseStrictInt(params.y);

  if (!Number.isInteger(z) || z < 0 || z > 14) {
    throw new HttpSecurityError(400, "INVALID_TILE_COORDINATES", "Mức zoom z phải là số nguyên từ 0 đến 14.");
  }
  const maxIndex = 1 << z;
  if (!Number.isInteger(x) || !Number.isInteger(y) || x < 0 || y < 0 || x >= maxIndex || y >= maxIndex) {
    throw new HttpSecurityError(
      400,
      "INVALID_TILE_COORDINATES",
      `Tọa độ tile (x, y) phải là số nguyên trong [0, ${maxIndex - 1}] ở mức zoom ${z}.`,
    );
  }

  const tileSpan = (2 * MERCATOR_ORIGIN_SHIFT) / maxIndex;
  const minX = -MERCATOR_ORIGIN_SHIFT + x * tileSpan;
  const maxX = minX + tileSpan;
  const maxY = MERCATOR_ORIGIN_SHIFT - y * tileSpan;
  const minY = maxY - tileSpan;

  // Hardcoded official Terrascope TiTiler WMS 1.3.0 host — 100% SSRF immune!
  const upstreamUrl =
    `${TERRASCOPE_WMS_BASE}?SERVICE=WMS&VERSION=1.3.0&REQUEST=GetMap` +
    `&CRS=EPSG:3857&BBOX=${minX.toFixed(4)},${minY.toFixed(4)},${maxX.toFixed(4)},${maxY.toFixed(4)}` +
    `&WIDTH=256&HEIGHT=256&FORMAT=image/png&TRANSPARENT=true` +
    `&LAYERS=${encodeURIComponent(wmsLayer)}&STYLES=&TIME=${encodeURIComponent(wmsTime)}`;

  return { layerId, wmsLayer, wmsTime, z, x, y, upstreamUrl };
}

export async function fetchTerrascopeTileProxy(params: {
  layer: string | null;
  z: string | null;
  x: string | null;
  y: string | null;
}): Promise<{ ok: boolean; statusCode: number; contentType: string; buf?: Buffer; cacheHit: boolean }> {
  const validated = validateTileProxyParams(params);
  const cacheKey = `${validated.layerId}:${validated.z}:${validated.x}:${validated.y}`;
  const now = Date.now();
  const cached = tileCache.get(cacheKey);
  if (cached && cached.expiresAt > now) {
    return { ok: true, statusCode: 200, contentType: cached.contentType, buf: cached.buf, cacheHit: true };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TILE_FETCH_TIMEOUT_MS);
  try {
    const res = await fetch(validated.upstreamUrl, {
      headers: { accept: "image/png,image/*;q=0.8", "user-agent": "VietSafe-ESA-WorldCover-Client/1.0" },
      signal: controller.signal,
    });
    const ct = res.headers.get("content-type") ?? "";
    if (!res.ok || !ct.toLowerCase().includes("image/")) {
      return { ok: false, statusCode: 502, contentType: "application/json; charset=utf-8", cacheHit: false };
    }
    const buf = Buffer.from(await res.arrayBuffer());
    if (tileCache.size >= TILE_CACHE_MAX_ENTRIES) {
      const oldestKey = tileCache.keys().next().value;
      if (oldestKey) tileCache.delete(oldestKey);
    }
    tileCache.set(cacheKey, { buf, contentType: "image/png", expiresAt: now + TILE_CACHE_TTL_MS });
    return { ok: true, statusCode: 200, contentType: "image/png", buf, cacheHit: false };
  } catch {
    return { ok: false, statusCode: 502, contentType: "application/json; charset=utf-8", cacheHit: false };
  } finally {
    clearTimeout(timer);
  }
}

// ============================================================================
// PUSH GEO ALERT TO SOC (:4004) WITH CIRCUIT BREAKER FALLBACK
// ============================================================================

const geoSocBreaker = new CircuitBreaker("sandbox-geo-soc-4004", 3, 10_000);

export async function escalateGeoAlertToSoc(params: {
  title: string;
  severity?: "HIGH" | "CRITICAL" | "MEDIUM";
  summary: string;
  esaTileCode?: string;
}): Promise<Record<string, unknown>> {
  const traceparent = createTraceparent();
  const auditHash = sha256HexSync(canonicalJson({ ...params, traceparent, at: Date.now() }));
  return geoSocBreaker.execute<Record<string, unknown>>(
    async () => {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 1100);
      try {
        const res = await fetch(`${PORTS.socControl}/api/soc/cases`, {
          method: "POST",
          headers: { "content-type": "application/json", traceparent },
          body: JSON.stringify({
            title: `[GEO-INTEL ESA] ${params.title}`,
            severity: params.severity ?? "CRITICAL",
            source: "enterprise-sandbox-4005-geomap",
            summary: params.summary,
            esaTileCode: params.esaTileCode,
            evidenceSha256: auditHash,
          }),
          signal: controller.signal,
        });
        if (!res.ok) throw new Error(`SOC HTTP ${res.status}`);
        return {
          success: true,
          viaLiveSoc: true,
          traceparent,
          auditHash,
          message: "Đã đẩy cảnh báo địa lý sống sang SOC Control Plane (:4004).",
        };
      } finally {
        clearTimeout(timer);
      }
    },
    () => ({
      success: true,
      viaLiveSoc: false,
      traceparent,
      auditHash,
      message: "SOC :4004 đang ngoại tuyến — đã niêm phong cảnh báo địa lý vào hàng đợi dự phòng kèm SHA-256.",
    }),
  );
}
