/**
 * Audio Deepfake DSP Engine (100% Pure TypeScript, Zero External Dependencies)
 *
 * - Giải mã nhị phân chuẩn RIFF/WAVE (.wav) PCM 8/16/24/32-bit + kiểm định Magic Bytes chặt (chặn giả đuôi 415).
 * - Cài đặt Radix-2 Cooley-Tukey FFT thuần TypeScript (cửa sổ Hann) phân tích phổ 16 băng tần.
 * - Đo 4 đặc trưng âm học phân biệt giọng thật vs giọng tổng hợp AI/Deepfake:
 *   1. Unnatural Zero-Noise Silence Floor (khoảng lặng số tuyệt đối RMS ≈ 0)
 *   2. High-Frequency Vocoder Cutoff (cắt phổ > 7.5 kHz của vocoder TTS/Voice Clone)
 *   3. Zero-Crossing Rate (ZCR) Variance bất thường
 *   4. Autocorrelation Pitch Jitter đều nhân tạo
 */

import { HttpSecurityError } from "../../../shared/security-core/src/http-hardening";

export interface ParsedWavAudio {
  sampleRate: number;
  numChannels: number;
  bitsPerSample: number;
  audioFormat: number;
  durationSec: number;
  samples: Float32Array;
}

export interface ClientAudioMetrics {
  sampleRate?: number;
  rms?: number;
  zeroSilenceRatio?: number;
  hfEnergyRatio?: number;
  zcrVariance?: number;
  pitchJitter?: number;
  spectrumBands?: number[];
}

export interface AudioDeepfakeAnalysis {
  analyzed: boolean;
  source: "WAV_BINARY_FFT" | "CLIENT_WEB_AUDIO_METRICS" | "NONE";
  sampleRate: number;
  durationSec: number;
  syntheticVoiceProbability: number;
  verdict: "HUMAN_LIKELY" | "SUSPICIOUS_SYNTHETIC" | "HIGH_DEEPFAKE_AUDIO_RISK" | "NOT_ANALYZED";
  metrics: {
    rms: number;
    zeroSilenceRatio: number;
    hfCutoffRatio: number;
    zcrVariance: number;
    pitchJitter: number;
  };
  spectrumBands: number[];
  findings: string[];
}

function clamp(v: number, lo: number, hi: number): number {
  if (!Number.isFinite(v)) return lo;
  return Math.max(lo, Math.min(hi, v));
}

function round4(v: number): number {
  return Math.round(v * 10_000) / 10_000;
}

/**
 * Kiểm định Magic Bytes RIFF....WAVE và giải mã mẫu PCM về biên độ chuẩn hóa [-1, 1].
 */
export function parseWavPcm(buf: Buffer): ParsedWavAudio {
  if (buf.length < 44) {
    throw new HttpSecurityError(
      400,
      "INVALID_WAV_TOO_SHORT",
      "Dữ liệu âm thanh .wav quá ngắn (< 44 bytes header RIFF/WAVE).",
    );
  }

  // Chặn tệp active/HTML/PE/ELF đổi đuôi thành .wav
  const headText = buf.subarray(0, Math.min(buf.length, 256)).toString("utf8").trimStart().toLowerCase();
  if (
    (buf[0] === 0x4d && buf[1] === 0x5a) ||
    (buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) ||
    headText.includes("<html") ||
    headText.includes("<!doctype") ||
    headText.includes("<svg") ||
    headText.includes("<script") ||
    headText.startsWith("#!/")
  ) {
    throw new HttpSecurityError(
      415,
      "SPOOFED_AUDIO_UPLOAD",
      "Từ chối tệp giả mạo đuôi .wav (phát hiện mã thực thi hoặc HTML/SVG thay vì luồng RIFF/WAVE).",
    );
  }

  const riff = buf.toString("ascii", 0, 4);
  const wave = buf.toString("ascii", 8, 12);
  if (riff !== "RIFF" || wave !== "WAVE") {
    throw new HttpSecurityError(
      415,
      "INVALID_WAV_MAGIC",
      "Magic Bytes không khớp chuẩn âm thanh RIFF/WAVE (.wav).",
    );
  }

  let offset = 12;
  let audioFormat = 1;
  let numChannels = 1;
  let sampleRate = 16_000;
  let bitsPerSample = 16;
  let foundFmt = false;
  let dataStart = -1;
  let dataSize = 0;

  while (offset + 8 <= buf.length) {
    const chunkId = buf.toString("ascii", offset, offset + 4);
    const chunkSize = buf.readUInt32LE(offset + 4);
    const chunkBody = offset + 8;

    if (chunkId === "fmt " && chunkSize >= 16 && chunkBody + 16 <= buf.length) {
      audioFormat = buf.readUInt16LE(chunkBody);
      numChannels = buf.readUInt16LE(chunkBody + 2);
      sampleRate = buf.readUInt32LE(chunkBody + 4);
      bitsPerSample = buf.readUInt16LE(chunkBody + 14);
      foundFmt = true;
    } else if (chunkId === "data") {
      dataStart = chunkBody;
      dataSize = Math.min(chunkSize, Math.max(0, buf.length - chunkBody));
      break;
    }

    const padded = chunkSize + (chunkSize % 2);
    offset = chunkBody + padded;
  }

  if (!foundFmt || dataStart < 0 || dataSize <= 0) {
    throw new HttpSecurityError(400, "MALFORMED_WAV_CHUNKS", "Tệp .wav thiếu khối 'fmt ' hoặc 'data' hợp lệ.");
  }
  if (audioFormat !== 1 && audioFormat !== 3) {
    throw new HttpSecurityError(415, "UNSUPPORTED_WAV_CODEC", "Chỉ hỗ trợ định dạng WAV PCM (1) hoặc IEEE Float (3).");
  }
  if (numChannels < 1 || numChannels > 8 || sampleRate < 4_000 || sampleRate > 192_000) {
    throw new HttpSecurityError(400, "INVALID_WAV_PARAMS", "Thông số kênh hoặc tần số lấy mẫu .wav không hợp lệ.");
  }

  const bytesPerSample = bitsPerSample / 8;
  if (![1, 2, 3, 4].includes(bytesPerSample)) {
    throw new HttpSecurityError(415, "UNSUPPORTED_WAV_BIT_DEPTH", "Chỉ hỗ trợ độ sâu bit 8/16/24/32-bit.");
  }

  const frameStride = bytesPerSample * numChannels;
  const totalFrames = Math.min(Math.floor(dataSize / frameStride), sampleRate * 15);
  if (totalFrames < 64) {
    throw new HttpSecurityError(400, "WAV_TOO_SHORT_SAMPLES", "Đoạn âm thanh quá ngắn (< 64 mẫu PCM).");
  }

  const samples = new Float32Array(totalFrames);
  for (let i = 0; i < totalFrames; i++) {
    let monoSum = 0;
    const base = dataStart + i * frameStride;
    for (let ch = 0; ch < numChannels; ch++) {
      const pos = base + ch * bytesPerSample;
      let val = 0;
      if (bytesPerSample === 1) {
        val = (buf.readUInt8(pos) - 128) / 128;
      } else if (bytesPerSample === 2) {
        val = buf.readInt16LE(pos) / 32_768;
      } else if (bytesPerSample === 3) {
        const b0 = buf[pos];
        const b1 = buf[pos + 1];
        const b2 = buf[pos + 2];
        let v = b0 | (b1 << 8) | (b2 << 16);
        if (v & 0x800000) v |= ~0xffffff;
        val = v / 8_388_608;
      } else if (bytesPerSample === 4) {
        val = audioFormat === 3 ? buf.readFloatLE(pos) : buf.readInt32LE(pos) / 2_147_483_648;
      }
      monoSum += val;
    }
    samples[i] = clamp(monoSum / numChannels, -1, 1);
  }

  return {
    sampleRate,
    numChannels,
    bitsPerSample,
    audioFormat,
    durationSec: round4(totalFrames / sampleRate),
    samples,
  };
}

/**
 * Radix-2 Cooley-Tukey In-Place FFT thuần TypeScript.
 * Yêu cầu N là lũy thừa của 2.
 */
export function radix2Fft(real: Float64Array, imag: Float64Array): void {
  const n = real.length;
  if (n <= 1 || (n & (n - 1)) !== 0) {
    throw new Error(`FFT size must be power of 2, received ${n}`);
  }

  // Bit-reversal permutation
  for (let i = 1, j = 0; i < n; i++) {
    let bit = n >> 1;
    for (; (j & bit) !== 0; bit >>= 1) {
      j ^= bit;
    }
    j ^= bit;
    if (i < j) {
      const tr = real[i];
      real[i] = real[j];
      real[j] = tr;
      const ti = imag[i];
      imag[i] = imag[j];
      imag[j] = ti;
    }
  }

  // Butterfly stages
  for (let len = 2; len <= n; len <<= 1) {
    const ang = (-2 * Math.PI) / len;
    const wLenRe = Math.cos(ang);
    const wLenIm = Math.sin(ang);

    for (let i = 0; i < n; i += len) {
      let wRe = 1;
      let wIm = 0;
      const half = len >> 1;
      for (let j = 0; j < half; j++) {
        const uRe = real[i + j];
        const uIm = imag[i + j];
        const vRe = real[i + j + half] * wRe - imag[i + j + half] * wIm;
        const vIm = real[i + j + half] * wIm + imag[i + j + half] * wRe;

        real[i + j] = uRe + vRe;
        imag[i + j] = uIm + vIm;
        real[i + j + half] = uRe - vRe;
        imag[i + j + half] = uIm - vIm;

        const nextWRe = wRe * wLenRe - wIm * wLenIm;
        wIm = wRe * wLenIm + wIm * wLenRe;
        wRe = nextWRe;
      }
    }
  }
}

function estimateFramePitchHz(samples: Float32Array, start: number, len: number, sampleRate: number): number {
  const minLag = Math.max(2, Math.floor(sampleRate / 420)); // ~420 Hz max pitch
  const maxLag = Math.min(len - 2, Math.floor(sampleRate / 70)); // ~70 Hz min pitch
  if (maxLag <= minLag) return 0;

  let energy = 0;
  for (let i = 0; i < len; i++) {
    const s = samples[start + i];
    energy += s * s;
  }
  if (energy / len < 0.0004) return 0; // silence frame

  let bestLag = 0;
  let bestCorr = -Infinity;
  for (let lag = minLag; lag <= maxLag; lag++) {
    let corr = 0;
    const limit = len - lag;
    for (let i = 0; i < limit; i++) {
      corr += samples[start + i] * samples[start + i + lag];
    }
    const norm = corr / limit;
    if (norm > bestCorr) {
      bestCorr = norm;
      bestLag = lag;
    }
  }

  return bestLag > 0 && bestCorr > 0.0002 ? sampleRate / bestLag : 0;
}

/** Dưới mức này thì chưa đủ tiếng nói để kết luận giọng thật hay giả. */
const MIN_SOUND_SEC = 0.5;

function scoreDeepfakeMetrics(params: {
  /** Tiếng lấy từ thẻ cuộc gọi: Meet, Zoom lọc ồn nên khoảng nghỉ của người thật cũng là số 0 tuyệt đối. */
  callAudio?: boolean;
  sampleRate: number;
  rms: number;
  zeroSilenceRatio: number;
  hfCutoffRatio: number;
  zcrVariance: number;
  pitchJitter: number;
}): { probability: number; verdict: AudioDeepfakeAnalysis["verdict"]; findings: string[] } {
  const findings: string[] = [];
  let score = 8;

  // 1. Cắt phổ tần số cao > 7.5 kHz (Vocoder Cutoff) — chỉ áp dụng khi mẫu ghi trên 16 kHz.
  // Ở 16 kHz (đoạn 4 giây từ trình duyệt), dải này nằm sát mép băng thông nên giọng người thật cũng gần như bằng 0.
  if (params.sampleRate > 16_000) {
    if (params.hfCutoffRatio < 0.0025) {
      score += 32;
      findings.push(
        `Năng lượng tần số cao (> 7.5 kHz) bị cắt gắt (${(params.hfCutoffRatio * 100).toFixed(3)}%) — phù hợp mẫu cắt băng thông Vocoder AI.`,
      );
    } else if (params.hfCutoffRatio < 0.008) {
      score += 14;
      findings.push(
        `Năng lượng tần số cao giảm mạnh (${(params.hfCutoffRatio * 100).toFixed(2)}%), nghi vấn nén/vocoder.`,
      );
    }
  }

  // 2. Phương sai ZCR quá đồng đều
  if (params.zcrVariance < 0.00035) {
    score += 16;
    findings.push(
      `Độ biến thiên Zero-Crossing Rate cực thấp (${params.zcrVariance.toFixed(5)}), thiếu dao động thanh quản tự nhiên.`,
    );
  }

  // 3. Pitch Jitter quá đều nhân tạo
  if (params.pitchJitter >= 0 && params.pitchJitter < 0.0055) {
    score += 20;
    findings.push(
      `Độ rung cao độ Pitch Jitter quá phẳng (${(params.pitchJitter * 100).toFixed(2)}%), đặc trưng giọng clone AI.`,
    );
  }

  // 4. Khoảng lặng số tuyệt đối (Unnatural Zero-Noise Silence Floor)
  // Trong cuộc gọi, im lặng chỉ củng cố dấu hiệu khác, không tự nó là dấu hiệu.
  if (params.callAudio && score < 40) {
    // Chưa có dấu hiệu nào khác.
  } else if (params.zeroSilenceRatio >= 0.14) {
    score += 34;
    findings.push(
      `Phát hiện ${(params.zeroSilenceRatio * 100).toFixed(1)}% khung lặng số tuyệt đối (RMS ≈ 0) — dấu hiệu đặc trưng của giọng tổng hợp AI/TTS không có nhiễu nền micro thật.`,
    );
  } else if (params.zeroSilenceRatio >= 0.06) {
    score += 18;
    findings.push(
      `Tỷ lệ khung lặng tuyệt đối cao (${(params.zeroSilenceRatio * 100).toFixed(1)}%), cần lưu ý lọc nhiễu/AI.`,
    );
  }

  // Bù trừ tích cực nếu mang đầy đủ đặc trưng giọng người thật (nhiễu micro + HF tự nhiên + pitch jitter)
  if (params.zeroSilenceRatio < 0.02 && params.hfCutoffRatio >= 0.012 && params.pitchJitter >= 0.012) {
    score = Math.max(4, score - 14);
    findings.push("Phổ âm thanh mang nhiễu nền micro tự nhiên, dải cao đầy đủ và dao động cao độ thanh quản sống.");
  }

  const probability = Math.round(clamp(score, 0, 100));
  const verdict: AudioDeepfakeAnalysis["verdict"] =
    probability >= 68
      ? "HIGH_DEEPFAKE_AUDIO_RISK"
      : probability >= 40
        ? "SUSPICIOUS_SYNTHETIC"
        : "HUMAN_LIKELY";

  return { probability, verdict, findings };
}

/**
 * Phân tích sâu tín hiệu âm thanh .WAV bằng Radix-2 FFT + phân tích miền thời gian.
 */
export function analyzeWavBufferDeepfake(buf: Buffer, callAudio = false): AudioDeepfakeAnalysis {
  const wav = parseWavPcm(buf);
  const { samples, sampleRate, durationSec } = wav;

  // Tổng RMS
  let sumSq = 0;
  for (let i = 0; i < samples.length; i++) {
    sumSq += samples[i] * samples[i];
  }
  const rms = Math.sqrt(sumSq / samples.length);

  // Phân tích khung 20ms cho khoảng lặng số tuyệt đối & ZCR
  const frameLen = Math.max(128, Math.floor(sampleRate * 0.02));
  const numFrames = Math.max(1, Math.floor(samples.length / frameLen));
  let zeroSilenceFrames = 0;
  const zcrs: number[] = [];
  const pitches: number[] = [];

  for (let f = 0; f < numFrames; f++) {
    const start = f * frameLen;
    let fSq = 0;
    let crossings = 0;
    for (let i = 0; i < frameLen; i++) {
      const s = samples[start + i];
      fSq += s * s;
      if (i > 0) {
        const prev = samples[start + i - 1];
        if ((prev >= 0 && s < 0) || (prev < 0 && s >= 0)) crossings++;
      }
    }
    const fRms = Math.sqrt(fSq / frameLen);
    if (fRms < 0.00025) {
      zeroSilenceFrames++;
    } else {
      zcrs.push(crossings / frameLen);
      if (f % 2 === 0 && pitches.length < 40) {
        const pHz = estimateFramePitchHz(samples, start, Math.min(frameLen * 2, samples.length - start), sampleRate);
        if (pHz > 0) pitches.push(pHz);
      }
    }
  }

  if (((numFrames - zeroSilenceFrames) * frameLen) / sampleRate < MIN_SOUND_SEC) {
    return { ...notAnalyzed(), source: "WAV_BINARY_FFT", sampleRate, durationSec };
  }
  const zeroSilenceRatio = zeroSilenceFrames / numFrames;

  // Phương sai ZCR
  let zcrMean = 0;
  for (const z of zcrs) zcrMean += z;
  zcrMean = zcrs.length > 0 ? zcrMean / zcrs.length : 0;
  let zcrVar = 0;
  for (const z of zcrs) zcrVar += (z - zcrMean) ** 2;
  const zcrVariance = zcrs.length > 1 ? zcrVar / zcrs.length : 0;

  // Pitch jitter tương đối giữa các khung giọng nói liên tiếp
  let pitchJitter = 0.015;
  if (pitches.length >= 3) {
    let diffSum = 0;
    let meanP = 0;
    for (const p of pitches) meanP += p;
    meanP /= pitches.length;
    for (let i = 1; i < pitches.length; i++) {
      diffSum += Math.abs(pitches[i] - pitches[i - 1]);
    }
    pitchJitter = meanP > 0 ? diffSum / ((pitches.length - 1) * meanP) : 0;
  }

  // Radix-2 FFT (N = 1024 hoặc 2048) trên tối đa 8 khung có tín hiệu để tính 16 băng tần + tỷ lệ > 7.5kHz
  const fftSize = samples.length >= 2048 ? 2048 : samples.length >= 1024 ? 1024 : 512;
  const halfBins = fftSize / 2;
  const avgMag = new Float64Array(halfBins);
  const step = Math.max(fftSize, Math.floor((samples.length - fftSize) / 8));
  let fftCount = 0;

  for (let start = 0; start + fftSize <= samples.length && fftCount < 8; start += step) {
    const real = new Float64Array(fftSize);
    const imag = new Float64Array(fftSize);
    for (let i = 0; i < fftSize; i++) {
      const hann = 0.5 * (1 - Math.cos((2 * Math.PI * i) / (fftSize - 1)));
      real[i] = samples[start + i] * hann;
    }
    radix2Fft(real, imag);
    for (let b = 0; b < halfBins; b++) {
      avgMag[b] += real[b] * real[b] + imag[b] * imag[b];
    }
    fftCount++;
  }

  if (fftCount > 0) {
    for (let b = 0; b < halfBins; b++) avgMag[b] /= fftCount;
  }

  // Tỷ lệ năng lượng tần số cao (> 7.5 kHz) so với toàn dải (bỏ DC bin 0)
  const binHz = sampleRate / fftSize;
  const hfStartBin = Math.min(halfBins - 1, Math.floor(7500 / binHz));
  let totalEnergy = 1e-12;
  let hfEnergy = 0;
  for (let b = 1; b < halfBins; b++) {
    totalEnergy += avgMag[b];
    if (b >= hfStartBin) hfEnergy += avgMag[b];
  }
  const hfCutoffRatio = hfEnergy / totalEnergy;

  // 16 băng tần chuẩn hóa [0..100] để hiển thị biểu đồ phổ trên trình duyệt
  const spectrumBands: number[] = [];
  const bandWidth = Math.max(1, Math.floor(halfBins / 16));
  let maxBand = 1e-12;
  const rawBands: number[] = [];
  for (let band = 0; band < 16; band++) {
    const bStart = band * bandWidth + 1;
    const bEnd = Math.min(halfBins, (band + 1) * bandWidth);
    let e = 0;
    for (let b = bStart; b < bEnd; b++) e += avgMag[b];
    const dbVal = Math.log10(1 + e * 1000);
    rawBands.push(dbVal);
    if (dbVal > maxBand) maxBand = dbVal;
  }
  for (const val of rawBands) {
    spectrumBands.push(Math.round(clamp((val / maxBand) * 100, 0, 100)));
  }

  const scored = scoreDeepfakeMetrics({
    callAudio,
    sampleRate,
    rms,
    zeroSilenceRatio,
    hfCutoffRatio,
    zcrVariance,
    pitchJitter,
  });

  return {
    analyzed: true,
    source: "WAV_BINARY_FFT",
    sampleRate,
    durationSec,
    syntheticVoiceProbability: scored.probability,
    verdict: scored.verdict,
    metrics: {
      rms: round4(rms),
      zeroSilenceRatio: round4(zeroSilenceRatio),
      hfCutoffRatio: round4(hfCutoffRatio),
      zcrVariance: round4(zcrVariance),
      pitchJitter: round4(pitchJitter),
    },
    spectrumBands,
    findings: scored.findings,
  };
}

/**
 * Đánh giá từ chỉ số Web Audio API gửi lên từ trình duyệt (trường hợp streaming nhẹ không kèm file .wav đầy đủ).
 */
export function analyzeClientAudioMetrics(m: ClientAudioMetrics): AudioDeepfakeAnalysis {
  const sampleRate = clamp(Number(m.sampleRate ?? 48_000), 8_000, 192_000);
  const rms = clamp(Number(m.rms ?? 0.08), 0, 1);
  const zeroSilenceRatio = clamp(Number(m.zeroSilenceRatio ?? 0.01), 0, 1);
  const hfCutoffRatio = clamp(Number(m.hfEnergyRatio ?? 0.03), 0, 1);
  const zcrVariance = clamp(Number(m.zcrVariance ?? 0.002), 0, 1);
  const pitchJitter = clamp(Number(m.pitchJitter ?? 0.02), 0, 1);
  const bands = Array.isArray(m.spectrumBands) && m.spectrumBands.length === 16
    ? m.spectrumBands.map((v) => Math.round(clamp(Number(v), 0, 100)))
    : Array.from({ length: 16 }, (_, idx) => Math.max(5, Math.round(65 - idx * 3)));

  const scored = scoreDeepfakeMetrics({
    sampleRate,
    rms,
    zeroSilenceRatio,
    hfCutoffRatio,
    zcrVariance,
    pitchJitter,
  });

  return {
    analyzed: true,
    source: "CLIENT_WEB_AUDIO_METRICS",
    sampleRate,
    durationSec: 4,
    syntheticVoiceProbability: scored.probability,
    verdict: scored.verdict,
    metrics: {
      rms: round4(rms),
      zeroSilenceRatio: round4(zeroSilenceRatio),
      hfCutoffRatio: round4(hfCutoffRatio),
      zcrVariance: round4(zcrVariance),
      pitchJitter: round4(pitchJitter),
    },
    spectrumBands: bands,
    findings: scored.findings,
  };
}

export function analyzeAudioInput(params: {
  pcmBase64?: string;
  audioMetrics?: ClientAudioMetrics;
  callAudio?: boolean;
}): AudioDeepfakeAnalysis {
  const rawB64 = (params.pcmBase64 ?? "").trim();
  if (rawB64.length > 0) {
    const cleaned = rawB64.replace(/^data:[^;]+;base64,/i, "").replace(/\s+/g, "");
    const buf = Buffer.from(cleaned, "base64");
    return analyzeWavBufferDeepfake(buf, params.callAudio);
  }
  if (params.audioMetrics && typeof params.audioMetrics === "object") {
    return analyzeClientAudioMetrics(params.audioMetrics);
  }
  return notAnalyzed();
}

function notAnalyzed(): AudioDeepfakeAnalysis {
  return {
    analyzed: false,
    source: "NONE",
    sampleRate: 0,
    durationSec: 0,
    syntheticVoiceProbability: 0,
    verdict: "NOT_ANALYZED",
    metrics: {
      rms: 0,
      zeroSilenceRatio: 0,
      hfCutoffRatio: 0,
      zcrVariance: 0,
      pitchJitter: 0,
    },
    spectrumBands: Array.from({ length: 16 }, () => 0),
    findings: [],
  };
}

/**
 * Tổng hợp tệp nhị phân RIFF/WAVE PCM 16-bit thật phục vụ kiểm thử tự động & demo sân khấu:
 *  - "human": giọng nói tự nhiên có micro noise floor, hài âm dải cao > 7.5 kHz và biến thiên pitch tự nhiên.
 *  - "synthetic_tts": giọng AI clone có các khoảng lặng số tuyệt đối (0.0000), cắt sạch phổ > 4 kHz và pitch phẳng đều.
 */
export function synthesizeTestWavBuffer(
  mode: "human" | "synthetic_tts",
  durationSec = 1.5,
  sampleRate = 22_050,
): Buffer {
  const totalSamples = Math.floor(durationSec * sampleRate);
  const dataBytes = totalSamples * 2;
  const buf = Buffer.alloc(44 + dataBytes);

  // RIFF Header
  buf.write("RIFF", 0, "ascii");
  buf.writeUInt32LE(36 + dataBytes, 4);
  buf.write("WAVE", 8, "ascii");
  // fmt chunk
  buf.write("fmt ", 12, "ascii");
  buf.writeUInt32LE(16, 16);
  buf.writeUInt16LE(1, 20); // PCM
  buf.writeUInt16LE(1, 22); // mono
  buf.writeUInt32LE(sampleRate, 24);
  buf.writeUInt32LE(sampleRate * 2, 28);
  buf.writeUInt16LE(2, 32);
  buf.writeUInt16LE(16, 34);
  // data chunk
  buf.write("data", 36, "ascii");
  buf.writeUInt32LE(dataBytes, 40);

  let seed = mode === "human" ? 1337 : 4242;
  const nextRand = (): number => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 0xffffffff - 0.5;
  };

  let phase = 0;
  for (let i = 0; i < totalSamples; i++) {
    const t = i / sampleRate;
    let sample = 0;

    if (mode === "human") {
      // Biến thiên cao độ thanh quản sống (140..225 Hz) + phụ âm gió tần số cao + nhiễu nền micro thật
      const f0 = 172 + 32 * Math.sin(2 * Math.PI * 3.1 * t) + 14 * Math.sin(2 * Math.PI * 11.7 * t);
      phase += (2 * Math.PI * f0) / sampleRate;
      const speechEnv = 0.55 + 0.4 * Math.sin(2 * Math.PI * 2.4 * t);
      const fricativeBurst = Math.sin(2 * Math.PI * 5.2 * t) > 0.35 ? nextRand() * 0.24 : 0;
      const highHarmonic = 0.14 * Math.sin(2 * Math.PI * 8400 * t + phase * 0.2);
      const ambientMicNoise = nextRand() * 0.018;
      sample =
        speechEnv * (0.42 * Math.sin(phase) + 0.18 * Math.sin(2.01 * phase) + 0.09 * Math.sin(3.03 * phase)) +
        fricativeBurst +
        highHarmonic +
        ambientMicNoise;
    } else {
      // Giọng AI TTS: các khoảng lặng số tuyệt đối (35% tổng thời lượng = 0.0000), cao độ phẳng cứng 190Hz, cắt sạch > 7.5kHz
      const cycle = t % 0.45;
      if (cycle >= 0.29) {
        sample = 0; // Unnatural zero-noise digital silence
      } else {
        const f0 = 190; // Zero jitter mechanical pitch
        phase += (2 * Math.PI * f0) / sampleRate;
        sample = 0.55 * Math.sin(phase) + 0.22 * Math.sin(2 * phase) + 0.08 * Math.sin(3 * phase);
      }
    }

    const int16 = Math.round(clamp(sample, -0.99, 0.99) * 32_767);
    buf.writeInt16LE(int16, 44 + i * 2);
  }

  return buf;
}
