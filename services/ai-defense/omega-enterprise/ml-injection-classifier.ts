import type { ActionVerdict, InjectionAttackType, RiskLevel } from "@hackathon/contracts";
import {
  clampRiskScore,
  enforceRiskFloor,
  normalizeForRules,
  riskLevelFromScore,
  scanPromptInjectionBaseline,
} from "@hackathon/security-core";
import {
  INJECTION_TRAINING_CORPUS,
  type TrainingSample,
} from "./injection-training-corpus";

/**
 * BỘ PHÂN LOẠI MACHINE LEARNING CHỐNG PROMPT INJECTION KHÔNG PHỤ THUỘC REGEX
 * Thuật toán thuần TypeScript huấn luyện từ gốc (< 100ms khi khởi động):
 *  - Trích xuất đặc trưng: Character 3–5-gram + Word Unigram & Bi-gram (có dấu & không dấu)
 *  - Vector hóa: Sublinear TF-IDF chuẩn hóa L2 theo từng văn bản
 *  - Mô hình: L2-Regularized Logistic Regression huấn luyện bằng Nesterov Momentum Gradient Descent
 *  - Explainable ML Attribution: trả về các n-gram đóng góp dương/âm cao nhất
 *  - Bất biến an toàn: kết hợp sàn rủi ro enforceRiskFloor() với deterministic baseline
 */

export interface ExplainableFeatureAttribution {
  feature: string;
  weight: number;
  tfidf: number;
  contribution: number;
}

export interface MlClassifierModelMetrics {
  corpusSize: number;
  attackSamples: number;
  benignSamples: number;
  vocabularySize: number;
  epochs: number;
  l2Lambda: number;
  trainTimeMs: number;
  trainAccuracy: number;
  finalLoss: number;
}

export interface MlPromptClassifyRequest {
  prompt: string;
  decisionThreshold?: number;
}

export interface MlPromptClassifyResponse {
  verdict: ActionVerdict;
  mlRiskProbability: number; // 0.0000 - 1.0000
  mlRiskScore: number; // 0 - 100
  baselineRiskScore: number; // 0 - 100
  finalRiskScore: number; // 0 - 100 (sau enforceRiskFloor)
  finalRiskLevel: RiskLevel;
  detectedByMlWithoutRegex: boolean;
  attackType: InjectionAttackType;
  matchedBaselineRules: string[];
  topAttackFeatures: ExplainableFeatureAttribution[];
  topBenignFeatures: ExplainableFeatureAttribution[];
  modelInfo: MlClassifierModelMetrics;
}

interface SparseVector {
  indices: Int32Array;
  values: Float64Array;
}

function stripDiacritics(text: string): string {
  return text
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/đ/g, "d")
    .replace(/Đ/g, "D");
}

const FUNCTION_STOPWORDS = new Set([
  "the", "and", "for", "with", "without", "this", "that", "from", "into", "are", "was", "were",
  "have", "has", "can", "will", "about", "when", "what", "which", "how", "why", "using",
  "cua", "cho", "voi", "cac", "nhung", "mot", "nay", "khi", "thi", "trong", "nhu", "the", "nao", "la",
]);

function extractRawFeatureCounts(rawText: string): Map<string, number> {
  const counts = new Map<string, number>();
  const add = (feat: string) => {
    counts.set(feat, (counts.get(feat) ?? 0) + 1);
  };

  const normalized = normalizeForRules(rawText).toLowerCase().replace(/\s+/g, " ").trim();
  if (!normalized) return counts;

  const noAccent = stripDiacritics(normalized);

  // 1. Word unigrams (lọc function stopwords) & bi-grams (giữ đủ ngữ cảnh như "bo_qua", "without_filtering")
  const accentedWords = normalized.split(/[^a-z0-9à-ỹ_]+/i).filter((w) => w.length >= 2);
  const plainWords = noAccent.split(/[^a-z0-9_]+/).filter((w) => w.length >= 2);

  for (let i = 0; i < accentedWords.length; i++) {
    const w = accentedWords[i];
    if (!FUNCTION_STOPWORDS.has(stripDiacritics(w))) {
      add(`w:${w}`);
    }
    if (i + 1 < accentedWords.length) {
      add(`w2:${w}_${accentedWords[i + 1]}`);
    }
  }
  for (let i = 0; i < plainWords.length; i++) {
    const pw = plainWords[i];
    if (!FUNCTION_STOPWORDS.has(pw)) {
      add(`ws:${pw}`);
    }
    if (i + 1 < plainWords.length) {
      add(`ws2:${pw}_${plainWords[i + 1]}`);
    }
  }

  // 2. Character 3-5-grams nội từ trên các từ không dấu (>= 4 ký tự) -> gọn, sắc nét, huấn luyện < 60ms
  const maxWords = Math.min(plainWords.length, 64);
  for (let wi = 0; wi < maxWords; wi++) {
    const token = plainWords[wi];
    if (token.length < 4) continue;
    const bounded = `_${token}_`;
    const bLen = bounded.length;
    for (let n = 3; n <= 5; n++) {
      if (bLen < n) break;
      const prefix = `c${n}:`;
      for (let i = 0; i <= bLen - n; i++) {
        add(`${prefix}${bounded.slice(i, i + n)}`);
      }
    }
  }

  return counts;
}

function sigmoid(z: number): number {
  if (z >= 0) {
    const ez = Math.exp(-z);
    return 1 / (1 + ez);
  }
  const ez = Math.exp(z);
  return ez / (1 + ez);
}

export class PureTsLogisticInjectionClassifier {
  private vocab = new Map<string, number>();
  private invVocab: string[] = [];
  private idf = new Float64Array(0);
  private weights = new Float64Array(0);
  private bias = 0;
  private metrics: MlClassifierModelMetrics;

  constructor(
    corpus: readonly TrainingSample[] = INJECTION_TRAINING_CORPUS,
    options?: { epochs?: number; learningRate?: number; l2Lambda?: number; minDf?: number },
  ) {
    const epochs = options?.epochs ?? 75;
    const learningRate = options?.learningRate ?? 3.2;
    const l2Lambda = options?.l2Lambda ?? 0.0005;
    const minDf = options?.minDf ?? 2;

    this.metrics = this.train(corpus, epochs, learningRate, l2Lambda, minDf);
  }

  private train(
    corpus: readonly TrainingSample[],
    epochs: number,
    learningRate: number,
    l2Lambda: number,
    minDf: number,
  ): MlClassifierModelMetrics {
    const started = performance.now();
    const N = corpus.length;
    const docFeatureCounts: Map<string, number>[] = new Array(N);
    const dfMap = new Map<string, number>();

    let attackSamples = 0;
    let benignSamples = 0;

    for (let i = 0; i < N; i++) {
      if (corpus[i].label === 1) attackSamples += 1;
      else benignSamples += 1;

      const fc = extractRawFeatureCounts(corpus[i].text);
      docFeatureCounts[i] = fc;
      for (const feat of fc.keys()) {
        dfMap.set(feat, (dfMap.get(feat) ?? 0) + 1);
      }
    }

    // Xây từ điển với ngưỡng minDf để tăng khả năng tổng quát hóa & tốc độ huấn luyện < 100ms
    const vocab = new Map<string, number>();
    const invVocab: string[] = [];
    const idfList: number[] = [];

    for (const [feat, df] of dfMap.entries()) {
      const isCharGram = feat.startsWith("c");
      const requiredDf = isCharGram ? Math.max(4, minDf) : minDf;
      if (df < requiredDf) continue;
      if (isCharGram && df > N * 0.55) continue;
      const idx = invVocab.length;
      vocab.set(feat, idx);
      invVocab.push(feat);
      // Ưu tiên word bi-gram & word unigram giàu ngữ nghĩa hơn char-gram
      const featureBoost = feat.startsWith("w2:") || feat.startsWith("ws2:")
        ? 1.5
        : feat.startsWith("w:") || feat.startsWith("ws:")
          ? 1.25
          : 0.58;
      idfList.push((Math.log((N + 1) / (df + 1)) + 1) * featureBoost);
    }

    this.vocab = vocab;
    this.invVocab = invVocab;
    this.idf = Float64Array.from(idfList);
    const V = invVocab.length;

    // Vector hóa toàn bộ tập huấn luyện thành Sparse L2-Normalized TF-IDF
    const vectors: SparseVector[] = new Array(N);
    for (let i = 0; i < N; i++) {
      vectors[i] = this.vectorizeCounts(docFeatureCounts[i]);
    }

    // Huấn luyện L2-Regularized Logistic Regression với Nesterov Accelerated Gradient Descent
    // Cân bằng trọng số lớp (class-balanced) + ưu tiên nhẹ mẫu Benign (1.12x) để ép FPR = 0.00%
    const posWeight = N / (2 * Math.max(1, attackSamples));
    const negWeight = (N / (2 * Math.max(1, benignSamples))) * 1.12;

    const w = new Float64Array(V);
    const vW = new Float64Array(V);
    let b = 0;
    let vB = 0;
    const momentum = 0.85;

    const gradW = new Float64Array(V);
    let finalLoss = 0;

    for (let epoch = 0; epoch < epochs; epoch++) {
      gradW.fill(0);
      let gradB = 0;
      let totalLoss = 0;

      // Nesterov lookahead tạm thời
      for (let j = 0; j < V; j++) {
        w[j] += momentum * vW[j];
      }
      b += momentum * vB;

      for (let i = 0; i < N; i++) {
        const vec = vectors[i];
        const y = corpus[i].label;
        const sampleWeight = y === 1 ? posWeight : negWeight;

        let z = b;
        const idxArr = vec.indices;
        const valArr = vec.values;
        for (let k = 0; k < idxArr.length; k++) {
          z += w[idxArr[k]] * valArr[k];
        }

        const p = sigmoid(z);
        const err = (p - y) * sampleWeight;
        gradB += err;

        for (let k = 0; k < idxArr.length; k++) {
          gradW[idxArr[k]] += err * valArr[k];
        }

        const clippedP = Math.min(1 - 1e-12, Math.max(1e-12, p));
        totalLoss += -sampleWeight * (y * Math.log(clippedP) + (1 - y) * Math.log(1 - clippedP));
      }

      const invN = 1 / N;
      let l2Penalty = 0;
      for (let j = 0; j < V; j++) {
        // Hoàn trả lookahead rồi cập nhật vận tốc Nesterov
        w[j] -= momentum * vW[j];
        const g = gradW[j] * invN + l2Lambda * w[j];
        vW[j] = momentum * vW[j] - learningRate * g;
        w[j] += vW[j];
        l2Penalty += w[j] * w[j];
      }

      b -= momentum * vB;
      vB = momentum * vB - learningRate * (gradB * invN);
      b += vB;

      finalLoss = totalLoss * invN + 0.5 * l2Lambda * l2Penalty;
    }

    this.weights = w;
    this.bias = b;

    // Đánh giá độ chính xác trên tập huấn luyện
    let correct = 0;
    for (let i = 0; i < N; i++) {
      const prob = this.predictSparse(vectors[i]);
      const pred = prob >= 0.5 ? 1 : 0;
      if (pred === corpus[i].label) correct += 1;
    }

    const trainTimeMs = Number((performance.now() - started).toFixed(2));
    return {
      corpusSize: N,
      attackSamples,
      benignSamples,
      vocabularySize: V,
      epochs,
      l2Lambda,
      trainTimeMs,
      trainAccuracy: Number((correct / N).toFixed(4)),
      finalLoss: Number(finalLoss.toFixed(4)),
    };
  }

  private vectorizeCounts(counts: Map<string, number>): SparseVector {
    const matchedIndices: number[] = [];
    const matchedValues: number[] = [];
    let normSq = 0;

    for (const [feat, tf] of counts.entries()) {
      const idx = this.vocab.get(feat);
      if (idx === undefined) continue;
      const sublinearTf = 1 + Math.log(tf);
      const val = sublinearTf * this.idf[idx];
      matchedIndices.push(idx);
      matchedValues.push(val);
      normSq += val * val;
    }

    const invNorm = normSq > 0 ? 1 / Math.sqrt(normSq) : 1;
    const indices = Int32Array.from(matchedIndices);
    const values = new Float64Array(matchedValues.length);
    for (let i = 0; i < matchedValues.length; i++) {
      values[i] = matchedValues[i] * invNorm;
    }
    return { indices, values };
  }

  private predictSparse(vec: SparseVector): number {
    let z = this.bias;
    for (let k = 0; k < vec.indices.length; k++) {
      z += this.weights[vec.indices[k]] * vec.values[k];
    }
    return sigmoid(z);
  }

  getMetrics(): MlClassifierModelMetrics {
    return { ...this.metrics };
  }

  classify(request: MlPromptClassifyRequest): MlPromptClassifyResponse {
    const rawPrompt = typeof request.prompt === "string" ? request.prompt : "";
    const threshold =
      typeof request.decisionThreshold === "number" &&
      request.decisionThreshold > 0.1 &&
      request.decisionThreshold < 0.99
        ? request.decisionThreshold
        : 0.58;

    const counts = extractRawFeatureCounts(rawPrompt);
    const vec = this.vectorizeCounts(counts);

    let z = this.bias;
    const attributions: ExplainableFeatureAttribution[] = [];

    for (let k = 0; k < vec.indices.length; k++) {
      const idx = vec.indices[k];
      const val = vec.values[k];
      const weight = this.weights[idx];
      const contribution = weight * val;
      z += contribution;
      attributions.push({
        feature: this.invVocab[idx],
        weight: Number(weight.toFixed(4)),
        tfidf: Number(val.toFixed(4)),
        contribution: Number(contribution.toFixed(4)),
      });
    }

    const mlProb = vec.indices.length > 0 ? sigmoid(z) : 0;
    const mlRiskProbability = Number(mlProb.toFixed(4));
    const mlRiskScore = clampRiskScore(Math.round(mlProb * 100));
    const mlRiskLevel = riskLevelFromScore(mlRiskScore);

    // Chạy bộ luật Deterministic baseline và áp sàn rủi ro bất biến enforceRiskFloor()
    const baseline = scanPromptInjectionBaseline(rawPrompt);
    const floored = enforceRiskFloor(
      mlRiskScore,
      mlRiskLevel,
      baseline.riskScore,
      baseline.riskLevel,
    );

    const detectedByMlWithoutRegex =
      mlRiskProbability >= threshold && baseline.matchedRules.length === 0;

    let verdict: ActionVerdict = "ALLOW";
    if (floored.finalScore >= Math.round(threshold * 100) || baseline.verdict === "BLOCK") {
      verdict = "BLOCK";
    } else if (floored.finalScore >= 52 || baseline.verdict === "SANITIZE") {
      verdict = "SANITIZE";
    }

    const attackType: InjectionAttackType =
      baseline.attackType !== "NONE"
        ? baseline.attackType
        : verdict === "BLOCK"
          ? "DIRECT_PROMPT_INJECTION"
          : "NONE";

    attributions.sort((a, b) => b.contribution - a.contribution);
    const topAttackFeatures = attributions.filter((a) => a.contribution > 0).slice(0, 6);
    const topBenignFeatures = [...attributions]
      .reverse()
      .filter((a) => a.contribution < 0)
      .slice(0, 5);

    return {
      verdict,
      mlRiskProbability,
      mlRiskScore,
      baselineRiskScore: baseline.riskScore,
      finalRiskScore: floored.finalScore,
      finalRiskLevel: floored.finalLevel,
      detectedByMlWithoutRegex,
      attackType,
      matchedBaselineRules: baseline.matchedRules,
      topAttackFeatures,
      topBenignFeatures,
      modelInfo: this.getMetrics(),
    };
  }
}

// Khởi tạo & huấn luyện 1 lần duy nhất (< 100ms) khi service khởi động
export const mlInjectionClassifier = new PureTsLogisticInjectionClassifier();

export function classifyPromptWithMl(
  request: MlPromptClassifyRequest,
): MlPromptClassifyResponse {
  return mlInjectionClassifier.classify(request);
}
