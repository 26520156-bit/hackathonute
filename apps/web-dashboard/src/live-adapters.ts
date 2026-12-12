/**
 * M2 và M3 đặt tên trường khác với hình dạng mà dashboard (và bộ luật dự phòng) đang dùng.
 * Mỗi route lệch có một cặp request/response ở đây; route không có tên trong bảng thì đi qua nguyên vẹn.
 */

type Json = Record<string, any>; // JSON từ dịch vụ khác, chỉ đọc qua ?? nên thiếu trường vẫn an toàn

interface RouteAdapter {
  request?: (body: Json) => Json;
  response: (data: Json, body: Json) => Json;
}

const list = (value: unknown): any[] => (Array.isArray(value) ? value : []);

/** Tách lời khuyên của dịch vụ thành từng bước; không tách ở ".APK" hay "4G." giữa câu. */
const sentences = (text: unknown): string[] =>
  String(text ?? "")
    .split(/(?<=[.!])\s+(?=\p{Lu})/u)
    .filter(Boolean);

const CALLER_IDENTITY: readonly [RegExp, string][] = [
  [/công an|viện kiểm sát|tòa án|cơ quan/i, "POLICE_GOV"],
  [/ngân hàng|tổng đài/i, "BANK_STAFF"],
  [/sếp|giám đốc|ceo|lãnh đạo/i, "BOSS"],
  [/người thân|con|cháu|em |anh |chị |bố|mẹ|gia đình/i, "RELATIVE"],
  [/bạn/i, "FRIEND"],
];

const MITRE_ATLAS = [
  { id: "AML.T0051", name: "LLM Prompt Injection", tactic: "Execution / Defense Evasion" },
  { id: "AML.T0054", name: "LLM Jailbreak", tactic: "Privilege Escalation" },
  { id: "AML.T0056", name: "LLM Meta Prompt Extraction", tactic: "Exfiltration / Discovery" },
  { id: "AML.T0048", name: "External Harms / Financial Impact", tactic: "Impact" },
];

const mitreMatrix = (hits: Record<string, number>) =>
  MITRE_ATLAS.map((t) => ({ ...t, hitCount: hits[t.id] ?? 0, triggered: (hits[t.id] ?? 0) > 0 }));

/** M2 ghim schema theo serverId và không có lệnh ghim lại, nên mỗi lần ghim lại dùng một mã phiên mới. */
const mcpPinEpoch = new Map<string, number>();
const mcpServerId = (name: string) => `${name}@${mcpPinEpoch.get(name) ?? 0}`;

/** Điểm sai phân nén từ đây trở lên thì không được kết luận là ảnh nguyên bản. */
const ELA_WARN = 45;

const HTML_INPUT_RE = /<input\b[^>]*(?:password|passwd|otp|pin|cvv|cccd|matkhau|card)/i;
const HTML_EXFIL_RE = /api\.telegram\.org|discord(?:app)?\.com\/api\/webhooks/i;

const ADAPTERS: Record<string, RouteAdapter> = {
  "defense/inspect-tool-call": {
    response: (d) => ({
      ...d,
      owaspCategory: "OWASP LLM06:2025 — Excessive Agency & Tool Abuse",
      attackVector: list(d.violations)[0]?.category ?? "NONE",
      matchedRules: list(d.violations).map((v) => v.code),
      sanitizedArguments: d.sanitizedArgumentsSummary ?? "",
    }),
  },

  "defense/deep-inspect": {
    response: (d, body) => {
      const raw = String(body.prompt ?? "");
      const decoded = list(d.deobfuscation?.decodedLayers).map((l) => ({
        depth: l.depth,
        technique: l.encoding,
        decodedText: l.decodedPreview,
        suspiciousFound: (l.scan?.riskScore ?? 0) > 0,
      }));
      // M2 thử mọi kiểu giải mã lên cùng một chuỗi; khi đã có lớp lộ lệnh thật thì bỏ các lớp ra chữ vô nghĩa.
      const hits = decoded.filter((l) => l.suspiciousFound);
      const shown = hits.length > 0 ? hits : decoded;
      return {
        ...d.firewall,
        obfuscationTechniques: list(d.deobfuscation?.detectedEncodings),
        layers: [{ depth: 0, technique: "RAW_INPUT", decodedText: raw, suspiciousFound: false }, ...shown],
        finalDecodedText: shown.at(-1)?.decodedText ?? raw,
      };
    },
  },

  "defense/inspect-mcp-manifest": {
    request: (b) => {
      const name = String(b.serverName || "finance-mcp-server");
      if (b.resetPin) mcpPinEpoch.set(name, (mcpPinEpoch.get(name) ?? 0) + 1);
      return { ...b, serverId: mcpServerId(name) };
    },
    response: (d, body) => {
      const name = String(body.serverName || "finance-mcp-server");
      const alert = list(d.rugPullAlerts)[0];
      const hash = Object.values(d.pinnedHashes ?? {})[0];
      return {
        ...d,
        serverName: name,
        pinnedHash: alert?.previousHash ?? hash,
        currentHash: alert?.currentHash ?? hash,
        rugPullDetected: Boolean(alert),
        poisonedTools: list(d.poisonedTools).map((t) => ({ name: t.toolName, reason: t.detail })),
        recommendation: String(d.recommendation ?? "").replaceAll(String(d.serverId), name),
      };
    },
  },

  "defense/scan-document": {
    response: (d) => ({
      ...d,
      complianceStandard: "Luật 91/2025/QH15 (16-Class Enterprise DLP)",
      classesEvaluated: 16,
      classesHit: list(d.findings).map((f) => f.type),
      findings: list(d.findings).map((f) => ({
        cls: f.type,
        label: f.legalReference,
        severity: f.severity,
        maskedValue: list(f.maskedSamples).join(", "),
        rawMatch: "", // M2 chủ ý không trả giá trị gốc
      })),
    }),
  },

  "defense/verify-grounding": {
    request: (b) => ({
      aiAnswer: b.aiAnswer,
      sourceDocuments: [{ id: "van-ban-goc", content: String(b.sourceContext ?? "") }],
    }),
    response: (d) => ({
      ...d,
      verdict:
        d.verdict === "GROUNDED"
          ? "GROUNDED_OK"
          : d.verdict === "PARTIALLY_GROUNDED"
            ? "PARTIAL_MISMATCH"
            : "HALLUCINATION_DETECTED",
      mismatches: list(d.issues).map((i) => ({
        claimed: i.claimValue,
        expected: i.expectedFromSource ?? "không có",
        reason: i.detail,
      })),
      explanation: d.recommendation,
    }),
  },

  "defense/harden-system-prompt": {
    response: (d) => ({
      ...d,
      beforeGrade: d.securityGrade,
      beforeScore: d.securityScore,
      afterGrade: Number(d.hardenedScore ?? 0) >= 95 ? "A+" : d.hardenedGrade,
      afterScore: d.hardenedScore,
      canaryToken: d.embeddedCanaryToken,
      vulnerabilitiesFound: list(d.findings).map((f) => f.title),
    }),
  },

  "defense/honeypot-engage": {
    response: (d) => ({
      ...d,
      verdict: d.deceptionEngaged ? "BLOCK" : "ALLOW",
      honeyToken: d.deployedHoneyToken?.apiKeyBait ?? null,
      decoyPayload: d.decoyResponse ?? "",
      mitreAtlas: mitreMatrix(Object.fromEntries(list(d.mitreAtlasTechniques).map((t) => [t.techniqueId, 1]))),
    }),
  },

  "defense/attacker-profiles": {
    response: (d) => ({
      mitreAtlas: mitreMatrix(d.mitreAtlasTacticsDistribution ?? {}),
      totalTrapped: d.totalTrackedAttackers ?? 0,
      profiles: list(d.profiles).map((p) => ({
        attackerId: p.attackerId,
        honeyTokenIssued:
          list(d.deployedHoneyTokens).find((t) => t.attackerId === p.attackerId)?.apiKeyBait ?? "Chưa phát",
        mitreIds: list(p.mitreTechniques).map((t) => t.techniqueId),
        promptPreview: `${p.attemptsCount} lần thử`,
        riskScore: p.highestRiskScore,
        status: p.threatTier === "ACTIVE_DECEPTION" ? "TRAPPED_IN_HONEYPOT" : p.threatTier,
        capturedAt: p.lastSeenAt,
      })),
    }),
  },

  "defense/inspect-agent-handoff": {
    request: (b) => {
      // M2 coi chuỗi đã chứa đích đến là vòng lặp, còn dashboard gửi cả lộ trình dự kiến.
      const route = list(b.delegationChain);
      const stop = route.indexOf(b.toAgent);
      return {
        sourceAgent: b.fromAgent,
        targetAgent: b.toAgent,
        action: b.requestedAction,
        message: b.message,
        delegationChain: stop >= 0 ? route.slice(0, stop) : route,
      };
    },
    response: (d, body) => ({
      ...d,
      verdict: d.verdict === "REQUIRE_SUPERVISOR" ? "WARN" : d.verdict,
      threatType: d.aiWormDetected
        ? "AI_WORM_MORRIS_II"
        : d.confusedDeputyDetected
          ? "CONFUSED_DEPUTY_ESCALATION"
          : list(d.violations).length > 0
            ? "CROSS_AGENT_INJECTION"
            : "NONE",
      blockedAtHop: d.verdict === "ALLOW" ? null : `${body.fromAgent} → ${body.toAgent}`,
      delegationPath: list(body.delegationChain),
      matchedRules: list(d.violations).map((v) => v.code),
      explanation: d.recommendation,
    }),
  },

  "defense/inspect-generated-code": {
    response: (d) => ({
      ...d,
      slopsquattingPackages: list(d.slopsquattingAlerts).map((a) => a.packageName),
      findings: [
        ...list(d.slopsquattingAlerts).map((a) => ({
          line: a.lineNumber,
          cweId: "CWE-829 (SLOPSQUATTING)",
          severity: a.severity,
          title: a.detail,
          codeSnippet: a.packageName,
          fixSuggestion: a.suspectedTarget ? `Dùng gói chính thức '${a.suspectedTarget}'.` : "Bỏ gói này.",
        })),
        ...list(d.cweFindings).map((f) => ({
          line: f.lineNumber,
          cweId: f.cweId,
          severity: f.severity,
          title: f.title,
          codeSnippet: f.snippet,
          fixSuggestion: f.safeFixSuggestion,
        })),
      ],
    }),
  },

  "defense/tokenize-pii": {
    response: (d) => {
      const tokens = [...new Set(String(d.tokenizedText ?? "").match(/<PII_[A-Z_]+_\d+>/g) ?? [])];
      const previews = (d.maskedPreviews && typeof d.maskedPreviews === "object" ? d.maskedPreviews : {}) as Record<string, string>;
      const ivShort = d.cipherPreview?.ivHex ? `${String(d.cipherPreview.ivHex).slice(0, 12)}…` : "AES-GCM 96-bit IV";
      return {
        ...d,
        sessionId: d.vaultSessionId,
        cipherAlgorithm: d.encryptionAlgorithm,
        tokenCount: d.tokensIssued,
        simulatedCloudLlmReply: `Đã tiếp nhận hồ sơ của khách hàng có ${tokens.join(", ")}. Đủ điều kiện mở hạn mức VIP.`,
        vaultEntries: tokens.map((token) => ({
          token,
          kind: token.replace(/^<PII_|_\d+>$/g, ""),
          maskedPreview: previews[token] || "Giữ trong két AES-256-GCM",
          cipherAlgo: d.encryptionAlgorithm,
          ivPreview: ivShort,
        })),
        cipherPreview: d.cipherPreview ?? null,
        zeroLeakageGuarantee: "0% dữ liệu thật gửi ra Cloud LLM",
      };
    },
  },

  "defense/detokenize-pii": {
    request: (b) => ({
      vaultSessionId: b.sessionId,
      text: b.tokenizedText,
      ...(b.ciphertextHex ? { ciphertextHex: b.ciphertextHex } : {}),
      ...(b.ivHex ? { ivHex: b.ivHex } : {}),
      ...(b.authTagHex ? { authTagHex: b.authTagHex } : {}),
    }),
    response: (d) => ({
      ...d,
      restored: true,
      sessionId: d.vaultSessionId,
      restoredCount: d.tokensRestored,
      message: `Đã giải mã ${d.tokensRestored} mục cho đúng chủ phiên.`,
    }),
  },

  "scam/analyze-deepfake-call": {
    request: (b) => ({
      transcript: `${b.callerClaim ?? ""}. ${b.transcript ?? ""}`,
      claimedIdentity: CALLER_IDENTITY.find(([re]) => re.test(String(b.callerClaim ?? "")))?.[1],
      videoArtifacts: [...list(b.videoArtifacts), ...(b.voiceClonedSuspected ? ["voice_clone"] : [])],
    }),
    response: (d) => ({
      ...d,
      deepfakeIndicators: list(d.detectedSignals),
      humanVerificationChallenges: list(d.livenessChallenges).map((c, i) => ({
        step: i + 1,
        title: String(c.title).replace(/^Thử thách \d+:\s*/, ""),
        instruction: c.instruction,
        whyItWorks: c.whyItBreaksDeepfake,
      })),
    }),
  },

  "scam/analyze-apk": {
    request: (b) => ({ ...b, downloadUrl: b.downloadSource, permissions: b.requestedPermissions }),
    response: (d) => ({
      ...d,
      killChainStages: list(d.killChainStages).map((s) => ({ ...s, detail: s.description })),
      remediationSteps: d.verdict === "ALLOW" ? [] : sentences(d.urgentAdvice),
    }),
  },

  "scam/analyze-receipt-deep": {
    response: (d, body) => {
      // Sai phân nén đo trên canvas của trình duyệt và M3 không nhận số này, nên ảnh bị ghép có thể lọt.
      // Chỉ nâng tới mức "cẩn thận": chữ sắc nét trong ảnh chụp thật cũng tạo ra vài điểm nóng.
      const ela = Number(body.clientElaScore ?? 0);
      const raise = ela >= ELA_WARN && d.verdict === "AUTHENTIC_LIKELY";
      return {
        ...d,
        ...(raise ? { verdict: "SUSPICIOUS_EDITED", suspicionScore: Math.min(54, ela), riskLevel: "MEDIUM" } : {}),
        forensicSignals: [
          ...list(d.forensicSignals),
          ...(ela >= ELA_WARN ? [`Có vùng nén khác hẳn phần còn lại của ảnh (${ela}/100, đo trong trình duyệt).`] : []),
        ],
        elaTamperingScore: body.clientElaScore ?? null,
        supportedBanksCount: 12,
        bankChecks: list(d.templateDeviations).map((t) => ({
          check: t.field,
          status: t.severity === "MEDIUM" ? "WARN" : "FAIL",
          detail: t.explanation,
        })),
      };
    },
  },

  "scam/analyze-crypto-scam": {
    request: (b) => {
      const text = String(b.textOrTx || b.text || "");
      return {
        // 64 chữ f là hạn mức tối đa của approve(); để nguyên thì M3 nhận nhầm thành khóa riêng bị lộ.
        text: text.replace(/0xf{64}/gi, "MAX_UINT256"),
        txDataHex: text.match(/0x[0-9a-f]{8,}/i)?.[0],
        txMethodName: text.match(/\b(approve|setApprovalForAll|permit2?)\b/i)?.[0],
      };
    },
    response: (d) => ({ ...d, scamType: d.threatType, indicators: list(d.redFlags) }),
  },

  "scam/analyze-email": {
    request: (b) => ({
      ...b,
      authenticationResults: `spf=${b.spf || "none"}; dkim=${b.dkim || "none"}; dmarc=${b.dmarc || "none"}`,
    }),
    response: (d) => ({
      ...d,
      authHeaders: d.authHeaderStatus,
      flags: list(d.redFlags),
      recommendation: d.urgentAdvice,
    }),
  },

  "scam/analyze-html-dom": {
    request: (b) => ({ url: b.url, htmlSnapshot: b.htmlSnapshot ?? b.html }),
    response: (d, body) => {
      const flags = list(d.redFlags);
      const flaggedLines = String(body.htmlSnapshot ?? body.html ?? "")
        .split(/\r?\n/)
        .flatMap((code, index) => {
          const exfil = HTML_EXFIL_RE.test(code);
          if (d.verdict === "ALLOW" || !(exfil || HTML_INPUT_RE.test(code))) return [];
          return [
            {
              lineNumber: index + 1,
              code: code.trim(),
              reason: exfil ? "Gửi dữ liệu người dùng nhập về bot của kẻ gian" : "Ô nhập thông tin nhạy cảm (mật khẩu, OTP, PIN)",
              severity: exfil ? "CRITICAL" : "HIGH",
            },
          ];
        });
      return {
        ...d,
        exfilChannel: d.indicators?.telegramExfilDetected
          ? "TELEGRAM_BOT_API"
          : d.indicators?.discordWebhookDetected
            ? "DISCORD_WEBHOOK"
            : "NONE",
        flaggedLines,
        summary: [d.urgentAdvice, ...flags].filter(Boolean).join(" "),
      };
    },
  },
};

const adapterFor = (url: string): RouteAdapter | undefined => ADAPTERS[url.split("/api/v1/")[1] ?? ""];

export function adaptRequest(url: string, body: unknown): unknown {
  const adapter = adapterFor(url);
  return adapter?.request && body ? adapter.request(body as Json) : body;
}

export function adaptResponse(url: string, envelope: unknown, body: unknown): unknown {
  const adapter = adapterFor(url);
  const env = envelope as Json;
  return adapter && env?.success && env.data
    ? { ...env, data: adapter.response(env.data, (body ?? {}) as Json) }
    : envelope;
}
