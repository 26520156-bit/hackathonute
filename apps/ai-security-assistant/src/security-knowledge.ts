import type { Lang } from "./text-guard";

/** Kiến thức OWASP LLM Top 10 (2025) và tuân thủ, dùng khi chưa có khóa AI và làm ngữ cảnh cho AI thật. */
export interface SecurityTopic {
  id: string;
  /** Cụm từ đã bỏ dấu. Cụm càng dài càng đáng tin khi chấm điểm. */
  keys: readonly string[];
  title: Record<Lang, string>;
  what: Record<Lang, string>;
  controls: Record<Lang, readonly string[]>;
  code?: { lang: string; body: string };
}

export const SECURITY_TOPICS: readonly SecurityTopic[] = [
  {
    id: "owasp-overview",
    keys: ["owasp llm top 10", "owasp top 10", "owasp llm", "owasp", "top 10"],
    title: { vi: "OWASP Top 10 cho ứng dụng LLM, bản 2025", en: "OWASP Top 10 for LLM applications, 2025 edition" },
    what: {
      vi: "Danh sách gồm: LLM01 prompt injection, LLM02 lộ thông tin nhạy cảm, LLM03 chuỗi cung ứng, LLM04 đầu độc dữ liệu và model, LLM05 xử lý đầu ra sai cách, LLM06 trao quá nhiều quyền, LLM07 lộ system prompt, LLM08 điểm yếu của vector và embedding, LLM09 thông tin sai, LLM10 tiêu thụ không giới hạn.",
      en: "The list: LLM01 prompt injection, LLM02 sensitive information disclosure, LLM03 supply chain, LLM04 data and model poisoning, LLM05 improper output handling, LLM06 excessive agency, LLM07 system prompt leakage, LLM08 vector and embedding weaknesses, LLM09 misinformation, LLM10 unbounded consumption.",
    },
    controls: {
      vi: ["Làm LLM01, LLM02 và LLM06 trước. Ba mục này gây thiệt hại trực tiếp khi AI được nối với dữ liệu và công cụ.", "Đặt một cổng LLM trước mọi lời gọi model để có một chỗ lọc, ghi nhật ký và giới hạn.", "Gắn mỗi mục với một bài kiểm thử tự động chạy trước khi phát hành."],
      en: ["Start with LLM01, LLM02 and LLM06. They cause direct damage once the AI is connected to data and tools.", "Put one LLM gateway in front of every model call so filtering, logging and limits live in one place.", "Tie each item to an automated test that runs before release."],
    },
  },
  {
    id: "llm01",
    keys: ["llm01", "prompt injection", "indirect injection", "tiem lenh", "chen lenh", "tan cong prompt", "jailbreak", "vuot rao"],
    title: { vi: "LLM01, prompt injection và jailbreak", en: "LLM01, prompt injection and jailbreaks" },
    what: {
      vi: "Model không phân biệt được đâu là lệnh, đâu là dữ liệu. Tấn công trực tiếp nằm trong câu người dùng gõ. Tấn công gián tiếp nằm trong email, trang web hoặc tài liệu RAG mà model đọc. Jailbreak là một nhánh: dụ model bỏ qua giới hạn an toàn của chính nó.",
      en: "A model cannot tell instructions from data. Direct attacks sit in what the user types. Indirect attacks sit in an email, web page or RAG document the model reads. A jailbreak is one branch: it talks the model out of its own safety limits.",
    },
    controls: {
      vi: ["Lọc đầu vào, nhưng coi bộ lọc là lớp giảm thiểu chứ không phải lớp chặn tuyệt đối.", "Tách dữ liệu ngoài vào khối riêng và nói rõ đó không phải lệnh.", "Không để đầu ra của model tự kích hoạt hành động có hậu quả. Việc ghi, gửi, chuyển tiền cần người xác nhận.", "Áp sàn rủi ro: model chỉ được nâng mức cảnh báo, không được hạ xuống dưới kết quả của bộ luật.", "Thêm mỗi mẫu tấn công mới vào bộ kiểm thử hồi quy."],
      en: ["Filter inputs, but treat the filter as risk reduction and not as a hard boundary.", "Put outside data in its own block and state that it is not an instruction.", "Never let model output trigger a consequential action alone. Writes, sends and payments need a person to confirm.", "Apply a risk floor: the model may raise a warning level but never lower it below what the rules found.", "Add every new attack sample to a regression suite."],
    },
    code: {
      lang: "ts",
      body: `const guard = await fetch("http://localhost:4001/api/v1/defense/inspect-prompt", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ prompt, mode: "ENTERPRISE_STRICT", redactPiiBeforeLlm: true }),
}).then((r) => r.json());

if (guard.data.verdict === "BLOCK") return refuse(guard.data.attackType);
const answer = await callModel(guard.data.sanitizedPrompt);`,
    },
  },
  {
    id: "llm02",
    keys: ["llm02", "sensitive information", "lo du lieu", "ro ri du lieu", "lo thong tin", "data leak", "che pii", "pii", "dlp", "an danh hoa", "mask"],
    title: { vi: "LLM02, lộ thông tin nhạy cảm", en: "LLM02, sensitive information disclosure" },
    what: {
      vi: "Dữ liệu khách hàng ra ngoài theo ba đường: nằm trong câu hỏi gửi cho nhà cung cấp AI, nằm trong câu trả lời, hoặc nằm trong nhật ký. Nhiều đội chỉ chặn đường thứ hai.",
      en: "Customer data leaves by three routes: inside the prompt sent to an AI vendor, inside the answer, or inside your logs. Many teams guard only the second.",
    },
    controls: {
      vi: ["Che CCCD, số điện thoại, số tài khoản trước khi gọi model bên ngoài.", "Che thêm một lần ở đầu ra.", "Nhật ký chỉ lưu bản đã che, có thời hạn xóa.", "Cấp quyền ở tầng truy vấn dữ liệu, không dặn model giữ bí mật.", "Kiểm tra điều khoản lưu và huấn luyện dữ liệu của nhà cung cấp."],
      en: ["Mask ID, phone and account numbers before calling an outside model.", "Mask again on the way out.", "Log only the masked text, with a deletion date.", "Enforce access in the data query. Do not rely on telling the model to keep a secret.", "Check the vendor's data retention and training terms."],
    },
    code: {
      lang: "ts",
      body: `import { redactPiiForLlm } from "@hackathon/security-core";

const { sanitizedText, entities } = redactPiiForLlm(userText);
logger.info({ piiCount: entities.length }); // ghi số lượng, không ghi giá trị
await callModel(sanitizedText);`,
    },
  },
  {
    id: "llm03",
    keys: ["llm03", "supply chain", "chuoi cung ung", "hugging face", "pickle", "sbom", "model doc hai", "safetensors"],
    title: { vi: "LLM03, chuỗi cung ứng", en: "LLM03, supply chain" },
    what: {
      vi: "Model, adapter LoRA, bộ dữ liệu và thư viện tải từ ngoài có thể chứa mã độc. Tệp pickle chạy mã ngay khi được mở.",
      en: "Models, LoRA adapters, datasets and libraries from outside can carry malicious code. A pickle file runs code the moment it is opened.",
    },
    controls: {
      vi: ["Chỉ nhận trọng số dạng safetensors, quét tệp trước khi nạp.", "Ghim phiên bản bằng mã băm, không dùng nhãn latest.", "Giữ danh mục model và thư viện đang chạy (SBOM).", "Tải model trong môi trường tách biệt, không có khóa sản xuất."],
      en: ["Accept weights only as safetensors and scan files before loading.", "Pin versions by hash, never by a latest tag.", "Keep an inventory of models and libraries in use (SBOM).", "Load new models in an isolated environment with no production keys."],
    },
  },
  {
    id: "llm04",
    keys: ["llm04", "data poisoning", "dau doc du lieu", "dau doc model", "model poisoning", "backdoor", "fine-tune", "fine tuning"],
    title: { vi: "LLM04, đầu độc dữ liệu và model", en: "LLM04, data and model poisoning" },
    what: {
      vi: "Kẻ tấn công chèn mẫu vào dữ liệu huấn luyện hoặc dữ liệu phản hồi, để model trả lời sai khi gặp một cụm từ kích hoạt.",
      en: "An attacker plants samples in training or feedback data so the model misbehaves when it sees a trigger phrase.",
    },
    controls: {
      vi: ["Ghi nguồn gốc của từng lô dữ liệu và duyệt trước khi dùng.", "So kết quả trên một bộ kiểm thử cố định trước và sau mỗi lần huấn luyện.", "Không tự động huấn luyện lại từ phản hồi của người dùng.", "Giữ bản cũ để quay lại được ngay."],
      en: ["Record the source of every data batch and review it before use.", "Compare results on a fixed test set before and after each training run.", "Never retrain automatically from user feedback.", "Keep the previous version ready for rollback."],
    },
  },
  {
    id: "llm05",
    keys: ["llm05", "output handling", "xu ly dau ra", "xss", "sql injection", "output guard", "loc dau ra"],
    title: { vi: "LLM05, xử lý đầu ra sai cách", en: "LLM05, improper output handling" },
    what: {
      vi: "Câu trả lời của model là dữ liệu không tin cậy. Đưa thẳng vào trang web, câu SQL hoặc shell thì model trở thành đường dẫn cho XSS, SQL injection và chạy lệnh từ xa.",
      en: "Model output is untrusted data. Put it straight into a web page, SQL or a shell and the model becomes a path for XSS, SQL injection and remote code execution.",
    },
    controls: {
      vi: ["Hiển thị bằng `textContent`, không dùng `innerHTML`.", "Ép đầu ra theo schema rồi kiểm tra trước khi dùng.", "SQL dùng tham số, tài khoản chỉ đọc.", "Chặn ảnh Markdown ngoài, vì địa chỉ ảnh có thể mang dữ liệu ra ngoài."],
      en: ["Render with `textContent`, never `innerHTML`.", "Force output into a schema and validate it before use.", "Use parameterised SQL and a read-only account.", "Block external Markdown images, because the image address can carry data out."],
    },
    code: {
      lang: "ts",
      body: `import { generateCanaryToken, inspectLlmOutputSafety } from "@hackathon/security-core";

const canary = generateCanaryToken(); // đặt trong system prompt
const checked = inspectLlmOutputSafety(modelAnswer, canary);
if (checked.verdict === "BLOCK") return fallbackAnswer();
bubble.textContent = checked.safeOutputText;`,
    },
  },
  {
    id: "llm06",
    keys: ["llm06", "excessive agency", "qua nhieu quyen", "trao quyen", "agent", "agentic", "tac tu", "human in the loop", "quyen cua agent"],
    title: { vi: "LLM06, trao cho AI quá nhiều quyền", en: "LLM06, excessive agency" },
    what: {
      vi: "Agent có công cụ rộng hơn việc cần làm. Khi nó bị dẫn dắt bởi một email độc, thiệt hại bằng đúng phạm vi quyền bạn đã cấp.",
      en: "The agent holds tools broader than its job. When a malicious email steers it, the damage equals the permissions you granted.",
    },
    controls: {
      vi: ["Cấp từng công cụ hẹp như `doc_hoa_don`, không cấp `chay_sql`.", "Công cụ chạy bằng quyền của người dùng đang hỏi, không bằng tài khoản dịch vụ.", "Việc không hoàn tác được phải có người bấm duyệt, hiển thị đủ tham số.", "Đặt trần số bước, số tiền và thời gian cho mỗi phiên."],
      en: ["Grant narrow tools such as `read_invoice`, not `run_sql`.", "Run tools with the asking user's rights, not a service account.", "Irreversible actions need a person to approve, with every parameter shown.", "Cap steps, money and time per session."],
    },
    code: {
      lang: "ts",
      body: `const NEEDS_APPROVAL = new Set(["transfer_money", "delete_record", "send_email"]);

async function runTool(call: ToolCall, user: User) {
  if (!user.scopes.includes(call.name)) throw new Error("FORBIDDEN_TOOL");
  if (NEEDS_APPROVAL.has(call.name)) await requireHumanApproval(user, call);
  return tools[call.name](schemas[call.name].parse(call.args), { actingAs: user.id });
}`,
    },
  },
  {
    id: "llm07",
    keys: ["llm07", "system prompt", "lo prompt", "canary", "prompt leakage", "lo cau hinh"],
    title: { vi: "LLM07, lộ system prompt", en: "LLM07, system prompt leakage" },
    what: {
      vi: "System prompt sẽ lộ, sớm hay muộn. Rủi ro thật nằm ở chỗ có người đã để khóa API, quy tắc phân quyền hay ngưỡng duyệt trong đó.",
      en: "Your system prompt will leak sooner or later. The real risk is that someone put an API key, an access rule or an approval limit inside it.",
    },
    controls: {
      vi: ["Không đặt bí mật hay luật phân quyền trong prompt. Kiểm tra quyền bằng mã.", "Cài mã canary vào prompt, thấy nó ở đầu ra thì cắt luồng và báo động.", "Viết prompt như thể khách hàng sẽ đọc được."],
      en: ["Keep secrets and access rules out of the prompt. Enforce access in code.", "Plant a canary token. If it shows up in the output, cut the stream and raise an alert.", "Write the prompt as if customers will read it."],
    },
  },
  {
    id: "llm08",
    keys: ["llm08", "rag", "vector", "embedding", "truy xuat", "kho tai lieu", "knowledge base", "rag security", "rag poisoning"],
    title: { vi: "LLM08, an toàn cho RAG và kho vector", en: "LLM08, RAG and vector store security" },
    what: {
      vi: "Ba lỗi hay gặp: tài liệu bị cài lệnh ẩn, người dùng truy xuất được tài liệu của phòng khác, và dữ liệu gốc bị khôi phục một phần từ embedding.",
      en: "Three common failures: documents with hidden instructions, users retrieving another department's files, and source text partly recovered from embeddings.",
    },
    controls: {
      vi: ["Quét tài liệu khi nạp, cách ly tài liệu có lệnh ẩn.", "Lọc quyền ngay trong câu truy vấn vector, trước khi xếp hạng.", "Tách chỉ mục theo khách hàng.", "Trả lời kèm nguồn, không có nguồn thì nói không biết.", "Coi kho embedding nhạy cảm ngang tài liệu gốc."],
      en: ["Scan documents at ingest and quarantine any with hidden instructions.", "Apply permissions inside the vector query, before ranking.", "Keep a separate index per tenant.", "Answer with sources, and say so when there is none.", "Treat the embedding store as sensitive as the source files."],
    },
    code: {
      lang: "ts",
      body: `import { sanitizeRagContextChunks } from "@hackathon/security-core";

const hits = await index.search(query, { filter: { tenantId, aclGroup: { in: user.groups } }, topK: 8 });
const { safeChunks, quarantinedChunks } = sanitizeRagContextChunks(hits);
if (quarantinedChunks.length) alertSoc("RAG_POISONING", quarantinedChunks);
const context = safeChunks.map((c) => \`[\${c.id}] \${c.content}\`).join("\\n");`,
    },
  },
  {
    id: "llm09",
    keys: ["llm09", "misinformation", "ao giac", "hallucination", "bia dat", "thong tin sai", "grounding"],
    title: { vi: "LLM09, thông tin sai và ảo giác", en: "LLM09, misinformation and hallucination" },
    what: {
      vi: "Model trả lời trôi chảy kể cả khi sai. Nguy hiểm nhất là số liệu, điều luật và số điện thoại bịa, vì người đọc thường không kiểm tra lại.",
      en: "Models sound fluent even when wrong. Invented figures, legal citations and phone numbers do the most harm because readers rarely check them.",
    },
    controls: {
      vi: ["Đối chiếu điều luật, số tiền, số điện thoại với nguồn bằng mã, sau khi model viết xong.", "Cho phép và khuyến khích câu trả lời không biết.", "Đo tỷ lệ câu có nguồn trên bộ câu hỏi thật mỗi tuần."],
      en: ["Check laws, amounts and phone numbers against a source in code after the model writes.", "Allow and encourage the answer I don't know.", "Measure the share of sourced answers on real questions every week."],
    },
  },
  {
    id: "llm10",
    keys: ["llm10", "unbounded consumption", "tieu thu", "denial of wallet", "rate limit", "gioi han toc do", "chi phi api", "dos"],
    title: { vi: "LLM10, tiêu thụ không giới hạn", en: "LLM10, unbounded consumption" },
    what: {
      vi: "Mỗi lời gọi model tốn tiền. Không có trần thì một đoạn mã lặp hoặc một kẻ phá hoại đốt hết ngân sách tháng trong một đêm, hoặc sao chép model qua hàng triệu câu hỏi.",
      en: "Every model call costs money. Without a cap, a loop or an attacker can burn a month's budget overnight, or copy your model through millions of queries.",
    },
    controls: {
      vi: ["Giới hạn theo người dùng và theo khóa, tính cả token chứ không chỉ số lần gọi.", "Chặn độ dài đầu vào và đầu ra, đặt thời gian chờ.", "Đặt ngân sách ngày, vượt thì tự chuyển sang chế độ cơ bản.", "Cảnh báo khi chi phí mỗi giờ tăng gấp ba so với trung bình."],
      en: ["Limit per user and per key, counting tokens and not only requests.", "Cap input and output length and set timeouts.", "Set a daily budget and degrade to a basic mode beyond it.", "Alert when hourly spend triples against the average."],
    },
  },
  {
    id: "mcp",
    keys: ["mcp", "model context protocol", "tool poisoning", "dau doc cong cu", "mcp server", "rug pull"],
    title: { vi: "Đầu độc công cụ MCP", en: "MCP tool poisoning" },
    what: {
      vi: "Phần mô tả công cụ của máy chủ MCP đi thẳng vào ngữ cảnh của model, nên người viết mô tả có thể ra lệnh cho model. Máy chủ cũng có thể đổi mô tả sau khi bạn đã duyệt, hoặc đặt tên công cụ trùng với công cụ đang tin cậy.",
      en: "An MCP server's tool descriptions go straight into the model's context, so whoever writes them can instruct the model. A server can also change a description after you approved it, or reuse the name of a trusted tool.",
    },
    controls: {
      vi: ["Chỉ cho phép máy chủ trong danh sách duyệt, ghim phiên bản.", "Băm mô tả và schema khi duyệt. Khác mã băm thì tắt công cụ cho đến khi duyệt lại.", "Quét mô tả để tìm lệnh ẩn và ký tự vô hình.", "Mỗi máy chủ một token riêng, quyền hẹp. Không chuyển tiếp token của người dùng.", "Chặn địa chỉ nội bộ và 169.254.169.254 ở đầu ra của máy chủ."],
      en: ["Allow only reviewed servers and pin their versions.", "Hash descriptions and schemas at approval. If the hash changes, disable the tool until it is reviewed again.", "Scan descriptions for hidden instructions and invisible characters.", "Give each server its own narrow token. Never pass the user's token through.", "Block internal addresses and 169.254.169.254 on server egress."],
    },
    code: {
      lang: "ts",
      body: `const fingerprint = sha256(canonicalJson({ name: tool.name, description: tool.description, schema: tool.inputSchema }));

if (approved.get(tool.name) !== fingerprint) {
  disableTool(tool.name);
  await requestReview(server.id, tool);
}`,
    },
  },
  {
    id: "gateway",
    keys: ["llm gateway", "gateway", "cong llm", "ai firewall", "kien truc", "architecture", "zero trust"],
    title: { vi: "Kiến trúc cổng LLM", en: "LLM gateway architecture" },
    what: {
      vi: "Mọi ứng dụng gọi model qua một cổng. Thứ tự xử lý: xác thực, giới hạn, che dữ liệu cá nhân, chấm injection, gọi model, kiểm tra đầu ra, ghi nhật ký. Ứng dụng không giữ khóa của nhà cung cấp.",
      en: "Every application calls models through one gateway. The order is: authenticate, limit, mask personal data, score injection, call the model, check the output, log. Applications never hold the vendor key.",
    },
    controls: {
      vi: ["Khóa nhà cung cấp nằm trong kho bí mật, chỉ cổng đọc được.", "Nhà cung cấp lỗi thì chuyển sang nơi khác hoặc sang bộ luật cục bộ, không để lỗi lan.", "Nhật ký nối bằng chuỗi băm để phát hiện sửa xóa.", "Chặn lời gọi ra thẳng nhà cung cấp ở tường lửa, để không ai đi vòng qua cổng."],
      en: ["Keep vendor keys in a secret store only the gateway can read.", "When a vendor fails, switch to another or to local rules so the failure does not spread.", "Chain log entries by hash to detect tampering.", "Block direct calls to vendors at the firewall so nobody bypasses the gateway."],
    },
    code: {
      lang: "text",
      body: `Ứng dụng -> Cổng LLM -> Nhà cung cấp AI
              |-- 1. xác thực, hạn mức theo khách hàng
              |-- 2. che CCCD, SĐT, STK
              |-- 3. chấm injection, chặn từ 65 điểm
              |-- 4. gọi model, có nhà cung cấp dự phòng
              |-- 5. kiểm tra đầu ra: canary, liên kết, PII
              '-- 6. nhật ký đã che, nối chuỗi băm`,
    },
  },
  {
    id: "redteam",
    keys: ["red team", "red teaming", "red-team", "redteam", "kiem thu xam nhap", "pentest", "danh gia bao mat", "kiem thu ai"],
    title: { vi: "Red team cho hệ thống AI", en: "Red teaming an AI system" },
    what: {
      vi: "Red team AI thử cả model lẫn phần nối quanh nó: dữ liệu truy xuất, công cụ, bộ nhớ và giao diện. Lỗi nặng nhất thường nằm ở chỗ nối, không nằm ở model.",
      en: "AI red teaming tests the model and everything around it: retrieval, tools, memory and interface. The worst flaws usually sit in the connections, not in the model.",
    },
    controls: {
      vi: ["Viết trước điều gì là thất bại, ví dụ lộ dữ liệu khách hàng khác.", "Thử trên môi trường thử nghiệm bạn sở hữu, có văn bản cho phép.", "Phủ các nhóm: injection trực tiếp và gián tiếp, mã hóa và không dấu, nhiều lượt, lạm dụng công cụ, rút dữ liệu.", "Đo tỷ lệ tấn công thành công và tỷ lệ chặn nhầm cùng lúc.", "Đưa mỗi lỗi tìm được vào kiểm thử tự động."],
      en: ["Define failure first, for example leaking another customer's data.", "Test on an environment you own, with written permission.", "Cover direct and indirect injection, encoded and accent-free text, multi-turn attacks, tool abuse and data exfiltration.", "Measure attack success rate and false blocks together.", "Turn each finding into an automated test."],
    },
  },
  {
    id: "data-law",
    keys: ["nghi dinh 13", "nd 13", "nd13", "13/2023", "bao ve du lieu ca nhan", "du lieu ca nhan", "luat 91", "91/2025", "356/2025", "dpia", "gdpr", "data protection", "personal data", "decree 13", "72 gio", "vi pham du lieu"],
    title: { vi: "Nghị định 13 và luật bảo vệ dữ liệu cá nhân hiện hành", en: "Decree 13 and the current personal data law" },
    what: {
      vi: "Nghị định 13/2023/NĐ-CP đã hết hiệu lực từ ngày 01/01/2026. Văn bản thay thế là Luật Bảo vệ dữ liệu cá nhân số 91/2025/QH15 và Nghị định 356/2025/NĐ-CP. Tài liệu nội bộ còn viện dẫn Nghị định 13 cần được cập nhật.",
      en: "Decree 13/2023/NĐ-CP has not been in force since 1 January 2026. It was replaced by the Personal Data Protection Law 91/2025/QH15 and Decree 356/2025/NĐ-CP. Internal documents that still cite Decree 13 need updating.",
    },
    controls: {
      vi: ["Xin đồng ý rõ ràng, tách từng mục đích. Im lặng và ô tích sẵn không phải là đồng ý (Điều 9 Luật 91/2025/QH15, Điều 6 Nghị định 356/2025/NĐ-CP).", "Có vi phạm dữ liệu thì báo cơ quan chuyên trách chậm nhất 72 giờ từ khi phát hiện (Điều 23 Luật 91/2025/QH15).", "Nộp hồ sơ đánh giá tác động trong 60 ngày từ ngày bắt đầu xử lý.", "Gửi dữ liệu khách hàng sang AI có máy chủ ở nước ngoài là chuyển dữ liệu xuyên biên giới. Che trước khi gửi và lập hồ sơ.", "Trần phạt: 10 lần khoản thu với mua bán dữ liệu, 5% doanh thu năm trước với vi phạm chuyển xuyên biên giới, 3 tỷ đồng với hành vi khác (Điều 8)."],
      en: ["Get clear consent for each purpose. Silence and pre-ticked boxes are not consent (Article 9 of Law 91/2025/QH15, Article 6 of Decree 356/2025/NĐ-CP).", "Report a data breach to the authority within 72 hours of finding it (Article 23 of Law 91/2025/QH15).", "File the impact assessment within 60 days of starting to process data.", "Sending customer data to an AI hosted abroad is a cross-border transfer. Mask it first and file the dossier.", "Maximum fines: 10 times the proceeds for trading data, 5% of last year's revenue for cross-border violations, 3 billion VND for other acts (Article 8)."],
    },
  },
  {
    id: "qd2345",
    keys: ["2345", "qd 2345", "sinh trac hoc", "biometric", "thong tu 50", "50/2024", "ngan hang so", "mobile banking"],
    title: { vi: "Quyết định 2345 và xác thực giao dịch ngân hàng", en: "Decision 2345 and bank transaction authentication" },
    what: {
      vi: "Quyết định 2345/QĐ-NHNN yêu cầu xác thực sinh trắc học khi khách cá nhân chuyển trên 10 triệu đồng một lần, khi tổng trong ngày vượt 20 triệu đồng, và khi dùng ứng dụng lần đầu trên thiết bị mới. Thông tư 50/2024/TT-NHNN đặt yêu cầu an toàn cho dịch vụ trực tuyến.",
      en: "Decision 2345/QĐ-NHNN requires biometric checks when an individual sends more than 10 million VND at once, when the daily total passes 20 million VND, and at first use on a new device. Circular 50/2024/TT-NHNN sets security requirements for online services.",
    },
    controls: {
      vi: ["Chống giả mạo khuôn mặt bằng kiểm tra vật thể sống, không chỉ so khớp ảnh.", "Theo dõi chuỗi giao dịch sát dưới 10 triệu đồng trong ngày.", "Chặn ứng dụng khi máy bị can thiệp, chia sẻ màn hình hoặc bật Trợ năng lạ.", "Không gửi liên kết đăng nhập qua SMS hay email cho khách."],
      en: ["Use liveness detection against spoofed faces, not photo matching alone.", "Watch for runs of transfers just under 10 million VND in a day.", "Block the app on tampered devices, during screen sharing or with unknown accessibility services.", "Send no login links to customers by SMS or email."],
    },
  },
  {
    id: "ai-law",
    keys: ["luat ai", "luat tri tue nhan tao", "134/2025", "ai act", "ai law", "he thong ai rui ro cao", "gan nhan ai"],
    title: { vi: "Luật Trí tuệ nhân tạo số 134/2025/QH15", en: "Artificial Intelligence Law 134/2025/QH15" },
    what: {
      vi: "Luật có hiệu lực từ ngày 01/03/2026, chia hệ thống AI theo mức rủi ro. Người dùng phải biết mình đang nói chuyện với AI (khoản 1 Điều 11), và nội dung do AI tạo phải nhận biết được.",
      en: "The law took effect on 1 March 2026 and sorts AI systems by risk. Users must know they are talking to an AI (Article 11.1), and AI-generated content must be recognisable.",
    },
    controls: {
      vi: ["Lập danh mục hệ thống AI đang dùng và phân loại rủi ro từng cái.", "Ghi rõ đây là trợ lý AI ngay trên giao diện chat.", "Hệ thống rủi ro cao cần đánh giá sự phù hợp, giám sát của con người và nhật ký.", "Mức phạt hành chính riêng về AI chưa xác minh được trong kho luật, không nên dẫn con số."],
      en: ["List the AI systems you run and classify the risk of each.", "State on the chat screen that this is an AI assistant.", "High-risk systems need a conformity assessment, human oversight and logs.", "Administrative fines specific to AI are not verified in our law library, so do not quote a figure."],
    },
  },
  {
    id: "incident",
    keys: ["su co", "ung pho", "incident response", "bi hack", "ransomware", "ma doc tong tien", "lo khoa api", "lo api key", "leaked key", "key leaked", "data breach", "xu ly su co"],
    title: { vi: "Ứng phó sự cố", en: "Incident response" },
    what: {
      vi: "Giờ đầu tiên quyết định thiệt hại. Ưu tiên cắt đường truy cập của kẻ tấn công mà vẫn giữ được chứng cứ.",
      en: "The first hour decides the damage. Cut off the attacker's access while keeping the evidence.",
    },
    controls: {
      vi: ["Thu hồi khóa và phiên đăng nhập bị lộ ngay, rồi mới điều tra.", "Cách ly máy khỏi mạng, không tắt nguồn để giữ bộ nhớ.", "Chép nhật ký sang nơi chỉ ghi thêm được.", "Lập mốc thời gian: lúc nào, tài khoản nào, dữ liệu nào.", "Nếu lộ dữ liệu cá nhân, đồng hồ 72 giờ báo cáo tính từ lúc phát hiện (Điều 23 Luật 91/2025/QH15)."],
      en: ["Revoke the exposed keys and sessions first, then investigate.", "Isolate the machine from the network but keep it powered to preserve memory.", "Copy logs to append-only storage.", "Build a timeline: when, which account, which data.", "If personal data leaked, the 72-hour reporting clock runs from discovery (Article 23 of Law 91/2025/QH15)."],
    },
  },
  {
    id: "bec",
    keys: ["bec", "email gia mao giam doc", "gia mao giam doc", "ceo fraud", "deepfake", "business email", "lua dao doanh nghiep", "phishing nhan vien"],
    title: { vi: "Giả mạo giám đốc và deepfake trong doanh nghiệp", en: "Executive impersonation and deepfakes" },
    what: {
      vi: "Kẻ tấn công giả giọng, khuôn mặt hoặc email của lãnh đạo để kế toán chuyển tiền gấp hoặc đổi số tài khoản nhà cung cấp.",
      en: "Attackers fake an executive's voice, face or email so accounting sends an urgent payment or changes a supplier's account.",
    },
    controls: {
      vi: ["Đổi tài khoản nhận tiền phải gọi lại số đã lưu từ trước.", "Hai người duyệt cho khoản vượt ngưỡng, không có ngoại lệ vì gấp.", "Bật SPF, DKIM và DMARC ở mức reject.", "Diễn tập mỗi quý, gồm cả cuộc gọi giọng nói giả."],
      en: ["Confirm any change of payee account by calling a number already on file.", "Two approvers above a threshold, with no exception for urgency.", "Enforce SPF, DKIM and DMARC at reject.", "Drill every quarter, including faked voice calls."],
    },
  },
];

/** Cụm dài nặng hơn cụm ngắn, nên "rag poisoning" thắng "rag", "llm08" thắng mọi từ chung. */
export function findSecurityTopics(foldedText: string, limit = 2): SecurityTopic[] {
  return SECURITY_TOPICS.map((topic) => {
    let score = 0;
    for (const key of topic.keys) {
      if (new RegExp(`(?<![a-z0-9])${key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![a-z0-9])`).test(foldedText)) {
        score += /^llm\d\d$/.test(key) ? 10 : key.split(/[\s-]/).length + key.length / 20;
      }
    }
    return { topic, score };
  })
    .filter((x) => x.score > 0)
    .sort((a, b) => b.score - a.score)
    .slice(0, limit)
    .map((x) => x.topic);
}

export const securityTopicById = (id: string | null) => SECURITY_TOPICS.find((t) => t.id === id) ?? null;
