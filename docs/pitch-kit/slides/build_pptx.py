"""
MÁY 3 (QUÂN) — TrustShield.ai 2026 Pitch Deck (.pptx) Generator
Sinh trực tiếp tệp PowerPoint 18 trang 16:9 (13.333" x 7.5") kèm Ghi chú Diễn giả
và 100% số liệu kiểm định thực tế từ Monorepo Hackathon 2026.

Chạy bằng:
  python docs/pitch-kit/slides/build_pptx.py
  (hoặc venv có sẵn python-pptx)
"""

from pathlib import Path
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.util import Inches, Pt

# Palette (Vesper Obsidian Dark + Warm Calm Light)
DARK_BG = RGBColor(0x00, 0x00, 0x00)
DARK_CARD = RGBColor(0x0E, 0x12, 0x1B)
DARK_LINE = RGBColor(0x23, 0x2A, 0x38)
DARK_INK = RGBColor(0xF8, 0xFA, 0xFC)
DARK_MUTED = RGBColor(0x9C, 0xA3, 0xAF)
DARK_ACCENT = RGBColor(0x7E, 0xB2, 0xFF)
DARK_SAFE = RGBColor(0x34, 0xD3, 0x99)
DARK_DANGER = RGBColor(0xF8, 0x71, 0x71)

LIGHT_BG = RGBColor(0xFA, 0xFA, 0xF8)
LIGHT_CARD = RGBColor(0xFF, 0xFF, 0xFF)
LIGHT_LINE = RGBColor(0xE5, 0xE7, 0xEB)
LIGHT_INK = RGBColor(0x11, 0x18, 0x27)
LIGHT_MUTED = RGBColor(0x4B, 0x55, 0x63)
LIGHT_ACCENT = RGBColor(0x1E, 0x4F, 0x8F)
LIGHT_ACCENT_SOFT = RGBColor(0xEE, 0xF4, 0xFC)
LIGHT_SAFE_INK = RGBColor(0x16, 0x65, 0x34)
LIGHT_SAFE_BG = RGBColor(0xEC, 0xFD, 0xF5)
LIGHT_WARN_INK = RGBColor(0x92, 0x40, 0x0E)
LIGHT_WARN_BG = RGBColor(0xFF, 0xFB, 0xEB)
LIGHT_DANGER_INK = RGBColor(0x99, 0x1B, 0x1B)
LIGHT_DANGER_BG = RGBColor(0xFE, 0xF2, 0xF2)

FONT_HEAD = "Calibri"
FONT_BODY = "Calibri"
FONT_SERIF = "Georgia"


def set_slide_bg(slide, color: RGBColor):
    fill = slide.background.fill
    fill.solid()
    fill.fore_color.rgb = color


def add_box(slide, x, y, w, h, fill_rgb, line_rgb=None, radius=True):
    shape_type = MSO_SHAPE.ROUNDED_RECTANGLE if radius else MSO_SHAPE.RECTANGLE
    shp = slide.shapes.add_shape(shape_type, Inches(x), Inches(y), Inches(w), Inches(h))
    shp.fill.solid()
    shp.fill.fore_color.rgb = fill_rgb
    if line_rgb is not None:
        shp.line.color.rgb = line_rgb
        shp.line.width = Pt(1)
    else:
        shp.line.fill.background()
    if radius and len(shp.adjustments) > 0:
        shp.adjustments[0] = 0.06
    return shp


def add_text(slide, x, y, w, h, text, size=18, bold=False, italic=False, color=LIGHT_INK, align=PP_ALIGN.LEFT, font=FONT_BODY):
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = Pt(2)
    tf.margin_right = Pt(2)
    tf.margin_top = Pt(2)
    tf.margin_bottom = Pt(2)
    p = tf.paragraphs[0]
    p.alignment = align
    r = p.add_run()
    r.text = text
    r.font.name = font
    r.font.size = Pt(size)
    r.font.bold = bold
    r.font.italic = italic
    r.font.color.rgb = color
    return tb


def add_bullets(slide, x, y, w, h, items, size=16.5, color=LIGHT_INK, space_after=8):
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = Pt(4)
    tf.margin_top = Pt(2)
    for idx, (lead, body) in enumerate(items):
        p = tf.paragraphs[0] if idx == 0 else tf.add_paragraph()
        p.space_after = Pt(space_after)
        r1 = p.add_run()
        r1.text = f"▪ {lead}: " if lead else "▪ "
        r1.font.name = FONT_BODY
        r1.font.size = Pt(size)
        r1.font.bold = True
        r1.font.color.rgb = color
        r2 = p.add_run()
        r2.text = body
        r2.font.name = FONT_BODY
        r2.font.size = Pt(size)
        r2.font.bold = False
        r2.font.color.rgb = color
    return tb


def add_header(slide, kicker, title, slide_no, dark=False):
    ink = DARK_INK if dark else LIGHT_INK
    accent = DARK_ACCENT if dark else LIGHT_ACCENT
    muted = DARK_MUTED if dark else LIGHT_MUTED
    line_c = DARK_LINE if dark else LIGHT_LINE
    add_text(slide, 0.6, 0.35, 10.5, 0.35, kicker.upper(), size=12, bold=True, color=accent)
    add_text(slide, 0.6, 0.65, 10.8, 0.65, title, size=28, bold=True, color=ink, font=FONT_HEAD)
    add_text(slide, 11.7, 0.55, 1.05, 0.4, f"{slide_no:02d} / 18", size=13, bold=True, color=muted, align=PP_ALIGN.RIGHT)
    div = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.6), Inches(1.36), Inches(12.13), Inches(0.015))
    div.fill.solid()
    div.fill.fore_color.rgb = line_c
    div.line.fill.background()


def add_footer(slide, left_text, slide_no, dark=False):
    muted = DARK_MUTED if dark else LIGHT_MUTED
    line_c = DARK_LINE if dark else LIGHT_LINE
    div = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.6), Inches(6.92), Inches(12.13), Inches(0.012))
    div.fill.solid()
    div.fill.fore_color.rgb = line_c
    div.line.fill.background()
    add_text(slide, 0.6, 6.98, 9.8, 0.35, left_text, size=11.5, color=muted)
    add_text(slide, 11.2, 6.98, 1.53, 0.35, f"TrustShield.ai · {slide_no:02d}/18", size=11.5, color=muted, align=PP_ALIGN.RIGHT)


def add_notes(slide, note_text: str):
    notes = slide.notes_slide
    notes.notes_text_frame.text = note_text


def add_stat_row(slide, y, stats, dark=False):
    card_bg = DARK_CARD if dark else LIGHT_CARD
    line_c = DARK_LINE if dark else LIGHT_LINE
    lbl_c = DARK_MUTED if dark else LIGHT_MUTED
    w = 2.88
    gap = 0.20
    for i, (val, lbl, col) in enumerate(stats):
        x = 0.6 + i * (w + gap)
        add_box(slide, x, y, w, 1.25, card_bg, line_c)
        add_text(slide, x + 0.18, y + 0.16, w - 0.36, 0.55, val, size=28, bold=True, color=col)
        add_text(slide, x + 0.18, y + 0.72, w - 0.36, 0.45, lbl, size=13, color=lbl_c)


def build_deck(output_path: Path):
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank = prs.slide_layouts[6]

    # SLIDE 1: COVER (DARK)
    s1 = prs.slides.add_slide(blank)
    set_slide_bg(s1, DARK_BG)
    add_box(s1, 0.7, 0.85, 5.1, 0.42, DARK_CARD, DARK_LINE)
    add_text(s1, 0.85, 0.91, 4.9, 0.32, "HACKATHON 2026 · AI DEFENSE & ANTI-SCAM", size=12, bold=True, color=DARK_ACCENT)
    add_text(s1, 0.7, 1.55, 11.9, 1.0, "TrustShield.ai 2026", size=54, bold=True, color=DARK_INK, font=FONT_SERIF)
    add_text(
        s1, 0.7, 2.65, 11.4, 1.1,
        "Lá chắn kép bảo vệ Doanh nghiệp dùng AI & Công dân Việt Nam — Hợp thể 14 mô-đun (:3000 + :4001..:4013), Mobile PWA, Khiên PII ALLOW/DENY, TrustPay AI nguyên bản & tuân thủ Luật 91/2025/QH15.",
        size=20.5, color=RGBColor(0xCB, 0xD5, 0xE1),
    )
    add_stat_row(s1, 4.35, [
        ("14-in-1", "Hợp thể 1 URL + Mobile PWA", DARK_ACCENT),
        ("575/575", "Chứng nhận PLATINUM (0% FPR)", DARK_SAFE),
        ("3,651 TPS", "Hiệu năng đỉnh · 0.00% 5xx", DARK_ACCENT),
        ("Luật 91/2025", "Thay NĐ 13 · 0 CVE SBOM", DARK_SAFE),
    ], dark=True)
    add_footer(s1, "TrustShield.ai · Hệ sinh thái AI Defense & Cyber-Forensics 2026", 1, dark=True)
    add_notes(s1, "Chào Ban Giám khảo! Em trình bày TrustShield.ai — Hệ sinh thái Hợp thể 11 sản phẩm chạy thật trên 1 URL duy nhất, đạt 575/575 PLATINUM và 0 CVE.")

    # SLIDE 2: PAIN POINTS (DARK)
    s2 = prs.slides.add_slide(blank)
    set_slide_bg(s2, DARK_BG)
    add_header(s2, "Bối cảnh cấp bách 2026", "Hai mặt trận tấn công đang bỏ ngỏ tại Việt Nam", 2, dark=True)
    add_box(s2, 0.6, 1.65, 5.9, 4.9, DARK_CARD, DARK_LINE)
    add_text(s2, 0.85, 1.85, 5.4, 0.35, "MẶT TRẬN 1 · NGƯỜI DÂN & HỘ KINH DOANH SME", size=12, bold=True, color=DARK_DANGER)
    add_text(s2, 0.85, 2.22, 5.4, 0.5, "Lừa đảo đa phương thức tinh vi hơn mắt thường", size=20, bold=True, color=DARK_INK)
    add_bullets(s2, 0.85, 2.85, 5.4, 3.5, [
        ("Bill giả & dán đè mica VietQR", "Quán ăn/shop SME mất tiền giờ cao điểm vì bill Photoshop/Canva hoặc QR dán đè."),
        ("Giả Công an, PDF lệnh bắt & VNeID.apk", "Cài RAT đọc trộm OTP, chia nhỏ lệnh 9.8tr né sinh trắc học QĐ 2345."),
        ("Deepfake Video/Voice Call", "Giả giọng người thân mượn tiền gấp khiến người cao tuổi không kịp kiểm chứng."),
    ], size=16.5, color=DARK_INK, space_after=14)
    add_box(s2, 6.83, 1.65, 5.9, 4.9, DARK_CARD, DARK_LINE)
    add_text(s2, 7.08, 1.85, 5.4, 0.35, "MẶT TRẬN 2 · DOANH NGHIỆP & NGÂN HÀNG AI", size=12, bold=True, color=DARK_ACCENT)
    add_text(s2, 7.08, 2.22, 5.4, 0.5, "Rủi ro OWASP LLM Top 10 & Pháp lý 2026", size=20, bold=True, color=DARK_INK)
    add_bullets(s2, 7.08, 2.85, 5.4, 3.5, [
        ("Shadow AI & rò rỉ PII", "Nhân viên dán CCCD/API key vào LLM nước ngoài vi phạm Luật 91/2025 (phạt tới 5% doanh thu)."),
        ("Prompt Injection & MCP Rug-Pull", "AI Agents bị thao túng gọi tool trái phép, lộ System Prompt qua Markdown."),
        ("AI dẫn luật cũ / luật ảo", "Chatbot tư vấn sai ngưỡng QĐ 2345 (5tr vs 10tr) hoặc viện dẫn văn bản hết hiệu lực."),
    ], size=16.5, color=DARK_INK, space_after=14)
    add_footer(s2, "TrustShield.ai · Bảo vệ kép trên cùng một kiến trúc thống nhất", 2, dark=True)
    add_notes(s2, "Nhấn mạnh nỗi đau thực tế 2026 ở cả mặt trận dân sinh lẫn mặt trận AI doanh nghiệp.")

    # SLIDE 3: BREAKTHROUGH 11-IN-1 (LIGHT)
    s3 = prs.slides.add_slide(blank)
    set_slide_bg(s3, LIGHT_BG)
    add_header(s3, "Giải pháp đột phá", "Hệ sinh thái Hợp Thể 11-trong-1 trên 1 Tên Miền Duy Nhất", 3)
    cols = [
        ("DOANH NGHIỆP AI", LIGHT_ACCENT, LIGHT_ACCENT_SOFT, "AI Defense & MCP Guard",
         "Tường lửa LLM (:4001), MCP Firewall (:4006) & Sandbox (:4005) chặn Prompt Injection, rò rỉ PII & Tool Poisoning dưới 5ms."),
        ("NGƯỜI DÂN & HỘ KD", LIGHT_SAFE_INK, LIGHT_SAFE_BG, "Anti-Scam, POS & Bot",
         "Pháp y Bill/PDF/WAV (:4002), Bot đa kênh & Vòng tay Gia đình (:4003), VietShield POS + Loa IPN (:4008), Học viện 60 kịch bản (:4009)."),
        ("NGÂN HÀNG & PHÁP LÝ", LIGHT_WARN_INK, LIGHT_WARN_BG, "TAXII 2.1, SOC & VN Legal",
         "Sàn tình báo Byzantine Quorum (:4007), SOC SIEM/KMS/SOAR (:4004) và Cổng Pháp lý VN + Đơn A05 Ed25519 (:4010)."),
    ]
    for i, (tag, tc, tbg, title, desc) in enumerate(cols):
        x = 0.6 + i * 4.11
        add_box(s3, x, 1.65, 3.9, 3.3, LIGHT_CARD, LIGHT_LINE)
        add_box(s3, x + 0.2, 1.85, 2.35, 0.34, tbg, None)
        add_text(s3, x + 0.26, 1.88, 2.25, 0.28, tag, size=11.5, bold=True, color=tc)
        add_text(s3, x + 0.2, 2.35, 3.5, 0.45, title, size=20, bold=True, color=LIGHT_INK)
        add_text(s3, x + 0.2, 2.88, 3.5, 1.9, desc, size=16.5, color=LIGHT_MUTED)
    add_stat_row(s3, 5.25, [
        ("1 URL", "Vercel Serverless Gateway duy nhất", LIGHT_ACCENT),
        ("0 deps", "0 thư viện npm runtime ngoài", LIGHT_SAFE_INK),
        ("100% TS", "Thuần TypeScript + Node 20+", LIGHT_ACCENT),
        ("0ms", "Downtime khi ngắt backend failover", LIGHT_SAFE_INK),
    ])
    add_footer(s3, "api/index.ts Unified Gateway — Chạy mượt local & deploy 1 click lên Vercel", 3)
    add_notes(s3, "Điểm khác biệt của nhóm: không xây 11 demo rời rạc mà hợp thể toàn bộ vào 1 nền tảng chạy thật 0 dependency runtime.")

    # SLIDE 4: ARCHITECTURE DIAGRAM (LIGHT)
    s4 = prs.slides.add_slide(blank)
    set_slide_bg(s4, LIGHT_BG)
    add_header(s4, "Kiến trúc kỹ thuật", "Unified Serverless Gateway & Zero-Socket In-Process Bridge", 4)
    add_box(s4, 0.6, 1.58, 12.13, 0.92, LIGHT_ACCENT, None)
    add_text(s4, 0.8, 1.68, 11.73, 0.4, "Unified 11-in-1 Gateway (api/index.ts) — 1 Tên Miền Duy Nhất", size=20, bold=True, color=DARK_INK, align=PP_ALIGN.CENTER)
    add_text(s4, 0.8, 2.08, 11.73, 0.32, "/ · /landing · /hub · OWASP Headers · CORS Whitelist · Rate Limit · Zero-Socket dispatchInProcess()", size=14, color=RGBColor(0xDB, 0xEA, 0xFE), align=PP_ALIGN.CENTER)

    arch_groups = [
        ("KHỐI DOANH NGHIỆP AI (3)", LIGHT_ACCENT, LIGHT_ACCENT_SOFT, [
            ":4001 /ai-defense/ · AI Defense Gateway",
            ":4006 /mcp-ui/ · MCP Security Gateway",
            ":4005 /sandbox/ · Live Sandbox & 10-Port Tower",
        ]),
        ("KHỐI DÂN SINH & SME (5)", LIGHT_SAFE_INK, LIGHT_SAFE_BG, [
            ":3000 / & /landing · Dashboard & Vesper UI",
            ":4002 /anti-scam/ · Multimodal Forensics & PWA",
            ":4003 /bot/ · Telegram/Zalo & Family Shield",
            ":4008 /pos/ · VietShield POS & :4009 /academy/",
        ]),
        ("LIÊN NGÂN HÀNG & PHÁP LÝ (3)", LIGHT_WARN_INK, LIGHT_WARN_BG, [
            ":4010 /legal/ · VN Legal & Đơn A05 Ed25519",
            ":4007 /taxii-ui/ · OASIS TAXII 2.1 Quorum",
            ":4004 /soc/ · Defensive SOC SIEM/KMS/SOAR",
        ]),
    ]
    for i, (gtitle, gc, gbg, lines) in enumerate(arch_groups):
        x = 0.6 + i * 4.11
        add_box(s4, x, 2.75, 3.9, 3.05, gbg, LIGHT_LINE)
        add_text(s4, x + 0.18, 2.88, 3.55, 0.35, gtitle, size=14, bold=True, color=gc)
        for j, line in enumerate(lines):
            y_item = 3.32 + j * 0.58
            add_box(s4, x + 0.16, y_item, 3.58, 0.48, LIGHT_CARD, LIGHT_LINE)
            add_text(s4, x + 0.28, y_item + 0.08, 3.36, 0.34, line, size=13.5, bold=True, color=LIGHT_INK)
    add_box(s4, 0.6, 6.02, 12.13, 0.72, LIGHT_INK, None)
    add_text(s4, 0.8, 6.18, 11.73, 0.4, "@hackathon/security-core & @hackathon/contracts · PII Redaction First · Risk Floor · scryptSync · Ed25519 · Crash-Safe WAL", size=15, bold=True, color=DARK_INK, align=PP_ALIGN.CENTER)
    add_footer(s4, "Trích xuất trực tiếp từ api/index.ts — Zero TCP port contention trên Serverless", 4)
    add_notes(s4, "Giải thích kỹ thuật dispatchInProcess trong api/index.ts giúp chạy cả 11 server trong 1 tiến trình duy nhất.")

    # Helper for standard pillar slides (5..12)
    def make_pillar_slide(num, kicker, title, left_title, left_bullets, right_title, right_bullets, stats_row, footer, note):
        s = prs.slides.add_slide(blank)
        set_slide_bg(s, LIGHT_BG)
        add_header(s, kicker, title, num)
        add_box(s, 0.6, 1.62, 5.9, 3.45, LIGHT_CARD, LIGHT_LINE)
        add_text(s, 0.85, 1.80, 5.4, 0.45, left_title, size=20, bold=True, color=LIGHT_ACCENT)
        add_bullets(s, 0.85, 2.32, 5.4, 2.65, left_bullets, size=15.5, color=LIGHT_INK, space_after=10)
        add_box(s, 6.83, 1.62, 5.9, 3.45, LIGHT_CARD, LIGHT_LINE)
        add_text(s, 7.08, 1.80, 5.4, 0.45, right_title, size=20, bold=True, color=LIGHT_SAFE_INK)
        add_bullets(s, 7.08, 2.32, 5.4, 2.65, right_bullets, size=15.5, color=LIGHT_INK, space_after=10)
        add_stat_row(s, 5.32, stats_row)
        add_footer(s, footer, num)
        add_notes(s, note)

    # SLIDE 5: AI DEFENSE (:4001)
    make_pillar_slide(
        5, "Trụ cột Doanh nghiệp 1 · :4001 /ai-defense/", "AI Defense Gateway — Phòng thủ LLM 3 Tầng",
        "Tầng 1 & 2 · Chặn Injection & Rò rỉ PII",
        [
            ("ML Prompt Firewall (240 mẫu)", "Bắt Injection EN/VI, Base64, Homoglyph, Crescendo Auto-Lock với 0% FPR."),
            ("AES-256-GCM PII Vault", "Thay CCCD/SĐT/STK bằng token ẩn danh theo Owner ID chống IDOR (403)."),
            ("DLP Binary .docx/.xlsx/.pdf", "Quét sâu 16 lớp dữ liệu nhạy cảm & bí mật hạ tầng trước khi đưa vào AI."),
        ],
        "Tầng 3 · Egress Kill-Switch & Hybrid RAG",
        [
            ("SSE Canary Kill-Switch", "Ngắt luồng phản hồi tức thì khi phát hiện rò rỉ Canary hoặc Markdown exfil."),
            ("Hybrid Vector-BM25 RAG (64 docs)", "Chống LLM09 Hallucination (bắt AI bịa ngưỡng 5tr vs 10tr QĐ 2345)."),
            ("Supply-Chain & Policy DSL", "Chặn Pickle RCE (LLM03), Slopsquatting gói giả & Honeypot MITRE ATLAS."),
        ],
        [
            ("48/48", "Self-Test AI Defense PASS", LIGHT_ACCENT),
            ("66/66", "M5 Live Pentest PASS (0 lỗi)", LIGHT_SAFE_INK),
            ("0.00%", "False Positive Rate", LIGHT_SAFE_INK),
            ("OWASP", "Đủ 10/10 hạng mục LLM01–10", LIGHT_ACCENT),
        ],
        "M2 AI Defense · OpenAI Drop-in Proxy + VSCode Extension + CLI aid-scan",
        "Trình bày 3 tầng phòng thủ LLM: Ingress Firewall, PII Vault AES-256-GCM và Egress Canary Kill-Switch.",
    )

    # SLIDE 6: MCP GATEWAY (:4006)
    make_pillar_slide(
        6, "Trụ cột Doanh nghiệp 2 · :4006 /mcp-ui/", "MCP Security Gateway — Tường lửa cho AI Agents",
        "Chặn 4 vectơ tấn công AI Agent 2026",
        [
            ("MCP Tool Poisoning", "Quét prompt độc ẩn trong schema JSON-RPC của tool trước khi nạp vào LLM."),
            ("SHA-256 Rug-Pull Pinning", "Ghim vân tay định nghĩa tool xuống Crash-Safe WAL; đổi 1 byte bị khóa ngay."),
            ("OWASP LLM06 Tool Guard", "Chặn SSRF nội bộ (169.254.169.254), SQLi, RCE, Path Traversal."),
        ],
        "Vận hành chuẩn Doanh nghiệp & HITL",
        [
            ("2 Giao thức chạy thật", "Hỗ trợ đồng thời Streamable HTTP (POST /mcp) & Real STDIO Pipe CLI."),
            ("Hàng đợi duyệt HITL", "Hành động nhạy cảm (chuyển tiền, xóa DB) bắt buộc con người phê duyệt."),
            ("Audit Chain Toàn vẹn", "786 bản ghi SHA-256 liên kết không chối bỏ trên giao diện /mcp-ui/."),
        ],
        [
            ("181/181", "Assertions PASS (100%)", LIGHT_SAFE_INK),
            ("533.4 TPS", "Soak 1,500 req (0% 5xx)", LIGHT_ACCENT),
            ("2 Transports", "HTTP Streamable + STDIO Pipe", LIGHT_ACCENT),
            ("786", "Bản ghi SHA-256 Audit Chain", LIGHT_SAFE_INK),
        ],
        "@hackathon/mcp-security-gateway · MCP_GATEWAY_BENCHMARK.md",
        "Nhấn mạnh rủi ro mới nhất 2026 là MCP Rug-Pull và cơ chế ghim SHA-256 WAL + HITL.",
    )

    # SLIDE 7: ANTI-SCAM MULTIMODAL (:4002)
    make_pillar_slide(
        7, "Trụ cột Dân sinh 1 · :4002 /anti-scam/ & /mobile", "Anti-Scam Multimodal & Pháp y Số Thuần TypeScript",
        "Pháp y Đa Phương Thức 0 thư viện C++",
        [
            ("Biên lai DQT / ELA / Copy-Move", "Bóc bảng lượng tử hóa JPEG 8x8 & khuôn mẫu 12 ngân hàng kể cả khi Zalo xóa EXIF."),
            ("Deepfake Giọng nói FFT .WAV", "Radix-2 Cooley–Tukey FFT soi khoảng lặng tuyệt đối & cắt phổ vocoder."),
            ("PDF Lệnh bắt giả & CCCD 63 tỉnh", "Bắt Canva/Photoshop, %%EOF tampering, thiếu PKCS#7 & toán học 63 mã tỉnh (Zero-Storage)."),
        ],
        "57 Thương hiệu & V3 Kill-Chain",
        [
            ("Ma trận 57 thương hiệu & .gov.vn", "Bắt IDN Punycode, Cyrillic Homoglyph, Subdomain spoof với 0.00% FPR."),
            ("V3 5-Stage Kill-Chain Correlator", "Ghép tin nhắn + link + PDF + APK → ánh xạ BLHS 174/290/291 & Evidence Bundle."),
            ("Đa điểm chạm người dùng", "Mobile Super-App /mobile, Banking SDK 3 dòng /sdk/demo-bank & Chrome Ext v3."),
        ],
        [
            ("261/261", "Forensics V2/V3 PASS (0% FPR)", LIGHT_SAFE_INK),
            ("2,095 TPS", "Soak 1,500 req (P95 27.8ms)", LIGHT_ACCENT),
            ("57 Brands", "Ngân hàng + Cổng .gov.vn", LIGHT_ACCENT),
            ("Zero PII", "Chỉ lưu/trả CCCD 079******123", LIGHT_SAFE_INK),
        ],
        "M3 Anti-Scam · Omega 155/155 + Prod 207/207 + Forensics V2/V3 261/261 PASS",
        "Khẳng định toàn bộ thuật toán JPEG DQT, ELA, FFT .WAV, PDF & 63 tỉnh CCCD viết thuần TypeScript.",
    )

    # SLIDE 8: BOT & FAMILY SHIELD (:4003)
    make_pillar_slide(
        8, "Trụ cột Dân sinh 2 · :4003 /bot/", "Bot Đa Kênh, Chặn SMS BTS Giả & Vòng Tay Gia Đình",
        "Đưa lá chắn vào ứng dụng nhắn tin hằng ngày",
        [
            ("4 Kênh phổ biến nhất VN", "Telegram, Zalo OA, Facebook Messenger & Slack (lệnh /guard che PII)."),
            ("Chặn SMS Brandname từ trạm BTS giả", "Bắt SMS ngân hàng chèn link đăng nhập vi phạm TT 50/2024/TT-NHNN."),
            ("Cảnh báo 3 bước cho người lớn tuổi", "Ngôn ngữ bình tĩnh, chữ rõ ràng, nút hành động cúp máy & gọi 113/A05."),
        ],
        "Vòng Tay Gia Đình 2 Điện Thoại & Guardian",
        [
            ("Cảnh báo kép 2 điện thoại", "Điện thoại bố mẹ gặp kịch bản Công an giả → điện thoại con cái rung báo ngay."),
            ("Ẩn danh hóa tuân thủ Luật 91/2025", "Lưu băm SHA-256 trên đĩa: 0 SĐT thô, 0 chatId thô."),
            ("Guardian Escrow & Panic-Lock 24h", "Tách bộ đếm PIN chống DoS khóa khẩn cấp (PIN demo: 202699)."),
        ],
        [
            ("4 Kênh", "Telegram · Zalo · Messenger · Slack", LIGHT_ACCENT),
            ("2 Phones", "Vòng tay Gia đình thời gian thực", LIGHT_SAFE_INK),
            ("24h Lock", "Khóa Panic-Lock chống DoS PIN", LIGHT_DANGER_INK),
            ("0 Raw PII", "Lưu băm SHA-256 trên ổ đĩa", LIGHT_SAFE_INK),
        ],
        "@hackathon/bot-gateway · Bảo vệ nhóm dễ bị tổn thương nhất (người cao tuổi)",
        "Giải thích cách Bot đa kênh giúp người cao tuổi được bảo vệ ngay trên Zalo/Telegram cùng con cái.",
    )

    # SLIDE 9: VIETSHIELD POS SHIELD (:4008)
    make_pillar_slide(
        9, "Trụ cột Hộ Kinh Doanh SME · :4008 /pos/", "VietShield POS Shield — Chống Bill Giả & Dán Đè VietQR",
        "Chốt chặn 3 lớp tại quầy thu ngân",
        [
            ("VietQR chuẩn 15 Ngân hàng VN", "Sinh SVG QR thuần TS chuẩn EMVCo NAPAS A000000727 + CRC-16-CCITT."),
            ("Chống dán đè mica (STANDEE_STICKER_HIJACK)", "Khóa cấu hình QR gốc bằng Owner PIN scryptSync (202688, khóa 423 sau 3 lần sai)."),
            ("Bắt 5 thủ đoạn lừa quán SME", "Bill Photoshop, thiếu số 0, dùng lại bill cũ, bẫy hoàn tiền & file giả Magic Bytes 415."),
        ],
        "Loa IPN Tiền Về Thật & Widget 1 Dòng",
        [
            ("Loa báo biến động số dư IPN", "Tích hợp SePay / Casso xác thực HMAC-SHA256 timingSafeEqual & chống drift 5 phút."),
            ("Chống Replay Giao dịch (409)", "Crash-Safe WAL đảm bảo mỗi mã giao dịch chỉ xác nhận thanh toán 1 lần."),
            ("Shadow DOM SME Widget", "Nhúng 1 thẻ <script> vào mọi web bán hàng Haravan/Sapo/WordPress."),
        ],
        [
            ("257/257", "Assertions PASS (100%)", LIGHT_SAFE_INK),
            ("1,721 TPS", "Soak 2,500 req (P95 37.9ms)", LIGHT_ACCENT),
            ("15 Banks", "Chuẩn EMVCo NAPAS 247", LIGHT_ACCENT),
            ("99k/tháng", "Hoàn vốn ngay sau 1 bill giả", LIGHT_SAFE_INK),
        ],
        "@hackathon/merchant-pos-shield · POS_SHIELD_BENCHMARK.md (0% HTTP 5xx)",
        "VietShield POS Shield là vũ khí thương mại hóa nhanh nhất đánh thẳng vào 5 triệu hộ kinh doanh VN.",
    )

    # SLIDE 10: VN LEGAL (:4010) & ACADEMY (:4009)
    make_pillar_slide(
        10, "Trụ cột Pháp lý & Cộng đồng · :4010 /legal/ & :4009 /academy/", "Pháp Luật VN 2026 Chuẩn Công Báo & Học Viện 60 Kịch Bản",
        "VN Legal Compliance Engine (:4010)",
        [
            ("144 điều luật chuẩn vn-law-check", "Cập nhật Luật BVDLCN 91/2025, NĐ 356/2025, NĐ 330/2026, Luật ANM 116/2025, Luật AI 134/2025."),
            ("Săn AI dẫn luật cũ / luật ảo", "Bắt 14 văn bản hết hiệu lực (NĐ 13/2023, TT 35/2016, GDĐT 2005) & dự thảo 2 tỷ AI."),
            ("Đơn Tố Giác A05/PA05 ký Ed25519", "Tự phân 4 khung BLHS 174/290 + Đơn NH TT 17/50 + Mẫu 08 72h & bản in Quốc hiệu."),
        ],
        "TrustShield Security Academy (:4009)",
        [
            ("60 kịch bản 3 lượt rẽ nhánh", "20 Công dân, 15 Doanh nghiệp, 15 Developer & 10 Chủ quán SME (0 nhánh chết)."),
            ("Chế độ Người Cao Tuổi (>= 20px)", "Tự động đọc tình huống bằng giọng tiếng Việt Web Speech API vi-VN."),
            ("Chứng chỉ số Ed25519 & ISO 27001", "Xác minh chống sửa 1 byte + Ma trận CISO/HR & xuất báo cáo đào tạo."),
        ],
        [
            ("278 + 256", "Assertions PASS (0% FPR)", LIGHT_SAFE_INK),
            ("3,651 TPS", "Legal Engine (P95 21.67ms)", LIGHT_ACCENT),
            ("3,145 TPS", "Academy Engine (P95 44.27ms)", LIGHT_ACCENT),
            ("Ed25519", "Ký mật mã chống sửa 1 byte", LIGHT_SAFE_INK),
        ],
        "LEGAL_ENGINE_BENCHMARK.md & ACADEMY_BENCHMARK.md · Chuẩn hóa toàn Monorepo",
        "Nêu bật cập nhật pháp lý 2026 chuẩn Công báo từ mhfed/vn-law-check giúp tạo cách biệt tuyệt đối trước Ban Giám khảo.",
    )

    # SLIDE 11: TAXII 2.1 (:4007) & SOC OPS (:4004)
    make_pillar_slide(
        11, "Trụ cột Liên Ngân hàng & SOC · :4007 /taxii-ui/ & :4004 /soc/", "Sàn Tình Báo OASIS TAXII 2.1 & Trung Tâm Điều Hành SOC",
        "National OASIS TAXII 2.1 Exchange (:4007)",
        [
            ("Byzantine Weighted Quorum", "Cần >= 2 tổ chức độc lập & trọng số >= 0.85 mới chặn — chống 1 nguồn bị hack đầu độc."),
            ("Whitelist Immunity & PII Scrubber", "Khóa cứng 39 miền ngân hàng/.gov.vn (403), chặn PII thô (422), nhãn VN_LOCALIZATION_ND53."),
            ("Xuất 1-Click 5 định dạng hạ tầng", "STIX 2.1, NGINX Deny, BIND9 DNS RPZ, Cloudflare WAF, CSV + Webhook DLQ."),
        ],
        "Defensive SOC Ops V2 (:4004)",
        [
            ("SIEM CEP Correlator & Lucene", "Tương quan chuỗi tấn công đa dịch vụ theo thời gian thực."),
            ("Envelope KMS AES-256 & Ed25519", "Quản lý vòng đời khóa mật mã & Terraform Zero-Trust IaC Validator."),
            ("8 Playbook SOAR NIST SP 800-61r3", "Tự động xoay Canary, kích đồng hồ 72h, xuất Board Governance DPIA/NHNN."),
        ],
        [
            ("306/306", "TAXII 2.1 Assertions PASS", LIGHT_SAFE_INK),
            ("2,487 TPS", "TAXII Soak (P95 34.65ms)", LIGHT_ACCENT),
            ("72h SLA", "Giám sát khiếu nại công khai", LIGHT_ACCENT),
            ("8 SOAR", "Playbook chuẩn NIST 800-61r3", LIGHT_SAFE_INK),
        ],
        "EXCHANGE_BENCHMARK.md & security-qa/soc-ops-platform",
        "Khẳng định năng lực mở rộng lên cấp hạ tầng quốc gia và trung tâm SOC ngân hàng.",
    )

    # SLIDE 12: UX/UI & LIVE SANDBOX (:3000 & :4005 & :4011-4013)
    make_pillar_slide(
        12, "Trải nghiệm Người dùng, PWA & Sandbox · :3000, :4005 & :4011–:4013", "Sidebar 4 Nhóm, Khiên PII ALLOW/DENY, Mobile PWA & TrustPay AI",
        "Giao diện tối ưu mọi đối tượng (DESIGN.md)",
        [
            ("Sidebar 4 nhóm + Hướng dẫn người mới", "Phân 4 nhóm rõ cho Người dân & Doanh nghiệp, kèm nút Tải App Mobile PWA (Android/iOS)."),
            ("Khiên PII ALLOW/DENY & Live Guardian (:4012)", "Chặn dán PII nhạy cảm, xác nhận ALLOW/DENY minh bạch, Quét khuôn mặt Mobile & Mã PIN."),
            ("TrustPay AI nguyên bản & Trợ lý AI (:4013)", "Nút mở nhanh kiểm tra chuyển khoản TrustPay AI và Trợ lý AI hỏi đáp cấp cứu 1 chạm."),
        ],
        "Enterprise Sandbox (:4005) & Voice/Job AI (:4011)",
        [
            ("App VietSafe & Bản đồ Vệ tinh ESA 10m", "7 yếu tố QĐ 2345, Haversine GPS, nhịp gõ RAT & bản đồ Copernicus Sentinel-1/2 (277/277 PASS)."),
            ("Ghi âm cuộc gọi 2 chế độ & Job Scam (:4011)", "Thu âm Micro loa ngoài / Audio máy + DSP Deepfake & bắt 12 chiêu việc nhẹ lương cao."),
            ("Copilot X-Quang & Control Tower 10 Cổng", "Hiển thị trực quan đường truyền LLM bị chặn Injection & sức khỏe hệ sinh thái."),
        ],
        [
            ("277/277", "Sandbox + ESA Map (4,300 TPS)", LIGHT_SAFE_INK),
            ("255/255", "Bot Gateway + SMS BTS Guard", LIGHT_SAFE_INK),
            ("ALLOW/DENY", "Khiên PII & Mobile PWA sẵn sàng", LIGHT_ACCENT),
            ("TrustPay AI", "Tích hợp nguyên bản 1 chạm", LIGHT_ACCENT),
        ],
        "apps/web-dashboard, apps/enterprise-sandbox, apps/screen-guardian, services/live-voice-job-guard",
        "Nhấn mạnh trải nghiệm thực tế mới nhất: Sidebar 4 nhóm + Hướng dẫn người mới, Khiên PII ALLOW/DENY, Mobile PWA và TrustPay AI nguyên bản.",
    )

    # SLIDE 13: VERIFIED BENCHMARKS TABLE (DARK)
    s13 = prs.slides.add_slide(blank)
    set_slide_bg(s13, DARK_BG)
    add_header(s13, "Bằng chứng thực chứng 100% từ Codebase", "Kiểm định Bảo mật Platinum & Hiệu năng Production", 13, dark=True)
    rows = [
        ["Hạng mục Kiểm định / Dịch vụ", "Assertions PASS", "Soak Throughput", "P95 Latency", "Bảo mật & 5xx"],
        ["M5 Executive Security Audit (Red-Team + E2E + Chaos)", "575 / 575 (100%)", "736.4 TPS (2k)", "14.86 ms", "0% FPR · 0 Crash"],
        ["20-Point Pre-Deploy + SAST/ReDoS + CycloneDX 1.5", "20/20 · 747 RegEx", "38 components", "CIS 91.18%", "0 CVE · 0 Secrets"],
        ["VN Legal Compliance Engine (:4010)", "278 / 278 (100%)", "3,651.7 TPS (2.5k)", "21.67 ms", "0% FPR · 0.00% 5xx"],
        ["TrustShield Security Academy (:4009)", "256 / 256 (100%)", "3,145.0 TPS (2.5k)", "44.27 ms", "60/60 Kịch bản · 0 5xx"],
        ["National OASIS TAXII 2.1 Exchange (:4007)", "312 / 312 (100%)", "2,552.3 TPS (1k)", "36.43 ms", "0% Poison · 0% 5xx"],
        ["Anti-Scam V2/V3 (:4002) & VietShield POS (:4008)", "261 + 257 PASS", "2,095 / 1,721 TPS", "27.8 / 37.9 ms", "0% FPR · 0.00% 5xx"],
        ["MCP Security Gateway (:4006)", "181 / 181 (100%)", "533.4 TPS (1.5k)", "132.40 ms", "786 Audit · 0% 5xx"],
    ]
    tbl_shape = s13.shapes.add_table(len(rows), 5, Inches(0.6), Inches(1.62), Inches(12.13), Inches(4.95))
    tbl = tbl_shape.table
    col_widths = [4.53, 2.0, 2.0, 1.5, 2.1]
    for ci, cw in enumerate(col_widths):
        tbl.columns[ci].width = Inches(cw)
    for ri, row in enumerate(rows):
        for ci, val in enumerate(row):
            cell = tbl.cell(ri, ci)
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            cell.fill.solid()
            cell.fill.fore_color.rgb = RGBColor(0x13, 0x18, 0x24) if ri == 0 else (DARK_CARD if ri % 2 == 1 else RGBColor(0x09, 0x0C, 0x12))
            p = cell.text_frame.paragraphs[0]
            r = p.add_run()
            r.text = val
            r.font.name = FONT_BODY
            r.font.size = Pt(13.5 if ri > 0 else 14)
            r.font.bold = ri == 0 or ci in (0, 1)
            r.font.color.rgb = DARK_ACCENT if (ri > 0 and ci == 2) else (DARK_SAFE if (ri > 0 and ci in (1, 4)) else DARK_INK)
    add_footer(s13, "Đối chứng: EXECUTIVE_AUDIT_SUMMARY.md · SECURITY_20POINT_AUDIT_REPORT.md · 6 file *_BENCHMARK.md", 13, dark=True)
    add_notes(s13, "Mọi con số trên bảng đều đo thật từ mã nguồn: 575/575 PLATINUM, 0 CVE, 0 ReDoS, 0 Secret Leaks và tối đa 3,651 TPS.")

    # SLIDE 14: COMPETITIVE MATRIX (LIGHT)
    s14 = prs.slides.add_slide(blank)
    set_slide_bg(s14, LIGHT_BG)
    add_header(s14, "Lợi thế cạnh tranh khác biệt", "TrustShield.ai vs Giải pháp Ngoại & App Nội Rời Rạc", 14)
    crows = [
        ["Tiêu chí cốt lõi", "TrustShield.ai (11-trong-1)", "Giải pháp Ngoại (Lakera / PromptGuard)", "App Chống Lừa Đảo Nội Rời Rạc"],
        ["Tiếng Việt Teencode & Kịch bản VN", "10 tầng phá mã · 0.00% FPR", "Yếu tiếng Việt, bỏ lọt lách luật", "Chỉ tra SĐT thủ công"],
        ["Pháp lý VN 2026 (Luật 91, QĐ 2345, A05)", "144 điều luật + Đơn A05 Ed25519", "Chỉ theo GDPR / EU AI Act", "Không hỗ trợ chứng cứ pháp lý"],
        ["Pháp y Bill · FFT WAV · POS Loa IPN", "Đủ DQT/ELA + POS SME + Loa IPN", "Không có", "Không soi được bill xóa EXIF"],
        ["Phòng thủ AI Doanh nghiệp & MCP", "LLM Proxy + Vault + MCP Firewall", "Chỉ có Prompt Guard đơn tầng", "Không có"],
        ["Chi phí & Triển khai", "0 runtime deps · 1 URL Vercel", "Đắt đỏ, đẩy dữ liệu ra nước ngoài", "Rời rạc, thiếu kết nối ngân hàng"],
    ]
    t14 = s14.shapes.add_table(len(crows), 4, Inches(0.6), Inches(1.70), Inches(12.13), Inches(4.75)).table
    for ci, cw in enumerate([3.0, 3.33, 2.9, 2.9]):
        t14.columns[ci].width = Inches(cw)
    for ri, row in enumerate(crows):
        for ci, val in enumerate(row):
            cell = t14.cell(ri, ci)
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            cell.fill.solid()
            if ri == 0:
                cell.fill.fore_color.rgb = LIGHT_ACCENT if ci == 1 else RGBColor(0xF3, 0xF4, 0xF6)
            else:
                cell.fill.fore_color.rgb = LIGHT_SAFE_BG if ci == 1 else LIGHT_CARD
            p = cell.text_frame.paragraphs[0]
            r = p.add_run()
            r.text = val
            r.font.name = FONT_BODY
            r.font.size = Pt(14.5)
            r.font.bold = ri == 0 or ci in (0, 1)
            r.font.color.rgb = DARK_INK if (ri == 0 and ci == 1) else (LIGHT_SAFE_INK if (ri > 0 and ci == 1) else LIGHT_INK)
    add_footer(s14, "Bản địa hóa sâu 100% cho Việt Nam + Tự chủ công nghệ lõi", 14)
    add_notes(s14, "Chỉ rõ khoảng trống thị trường: giải pháp ngoại không hiểu luật & tiếng Việt, giải pháp nội rời rạc thiếu AI Defense & pháp y sâu.")

    # SLIDE 15: BUSINESS MODEL (LIGHT)
    s15 = prs.slides.add_slide(blank)
    set_slide_bg(s15, LIGHT_BG)
    add_header(s15, "Khả năng thương mại hóa", "Mô hình Kinh doanh B2B2C 3 Tầng Bền Vững", 15)
    plans = [
        ("TẦNG 1 · CỘNG ĐỒNG", "Freemium Người Dân", "0đ / tháng", LIGHT_SAFE_INK, LIGHT_SAFE_BG, [
            ("Miễn phí cốt lõi", "Quét tin nhắn, link, bill giả, PDF lệnh bắt trên Web, PWA, Bot & Chrome Ext."),
            ("Học viện 60 kịch bản", "Phổ cập cộng đồng & Chế độ Người Cao Tuổi."),
            ("Gói Gia đình Plus", "29k/tháng bảo vệ Vòng tay Gia đình cho 5 người thân."),
        ]),
        ("TẦNG 2 · TĂNG TRƯỞNG SME", "VietShield POS Pro", "99.000đ / tháng", LIGHT_ACCENT, LIGHT_ACCENT_SOFT, [
            ("5+ triệu hộ kinh doanh", "Quán ăn, tiệm trà sữa, shop online & chuỗi bán lẻ."),
            ("Loa IPN & Chống dán QR", "SePay/Casso HMAC + khóa PIN + Widget 1 dòng."),
            ("ROI tức thì", "Hoàn vốn ngay sau khi chặn 1 đơn bill giả đầu tiên."),
        ]),
        ("TẦNG 3 · DOANH THU B2B", "Enterprise AI & SOC", "Từ 15tr / tháng", LIGHT_WARN_INK, LIGHT_WARN_BG, [
            ("AI Defense On-Premise", "LLM Proxy + PII Vault + MCP Firewall lưu dữ liệu tại VN."),
            ("Ngân hàng & TAXII 2.1", "Banking SDK 3 dòng (QĐ 2345) & sàn tình báo liên NH."),
            ("Tuân thủ & Đào tạo", "Kiểm toán Luật 91/2025 + chứng chỉ ISO 27001 A.6.3."),
        ]),
    ]
    for i, (tag, name, price, tc, tbg, bullets) in enumerate(plans):
        x = 0.6 + i * 4.11
        add_box(s15, x, 1.65, 3.9, 4.95, LIGHT_CARD, tc if i == 1 else LIGHT_LINE)
        add_box(s15, x + 0.2, 1.84, 2.55, 0.32, tbg, None)
        add_text(s15, x + 0.28, 1.87, 2.4, 0.28, tag, size=11, bold=True, color=tc)
        add_text(s15, x + 0.2, 2.28, 3.5, 0.4, name, size=20, bold=True, color=LIGHT_INK)
        add_text(s15, x + 0.2, 2.72, 3.5, 0.55, price, size=28, bold=True, color=tc)
        add_bullets(s15, x + 0.2, 3.38, 3.5, 3.05, bullets, size=14.5, color=LIGHT_INK, space_after=10)
    add_footer(s15, "Biên lợi nhuận cao nhờ kiến trúc Pure TS chi phí máy chủ tối ưu", 15)
    add_notes(s15, "Trình bày dòng tiền rõ ràng từ gói SME 99k/tháng và gói Enterprise On-Premise cho ngân hàng/doanh nghiệp.")

    # SLIDE 16: ROADMAP (LIGHT)
    s16 = prs.slides.add_slide(blank)
    set_slide_bg(s16, LIGHT_BG)
    add_header(s16, "Tầm nhìn & Tác động xã hội", "Lộ trình Triển khai 6–18 Tháng", 16)
    phases = [
        ("THÁNG 1 – 6 · PILOT", "Phổ cập SME & Gia đình", LIGHT_ACCENT, LIGHT_ACCENT_SOFT, [
            ("1.000+ hộ kinh doanh", "Triển khai VietShield POS & Loa IPN tại TP.HCM & Hà Nội."),
            ("Chrome Ext v3 & Bot", "Mở miễn phí cho cộng đồng & Hội Người Cao Tuổi."),
            ("Security Academy", "Phối hợp trường Đại học tổ chức diễn tập 60 kịch bản."),
        ]),
        ("THÁNG 6 – 12 · SCALE B2B", "Ngân hàng & Doanh nghiệp", LIGHT_SAFE_INK, LIGHT_SAFE_BG, [
            ("Banking SDK 3 dòng", "Thí điểm tích hợp cảnh báo QĐ 2345 với 2 ngân hàng/fintech."),
            ("AI Defense On-Premise", "Triển khai MCP Firewall + PII Vault cho khối tài chính/y tế."),
            ("Pháp lý tự động 2026", "Hồ sơ tuân thủ Luật 91/2025 & Luật AI 134/2025."),
        ]),
        ("THÁNG 12 – 18 · QUỐC GIA", "Liên thông TAXII 2.1 & A05", LIGHT_WARN_INK, LIGHT_WARN_BG, [
            ("Mạng Byzantine Quorum", "Liên thông chỉ báo lừa đảo giữa Ngân hàng, Nhà mạng & SOC."),
            ("Tác động 1M+ công dân", "Bảo vệ 1 triệu người dân & 50.000 hộ kinh doanh SME."),
            ("Chuẩn hóa chứng cứ số", "Rút ngắn thời gian lập đơn tố giác & tra soát tài khoản."),
        ]),
    ]
    for i, (tag, title, tc, tbg, bullets) in enumerate(phases):
        x = 0.6 + i * 4.11
        add_box(s16, x, 1.70, 3.9, 4.85, LIGHT_CARD, LIGHT_LINE)
        add_box(s16, x + 0.2, 1.90, 2.5, 0.34, tbg, None)
        add_text(s16, x + 0.28, 1.93, 2.35, 0.28, tag, size=11.5, bold=True, color=tc)
        add_text(s16, x + 0.2, 2.38, 3.5, 0.45, title, size=20, bold=True, color=LIGHT_INK)
        add_bullets(s16, x + 0.2, 2.95, 3.5, 3.4, bullets, size=15.5, color=LIGHT_INK, space_after=12)
    add_footer(s16, "Sẵn sàng chuyển giao thí điểm ngay sau Hackathon mà không phải viết lại kiến trúc", 16)
    add_notes(s16, "Lộ trình thực tế từng mốc 6–12–18 tháng gắn liền tác động xã hội.")

    # SLIDE 17: 3-MIN DEMO SCRIPT (LIGHT)
    s17 = prs.slides.add_slide(blank)
    set_slide_bg(s17, LIGHT_BG)
    add_header(s17, "Trình diễn sống trên sân khấu", "Kịch bản Demo Sống 3 Phút — 5 Bước 1-Click", 17)
    add_box(s17, 0.6, 1.65, 6.0, 4.9, LIGHT_CARD, LIGHT_LINE)
    add_bullets(s17, 0.85, 1.90, 5.5, 4.4, [
        ("Bước 1 (0:00–0:35) · /landing → / Doanh nghiệp", "Bấm mẫu Prompt Injection + CCCD → AI Defense chặn < 5ms & che PII; mở /mcp-ui/ xem chặn MCP Rug-Pull."),
        ("Bước 2 (0:35–1:10) · / Người dân (Sidebar 4 nhóm)", "Bật Khiên PII ALLOW/DENY, mở TrustPay AI nguyên bản / Mobile PWA & quét tin giả Công an VNeID.apk."),
        ("Bước 3 (1:10–1:50) · /pos/ VietShield POS", "Tạo VietQR động, test bắt dán đè mica & giả lập IPN SePay nghe Loa báo tiền thật!"),
    ], size=16.5, color=LIGHT_INK, space_after=16)
    add_box(s17, 6.83, 1.65, 5.9, 4.9, LIGHT_CARD, LIGHT_LINE)
    add_bullets(s17, 7.08, 1.90, 5.4, 3.1, [
        ("Bước 4 (1:50–2:25) · /academy/ Học viện", "Bật Chế độ Người Cao Tuổi nghe giọng đọc vi-VN & xác minh Chứng chỉ Ed25519."),
        ("Bước 5 (2:25–3:00) · /legal/ & /hub", "Săn lỗi AI dẫn NĐ 13/2023 cũ (thay bằng Luật 91/2025/QH15) + sai QĐ 2345 → in Đơn A05 ký Ed25519!"),
    ], size=16.5, color=LIGHT_INK, space_after=16)
    add_box(s17, 7.08, 5.15, 5.4, 1.1, LIGHT_ACCENT_SOFT, LIGHT_ACCENT)
    add_text(s17, 7.28, 5.30, 5.0, 0.35, "MÃ PIN DEMO & LỆNH KHỞI CHẠY NHANH", size=12, bold=True, color=LIGHT_ACCENT)
    add_text(s17, 7.28, 5.65, 5.0, 0.45, "Guardian PIN: 202699 · Owner POS PIN: 202688 · npx.cmd tsx api/index.ts", size=14.5, bold=True, color=LIGHT_INK)
    add_footer(s17, "Toàn bộ 5 bước chạy trên 1 đường dẫn duy nhất, có sẵn nút mẫu 1-click", 17)
    add_notes(s17, "Chuyển mượt sang trình duyệt để trình diễn sống 5 bước trong đúng 3 phút.")

    # SLIDE 18: CLOSING & Q&A (DARK)
    s18 = prs.slides.add_slide(blank)
    set_slide_bg(s18, DARK_BG)
    add_box(s18, 0.7, 0.9, 5.4, 0.42, DARK_CARD, DARK_LINE)
    add_text(s18, 0.85, 0.96, 5.1, 0.3, "CẢM ƠN BAN GIÁM KHẢO · SẴN SÀNG DEMO & Q&A", size=12, bold=True, color=DARK_ACCENT)
    add_text(s18, 0.7, 1.65, 11.9, 1.6, "An toàn AI cho Doanh nghiệp.\nBình yên số cho Mọi gia đình Việt.", size=44, bold=True, color=DARK_INK, font=FONT_SERIF)
    add_text(s18, 0.7, 3.55, 11.2, 0.7, "11 sản phẩm hợp thể · 1 tên miền duy nhất · 100% số liệu kiểm định thực chứng từ mã nguồn.", size=20, color=DARK_MUTED)
    add_stat_row(s18, 4.65, [
        ("575/575", "PLATINUM Security Certified", DARK_SAFE),
        ("20/20", "Pre-Deploy Hardening Gate", DARK_ACCENT),
        ("0 CVE", "CycloneDX 1.5 SBOM", DARK_SAFE),
        ("11-in-1", "/landing · /hub · /pos/ · /legal/", DARK_ACCENT),
    ], dark=True)
    add_footer(s18, "TrustShield.ai — Kèm Video Walkthrough, User Guide & 12 Judge Q&A trong docs/pitch-kit/", 18, dark=True)
    add_notes(s18, "Cảm ơn Ban Giám khảo! Mời quý Thầy Cô trải nghiệm trực tiếp và đặt câu hỏi.")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    prs.save(str(output_path))
    print(f"[PPTX] Generated 18-slide 16:9 deck -> {output_path} ({output_path.stat().st_size:,} bytes)")


if __name__ == "__main__":
    out = Path(__file__).resolve().parent / "TrustShield_2026_Pitch_Deck.pptx"
    build_deck(out)
