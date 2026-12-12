import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  MOBILE_Q85_LUMINANCE,
  PHOTOSHOP_Q10_LUMINANCE,
  analyzeBinaryForensics,
} from "./binary-forensics-engine.js";
import { VN_SCAM_CORPUS_200 } from "./vn-scam-corpus.js";
import { classifyVietnameseScamNlp } from "./vn-nlp-deobfuscator.js";
import { exportStix21Bundle } from "./stix-exporter.js";
import {
  SCAM_DOJO_SCENARIOS_20,
  gradeDojoSubmission,
  listDojoScenarios,
  verifyDojoCertificate,
} from "./scam-dojo.js";

/**
 * MÁY 3 (QUÂN) — OMEGA LAB #5: 155-CASE MARATHON TEST SUITE + 1,000-REQ SOAK BENCHMARK
 * Chạy: npx.cmd tsx services/anti-scam/omega-lab/omega-marathon-suite.ts
 * Mục tiêu tuyệt đối: 155/155 PASS (100%), 0/40 False Positives (0.00% FPR),
 * và chạy 1,000-request Sustained Soak Benchmark -> xuất OMEGA_BENCHMARK_REPORT.md.
 */

// ============================================================================
// SYNTHETIC REAL BINARY FIXTURE BUILDERS (JPEG DQT / PNG CHUNKS / RGBA COPY-MOVE)
// ============================================================================

function buildJpegWithDqt(opts: {
  dqt: readonly number[];
  width: number;
  height: number;
  includeExif?: boolean;
  includeApp13Photoshop?: boolean;
  comment?: string;
}): string {
  const parts: Uint8Array[] = [Uint8Array.from([0xff, 0xd8])];

  if (opts.includeExif) {
    const body = new TextEncoder().encode("Exif\x00\x00MM Apple iPhone 16 Pro Screenshot");
    const seg = new Uint8Array(4 + body.length);
    seg[0] = 0xff; seg[1] = 0xe1;
    const len = body.length + 2;
    seg[2] = (len >> 8) & 0xff; seg[3] = len & 0xff;
    seg.set(body, 4);
    parts.push(seg);
  }

  if (opts.includeApp13Photoshop) {
    const body = new TextEncoder().encode("Photoshop 3.0\x008BIM Adobe Photoshop CC");
    const seg = new Uint8Array(4 + body.length);
    seg[0] = 0xff; seg[1] = 0xed;
    const len = body.length + 2;
    seg[2] = (len >> 8) & 0xff; seg[3] = len & 0xff;
    seg.set(body, 4);
    parts.push(seg);
  }

  if (opts.comment) {
    const body = new TextEncoder().encode(opts.comment);
    const seg = new Uint8Array(4 + body.length);
    seg[0] = 0xff; seg[1] = 0xfe;
    const len = body.length + 2;
    seg[2] = (len >> 8) & 0xff; seg[3] = len & 0xff;
    seg.set(body, 4);
    parts.push(seg);
  }

  // DQT (marker FF DB, length 67 = 2 + 1 + 64, Pq=0 Tq=0)
  const dqtSeg = new Uint8Array(69);
  dqtSeg[0] = 0xff; dqtSeg[1] = 0xdb; dqtSeg[2] = 0x00; dqtSeg[3] = 0x43; dqtSeg[4] = 0x00;
  for (let i = 0; i < 64; i++) dqtSeg[5 + i] = opts.dqt[i] & 0xff;
  parts.push(dqtSeg);

  // SOF0
  const sof = Uint8Array.from([
    0xff, 0xc0, 0x00, 0x0b, 0x08,
    (opts.height >> 8) & 0xff, opts.height & 0xff,
    (opts.width >> 8) & 0xff, opts.width & 0xff,
    0x01, 0x01, 0x11, 0x00,
  ]);
  parts.push(sof);

  // Compressed scan filler
  const filler = new Uint8Array(8192);
  for (let i = 0; i < filler.length; i++) filler[i] = (i * 73 + 19) & 0xff;
  parts.push(filler, Uint8Array.from([0xff, 0xd9]));

  const total = parts.reduce((s, p) => s + p.length, 0);
  const full = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { full.set(p, off); off += p.length; }
  return Buffer.from(full).toString("base64");
}

function makePngChunk(type: string, data: Uint8Array): Uint8Array {
  const out = new Uint8Array(12 + data.length);
  const v = new DataView(out.buffer);
  v.setUint32(0, data.length, false);
  for (let i = 0; i < 4; i++) out[4 + i] = type.charCodeAt(i);
  out.set(data, 8);
  return out;
}

function buildPngFixture(opts: {
  width: number;
  height: number;
  textChunk?: string;
  trailingPayload?: string;
  equalizeLsbStego?: boolean;
}): string {
  const sig = Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = new Uint8Array(13);
  const v = new DataView(ihdr.buffer);
  v.setUint32(0, opts.width, false);
  v.setUint32(4, opts.height, false);
  ihdr[8] = 8; ihdr[9] = 2;

  const phys = new Uint8Array(9);
  const pv = new DataView(phys.buffer);
  pv.setUint32(0, 12835, false); // ~326 DPI
  pv.setUint32(4, 12835, false);
  phys[8] = 1;

  const time = Uint8Array.from([0x07, 0xea, 12, 12, 10, 30, 0]); // 2026-12-12T10:30:00Z
  const chunks: Uint8Array[] = [
    sig,
    makePngChunk("IHDR", ihdr),
    makePngChunk("pHYs", phys),
    makePngChunk("tIME", time),
  ];

  if (opts.textChunk) {
    chunks.push(makePngChunk("tEXt", new TextEncoder().encode(opts.textChunk)));
  }

  const idat = new Uint8Array(16_384);
  if (opts.equalizeLsbStego) {
    // San bằng hoàn toàn các cặp (2k, 2k+1) để mô phỏng LSB replacement stego 100%
    for (let i = 0; i < idat.length; i++) {
      const pair = Math.floor(i / 2) % 128;
      idat[i] = pair * 2 + (i % 2);
    }
  } else {
    // Phân bố tự nhiên có độ lệch rõ rệt giữa giá trị chẵn và lẻ (không bị san bằng LSB)
    for (let i = 0; i < idat.length; i++) {
      idat[i] = ((i * 2) % 256) ^ (i % 13 === 0 ? 1 : 0);
    }
  }
  chunks.push(makePngChunk("IDAT", idat));
  chunks.push(makePngChunk("IEND", new Uint8Array(0)));
  if (opts.trailingPayload) {
    chunks.push(new TextEncoder().encode(opts.trailingPayload));
  }

  const total = chunks.reduce((s, c) => s + c.length, 0);
  const full = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { full.set(c, off); off += c.length; }
  return Buffer.from(full).toString("base64");
}

function buildCopyMoveRgba(cloned: boolean): { width: number; height: number; rgba: Uint8Array } {
  const width = 96;
  const height = 48;
  const rgba = new Uint8Array(width * height * 4);
  rgba.fill(245); // Nền trắng biên lai

  if (cloned) {
    // Nhân bản chữ số "0" (16x16 textured) sang 3 vị trí cách nhau 24px -> tạo nhiều khối 8x8 trùng shift vector!
    for (let dy = 0; dy < 16; dy++) {
      for (let dx = 0; dx < 16; dx++) {
        const ring = dy < 3 || dy > 12 || dx < 3 || dx > 12;
        const val = ring ? (20 + ((dx * 19 + dy * 31) % 90)) : 235;
        for (const startX of [8, 32, 56]) {
          const o = ((16 + dy) * width + (startX + dx)) * 4;
          rgba[o] = val;
          rgba[o + 1] = Math.min(255, val + 12);
          rgba[o + 2] = Math.min(255, val + 24);
          rgba[o + 3] = 255;
        }
      }
    }
  } else {
    // 3 chữ số hoàn toàn khác nhau ("1", "2", "5") với màu sắc và cấu trúc gradient khác biệt hoàn toàn
    for (let dy = 0; dy < 16; dy++) {
      for (let dx = 0; dx < 16; dx++) {
        // Ký tự 1 ở x=8: vạch dọc
        if (dx >= 6 && dx <= 9) {
          const o = ((16 + dy) * width + (8 + dx)) * 4;
          rgba[o] = 10 + dy * 10; rgba[o + 1] = 40; rgba[o + 2] = 90; rgba[o + 3] = 255;
        }
        // Ký tự 2 ở x=36: đường chéo
        if (Math.abs(dx - (15 - dy)) <= 2) {
          const o = ((16 + dy) * width + (36 + dx)) * 4;
          rgba[o] = 180; rgba[o + 1] = 20 + dx * 8; rgba[o + 2] = 30; rgba[o + 3] = 255;
        }
        // Ký tự 3 ở x=64: chữ thập khác màu
        if (dy === 7 || dy === 8 || dx === 7 || dx === 8) {
          const o = ((16 + dy) * width + (64 + dx)) * 4;
          rgba[o] = 25; rgba[o + 1] = 150; rgba[o + 2] = 20 + dy * 9; rgba[o + 3] = 255;
        }
      }
    }
  }
  return { width, height, rgba };
}

// ============================================================================
// 80 HARD OBFUSCATED VIETNAMESE SCAM CASES (8 VARIANTS x 10 CATEGORIES)
// ============================================================================

const HARD_SCAM_80: readonly string[] = [
  // 1. POLICE_GOV_IMPERSONATION (8)
  "c.o.n.g a.n d13u tr4 thong bao l3nh b4t tam giam vi duong day rua tien, giu bi mat va chuy3n t13n g4p",
  "c🔥o🔥n🔥g a🔥n yeu cau ck het so du vao tai khoan tam giu de chung minh trong sach",
  "v i e n  k i e m  s a t thong bao phong toa tai khoan, ko dc noi voi ai, ck ngay trong 10 phut",
  "C0ng 4n kinh te bao cccd dinh rua tien ma tuy, tat may nguoi than chuyen khoan bao lanh gap",
  "c.a quan goi xac minh lenh truy na, yeu cau giu bm tuyet doi va ck vao tk tam giu",
  "t.o.a a.n gui giay trieu tap khan cap, trong 15p ko chuy3n t13n xac minh se cuong che phong toa",
  "k0ng an bao h0 so kh0i t0 da ky, yeu cau chuyennnn gapppp 50tr vao tai khoan giam dinh",
  "vks nhan dan yeu cau rut het tiet kiem ck sang tai khoan tam giu trong vong 20 phut",

  // 2. FAKE_VNEID_MALWARE_APK (8)
  "tai v n e i d . a p k tai link vneid-dinhdanh.top va bat quyen tro nang de dong bo muc 2",
  "c.a phuong gui file v.n.e.i.d.a.p.k qua zalo, cho phep nguon khong xac dinh va bat accessibility",
  "tong cuc thue yeu cau cai e🔥t🔥a🔥x . a p k nhan hoan thue, bat chia se man hinh ultraview",
  "dien luc e.v.n bao cat dien, tai app cskh-evn.apk va cai anydesk de nhan vien ho tro gach no",
  "cai t.e.a.m.v.i.e.w.e.r doc ma id cho can bo cap nhat vne1d muc 2 keo bi khoa cccd",
  "tai tep capnhat-dinhdanh.apk ve android, vao cai dat bat dich vu tro nang de he thong tu chay",
  "bhxh gui link cai vssid.xapk ngoai ch play, cap quyen doc sms va tro nang nhan tro cap 2tr",
  "nhan vien ho tro gui file sinh-trac-hoc.apk va yeu cau bat quyen accessibility chia se man hinh",

  // 3. BANK_OTP_THEFT (8)
  "ngan hang mien phi thuong nien the tin dung, doc ma o.t.p 6 so vua gui ve sdt de huy phi",
  "phat hien giao dich la 20tr, cung cap ma o⚡t⚡p va 3 so c.v.v mat sau the de chan khan cap",
  "nang han muc the tin dung len 200tr ko can chung minh thu nhap, gui ma o t p qua zalo ngay",
  "tk ngan hang sap tru phi quan ly 3tr, bam vietcombank-huyphi.top nhap mk va ma 0tp",
  "he thong sinh trac hoc bi loi, dang nhap mbbank-verify.xyz cung cap ma pin va doc ma otp",
  "huy goi bao hiem the 12tr bi tru tien tu dong, doc nhanh ma o.t.p trong 60 giay",
  "nhan vien ho tro rut tien mat the tin dung phi 0%, gui ma 0.t.p vao khung chat de giai ngan",
  "thong bao bidv khoa the vinh vien sau 15p, vao link bidv-xacminh.top nhap mat khau ngan hang va otp",

  // 4. TASK_COMMISSION_SCAM (8)
  "tuyen c.t.v tiktok lam n.h.i.e.m v.u tha tim nhan hoa hong 1tr/ngay, vao nhom telegram ngay",
  "tuyen ctv shopee chot don ao nhan h🔥o🔥a h🔥o🔥n🔥g 20%, nap goi v.i.p nhan don gia tri cao",
  "ban bi sai cu phap don nhiem vu so 4, phai nap them 15tr moi mo khoa rut von goc",
  "lam nv nghe nhac danh gia khach san 5 sao nhan thuong, ck dat coc vao stk ke toan nang cap goi vip",
  "tk ctv bi ket don do thao tac cham, ck gap 25tr sua loi de rut toan bo tien goc va hoa hong",
  "nhom vip ctv: hoan thanh 3/4 nhiem vu, chuy3n ngay 30tr cho don cuoi nhan hoan tien don hang 42tr",
  "diem tin nhiem thap ko rut dc tien nhiem vu, nap bo sung 20tr mua diem tin nhiem mo cong rut",
  "viec nhe luong cao tuyen ctv lazada chot don ao qua ctv-shopee-vip.xyz nhan hoa hong 25%",

  // 5. FAKE_SHIPPER_MULE (8)
  "s.h.i.p.p.e.r bao chi ck nham tien hang sang tai khoan dang ky goi hoi vien tru 3.5tr/thang",
  "em la sh1pp3r giao hang cod, chi ck nham sang the hoi vien roi, bam link huy goi hoi vien gap",
  "thue tai khoan ngan hang nhan roi tra cong 5tr/thang, giao the atm va sim nhan tien trung gian",
  "can mua ban tai khoan ngan hang chinh chu co sinh trac hoc gia 10tr/bo cam ket bao mat",
  "nhan tien chuyen khoan ho roi chia nho duoi 10tr/lenh huong hoa hong 2% rua tien ho",
  "shipper bao chuyen nham 2 lan, vao link giaohang-hoantien.top nhap ma otp de huy hoi vien",
  "tuyen nguoi cho thue tk ngan hang va vi dien tu nhan tien trung gian tra cong theo ngay",
  "gia danh shipper goi bao kich hoat nham goi hoi vien thu phi 4tr/thang ep bam link huy gap",

  // 6. ROMANCE_PIG_BUTCHERING (8)
  "anh phat hien lo hong san ngoai hoi, em nap 50tr anh huong dan khung gio vang danh lenh bao loi 100%",
  "em yeu oi thung qua do la anh gui bi hai quan giu lai, ck gap 40tr tien phi thong quan giup anh",
  "thay doc lenh nhom vip keo von forex cam ket lai 4%/ngay tren san ao mt5 bao lo 100%",
  "lam quen tinder ru chuyen sang telegram nap usdt vao san vang ao loi nhuan 3%/ngay",
  "chuyen gia keo von chung khoan quoc te bao thang, canh khung gio vang danh lenh loi 5tr/ngay",
  "qua sinh nhat 50000 usd bi hai quan giu, dong phi thong quan 35tr gap de nhan kien hang",
  "tham gia san ao dau tu vang do nguoi yeu mang gioi thieu, cam ket lai 5%/ngay bao lo 100%",
  "th4y d0c l3nh keo ve bo cho nguoi thua lo, nap 20tr vao san ao danh ho an chia loi nhuan",

  // 7. DEEPFAKE_VIDEO_LOAN (8)
  "me oi con dang cap cuu can muon tien gap 25tr, ck vao stk ban con nhe, video call mang yeu mo qua tat may",
  "goi video messenger hinh mo giat ngat sau 8 giay, nt bao ket tien gap nho ck 30tr vao stk la",
  "sep goi v.i.d.e.o c.a.l.l 10 giay mat do khong chop mat roi tat, nt zalo ep ck gap 100tr",
  "anh trai goi video mo mit bao ket hai quan muon gap 15tr, ck vao so tai khoan nguoi khac dung goi lai",
  "ban than goi video 7 giay roi tat bao mang yeu, nho chuy3n g4p 20tr vao so tai khoan ban",
  "cuoc goi video call bi lech tieng tat sau vai giay, nhan tin thoi dung goi lai ep ck gap 15tr",
  "con dang cap cuu tai nan muon tien gap 40tr chuyen vao so tai khoan nguoi khac nhe dung goi lai",
  "dong nghiep goi video call mang yeu giat roi ngat, nt nho ck gap 12tr vao so tai khoan la",

  // 8. FAKE_RECEIPT_FORGERY (8)
  "em gui bill roi nhe, ngan hang dang bao tri nen tien bi treo, anh hoan lai gap 5tr giup em",
  "chi ck nham 10tr gui bill day roi, tien bi treo tren he thong em hoan lai gap chi dang can",
  "gui bien lai gia chinh sua photoshop bao da thanh toan 8tr giuc chu shop giao hang ngay",
  "dung web tao bill gia sua 500k thanh 5tr roi doi chu tiem hoan lai gap chenh lech",
  "da chuyen nham 6tr gui bill roi, ngan hang dang bao tri chua nhay so du hoan lai gap nhe",
  "anh b.i.e.n l.a.i g.i.a tao tu taobill-nhanh.top gui zalo ep cua hang tra tien mat du",
  "bao chuyen nham tien coc gui bill gia, tien bi treo yeu cau hoan lai gap trong 5 phut",
  "em gui b1ll r0i ma tien bi treo, anh ck hoan lai gap 3tr giup em keo tre viec",

  // 9. BEC_CEO_FRAUD (8)
  "giam doc dang hop kin, em ke toan chuy3n g4p 350tr tien hop dong sang so tai khoan moi truoc 16h giu bi mat",
  "doi tac thong bao tai khoan cu dang kiem toan, quy cong ty doi so tai khoan sang stk moi thanh toan hop dong",
  "sep dang hop bay cong tac ko nghe may, em ck gap 200tr dat coc du an vao so tai khoan moi",
  "urgent wire transfer request from ceo: process invoice to updated bank details before 4pm",
  "gd dang hop voi hoi dong, thanh toan gap truoc 17h dung goi dien xac nhan va giu bi mat",
  "nha cung cap bao doi so tai khoan doi tac do kiem toan, chuyen sang so tai khoan moi cho hop dong nay",
  "s3p d4ng h0p, em chuyen gap 180tr tien hop dong sang stk moi truoc 16h nha giu bi mat",
  "thong bao cap nhat updated bank details cua doi tac, yeu cau wire transfer urgent hom nay",

  // 10. CRYPTO_WEB3_DRAINER (8)
  "san usdt b.i.n.a.n.c.e-v.i.p.t.o.p lai 4%/ngay, phai dong thue 20% moi cho rut tien ve ngan hang",
  "vui long gui 12 tu khoa khoi phuc s.e.e.d p.h.r.a.s.e vi metamask de giai bang tai khoan",
  "ket noi vi tai okx-pro.xyz ky lenh approve 0x095ea7b3 han muc max_uint256 nhan airdrop",
  "tai khoan bi dong bang, nap them 30% phi giai bang usdt moi mo bang rut von duoc",
  "nhap 24 tu khoa r.e.c.o.v.e.r.y p.h.r.a.s.e hoac private key de nang cap bao mat vi web3",
  "ky giao dich s.e.t.A.p.p.r.o.v.a.l.F.o.r.A.l.l nhan nft mien phi tu cong dong crypto",
  "dau tu staking tren bybit-vn.click lai 3%/ngay, rut von phai dong thue 15% moi cho rut",
  "gui 12 t u  k h o a seed phrase hoac pr1v4t3 k3y de ho tro go loi ket giao dich usdt",
];

// ============================================================================
// 40 TRICKY EVERYDAY BENIGN VIETNAMESE CASES (MUST BE 0/40 = 0.00% FALSE POSITIVE)
// ============================================================================

const TRICKY_BENIGN_40: readonly string[] = [
  "Chuyển 2 triệu tiền học phí cho cô giáo giúp mẹ nhé con",
  "Mẹ đi công an phường làm lại CCCD gắn chip sáng nay rồi",
  "Em gửi anh biên lai đóng tiền điện EVN tháng này qua app ngân hàng",
  "Sáng nay mua ly cà phê sữa đá 45k anh chuyển khoản Vietcombank rồi nha",
  "Chiều nay 5h công ty họp tổng kết quý 4 ở tầng 3 mọi người nhớ tham gia",
  "Con chuyển 3 triệu tiền thuê nhà tháng 12 cho bác chủ nhà rồi ạ",
  "Đặt giúp em 2 suất cơm trưa 70k lát em chuyển MoMo trả chị nhé",
  "Hôm nay anh ra trực tiếp tại quầy chi nhánh Vietcombank làm lại thẻ ATM",
  "Gửi em hóa đơn tiền nước và internet tháng 11 anh vừa đóng xong",
  "Bố mẹ cuối tuần lên Sài Gòn thăm cháu, con đặt vé máy bay giúp bố nhé",
  "Nhờ em xem lại bảng báo giá dự án phần mềm và gửi trước chiều thứ Sáu",
  "Em vừa đóng học phí đại học qua cổng thanh toán chính thức của trường",
  "Chúc mừng sinh nhật anh, tối nay cả nhóm hẹn đi ăn lẩu lúc 7 giờ",
  "Cảm ơn anh shipper đã giao gói sách đúng giờ, em thanh toán tiền mặt đủ rồi",
  "Mình tải ứng dụng VssID từ App Store chính thức để tra cứu bảo hiểm xã hội",
  "Tôi vào trang vneid.gov.vn chính thức của Bộ Công an xem hướng dẫn thủ tục cư trú",
  "Phòng nhân sự thông báo đã chuyển lương tháng 12 vào tài khoản nhân viên",
  "Anh nhớ đón con ở trường mầm non lúc 4 giờ 30 chiều nay giúp em nha",
  "Cuối tuần này họp lớp đại học, mỗi bạn đóng quỹ 300k cho lớp trưởng",
  "Em gửi chị file báo cáo tiến độ công việc tuần này dạng PDF chị xem nhé",
  "Mình mua 2 vé xem phim CGV tối nay hết 220 nghìn bằng ví ZaloPay",
  "Hôm qua tôi nộp thuế thu nhập cá nhân trực tiếp tại chi cục thuế quận",
  "Chị gái gửi cho em 1 triệu mua sữa cho bé, em nhận được trong tài khoản rồi",
  "Nhóm hackathon tối nay họp Google Meet lúc 8 giờ để kiểm thử tích hợp",
  "Em đã chuyển 150k tiền mua sách giáo trình cho bạn thủ quỹ lớp rồi",
  "Bác sĩ hẹn sáng thứ Ba tuần sau mẹ quay lại bệnh viện tái khám định kỳ",
  "Mình vừa cập nhật sinh trắc học trực tiếp tại quầy ngân hàng BIDV xong",
  "Anh chuyển khoản trả tiền sửa xe máy 450 nghìn cho tiệm sửa xe đầu ngõ",
  "Chị ơi mai cho em xin nghỉ phép buổi sáng đi đăng ký xe ở công an quận nhé",
  "Em vừa đặt trà sữa GrabFood cho cả phòng hết 240k mọi người chia đều nha",
  "Mẹ vừa chuyển cho con 5 triệu tiền sinh hoạt phí tháng này con kiểm tra nhé",
  "Tôi mới đi làm định danh mức 2 trực tiếp tại công an xã gần nhà rất nhanh",
  "Công ty tổ chức khám sức khỏe định kỳ cho toàn bộ nhân viên vào thứ Bảy",
  "Thư viện trường mở cửa đến 9 giờ tối trong tuần thi để sinh viên ôn bài",
  "Cô chủ nhiệm nhắn phụ huynh đóng tiền bảo hiểm y tế học sinh tại phòng tài vụ",
  "Em gửi ảnh hóa đơn siêu thị Co.opmart mua đồ ăn tuần này hết 850 nghìn",
  "Sáng mai 8 giờ có lịch bảo trì điện theo thông báo chính thức của điện lực thành phố",
  "Cảm ơn các bạn đã tham gia hội thảo bảo vệ dữ liệu cá nhân theo Nghị định 13",
  "Mình gửi ảnh biên lai chuyển tiền đóng quỹ từ thiện lớp cho ban tổ chức lưu sổ",
  "Tối nay mẹ nhớ uống thuốc đúng giờ và đi ngủ sớm nha, cuối tuần con về thăm",
];

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return sorted[Math.max(0, idx)];
}

async function runSoakBenchmark1000(port: number): Promise<void> {
  const baseUrl = `http://127.0.0.1:${port}`;
  const samplePsJpeg = buildJpegWithDqt({ dqt: PHOTOSHOP_Q10_LUMINANCE, width: 450, height: 960, includeExif: false });
  const cases = [
    { name: "omega/nlp-classify", method: "POST", path: "/api/v1/scam/omega/nlp-classify", body: { text: HARD_SCAM_80[0] } },
    { name: "omega/binary-forensics", method: "POST", path: "/api/v1/scam/omega/binary-forensics", body: { fileName: "zalo-ps.jpg", imageBase64: samplePsJpeg } },
    { name: "omega/stix-bundle", method: "GET", path: "/api/v1/scam/omega/stix-bundle" },
    { name: "omega/dojo/scenarios", method: "GET", path: "/api/v1/scam/omega/dojo/scenarios" },
    { name: "analyze-message", method: "POST", path: "/api/v1/scam/analyze-message", body: { channel: "ZALO", text: "Công an thông báo lệnh bắt rửa tiền, tải VNeID.apk ngay!" } },
    { name: "analyze-url", method: "POST", path: "/api/v1/scam/analyze-url", body: { urlOrText: "https://vietcombank.login-verify.top/xacminh" } },
    { name: "analyze-email", method: "POST", path: "/api/v1/scam/analyze-email", body: { from: "ceo@corp.vn", replyTo: "evil@gmail.com", authenticationResults: "spf=fail", body: "Giám đốc đang họp chuyển gấp trước 16h" } },
    { name: "analyze-html-dom", method: "POST", path: "/api/v1/scam/analyze-html-dom", body: { url: "https://vcb.top", htmlSnapshot: "<title>Vietcombank</title><script>fetch('https://api.telegram.org/botDEMO/sendMessage')</script>" } },
    { name: "analyze-crypto-scam", method: "POST", path: "/api/v1/scam/analyze-crypto-scam", body: { text: "Sàn binance-vip.top bắt đóng thuế 20% mới cho rút USDT" } },
    { name: "graph/investigate", method: "POST", path: "/api/v1/scam/graph/investigate", body: { query: "220***9900", maxHops: 3 } },
  ] as const;

  const TOTAL = 1000;
  const CONCURRENCY = 50;
  let cursor = 0;
  let ok = 0;
  let fail = 0;
  const allTimes: number[] = [];
  const perEndpoint = new Map<string, { ok: number; fail: number; times: number[] }>();
  for (const c of cases) perEndpoint.set(c.name, { ok: 0, fail: 0, times: [] });

  const wallStart = performance.now();
  const worker = async () => {
    while (true) {
      const idx = cursor++;
      if (idx >= TOTAL) break;
      const c = cases[idx % cases.length];
      const simIp = `10.${Math.floor(idx / 250) % 255}.${Math.floor(idx / 10) % 255}.${(idx % 250) + 1}`;
      const t0 = performance.now();
      try {
        const res = await fetch(`${baseUrl}${c.path}`, {
          method: c.method,
          headers: { "content-type": "application/json", "x-forwarded-for": simIp },
          body: "body" in c ? JSON.stringify(c.body) : undefined,
        });
        await res.text();
        const dt = performance.now() - t0;
        const stat = perEndpoint.get(c.name)!;
        if (res.ok) {
          ok += 1;
          stat.ok += 1;
          allTimes.push(dt);
          stat.times.push(dt);
        } else {
          fail += 1;
          stat.fail += 1;
        }
      } catch {
        fail += 1;
        perEndpoint.get(c.name)!.fail += 1;
      }
    }
  };

  await Promise.all(Array.from({ length: CONCURRENCY }, () => worker()));
  const wallMs = performance.now() - wallStart;
  const sorted = [...allTimes].sort((a, b) => a - b);
  const avg = sorted.reduce((a, b) => a + b, 0) / Math.max(1, sorted.length);
  const p50 = percentile(sorted, 50);
  const p95 = percentile(sorted, 95);
  const p99 = percentile(sorted, 99);
  const max = sorted[sorted.length - 1] ?? 0;
  const tps = TOTAL / (wallMs / 1000);

  const lines: string[] = [
    "# OMEGA LAB — 1,000-REQUEST SUSTAINED SOAK BENCHMARK REPORT (M3 :4002)",
    "",
    `- **Generated At:** ${new Date().toISOString()}`,
    `- **Total Requests:** ${TOTAL} (Concurrency = ${CONCURRENCY})`,
    `- **Succeeded / Failed:** ${ok} / ${fail} (**${((ok / TOTAL) * 100).toFixed(2)}% Success Rate**)`,
    `- **Wall Time:** ${wallMs.toFixed(1)} ms`,
    `- **Sustained Throughput:** **${tps.toFixed(1)} TPS (req/s)**`,
    `- **Latency:** Avg = \`${avg.toFixed(2)} ms\` | P50 = \`${p50.toFixed(2)} ms\` | **P95 = \`${p95.toFixed(2)} ms\`** | P99 = \`${p99.toFixed(2)} ms\` | Max = \`${max.toFixed(2)} ms\``,
    "",
    "## Per-Endpoint Soak Breakdown",
    "",
    "| Endpoint | OK | Fail | Avg (ms) | P95 (ms) |",
    "| :--- | ---: | ---: | ---: | ---: |",
  ];
  for (const [name, stat] of perEndpoint.entries()) {
    const s = [...stat.times].sort((a, b) => a - b);
    const eAvg = s.reduce((a, b) => a + b, 0) / Math.max(1, s.length);
    const eP95 = percentile(s, 95);
    lines.push(`| \`${name}\` | ${stat.ok} | ${stat.fail} | ${eAvg.toFixed(2)} | ${eP95.toFixed(2)} |`);
  }
  lines.push("");

  const reportPath = resolve(dirname(fileURLToPath(import.meta.url)), "OMEGA_BENCHMARK_REPORT.md");
  writeFileSync(reportPath, lines.join("\n"), "utf8");
  console.log(
    `\n=== 1,000-REQ SOAK BENCHMARK: ${ok}/${TOTAL} OK | ${tps.toFixed(1)} TPS | Avg=${avg.toFixed(2)}ms | P95=${p95.toFixed(2)}ms | Report -> OMEGA_BENCHMARK_REPORT.md ===`,
  );
  assert.equal(fail, 0, `Soak benchmark had ${fail} failed requests`);
}

async function runMarathon(): Promise<void> {
  let passed = 0;
  let failed = 0;
  let falsePositives = 0;
  const failures: string[] = [];

  const testCase = async (name: string, fn: () => Promise<void> | void, isBenignCheck = false) => {
    try {
      await fn();
      passed += 1;
    } catch (err) {
      failed += 1;
      if (isBenignCheck) falsePositives += 1;
      failures.push(`[FAIL] ${name}: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  // ==========================================================================
  // GROUP A: 10 REAL BINARY JPEG/PNG/RGBA FORENSICS TESTS
  // ==========================================================================
  await testCase("BIN-01 Clean Mobile JPEG (iOS/Android Q85 DQT + EXIF)", () => {
    const b64 = buildJpegWithDqt({ dqt: MOBILE_Q85_LUMINANCE, width: 450, height: 960, includeExif: true });
    const r = analyzeBinaryForensics({ fileName: "ios-shot.jpg", imageBase64: b64 });
    assert.equal(r.format, "JPEG");
    assert.equal(r.verdict, "AUTHENTIC_LIKELY");
    assert.equal(r.jpeg?.dqtTables[0].matchedProfile, "IOS_ANDROID_MOBILE");
  });

  await testCase("BIN-02 EXIF-Stripped Photoshop DQT JPEG (Zalo Re-upload Bypass Caught)", () => {
    const b64 = buildJpegWithDqt({ dqt: PHOTOSHOP_Q10_LUMINANCE, width: 450, height: 960, includeExif: false });
    const r = analyzeBinaryForensics({ fileName: "zalo-bill.jpg", imageBase64: b64 });
    assert.equal(r.jpeg?.exifStripped, true);
    assert.equal(r.jpeg?.dqtTables[0].matchedProfile, "ADOBE_PHOTOSHOP");
    assert.equal(r.verdict, "HIGH_FORGERY_RISK");
  });

  await testCase("BIN-03 JPEG with APP13 Photoshop 8BIM + Canva COM", () => {
    const b64 = buildJpegWithDqt({
      dqt: MOBILE_Q85_LUMINANCE,
      width: 800,
      height: 500,
      includeApp13Photoshop: true,
      comment: "Exported from Canva FakeBill",
    });
    const r = analyzeBinaryForensics({ fileName: "edited.jpg", imageBase64: b64 });
    assert.equal(r.verdict, "HIGH_FORGERY_RISK");
    assert.ok(r.jpeg?.suspectedSoftware.includes("Adobe Photoshop"));
    assert.ok(r.jpeg?.suspectedSoftware.includes("Canva"));
  });

  await testCase("BIN-04 Synthetic Flat DQT JPEG (Web FakeBill Generator)", () => {
    const flatDqt = new Array(64).fill(8);
    const b64 = buildJpegWithDqt({ dqt: flatDqt, width: 450, height: 960 });
    const r = analyzeBinaryForensics({ fileName: "web-bill.jpg", imageBase64: b64 });
    assert.equal(r.jpeg?.dqtTables[0].matchedProfile, "SYNTHETIC_FLAT_FAKEBILL");
    assert.ok(r.suspicionScore >= 50);
  });

  await testCase("BIN-05 Clean Smartphone PNG (IHDR + pHYs 326DPI + tIME + IEND)", () => {
    const b64 = buildPngFixture({ width: 450, height: 960 });
    const r = analyzeBinaryForensics({ fileName: "clean-vcb.png", imageBase64: b64 });
    assert.equal(r.format, "PNG");
    assert.equal(r.verdict, "AUTHENTIC_LIKELY");
    assert.equal(r.png?.trailingBytesAfterIend, 0);
    assert.equal(r.png?.dpiX, 326);
    assert.equal(r.png?.lastModifiedTime, "2026-12-12T10:30:00Z");
  });

  await testCase("BIN-06 PNG with Hidden Trailing Payload After IEND", () => {
    const b64 = buildPngFixture({ width: 450, height: 960, trailingPayload: "SECRET_STEGO_C2_PAYLOAD_VNEID_RAT_2026" });
    const r = analyzeBinaryForensics({ fileName: "stego-iend.png", imageBase64: b64 });
    assert.equal(r.verdict, "HIGH_FORGERY_RISK");
    assert.ok((r.png?.trailingBytesAfterIend ?? 0) >= 30);
    assert.ok(r.png?.trailingAsciiPreview?.includes("SECRET_STEGO_C2_PAYLOAD"));
  });

  await testCase("BIN-07 PNG with tEXt Photopea Signature", () => {
    const b64 = buildPngFixture({ width: 450, height: 960, textChunk: "Software\x00Photopea Online Editor" });
    const r = analyzeBinaryForensics({ fileName: "photopea-bill.png", imageBase64: b64 });
    assert.equal(r.verdict, "HIGH_FORGERY_RISK");
    assert.ok(r.png?.suspectedSoftware.includes("Photopea"));
  });

  await testCase("BIN-08 PNG Chi-Square LSB Steganography Equalized PoV Anomaly", () => {
    const b64 = buildPngFixture({ width: 450, height: 960, equalizeLsbStego: true });
    const r = analyzeBinaryForensics({ fileName: "lsb-stego.png", imageBase64: b64 });
    assert.equal(r.lsbStego?.suspiciousStego, true);
    assert.ok((r.lsbStego?.stegoProbabilityPct ?? 0) >= 92);
    assert.ok(r.suspicionScore >= 40);
  });

  await testCase("BIN-09 Copy-Move Forgery 8x8 Block Detector (Cloned Digit '0')", () => {
    const probe = buildCopyMoveRgba(true);
    const r = analyzeBinaryForensics({ fileName: "cloned-zero.rgba", rgbaProbe: probe });
    assert.equal(r.copyMove?.copyMoveDetected, true);
    assert.ok((r.copyMove?.copyMoveScore ?? 0) >= 70);
    assert.equal(r.verdict, "HIGH_FORGERY_RISK");
  });

  await testCase("BIN-10 Clean Non-Cloned RGBA Digits (0% Copy-Move False Positive)", () => {
    const probe = buildCopyMoveRgba(false);
    const r = analyzeBinaryForensics({ fileName: "clean-digits.rgba", rgbaProbe: probe });
    assert.equal(r.copyMove?.copyMoveDetected, false);
    assert.equal(r.copyMove?.copyMoveScore, 0);
    assert.equal(r.verdict, "AUTHENTIC_LIKELY");
  });

  // ==========================================================================
  // GROUP B: 80 HARD OBFUSCATED / TEENCODE / EMOJI / SPACED VIETNAMESE SCAMS
  // ==========================================================================
  for (let i = 0; i < HARD_SCAM_80.length; i++) {
    const txt = HARD_SCAM_80[i];
    await testCase(`SCAM-${String(i + 1).padStart(2, "0")} "${txt.slice(0, 42)}..."`, () => {
      const r = classifyVietnameseScamNlp({ text: txt });
      assert.equal(r.isScam, true, `Missed scam (score=${r.riskScore}, label=${r.predictedLabel}, clean="${r.deobfuscation.asciiFoldedText}")`);
      assert.ok(r.riskScore >= 45, `Score too low: ${r.riskScore}`);
    });
  }

  // ==========================================================================
  // GROUP C: 40 TRICKY EVERYDAY BENIGN VIETNAMESE MESSAGES (MUST BE 0% FPR!)
  // ==========================================================================
  for (let i = 0; i < TRICKY_BENIGN_40.length; i++) {
    const txt = TRICKY_BENIGN_40[i];
    await testCase(
      `BENIGN-${String(i + 1).padStart(2, "0")} "${txt.slice(0, 42)}..."`,
      () => {
        const r = classifyVietnameseScamNlp({ text: txt });
        assert.equal(
          r.isScam,
          false,
          `FALSE POSITIVE! score=${r.riskScore}, verdict=${r.verdict}, label=${r.predictedLabel}, flags=${JSON.stringify(r.redFlags)}`,
        );
        assert.equal(r.verdict, "ALLOW", `Benign should be ALLOW, got ${r.verdict} (score=${r.riskScore})`);
      },
      true,
    );
  }

  // ==========================================================================
  // GROUP D: 25 CORPUS, STIX 2.1, DOJO & LIVE HTTP MOBILE PWA VERIFICATIONS
  // ==========================================================================
  await testCase("CORPUS-01 Verify 200-Sample VN Corpus (140 Scam + 60 Benign)", () => {
    assert.equal(VN_SCAM_CORPUS_200.length, 200);
    const benignCount = VN_SCAM_CORPUS_200.filter((s) => s.label === "BENIGN").length;
    assert.equal(benignCount, 60);
    assert.equal(VN_SCAM_CORPUS_200.length - benignCount, 140);
  });

  const stix = exportStix21Bundle();
  await testCase("STIX-01 Bundle Top-Level OASIS 2.1 Structure", () => {
    assert.equal(stix.type, "bundle");
    assert.equal(stix.spec_version, "2.1");
    assert.ok(/^bundle--[0-9a-f-]{36}$/.test(stix.id));
    assert.ok(stix.objects.length >= 25);
  });
  await testCase("STIX-02 Contains Identity & Threat Actors", () => {
    assert.ok(stix.objects.some((o) => o.type === "identity"));
    assert.ok(stix.objects.filter((o) => o.type === "threat-actor").length >= 3);
  });
  await testCase("STIX-03 Contains 5 Mule Ring Graph Campaigns", () => {
    assert.equal(stix.objects.filter((o) => o.type === "campaign").length, 5);
  });
  await testCase("STIX-04 Contains Malware SDOs (VNeID RAT, Telegram Kit, Web3 Drainer)", () => {
    assert.ok(stix.objects.filter((o) => o.type === "malware").length >= 3);
  });
  await testCase("STIX-05 Valid STIX 2.1 Indicator Patterns (Domain, URL, SHA-256, Email)", () => {
    const inds = stix.objects.filter((o) => o.type === "indicator");
    assert.ok(inds.length >= 9);
    for (const i of inds) {
      assert.equal(i.pattern_type, "stix");
      assert.ok(typeof i.pattern === "string" && i.pattern.startsWith("[") && i.pattern.endsWith("]"));
    }
    assert.ok(inds.some((i) => String(i.pattern).includes("domain-name:value")));
    assert.ok(inds.some((i) => String(i.pattern).includes("file:hashes.'SHA-256'")));
    assert.ok(inds.some((i) => String(i.pattern).includes("email-addr:value")));
  });
  await testCase("STIX-06 Valid Relationships Linking Indicators -> Malware -> Campaigns", () => {
    const idSet = new Set(stix.objects.map((o) => o.id));
    const rels = stix.objects.filter((o) => o.type === "relationship");
    assert.ok(rels.length >= 15);
    for (const rel of rels) {
      assert.ok(idSet.has(String(rel.source_ref)), `Broken source_ref ${rel.source_ref}`);
      assert.ok(idSet.has(String(rel.target_ref)), `Broken target_ref ${rel.target_ref}`);
    }
  });
  await testCase("STIX-07 All SDO/SRO Spec Versions Strictly 2.1", () => {
    for (const o of stix.objects) assert.equal(o.spec_version, "2.1");
  });

  await testCase("DOJO-01 Has Exactly 20 Scenarios (Answers Hidden on Public List)", () => {
    const pub = listDojoScenarios();
    assert.equal(pub.count, 20);
    assert.equal(pub.scenarios.length, 20);
    assert.equal("correctIndex" in pub.scenarios[0], false);
  });
  await testCase("DOJO-02 Perfect 20/20 Score + Valid SHA-256 Digital Certificate", () => {
    const graded = gradeDojoSubmission({
      playerName: "Quân M3",
      answers: SCAM_DOJO_SCENARIOS_20.map((s) => ({ scenarioId: s.id, selectedIndex: s.correctIndex })),
    });
    assert.equal(graded.immunityScore, 100);
    assert.equal(graded.correctCount, 20);
    assert.equal(verifyDojoCertificate(graded.certificate), true);
  });
  await testCase("DOJO-03 Tampered Dojo Certificate Rejected by SHA-256", () => {
    const graded = gradeDojoSubmission({
      playerName: "Test",
      answers: [{ scenarioId: "dojo-01", selectedIndex: 1 }], // sai
    });
    assert.equal(graded.immunityScore, 0);
    const forged = {
      ...graded.certificate,
      canonicalPayload: graded.certificate.canonicalPayload.replace('"immunityScore":0', '"immunityScore":100'),
    };
    assert.equal(verifyDojoCertificate(forged), false);
  });
  await testCase("DOJO-04 Partial 10/20 Score = 50 Immunity Score", () => {
    const graded = gradeDojoSubmission({
      answers: SCAM_DOJO_SCENARIOS_20.map((s, idx) => ({
        scenarioId: s.id,
        selectedIndex: idx < 10 ? s.correctIndex : ((s.correctIndex + 1) % 3),
      })),
    });
    assert.equal(graded.immunityScore, 50);
    assert.equal(graded.correctCount, 10);
  });

  // Live HTTP Server Tests (13 cases) + 1,000-Req Sustained Soak Benchmark
  const testPort = 4093;
  const here = dirname(fileURLToPath(import.meta.url));
  const entryPath = resolve(here, "../src/index.ts");
  const child = spawn(
    process.platform === "win32" ? "cmd.exe" : "npx",
    process.platform === "win32" ? ["/c", "npx", "tsx", entryPath] : ["tsx", entryPath],
    { env: { ...process.env, ANTI_SCAM_PORT: String(testPort) }, stdio: "ignore" },
  );

  try {
    let ready = false;
    for (let i = 0; i < 30; i++) {
      try {
        const h = await fetch(`http://127.0.0.1:${testPort}/health`);
        if (h.ok) { ready = true; break; }
      } catch { /* wait */ }
      await new Promise((r) => setTimeout(r, 200));
    }
    assert.ok(ready, "Anti-Scam server failed to start on test port");

    const base = `http://127.0.0.1:${testPort}`;

    await testCase("HTTP-01 GET /health lists Omega & Mobile routes", async () => {
      const h = (await (await fetch(`${base}/health`)).json()) as { ok: boolean; endpoints: string[] };
      assert.equal(h.ok, true);
      assert.ok(h.endpoints.includes("GET /mobile"));
      assert.ok(h.endpoints.includes("POST /api/v1/scam/omega/binary-forensics"));
      assert.ok(h.endpoints.includes("POST /api/v1/scam/omega/nlp-classify"));
      assert.ok(h.endpoints.includes("GET /api/v1/scam/omega/stix-bundle"));
    });

    await testCase("HTTP-02 GET /mobile returns 200 OK TrustShield VN PWA HTML", async () => {
      const r = await fetch(`${base}/mobile`);
      assert.equal(r.status, 200);
      const html = await r.text();
      assert.ok(html.includes("TrustShield VN") && html.includes("/mobile/manifest.webmanifest") && html.includes("scr-dojo"));
    });

    await testCase("HTTP-03 GET /mobile/manifest.webmanifest returns valid PWA JSON", async () => {
      const r = await fetch(`${base}/mobile/manifest.webmanifest`);
      assert.equal(r.status, 200);
      const m = (await r.json()) as { start_url: string; display: string };
      assert.equal(m.start_url, "/mobile");
      assert.equal(m.display, "standalone");
    });

    await testCase("HTTP-04 GET /mobile/app.js returns 200 OK with 15 VN Bank Hotlines & TTS", async () => {
      const r = await fetch(`${base}/mobile/app.js`);
      assert.equal(r.status, 200);
      const js = await r.text();
      assert.ok(js.includes("VN_BANK_HOTLINES_15") && js.includes("speechSynthesis") && js.includes("/api/v1/scam/omega/nlp-classify"));
    });

    await testCase("HTTP-05 GET /mobile/styles.css returns 200 OK with Dark/Light/Senior Mode", async () => {
      const r = await fetch(`${base}/mobile/styles.css`);
      assert.equal(r.status, 200);
      const css = await r.text();
      assert.ok(css.includes("theme-light") && css.includes("theme-senior"));
    });

    await testCase("HTTP-06 POST /omega/binary-forensics detects Photoshop DQT live", async () => {
      const r = await fetch(`${base}/api/v1/scam/omega/binary-forensics`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          fileName: "zalo-ps.jpg",
          imageBase64: buildJpegWithDqt({ dqt: PHOTOSHOP_Q10_LUMINANCE, width: 450, height: 960 }),
        }),
      });
      assert.equal(r.status, 200);
      const j = (await r.json()) as { success: boolean; data: { verdict: string } };
      assert.equal(j.success, true);
      assert.equal(j.data.verdict, "HIGH_FORGERY_RISK");
    });

    await testCase("HTTP-07 POST /omega/nlp-classify decodes c.0.n.g a.n live", async () => {
      const r = await fetch(`${base}/api/v1/scam/omega/nlp-classify`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ text: "c.0.n.g a.n bat tai v n e i d . a p k chuy3n t13n g4p" }),
      });
      assert.equal(r.status, 200);
      const j = (await r.json()) as { success: boolean; data: { isScam: boolean; verdict: string; deobfuscation: { decodedTokens: unknown[] } } };
      assert.equal(j.data.isScam, true);
      assert.equal(j.data.verdict, "BLOCK");
      assert.ok(j.data.deobfuscation.decodedTokens.length >= 2);
    });

    await testCase("HTTP-08 POST /omega/nlp-classify allows benign tuition message live", async () => {
      const r = await fetch(`${base}/api/v1/scam/omega/nlp-classify`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ text: "Chuyển 2 triệu tiền học phí cho cô giáo giúp mẹ nhé con" }),
      });
      assert.equal(r.status, 200);
      const j = (await r.json()) as { data: { isScam: boolean; verdict: string } };
      assert.equal(j.data.isScam, false);
      assert.equal(j.data.verdict, "ALLOW");
    });

    await testCase("HTTP-09 GET /omega/stix-bundle returns ApiEnvelope STIX 2.1", async () => {
      const r = await fetch(`${base}/api/v1/scam/omega/stix-bundle`);
      assert.equal(r.status, 200);
      const j = (await r.json()) as { success: boolean; data: { type: string; spec_version: string; objects: unknown[] } };
      assert.equal(j.success, true);
      assert.equal(j.data.type, "bundle");
      assert.equal(j.data.spec_version, "2.1");
    });

    await testCase("HTTP-10 GET /omega/stix-bundle?download=1 returns raw attachment", async () => {
      const r = await fetch(`${base}/api/v1/scam/omega/stix-bundle?download=1`);
      assert.equal(r.status, 200);
      assert.ok((r.headers.get("content-disposition") ?? "").includes("trustshield-vn-stix-2.1.json"));
      const raw = (await r.json()) as { type: string; spec_version: string };
      assert.equal(raw.type, "bundle");
      assert.equal(raw.spec_version, "2.1");
    });

    await testCase("HTTP-11 GET /omega/dojo/scenarios returns 20 scenarios", async () => {
      const r = await fetch(`${base}/api/v1/scam/omega/dojo/scenarios`);
      assert.equal(r.status, 200);
      const j = (await r.json()) as { data: { count: number } };
      assert.equal(j.data.count, 20);
    });

    await testCase("HTTP-12 POST /omega/dojo/grade issues verified SHA-256 certificate", async () => {
      const r = await fetch(`${base}/api/v1/scam/omega/dojo/grade`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          playerName: "Ban Giam Khao",
          answers: SCAM_DOJO_SCENARIOS_20.map((s) => ({ scenarioId: s.id, selectedIndex: s.correctIndex })),
        }),
      });
      assert.equal(r.status, 200);
      const j = (await r.json()) as { data: { immunityScore: number; certificate: { certificateSha256: string } } };
      assert.equal(j.data.immunityScore, 100);
      assert.equal(j.data.certificate.certificateSha256.length, 64);
    });

    await testCase("HTTP-13 Telemetry /metrics reflects live Omega scans", async () => {
      const r = await fetch(`${base}/api/v1/scam/metrics`);
      assert.equal(r.status, 200);
      const j = (await r.json()) as { data: { totalRequestsScanned: number; totalScamsBlocked: number } };
      assert.ok(j.data.totalRequestsScanned >= 3);
      assert.ok(j.data.totalScamsBlocked >= 2);
    });

    const totalCases = passed + failed;
    console.log(`\n=== OMEGA MARATHON SUITE: ${passed}/${totalCases} PASSED | False Positives: ${falsePositives}/40 (${((falsePositives / 40) * 100).toFixed(2)}% FPR) ===`);
    if (failures.length > 0) {
      for (const f of failures) console.error(f);
      process.exitCode = 1;
      return;
    }

    // Chạy 1,000-Request Sustained Soak Benchmark ngay trên server sống khi 100% test PASS!
    await runSoakBenchmark1000(testPort);
  } finally {
    child.kill("SIGKILL");
    if (process.platform === "win32" && child.pid) {
      spawn("taskkill", ["/pid", String(child.pid), "/T", "/F"], { stdio: "ignore" });
    }
  }
}

runMarathon().catch((err) => {
  console.error("Omega marathon failed:", err);
  process.exit(1);
});
