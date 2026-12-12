/**
 * Canh cuộc gọi Google Meet (dùng được cả Zoom, Zalo, Messenger bản web).
 *
 * Trình tự: quay đúng thẻ cuộc gọi, soi khuôn mặt, nghi giả thì cảnh báo, có vẻ thật thì ghi âm và chấm mức an toàn
 * cho tới khi dừng. Bản ghi âm nằm trong trình duyệt, chỉ ra ngoài khi người dùng tự tải về.
 */
(() => {
  // ------------------------------------------------------------------ Phần quyết định, tách riêng để kiểm thử
  /** Một lần soi có thể nhầm nên cần hai lần cùng ý. Riêng điểm rất cao thì báo ngay. */
  function decideFace(history) {
    const recent = history.slice(-3);
    const fakes = recent.filter((r) => r.verdict === "FAKE_SUSPECTED");
    if (recent.at(-1)?.verdict === "FAKE_SUSPECTED" && (recent.at(-1).fakeScore >= 85 || fakes.length >= 2)) return "FAKE";
    if (recent.length >= 2 && recent.slice(-2).every((r) => r.verdict === "REAL_LIKELY")) return "REAL";
    return history.length >= 3 ? "UNSURE" : "WAIT";
  }

  /** Nhận cả link lẫn mã phòng. fake: trông giống Google Meet nhưng là địa chỉ khác. */
  function readMeetLink(raw) {
    const text = raw.trim();
    const code = /^(?:https:\/\/meet\.google\.com\/)?([a-z]{3}-[a-z]{4}-[a-z]{3})(?:[?#].*)?$/i.exec(text)?.[1];
    if (code) return { url: `https://meet.google.com/${code.toLowerCase()}`, fake: false };
    return { url: "", fake: /meet|g[o0]{2}g[l1i]e/i.test(text) && /[./]/.test(text) };
  }

  window.MeetGuardLogic = { decideFace, readMeetLink };
  const $ = (id) => document.getElementById(id);
  if (!$("panelMeet")) return;

  // ------------------------------------------------------------------ Trạng thái
  const app = window.VoiceJobApp;
  const alerts = window.ScreenGuardianAlerts;
  const API = "./api/v1/voice-job/meet/face-check";
  const RECHECK_MS = { WAIT: 600, REAL: 20_000, FAKE: 10_000, UNSURE: 12_000 };
  let run = null;

  const setText = (id, text) => ($(id).textContent = text);
  const note = (text, tone = "") => {
    setText("meetNote", text);
    $("meetNote").dataset.tone = tone;
  };

  /** Chờ bằng Worker, vì người dùng đang ở thẻ cuộc gọi nên bộ hẹn giờ của trang này bị làm chậm. */
  function createClock() {
    const worker = new Worker(new URL("scan-timer.js", document.baseURI));
    const waits = new Set();
    worker.onmessage = () => {
      for (const item of waits) {
        if (performance.now() < item.until) continue;
        waits.delete(item);
        item.done();
      }
    };
    worker.postMessage({ everyMs: 200 });
    return {
      wait: (ms) => new Promise((done) => waits.add({ until: performance.now() + ms, done })),
      stop() {
        worker.terminate();
        for (const item of waits) item.done();
        waits.clear();
      },
    };
  }

  // ------------------------------------------------------------------ Lấy 4 khung hình ghép thành một ảnh
  const TILE_W = 800;
  const TILE_H = 450;
  const sheet = Object.assign(document.createElement("canvas"), { width: TILE_W * 2, height: TILE_H * 2 });
  const thumb = Object.assign(document.createElement("canvas"), { width: 64, height: 36 });

  function grayThumb(video) {
    const ctx = thumb.getContext("2d", { willReadFrequently: true });
    ctx.drawImage(video, 0, 0, 64, 36);
    const { data } = ctx.getImageData(0, 0, 64, 36);
    return Array.from({ length: 64 * 36 }, (_, i) => (data[i * 4] * 77 + data[i * 4 + 1] * 150 + data[i * 4 + 2] * 29) >> 8);
  }
  async function takeSheet(current, gapMs) {
    const ctx = sheet.getContext("2d");
    ctx.fillStyle = "#000";
    ctx.fillRect(0, 0, sheet.width, sheet.height);
    let before = null;
    let motion = 0;
    for (let i = 0; i < 4; i += 1) {
      if (i) await current.clock.wait(gapMs);
      if (run !== current) return null;
      const { video } = current;
      const scale = Math.min(TILE_W / video.videoWidth, TILE_H / video.videoHeight);
      const w = video.videoWidth * scale;
      const h = video.videoHeight * scale;
      ctx.drawImage(video, (i % 2) * TILE_W + (TILE_W - w) / 2, Math.floor(i / 2) * TILE_H + (TILE_H - h) / 2, w, h);
      const now = grayThumb(video);
      if (before) motion = Math.max(motion, now.reduce((sum, v, k) => sum + Math.abs(v - before[k]), 0) / now.length);
      before = now;
    }
    return { sheetBase64: sheet.toDataURL("image/jpeg", 0.85).split(",")[1], frameMotion: motion };
  }

  // ------------------------------------------------------------------ Hiển thị và cảnh báo
  const FACE_VIEW = {
    WAIT: ["Đang soi khuôn mặt", "Giữ cuộc gọi mở, mặt người kia hiện rõ trong khung lớn.", "safe"],
    REAL: ["Có vẻ là mặt thật", "", "safe"],
    FAKE: ["Nghi khuôn mặt giả bằng AI", "", "danger"],
    UNSURE: ["Chưa chắc là thật hay giả", "Bấm Thử thách để kiểm tra kỹ hơn.", "warn"],
  };
  const CALL_RANK = { SAFE: 0, CAUTION: 1, DANGER_SCAM: 2, CRITICAL_HANGUP: 3 };

  function publish({ more = false } = {}) {
    if (!run) return;
    const { state, last, call } = run;
    const callRank = CALL_RANK[call?.safetyLevel] ?? 0;
    const meta = call ? `Rủi ro cuộc gọi ${call.safetyMeterScore}/100` : last ? `Điểm nghi giả ${last.fakeScore}/100` : "";
    if (state === "FAKE") {
      const why = last.signs[0] ?? last.reasonVi;
      alerts.raise({ rank: 3, key: "face", more, title: "Nghi khuôn mặt giả bằng AI", text: `${why}. Đừng chuyển tiền hay đọc mã OTP. Cúp máy và gọi lại bằng số bạn đã lưu.`, meta, tabTitle: "⚠️ NGHI MẶT GIẢ AI!", speech: "Cẩn thận. Khuôn mặt trong cuộc gọi có dấu hiệu giả bằng AI. Đừng chuyển tiền. Hãy cúp máy và gọi lại bằng số bạn đã lưu." });
    } else if (callRank > 0) {
      alerts.raise({ rank: callRank, key: `call-${callRank}`, title: call.safetyHeadlineVi, text: call.aiReasoning?.actionAdviceVi || call.threeStepSelfDefense?.[0] || "", meta, tabTitle: callRank === 3 ? "⚠️ CÚP MÁY NGAY!" : "⚠️ CUỘC GỌI ĐÁNG NGỜ", speech: call.speechAlertText || call.safetyHeadlineVi });
    } else if (state === "UNSURE") {
      alerts.raise({ rank: 1, key: "unsure", title: "Chưa chắc là mặt thật", text: "Nhờ người kia quay mặt sang bên và đưa tay qua trước mặt.", meta, tabTitle: "⚠️ CHƯA CHẮC MẶT THẬT" });
    } else {
      alerts.raise({ rank: 0, title: FACE_VIEW[state][0], text: state === "REAL" ? "Đang ghi âm và chấm mức an toàn." : "Đang soi khuôn mặt.", meta });
    }
  }

  function renderFace() {
    const { state, last } = run;
    const [title, hint, tone] = FACE_VIEW[state];
    const unread = last && !last.ai.used;
    $("meetFaceBanner").className = `verdict-banner ${unread && state !== "FAKE" ? "warn" : tone}`;
    setText("meetFaceTitle", unread ? last.headlineVi : last?.verdict === "NO_FACE" && state === "WAIT" ? last.headlineVi : title);
    setText("meetFaceReason", last ? last.reasonVi : hint);
    setText("meetFaceScore", last?.ai.used && last.verdict !== "NO_FACE" ? `${last.fakeScore}/100` : "Chưa có");
    setText("meetFaceEngine", last?.ai.used ? last.ai.model : last?.ai.error ? `Lỗi ${last.ai.error.httpStatus || last.ai.error.code}` : "Chưa có");
    $("meetFaceSigns").replaceChildren(...(last?.signs ?? []).map((sign) => Object.assign(document.createElement("li"), { textContent: sign })));
    $("btnMeetRecordAnyway").hidden = !(state === "UNSURE" || unread) || run.recording || !run.hasAudio;
  }

  // ------------------------------------------------------------------ Ghi âm và chấm an toàn
  async function startRecording(current) {
    if (current.recording || !current.hasAudio) return;
    current.recording = true;
    const source = current.stream.getAudioTracks()[0];
    const recorder = new MediaRecorder(new MediaStream([source.clone()]), { audioBitsPerSecond: 32_000 });
    current.recorder = recorder;
    current.pieces = [];
    recorder.ondataavailable = (event) => event.data.size && current.pieces.push(event.data);
    recorder.start(5_000);
    app.audioCtrl.stopCapture(); // thẻ 1 có thể đang nghe micro
    app.setCaptureMode("INTERNAL_SYSTEM_AUDIO");
    try {
      await app.audioCtrl.startCapture(new MediaStream([source.clone()]));
      app.updateCaptureUi(true);
    } catch (err) {
      note(`Đang ghi âm, nhưng chưa chấm được mức an toàn: ${err.message}`, "warn");
    }
    setText("meetRecordState", "Đang ghi âm và chấm mức an toàn");
    $("meetRecordDot").classList.add("live");
    renderFace();
  }

  document.addEventListener("call-safety", ({ detail }) => {
    if (!run) return;
    run.call = detail;
    setText("meetSafetyScore", `${detail.safetyMeterScore} / 100`);
    setText("meetSafetyText", detail.safetyHeadlineVi);
    $("meetSafetyFill").style.width = `${Math.max(0, Math.min(100, detail.safetyMeterScore))}%`;
    $("meetSafetyFill").className = `meter-fill ${detail.safetyColorToken ?? "safe"}`;
    publish();
  });

  // ------------------------------------------------------------------ Vòng soi khuôn mặt
  async function checkFace(current, challenge) {
    const shot = await takeSheet(current, challenge ? 1_500 : 700);
    if (!shot || run !== current) return;
    const result = await fetch(API, { method: "POST", headers: app.buildAiHeaders(), body: JSON.stringify({ consent: true, challenge, ...shot }) })
      .then((res) => res.json())
      .catch(() => null);
    if (run !== current) return;
    if (!result?.success) return note(result?.message ?? "Mất kết nối tới máy chủ. Đang thử lại.", "warn");
    current.last = result;
    const before = current.state;
    // Chưa thấy mặt hoặc AI chưa đọc được thì giữ nguyên kết luận cũ.
    if (result.ai.used && result.verdict !== "NO_FACE") {
      current.history.push(result);
      const decision = decideFace(current.history);
      if (decision !== "WAIT") current.state = decision;
    }
    if (current.state === "REAL") await startRecording(current);
    if (run !== current) return;
    renderFace();
    publish({ more: current.state === "FAKE" && before !== "FAKE" });
  }

  async function watch(current) {
    while (run === current) {
      const challenge = current.challenge;
      current.challenge = false;
      await checkFace(current, challenge);
      if (challenge) note(current.last?.challenge === "PASSED" ? "Thử thách: mặt không vỡ khi quay và bị che." : current.last?.challenge === "FAILED" ? "Thử thách: mặt bị vỡ hoặc trượt. Rất có thể là giả." : "Chưa thấy người kia làm thử thách. Nhờ họ làm lại rồi bấm lần nữa.", current.last?.challenge === "PASSED" ? "safe" : "warn");
      const { last } = current;
      const pause = !last?.ai.used ? 30_000 : last.verdict === "NO_FACE" ? 6_000 : RECHECK_MS[current.state];
      // Ngủ từng quãng ngắn để bấm Thử thách hay đổi khóa AI thì chạy ngay.
      for (let slept = 0; slept < pause && run === current && !current.challenge && !current.hurry; slept += 400) await current.clock.wait(400);
      current.hurry = false;
    }
  }

  async function start() {
    if (!navigator.mediaDevices?.getDisplayMedia) return note("Điện thoại không cho trang web quay cuộc gọi. Hãy mở cuộc gọi và trang này bằng Chrome hoặc Edge trên máy tính.", "warn");
    if (!$("chkMeetConsent").checked) {
      note("Báo cho người trong cuộc gọi biết bạn sẽ quay và ghi âm, rồi tích vào ô đồng ý.", "warn");
      $("chkMeetConsent").focus();
      return;
    }
    alerts.unlockSound();
    await alerts.askPermission();
    let stream;
    try {
      const controller = "CaptureController" in window ? new CaptureController() : null;
      stream = await navigator.mediaDevices.getDisplayMedia({
        video: { frameRate: { ideal: 5 }, width: { ideal: 1920 }, height: { ideal: 1080 } },
        audio: { echoCancellation: false, noiseSuppression: false, autoGainControl: false },
        selfBrowserSurface: "exclude",
        surfaceSwitching: "include",
        systemAudio: "include",
        ...(controller ? { controller } : {}),
      });
      try {
        if (alerts.supportsPip() && !alerts.isPipOpen()) controller?.setFocusBehavior("no-focus-change");
      } catch {
        // Quay cả màn hình thì không có thẻ nào để chuyển sang.
      }
    } catch (err) {
      return note(err?.name === "InvalidStateError" ? "Đã nhận quyền thông báo. Bấm Bắt đầu canh lần nữa để chọn thẻ cuộc gọi." : "Bạn chưa chọn thẻ cuộc gọi nào.", "warn");
    }
    stop({ keepRecording: false });
    const video = $("meetVideo");
    video.srcObject = stream;
    await video.play();
    const current = { stream, video, clock: createClock(), history: [], state: "WAIT", last: null, call: null, challenge: false, hurry: false, recording: false, hasAudio: stream.getAudioTracks().length > 0 };
    run = current;
    $("btnNewCallSession").click(); // điểm rủi ro cộng dồn theo phiên, cuộc gọi mới phải tính từ đầu
    app.state.meetActive = true;
    stream.getVideoTracks()[0].addEventListener("ended", () => run === current && stop());
    $("btnMeetStart").disabled = true;
    $("btnMeetStop").disabled = false;
    $("btnMeetChallenge").disabled = false;
    $("meetRecording").hidden = true;
    setText("meetSafetyScore", "Chưa chấm");
    setText("meetSafetyText", "Bắt đầu chấm khi có ghi âm.");
    $("meetSafetyFill").style.width = "0";
    setText("meetRecordState", current.hasAudio ? "Sẽ ghi âm khi thấy mặt thật" : "Không ghi âm được");
    note(current.hasAudio ? (alerts.supportsPip() && !alerts.isPipOpen() ? "Đang canh. Bấm Mở cửa sổ nổi rồi quay lại cuộc gọi." : "Đang canh. Bạn quay lại cuộc gọi được rồi.") : "Bạn chưa bật Chia sẻ âm thanh của thẻ, nên chỉ soi được khuôn mặt. Dừng rồi bắt đầu lại để bật âm thanh.", current.hasAudio ? "safe" : "warn");
    renderFace();
    void watch(current);
  }

  function stop({ keepRecording = true } = {}) {
    const current = run;
    if (!current) return;
    run = null;
    app.state.meetActive = false;
    current.clock.stop();
    app.audioCtrl.stopCapture();
    app.updateCaptureUi(false);
    const { recorder } = current;
    if (recorder && recorder.state !== "inactive") {
      recorder.onstop = () => {
        recorder.stream.getTracks().forEach((track) => track.stop());
        if (keepRecording && current.pieces.length) offerRecording(new Blob(current.pieces, { type: recorder.mimeType }));
      };
      recorder.stop();
    }
    current.stream.getTracks().forEach((track) => track.stop());
    $("meetVideo").srcObject = null;
    alerts.reset();
    $("btnMeetStart").disabled = false;
    $("btnMeetStop").disabled = true;
    $("btnMeetChallenge").disabled = true;
    $("btnMeetRecordAnyway").hidden = true;
    $("meetRecordDot").classList.remove("live");
    setText("meetRecordState", "Đã dừng");
    note("Đã dừng canh.");
  }

  let recordingUrl = "";
  function offerRecording(blob) {
    if (recordingUrl) URL.revokeObjectURL(recordingUrl);
    recordingUrl = URL.createObjectURL(blob);
    $("meetAudio").src = recordingUrl;
    $("linkMeetDownload").href = recordingUrl;
    $("linkMeetDownload").download = `cuoc-goi-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, "-")}.${/mp4/.test(blob.type) ? "m4a" : "webm"}`;
    $("meetRecording").hidden = false;
  }

  // ------------------------------------------------------------------ Nút bấm
  $("formMeetLink").addEventListener("submit", (event) => {
    event.preventDefault();
    const { url, fake } = readMeetLink($("meetLink").value);
    if (url) {
      window.open(url, "_blank", "noopener");
      note("Đã mở Google Meet ở thẻ mới. Vào phòng xong, quay lại đây bấm Bắt đầu canh.", "safe");
    } else note(fake ? "Địa chỉ này không phải Google Meet. Link thật luôn bắt đầu bằng https://meet.google.com/. Đừng mở." : "Dán link dạng https://meet.google.com/abc-defg-hij hoặc mã phòng abc-defg-hij.", fake ? "danger" : "warn");
  });
  $("btnMeetStart").addEventListener("click", () => void start());
  $("btnMeetStop").addEventListener("click", () => stop());
  $("btnMeetChallenge").addEventListener("click", () => {
    if (!run) return;
    run.challenge = true;
    note("Nhờ người kia quay mặt sang bên rồi đưa tay qua trước mặt, ngay bây giờ. Đang chụp trong 5 giây.", "safe");
  });
  $("btnMeetRecordAnyway").addEventListener("click", () => run && void startRecording(run));
  $("btnMeetPip").addEventListener("click", () => {
    if (!alerts.supportsPip()) return note("Trình duyệt này chưa có cửa sổ nổi. Bạn vẫn được báo bằng thông báo và âm thanh.", "warn");
    alerts.openPip({ onStop: stop, backLabel: "Xem chi tiết", name: "TrustShield đang canh cuộc gọi" }).then(() => publish(), () => note("Chưa mở được cửa sổ nổi. Bấm lại lần nữa.", "warn"));
  });
  const renderSound = () => setText("btnMeetSound", alerts.isSoundOn() ? "Âm thanh cảnh báo: Bật" : "Âm thanh cảnh báo: Tắt");
  $("btnMeetSound").addEventListener("click", () => {
    alerts.toggleSound();
    renderSound();
  });
  renderSound();
  // Vừa nhập khóa AI thì soi lại ngay.
  window.TrustShieldAiKey.subscribe(() => run && (run.hurry = true));
})();
