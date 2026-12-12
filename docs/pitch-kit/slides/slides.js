(() => {
  "use strict";

  const slides = Array.from(document.querySelectorAll(".slide"));
  const total = slides.length;
  let current = 0;

  // 5-minute presenter countdown timer (300 seconds)
  let remainingSec = 300;
  let timerId = null;

  const els = {
    deckViewport: document.getElementById("deckViewport"),
    btnPrev: document.getElementById("btnPrev"),
    btnNext: document.getElementById("btnNext"),
    hudCounter: document.getElementById("hudCounter"),
    btnGrid: document.getElementById("btnGrid"),
    btnNotes: document.getElementById("btnNotes"),
    btnFull: document.getElementById("btnFull"),
    btnPrint: document.getElementById("btnPrint"),
    notesDrawer: document.getElementById("notesDrawer"),
    timerDisplay: document.getElementById("timerDisplay"),
    btnTimerToggle: document.getElementById("btnTimerToggle"),
    btnTimerReset: document.getElementById("btnTimerReset"),
    notesSlideTitle: document.getElementById("notesSlideTitle"),
    notesContent: document.getElementById("notesContent"),
    gridModal: document.getElementById("gridModal"),
    btnCloseGrid: document.getElementById("btnCloseGrid"),
    thumbGrid: document.getElementById("thumbGrid"),
  };

  function fitViewport() {
    const scaleX = (window.innerWidth - 24) / 1280;
    const scaleY = (window.innerHeight - 68) / 720;
    const scale = Math.max(0.25, Math.min(scaleX, scaleY));
    els.deckViewport.style.transform = "scale(" + scale.toFixed(4) + ")";
  }

  function formatTime(sec) {
    const m = Math.floor(sec / 60);
    const s = sec % 60;
    return String(m).padStart(2, "0") + ":" + String(s).padStart(2, "0");
  }

  function renderTimer() {
    els.timerDisplay.textContent = formatTime(remainingSec);
    els.timerDisplay.style.color = remainingSec <= 30 ? "#F87171" : remainingSec <= 90 ? "#FBBF24" : "#7EB2FF";
  }

  function renderSlide(idx) {
    current = Math.max(0, Math.min(total - 1, idx));
    slides.forEach((s, i) => s.classList.toggle("active", i === current));
    els.hudCounter.textContent = (current + 1) + " / " + total;
    const active = slides[current];
    els.notesSlideTitle.textContent = "Slide " + (current + 1) + ": " + (active.dataset.title || "");
    els.notesContent.textContent = active.dataset.note || "Không có ghi chú.";
    if (window.location.hash !== "#slide-" + (current + 1)) {
      history.replaceState(null, "", "#slide-" + (current + 1));
    }
    updateGridHighlight();
  }

  function buildGrid() {
    els.thumbGrid.innerHTML = "";
    slides.forEach((s, i) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "thumb-card" + (i === current ? " current" : "");
      btn.dataset.idx = String(i);
      const num = document.createElement("div");
      num.className = "thumb-num mono";
      num.textContent = "SLIDE " + String(i + 1).padStart(2, "0");
      const title = document.createElement("div");
      title.className = "thumb-title";
      title.textContent = s.dataset.title || ("Slide " + (i + 1));
      btn.appendChild(num);
      btn.appendChild(title);
      btn.addEventListener("click", () => {
        renderSlide(i);
        els.gridModal.classList.remove("open");
      });
      els.thumbGrid.appendChild(btn);
    });
  }

  function updateGridHighlight() {
    for (const card of els.thumbGrid.querySelectorAll(".thumb-card")) {
      card.classList.toggle("current", Number(card.dataset.idx) === current);
    }
  }

  function toggleFullscreen() {
    if (!document.fullscreenElement) {
      document.documentElement.requestFullscreen?.().catch(() => {});
    } else {
      document.exitFullscreen?.().catch(() => {});
    }
  }

  els.btnPrev.addEventListener("click", () => renderSlide(current - 1));
  els.btnNext.addEventListener("click", () => renderSlide(current + 1));
  els.btnGrid.addEventListener("click", () => els.gridModal.classList.toggle("open"));
  els.btnCloseGrid.addEventListener("click", () => els.gridModal.classList.remove("open"));
  els.btnNotes.addEventListener("click", () => els.notesDrawer.classList.toggle("open"));
  els.btnFull.addEventListener("click", toggleFullscreen);
  els.btnPrint.addEventListener("click", () => window.print());

  els.btnTimerToggle.addEventListener("click", () => {
    if (timerId !== null) {
      clearInterval(timerId);
      timerId = null;
      els.btnTimerToggle.textContent = "Tiếp tục";
      return;
    }
    els.btnTimerToggle.textContent = "Tạm dừng";
    timerId = setInterval(() => {
      if (remainingSec > 0) {
        remainingSec -= 1;
        renderTimer();
      } else {
        clearInterval(timerId);
        timerId = null;
        els.btnTimerToggle.textContent = "Hết giờ";
      }
    }, 1000);
  });

  els.btnTimerReset.addEventListener("click", () => {
    if (timerId !== null) {
      clearInterval(timerId);
      timerId = null;
    }
    remainingSec = 300;
    els.btnTimerToggle.textContent = "Bắt đầu";
    renderTimer();
  });

  document.addEventListener("keydown", (e) => {
    if (e.target && (e.target.tagName === "INPUT" || e.target.tagName === "TEXTAREA")) return;
    const key = e.key;
    if (key === "ArrowRight" || key === " " || key === "PageDown") {
      e.preventDefault();
      renderSlide(current + 1);
    } else if (key === "ArrowLeft" || key === "PageUp") {
      e.preventDefault();
      renderSlide(current - 1);
    } else if (key === "f" || key === "F") {
      e.preventDefault();
      toggleFullscreen();
    } else if (key === "g" || key === "G") {
      e.preventDefault();
      els.gridModal.classList.toggle("open");
    } else if (key === "s" || key === "S") {
      e.preventDefault();
      els.notesDrawer.classList.toggle("open");
    } else if (key === "Escape") {
      els.gridModal.classList.remove("open");
      els.notesDrawer.classList.remove("open");
    }
  });

  window.addEventListener("resize", fitViewport);

  // Boot from hash if present (#slide-5)
  const hashMatch = window.location.hash.match(/^#slide-(\d+)$/);
  const startIdx = hashMatch ? Number(hashMatch[1]) - 1 : 0;
  buildGrid();
  renderTimer();
  renderSlide(startIdx);
  fitViewport();
})();
