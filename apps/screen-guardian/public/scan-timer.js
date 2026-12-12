// Nhịp hẹn giờ chạy trong Worker: trình duyệt làm chậm bộ hẹn giờ của thẻ nền, nhưng không làm chậm Worker.
let timer = 0;
onmessage = ({ data }) => {
  clearInterval(timer);
  if (data.everyMs) timer = setInterval(() => postMessage("tick"), data.everyMs);
};
