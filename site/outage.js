// August 12, 2026, to scale: 1,000 squares, each 0.1% of staked SOL.
const LOST = 288.3, HALT = 333.4, TOTAL = 1000;
const canvas = document.querySelector(".field canvas");
const again = document.querySelector(".replay");
const calm = matchMedia("(prefers-reduced-motion: reduce)");
const pen = canvas.getContext("2d");
// A fixed shuffle, so squares don't go dark in a neat row.
const when = Array.from({ length: 289 }, (_, i) => ((i * 7919) % 289) / 289);
let progress = 0, frame = 0;

function draw() {
  const W = canvas.clientWidth, tall = W < 640;
  // Wide screens fill column by column, phones row by row, so the halt line is always straight.
  const across = tall ? 25 : 50, down = TOTAL / across, run = tall ? across : down;
  const cell = W / across, head = 34, H = cell * down + head;
  const dpr = Math.min(devicePixelRatio || 1, 2);
  canvas.style.height = `${H}px`;
  canvas.width = W * dpr; canvas.height = H * dpr;
  pen.setTransform(dpr, 0, 0, dpr, 0, 0);
  const pad = Math.max(1, cell * 0.09), size = cell - pad * 2;
  for (let i = 0; i < TOTAL; i++) {
    const a = Math.floor(i / run), b = i % run;
    const x = (tall ? b : a) * cell + pad, y = (tall ? a : b) * cell + head + pad;
    const off = i < Math.round(LOST) && progress > when[i];
    pen.fillStyle = off ? "#4a1512" : "#f5a524";
    pen.fillRect(x, y, size, size);
    if (off) { pen.strokeStyle = "#ff5d5d"; pen.lineWidth = 1; pen.strokeRect(x + 0.5, y + 0.5, size - 1, size - 1); }
  }
  const at = (HALT / run) * cell;
  pen.fillStyle = "#fff";
  pen.strokeStyle = "#110d07"; pen.lineWidth = 4;
  pen.font = `650 ${tall ? 15 : 17}px Archivo, sans-serif`;
  if (tall) {
    pen.strokeRect(0, head + at - 2, W, 4); pen.fillRect(0, head + at - 2, W, 4);
    pen.fillText("White line: finality stops, 33.34%", 0, 20);
  } else {
    pen.strokeRect(at - 2, 0, 4, H); pen.fillRect(at - 2, 0, 4, H);
    pen.fillText("Finality stops here, 33.34%", at + 12, 18);
    pen.fillStyle = "#ff8d88"; pen.fillText(progress ? "Offline, 28.83%" : "", 0, 18);
  }
}
function play() {
  cancelAnimationFrame(frame);
  const start = performance.now();
  const tick = (now) => {
    progress = calm.matches ? 1 : Math.min(1, Math.max(0, (now - start - 500) / 2200));
    draw();
    if (progress < 1) frame = requestAnimationFrame(tick);
    else again.hidden = calm.matches;
  };
  frame = requestAnimationFrame(tick);
}
new ResizeObserver(draw).observe(canvas.parentElement);
const seen = new IntersectionObserver((es) => { if (es.some((e) => e.isIntersecting)) { seen.disconnect(); play(); } }, { threshold: 0.45 });
seen.observe(canvas);
again.addEventListener("click", play);
