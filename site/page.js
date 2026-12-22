// Swap the still picture for the 3D view, but only when it will work and is welcome.
const demo = document.getElementById("how-demo");
const canvas = demo.querySelector("canvas");
const steps = [...demo.querySelectorAll("li")];
const walk = demo.querySelector(".walk");
const [back, next] = walk.querySelectorAll("button");
const cuts = [...demo.querySelectorAll("[data-net]")];
const verdict = demo.querySelector(".verdict");
const calmed = matchMedia("(prefers-reduced-motion: reduce)");
const VERDICTS = {
  none: "Nothing is down yet.",
  west: "The primary and Backup 1 went down together. Only Backup 2 still answers.",
  east: "Backup 2 is down. The primary and Backup 1 still answer, both from AS64500.",
};
let scene, step = 0, down = null;

function show() {
  steps.forEach((li, i) => li.classList.toggle("now", i === step));
  cuts.forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.net === down)));
  verdict.textContent = VERDICTS[down ?? "none"];
  walk.querySelector("span").textContent = `${step + 1} of ${steps.length}`;
  back.disabled = step === 0;
  next.textContent = step === steps.length - 1 ? "Start over" : "Next";
  scene.show(step, down);
}
function cut(net) { down = down === net ? null : net; show(); }

async function load() {
  try {
    const { start } = await import("./how.js");
    canvas.hidden = false;
    demo.classList.add("live");
    scene = start({ canvas, labelBox: demo.querySelector(".tags"), onPick: cut });
    walk.hidden = false;
    demo.querySelector(".cut").hidden = false;
    show();
  } catch (error) {
    // No WebGL, or a file didn't load: keep the picture and the written steps.
    canvas.hidden = true;
    demo.classList.remove("live");
    console.info("3D view unavailable, showing the picture instead.", error);
  }
}
walk.addEventListener("click", (e) => {
  const go = Number(e.target.dataset?.go);
  if (!go) return;
  step = (step + go + steps.length) % steps.length;
  down = null;
  show();
});
cuts.forEach((b) => b.addEventListener("click", () => cut(b.dataset.net)));

if (!calmed.matches) {
  const near = new IntersectionObserver((entries) => {
    if (!entries.some((e) => e.isIntersecting)) return;
    near.disconnect();
    load();
  }, { rootMargin: "600px" });
  near.observe(demo);
}
