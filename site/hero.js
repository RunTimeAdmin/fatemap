// "Pick a backup": the interactive wall at the top of the page.
// The vendors, nodes and AS numbers are invented. Change the example in WIRES.
const game = document.getElementById("game");
const svg = game.querySelector(".room");
const say = game.querySelector(".ask");
const plates = Object.fromEntries([...game.querySelectorAll(".plate")].map((el) => [el.dataset.id, el]));
const calm = matchMedia("(prefers-reduced-motion: reduce)");

// Which node each plate's cable leads to. Nodes 1 and 2 sit in the network that fails.
const WIRES = {
  p: { node: 1, color: "#ffffff" },
  a: { node: 2, color: "#4da3ff" },
  b: { node: 3, color: "#ff8fc7" },
  c: { node: 1, color: "#b9e34b" },
};
const FAILS = (id) => WIRES[id].node < 3;
const ENDING = {
  a: ["Both dark.", "Vendor A runs its own node, in the same network as your primary."],
  b: ["Vendor B still answers.", "Different network, and nothing on the label said so."],
  c: ["Both dark.", "Vendor C's cable led to the same node as your primary."],
};

const state = { open: false, pick: null, seen: new Set(), down: false };
let timers = [];
const later = (ms, fn) => timers.push(setTimeout(fn, calm.matches ? 0 : ms));
const tell = (bold, rest) => {
  say.querySelector("b").textContent = bold;
  say.querySelector("span").textContent = rest;
};

const BAR = 46; // where the wall ends and the shutter housing begins
let shutter;

function draw(growing) {
  const W = svg.clientWidth, H = svg.clientHeight, narrow = W < 640;
  const left = (el) => { const r = el.getBoundingClientRect(), s = svg.getBoundingClientRect(); return r.left - s.left + r.width / 2; };
  const x = Object.fromEntries(Object.entries(plates).map(([id, el]) => [id, left(el)]));
  const edge = Math.max(16, (W - 1192) / 2), span = W - edge * 2, gap = narrow ? 12 : 56;
  // Two cabinets: the network that fails is the wide one.
  const nets = [
    { x: edge, w: span * 0.6 - gap / 2, name: "AS64500", down: state.down },
    { x: edge + span * 0.6 + gap / 2, w: span * 0.4 - gap / 2, name: "AS64501", down: false },
  ];
  const top = BAR + (narrow ? 104 : 122), unit = 36;
  const half = nets[0].w / 2;
  const nodes = {
    1: { x: nets[0].x + 10, w: half - 15, net: nets[0] },
    2: { x: nets[0].x + half + 5, w: half - 15, net: nets[0] },
    3: { x: nets[1].x + 10, w: nets[1].w - 20, net: nets[1] },
  };
  const portX = (id) => {
    const n = nodes[WIRES[id].node];
    if (id === "p") return Math.min(Math.max(x.p, n.x + 14), n.x + n.w - 40); // straight down
    return n.x + n.w * (id === "c" ? 0.78 : 0.5);
  };
  let out = `<defs><clipPath id="hole"><rect x="0" y="${BAR}" width="${W}" height="${H - BAR}"/></clipPath>
    <linearGradient id="fade" gradientUnits="userSpaceOnUse" x1="0" y1="${BAR}" x2="0" y2="${BAR + 70}"><stop offset="0" stop-color="#5a4e39"/><stop offset="1" stop-color="#5a4e39" stop-opacity="0"/></linearGradient></defs>
    <rect y="${BAR}" width="${W}" height="${H - BAR}" fill="#110d07"/>`;

  for (const net of nets) {
    out += `<rect x="${net.x}" y="${top - 12}" width="${net.w}" height="${H}" rx="6" fill="${net.down ? "#2b0c0a" : "#241d12"}" stroke="${net.down ? "#ff5d5d" : "#6b5c42"}" stroke-width="2"/>`;
    // Neighbours in the rack: other people's machines, on the same network.
    const cols = net === nets[0] ? [nodes[1], nodes[2]] : [nodes[3]];
    for (const c of cols) for (let r = 1; r < 3; r++) {
      const y = top + r * (unit + 6);
      out += `<rect x="${c.x}" y="${y}" width="${c.w}" height="${unit}" rx="3" fill="${net.down ? "#1c0b08" : "#33291a"}"/>`;
      const lights = Math.floor((c.w - 24) / 14);
      for (let i = 0; i < lights; i++) {
        const lit = (i * 7 + r * 5 + Math.round(c.x)) % 5 < 2;
        out += `<circle cx="${c.x + 16 + i * 14}" cy="${y + unit / 2}" r="2.6" fill="${net.down ? "#4a1a16" : lit ? "#f5a524" : "#57482e"}"/>`;
      }
    }
    out += `<rect x="${net.x + 1}" y="${H - 40}" width="${net.w - 2}" height="40" fill="${net.down ? "#ff5d5d" : "#6b5c42"}"/>
      <text x="${net.x + 14}" y="${H - 14}" font-size="${narrow ? 14 : 17}" fill="${net.down ? "#1a0606" : "#fff"}">${net.down ? `${net.name} is down` : narrow ? net.name : `Hosting network ${net.name}`}</text>`;
  }
  for (const [n, node] of Object.entries(nodes)) {
    const used = ["p", ...state.seen].some((id) => WIRES[id].node === Number(n));
    out += `<rect x="${node.x}" y="${top}" width="${node.w}" height="${unit}" rx="3" fill="${node.net.down ? "#57201c" : used ? "#f5a524" : "#57482e"}"/>
      <text x="${node.x + 10}" y="${top + 24}" font-size="${narrow ? 14 : 16}" fill="${node.net.down ? "#ffb9b4" : used ? "#17120a" : "#d8cfbf"}">Node ${n}</text>`;
  }
  const order = ["a", "b", "c", "p"].sort((m, n) => (m === state.pick) - (n === state.pick));
  for (const id of order) {
    const known = id === "p" || state.seen.has(id);
    if (!known) { out += `<path class="wire" d="M${x[id]} ${BAR}v70" stroke="url(#fade)" stroke-width="9"/>`; continue; }
    const px = portX(id), drop = top - BAR, dead = state.down && FAILS(id);
    const d = `M${x[id]} ${BAR - 4}C${x[id]} ${BAR + drop * 0.95} ${px} ${BAR + drop * 0.1} ${px} ${top - 2}`;
    const old = id !== "p" && id !== state.pick;
    const grow = growing && id === state.pick ? " grow" : "";
    out += `<g opacity="${old ? 0.3 : 1}"><path class="wire${grow}" pathLength="1" d="${d}" stroke="#000" stroke-width="13"/>
      <path class="wire${grow}" pathLength="1" d="${d}" stroke="${dead ? "#6b6255" : WIRES[id].color}" stroke-width="8"/>
      ${dead || old || grow ? "" : `<path class="flow" d="${d}" stroke-opacity="${id === "p" ? 0 : 0.9}"/>`}
      <rect x="${px - 9}" y="${top - 12}" width="18" height="14" rx="2" fill="${dead ? "#6b6255" : WIRES[id].color}" stroke="#000" stroke-width="2"/></g>`;
  }
  // The roller shutter that hides all of it.
  let slats = "";
  for (let y = BAR; y < H; y += 22) slats += `<rect y="${y}" width="${W}" height="22" fill="#d98c12"/><rect y="${y + 18}" width="${W}" height="4" fill="#a86805"/><rect y="${y}" width="${W}" height="3" fill="#ffc25c"/>`;
  out += `<g clip-path="url(#hole)"><g class="shutter">${slats}
    <rect x="${W / 2 - (narrow ? 130 : 190)}" y="${BAR + 100}" width="${narrow ? 260 : 380}" height="58" rx="4" fill="#17120a"/>
    <text x="${W / 2}" y="${BAR + 135}" text-anchor="middle" font-size="${narrow ? 15 : 20}" fill="#fff">Where the cables go: not disclosed</text></g></g>`;
  for (const id of Object.keys(WIRES)) {
    out += `<path class="wire" d="M${x[id]} 4V${BAR}" stroke="#17120a" stroke-width="13"/><path class="wire" d="M${x[id]} 4V${BAR}" stroke="${state.down && FAILS(id) && (id === "p" || state.seen.has(id)) ? "#6b6255" : WIRES[id].color}" stroke-width="8"/>`;
  }
  out += `<rect y="${BAR - 8}" width="${W}" height="14" fill="#17120a"/>`;
  const wasOpen = shutter?.dataset.open === "1";
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  svg.innerHTML = out;
  shutter = svg.querySelector(".shutter");
  const place = () => { shutter.style.transform = state.open ? `translateY(${-H}px)` : "none"; };
  if (state.open && !wasOpen) { shutter.getBoundingClientRect(); requestAnimationFrame(place); } else { shutter.style.transition = "none"; place(); }
  shutter.dataset.open = state.open ? "1" : "";
  for (const [id, el] of Object.entries(plates)) {
    el.classList.toggle("dark", state.down && FAILS(id) && (id === "p" || id === state.pick));
    if (id !== "p") el.setAttribute("aria-pressed", String(id === state.pick));
  }
}

function choose(id) {
  timers.forEach(clearTimeout);
  timers = [];
  const first = !state.open;
  Object.assign(state, { open: true, pick: id, down: false });
  state.seen.add(id);
  draw(true);
  tell(`Following ${plates[id].querySelector("b").textContent}'s cable.`, "");
  later(first ? 2100 : 1600, () => {
    state.down = true;
    draw(false);
    const [bold, rest] = ENDING[id];
    const left = 3 - state.seen.size;
    tell(bold, `${rest} ${left ? "Try another." : "Only B would have saved you."}`);
  });
}
for (const [id, el] of Object.entries(plates)) if (id !== "p") el.addEventListener("click", () => choose(id));
let lastW = 0;
new ResizeObserver(() => { if (svg.clientWidth !== lastW) { lastW = svg.clientWidth; draw(false); } }).observe(svg);
document.fonts?.ready.then(() => draw(false));
