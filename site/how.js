// The interactive "How it works" scene on fatemap.dev.
//
// Plain JavaScript, no build step. index.html loads this file only when the
// section scrolls near the screen, and it loads three.js from ./vendor/, so
// nothing comes from another site. If anything here fails, the page keeps
// showing how-it-works.svg and the written steps.
//
// The vendors, nodes, IP addresses and AS numbers are made up. The IPs and AS
// numbers come from the ranges reserved for documentation (RFC 5737, RFC 5398).

import * as THREE from "./vendor/three.min.js";

const COLOR = {
  bg: 0x0b0e13, idle: 0x3a4557, text: 0xd8dee9,
  amber: 0xf5a524, blue: 0x7aa7ff, red: 0xff5d5d, green: 0x5ad19a,
};

// ---- The example, as data ---------------------------------------------------

// Things in the scene: where they sit, and the step at which FateMap knows them.
const ENDPOINTS = {
  primary: { x: -4.0, name: "Primary" },
  backup1: { x: -0.2, name: "Backup 1" },
  backup2: { x: 4.4, name: "Backup 2" },
};
const NODES = {
  A: { at: [-5.7, 0.9, 1.5], from: 1, hidden: true },
  B: { at: [-2.7, 0.9, 0.2], from: 1, net: "west" },
  C: { at: [0.1, 0.9, -0.5], from: 1, net: "west" },
  D: { at: [4.6, 0.9, 0.0], from: 1, net: "east" },
};
const NETS = {
  west: { x: -1.5, w: 6.4, d: 4.0, asn: "AS64500", racks: 70 },
  east: { x: 4.7, w: 3.4, d: 4.0, asn: "AS64501", racks: 34 },
};
const Y = { endpoint: 5.4, door: 3.6, node: 0.9, net: -2.1 };

// Each link appears at step `from`. `uses` lists what it needs to stay up.
const LINKS = [
  { a: ["endpoint", "primary"], b: ["door", "primary"], from: 0, color: "amber" },
  { a: ["endpoint", "backup1"], b: ["door", "backup1"], from: 0, color: "amber" },
  { a: ["endpoint", "backup2"], b: ["door", "backup2"], from: 0, color: "amber" },
  { a: ["door", "primary"], b: ["node", "A"], from: 1, color: "amber" },
  { a: ["door", "backup1"], b: ["node", "B"], from: 1, color: "amber" },
  { a: ["door", "backup1"], b: ["node", "C"], from: 1, color: "amber" },
  { a: ["door", "backup2"], b: ["node", "D"], from: 1, color: "amber" },
  { a: ["door", "primary"], b: ["node", "B"], from: 2, color: "blue" },
  { a: ["node", "B"], b: ["net", "west"], from: 4, color: "amber" },
  { a: ["node", "C"], b: ["net", "west"], from: 4, color: "amber" },
  { a: ["node", "D"], b: ["net", "east"], from: 4, color: "amber" },
];

// Which vendors stop answering when a network goes down.
const DEPENDS = { primary: "west", backup1: "west", backup2: "east" };

// Text pinned to the scene. `steps` says when each one shows.
const LABELS = [
  { at: ["endpoint", "primary"], text: "Primary", steps: [0, 1, 2, 3, 4, 5], up: 1 },
  { at: ["endpoint", "backup1"], text: "Backup 1", steps: [0, 1, 2, 3, 4, 5], up: 1 },
  { at: ["endpoint", "backup2"], text: "Backup 2", steps: [0, 1, 2, 3, 4, 5], up: 1 },
  { at: ["door", "primary"], text: "CDN", steps: [0], side: 1 },
  { at: ["door", "backup1"], text: "Gateway", steps: [0], side: 1 },
  { at: ["door", "backup2"], text: "Gateway", steps: [0], side: 1 },
  { at: ["node", "A"], text: "Node A", steps: [1, 2] },
  { at: ["node", "B"], text: "Node B", steps: [1], low: true },
  { at: ["node", "B"], text: "Node B, shared", steps: [2], tone: "red", low: true },
  { at: ["node", "C"], text: "Node C", steps: [1, 2] },
  { at: ["node", "D"], text: "Node D", steps: [1, 2] },
  { at: ["node", "A"], text: "Not in gossip", steps: [3], tone: "muted" },
  { at: ["node", "B"], text: "192.0.2.10", steps: [3], low: true },
  { at: ["node", "C"], text: "192.0.2.77", steps: [3] },
  { at: ["node", "D"], text: "198.51.100.20", steps: [3] },
  { at: ["net", "west"], text: "AS64500, Dallas", steps: [4, 5] },
  { at: ["net", "east"], text: "AS64501, Frankfurt", steps: [4, 5] },
];

// Camera for each step: angle around the scene, height, distance, look-at height.
const VIEWS = [
  { yaw: -0.30, high: 5.6, dist: 17.5, lookY: 1.9 },
  { yaw: -0.42, high: 4.6, dist: 17, lookY: 1.8 },
  { yaw: -0.16, high: 4.0, dist: 16.5, lookY: 1.8 },
  { yaw: 0.22, high: 7.6, dist: 17, lookY: 1.4 },
  { yaw: 0.34, high: 6.4, dist: 18.6, lookY: 1.2 },
  { yaw: 0.06, high: 6.2, dist: 18.4, lookY: 1.0 },
];

// ---- Scene ------------------------------------------------------------------

export function start({ canvas, labelBox, onPick = () => {} }) {
  const renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true });
  renderer.setPixelRatio(Math.min(devicePixelRatio || 1, 2));
  const scene = new THREE.Scene();
  scene.fog = new THREE.Fog(COLOR.bg, 20, 42);
  const camera = new THREE.PerspectiveCamera(32, 1, 0.1, 100);
  scene.add(new THREE.HemisphereLight(0xbfd0ff, 0x10141c, 1.5));
  const sun = new THREE.DirectionalLight(0xffe2b0, 2.4);
  sun.position.set(-6, 12, 8);
  scene.add(sun);

  // Same "random" layout on every visit.
  let seed = 14019;
  const rand = () => ((seed = (seed * 16807) % 2147483647) / 2147483647);

  const position = (kind, id) => {
    if (kind === "node") return new THREE.Vector3(...NODES[id].at);
    if (kind === "net") return new THREE.Vector3(NETS[id].x, Y.net, 0);
    return new THREE.Vector3(ENDPOINTS[id].x, Y[kind], 0);
  };

  // Every colored thing registers here, and drifts toward its target each frame.
  const tinted = [];
  const tint = (material, pick) => tinted.push({ material, pick });

  const glowTexture = (() => {
    const c = document.createElement("canvas");
    c.width = c.height = 64;
    const g = c.getContext("2d");
    const fade = g.createRadialGradient(32, 32, 0, 32, 32, 32);
    fade.addColorStop(0, "rgba(255,255,255,.75)");
    fade.addColorStop(0.35, "rgba(255,255,255,.18)");
    fade.addColorStop(1, "rgba(255,255,255,0)");
    g.fillStyle = fade;
    g.fillRect(0, 0, 64, 64);
    return new THREE.CanvasTexture(c);
  })();

  const state = { step: 0, down: null };
  const isDown = (vendor) => state.down !== null && DEPENDS[vendor] === state.down;

  // Endpoints: solid slabs, the only part the customer normally sees.
  for (const id of Object.keys(ENDPOINTS)) {
    const material = new THREE.MeshStandardMaterial({ roughness: 0.45, metalness: 0.1 });
    const box = new THREE.Mesh(new THREE.BoxGeometry(1.9, 0.34, 1.1), material);
    box.position.copy(position("endpoint", id));
    scene.add(box);
    tint(material, () => [isDown(id) ? "red" : state.step === 5 && state.down ? "green" : "text", 1]);
  }

  // Front doors: open frames that traffic passes through.
  for (const id of Object.keys(ENDPOINTS)) {
    const material = new THREE.MeshStandardMaterial({ transparent: true, roughness: 0.6 });
    const ring = new THREE.Mesh(new THREE.TorusGeometry(0.62, 0.055, 10, 4), material);
    ring.rotation.set(Math.PI / 2, 0, Math.PI / 4, "XYZ");
    ring.position.copy(position("door", id));
    scene.add(ring);
    tint(material, () => [isDown(id) ? "red" : state.step === 0 ? "amber" : "idle", 1]);
  }

  // Nodes: the machines that answer. A hidden one is only an outline.
  for (const [id, node] of Object.entries(NODES)) {
    const shape = new THREE.BoxGeometry(0.5, 0.5, 0.5);
    const at = position("node", id);
    const pick = () => {
      if (state.step < node.from) return ["idle", 0.5];
      if (state.down && node.net === state.down) return ["red", 1];
      if (id === "B" && state.step === 2) return ["red", 1];
      if (id === "A" && state.step > 2) return ["idle", 0.8];
      return ["amber", 1];
    };
    if (node.hidden) {
      const line = new THREE.LineBasicMaterial({ transparent: true });
      const outline = new THREE.LineSegments(new THREE.EdgesGeometry(shape), line);
      outline.position.copy(at);
      scene.add(outline);
      tint(line, pick);
    } else {
      const solid = new THREE.MeshStandardMaterial({ transparent: true, roughness: 0.35 });
      const box = new THREE.Mesh(shape, solid);
      box.position.copy(at);
      scene.add(box);
      tint(solid, pick);
      const glow = new THREE.SpriteMaterial({
        map: glowTexture, transparent: true, depthWrite: false, blending: THREE.AdditiveBlending,
      });
      const halo = new THREE.Sprite(glow);
      halo.position.copy(at);
      halo.scale.setScalar(2.6);
      scene.add(halo);
      tint(glow, () => [pick()[0], state.step >= node.from ? 0.75 : 0]);
    }
  }

  // The gossip crowd: every other node in Solana's public list.
  {
    const count = 620;
    const points = new Float32Array(count * 3);
    for (let i = 0; i < count; i++) {
      points[i * 3] = -8 + rand() * 16;
      points[i * 3 + 1] = Y.node + (rand() - 0.5) * 0.5;
      points[i * 3 + 2] = -4.2 + rand() * 7.6;
    }
    const geometry = new THREE.BufferGeometry();
    geometry.setAttribute("position", new THREE.BufferAttribute(points, 3));
    const material = new THREE.PointsMaterial({ size: 0.085, transparent: true, depthWrite: false });
    scene.add(new THREE.Points(geometry, material));
    tint(material, () => (state.step === 3 ? ["blue", 0.95] : ["idle", state.step > 3 ? 0.3 : 0.45]));
  }

  // Hosting networks: floors full of racks. These are what actually fails.
  const floors = {};
  for (const [id, net] of Object.entries(NETS)) {
    const floor = new THREE.Group();
    floor.position.set(net.x, Y.net, 0);
    const known = () => state.step >= 4;
    const slabMaterial = new THREE.MeshStandardMaterial({ transparent: true, roughness: 0.8 });
    const slab = new THREE.Mesh(new THREE.BoxGeometry(net.w, 0.22, net.d), slabMaterial);
    slab.userData.net = id;
    floor.add(slab);
    tint(slabMaterial, () => [state.down === id ? "red" : "idle", known() ? 0.85 : 0.3]);

    const edgeMaterial = new THREE.LineBasicMaterial({ transparent: true });
    floor.add(new THREE.LineSegments(new THREE.EdgesGeometry(slab.geometry), edgeMaterial));
    tint(edgeMaterial, () => [
      !known() ? "idle" : state.down === id ? "red" : id === "west" ? "amber" : "green", known() ? 1 : 0.7,
    ]);

    const rackMaterial = new THREE.MeshStandardMaterial({ transparent: true, roughness: 0.7 });
    const racks = new THREE.InstancedMesh(new THREE.BoxGeometry(0.26, 1, 0.42), rackMaterial, net.racks);
    const m = new THREE.Matrix4();
    const columns = Math.ceil(Math.sqrt((net.racks * net.w) / net.d));
    const rows = Math.ceil(net.racks / columns);
    for (let i = 0; i < net.racks; i++) {
      const h = 0.25 + rand() * 0.6;
      const x = ((i % columns) + 0.5) / columns - 0.5;
      const z = (Math.floor(i / columns) + 0.5) / rows - 0.5;
      m.makeScale(1, h, 1).setPosition(x * (net.w - 0.4), 0.11 + h / 2, z * (net.d - 0.4));
      racks.setMatrixAt(i, m);
    }
    racks.userData.net = id;
    floor.add(racks);
    tint(rackMaterial, () => [state.down === id ? "red" : "idle", known() ? 1 : 0.4]);
    scene.add(floor);
    floors[id] = floor;
  }

  // Links: tubes that grow into place, with packets running along them.
  const packetShape = new THREE.SphereGeometry(0.075, 10, 8);
  const links = LINKS.map((spec) => {
    const a = position(...spec.a);
    const b = position(...spec.b);
    if (spec.b[0] === "net") b.set(a.x, Y.net + 0.1, a.z); // straight down to the floor
    const bend = (a.y - b.y) * 0.45;
    const curve = new THREE.CubicBezierCurve3(
      a, new THREE.Vector3(a.x, a.y - bend, a.z), new THREE.Vector3(b.x, b.y + bend, b.z), b,
    );
    const geometry = new THREE.TubeGeometry(curve, 48, 0.032, 6);
    const material = new THREE.MeshBasicMaterial({ transparent: true });
    scene.add(new THREE.Mesh(geometry, material));
    // Which network this link rests on, so it can go dark with it.
    const net = { node: () => NODES[spec.b[1]].net, net: () => spec.b[1], door: () => DEPENDS[spec.b[1]] }[spec.b[0]]();
    const dead = () => (state.down !== null && net === state.down) || (spec.a[0] === "door" && isDown(spec.a[1]));
    // The getIdentity answer from hidden node A fades once it leads nowhere.
    const stale = () => spec.b[1] === "A" && state.step > 2;
    tint(material, () => [dead() ? "red" : spec.color, dead() ? 0.35 : stale() ? 0.2 : 0.8]);
    const packetMaterial = new THREE.MeshBasicMaterial({ transparent: true });
    tint(packetMaterial, () => [spec.color, dead() || stale() ? 0 : 1]);
    const packets = [0, 0.5].map((offset) => {
      const mesh = new THREE.Mesh(packetShape, packetMaterial);
      mesh.userData.offset = offset + rand() * 0.3;
      scene.add(mesh);
      return mesh;
    });
    return { spec, curve, geometry, packets, dead, grown: 0, total: geometry.index.count };
  });

  // Labels are ordinary HTML placed over the canvas, so they stay sharp.
  const labels = LABELS.map((spec) => {
    const el = document.createElement("span");
    el.textContent = spec.text;
    if (spec.tone) el.dataset.tone = spec.tone;
    labelBox.append(el);
    const at = position(...spec.at);
    if (spec.at[0] === "net") at.set(at.x, Y.net - 0.1, NETS[spec.at[1]].d / 2);
    return { spec, el, at };
  });

  // ---- Moving the camera ------------------------------------------------------

  const view = { ...VIEWS[0], yaw: -1.1 };
  let dragYaw = 0;
  let width = 1;
  let height = 1;

  function resize() {
    width = canvas.clientWidth || 1;
    height = canvas.clientHeight || 1;
    renderer.setSize(width, height, false);
    camera.aspect = width / height;
    camera.updateProjectionMatrix();
    draw(0);
  }

  function placeCamera() {
    // On narrow screens, step back until the whole width of the scene fits.
    const back = view.dist * Math.max(1, 1.36 / camera.aspect);
    const yaw = view.yaw + dragYaw;
    camera.position.set(Math.sin(yaw) * back, view.lookY + view.high * (back / view.dist), Math.cos(yaw) * back);
    camera.lookAt(-0.3, view.lookY, 0);
    scene.fog.near = back;
    scene.fog.far = back + 20;
  }

  const point = new THREE.Vector3();
  function placeLabels() {
    for (const { spec, el, at } of labels) {
      const show = spec.steps.includes(state.step);
      el.classList.toggle("on", show);
      if (!show) continue;
      if (spec.at[0] === "net") at.y = floors[spec.at[1]].position.y - 0.1;
      point.copy(at).project(camera);
      const narrow = width < 520;
      const half = el.offsetWidth / 2;
      let x = ((point.x + 1) / 2) * width;
      let y = ((1 - point.y) / 2) * height + (spec.up ? -26 : 26);
      if (spec.low && narrow) y += 18;
      if (spec.side && !narrow) { y -= 26; x += half + 0.055 * width; }
      x = Math.min(Math.max(x, half + 4), width - half - 4);
      el.style.transform = `translate(${x.toFixed(1)}px, ${y.toFixed(1)}px) translate(-50%, -50%)`;
    }
    for (const id of Object.keys(ENDPOINTS)) {
      const label = labels.find((l) => l.spec.at[0] === "endpoint" && l.spec.at[1] === id);
      const status = state.down === null ? "" : isDown(id) ? "down" : "up";
      if (label.el.dataset.status !== status) {
        label.el.dataset.status = status;
        label.el.textContent = ENDPOINTS[id].name + (status && ` ${status}`);
      }
    }
  }

  // ---- Frame loop -------------------------------------------------------------

  const wanted = new THREE.Color();
  let clock = 0;

  // Start every material at its first color, so nothing flashes white.
  for (const { material, pick } of tinted) {
    const [name, opacity] = pick();
    material.color.set(COLOR[name]);
    material.opacity = opacity;
  }

  function draw(dt) {
    clock += dt;
    // `ease` is how far to move toward the target this frame.
    const ease = 1 - Math.exp(-dt * 4.5);
    const goal = VIEWS[state.step];
    const cameraEase = 1 - Math.exp(-dt * 2.4);
    for (const key of Object.keys(goal)) view[key] += (goal[key] - view[key]) * cameraEase;

    for (const { material, pick } of tinted) {
      const [name, opacity] = pick();
      material.color.lerp(wanted.set(COLOR[name]), ease);
      material.opacity += (opacity - material.opacity) * ease;
    }
    for (const [id, floor] of Object.entries(floors)) {
      const sunk = state.down === id;
      floor.position.y += (Y.net - (sunk ? 0.9 : 0) - floor.position.y) * ease;
      floor.rotation.z += ((sunk ? -0.07 : 0) - floor.rotation.z) * ease;
    }
    for (const link of links) {
      const cut = link.spec.b[0] === "net" && link.dead();
      const target = state.step >= link.spec.from && !cut ? 1 : 0;
      link.grown += Math.sign(target - link.grown) * Math.min(Math.abs(target - link.grown), dt * 1.4);
      link.geometry.setDrawRange(0, Math.floor((link.grown * link.total) / 36) * 36);
      for (const packet of link.packets) {
        const t = (clock * 0.32 + packet.userData.offset) % 1;
        packet.visible = t < link.grown && link.grown > 0;
        if (packet.visible) link.curve.getPoint(t, packet.position);
      }
    }
    placeCamera();
    renderer.render(scene, camera);
    placeLabels();
  }

  // Run only while the diagram is on screen and the tab is in front.
  let onScreen = false;
  let frame = 0;
  let last = 0;
  function tick(now) {
    // The first frame's time can be earlier than `last`. Never step backward.
    draw(Math.min(Math.max((now - last) / 1000, 0), 0.05));
    last = now;
    frame = requestAnimationFrame(tick);
  }
  function run() {
    const should = onScreen && !document.hidden;
    if (should && !frame) {
      last = performance.now();
      frame = requestAnimationFrame(tick);
    } else if (!should && frame) {
      cancelAnimationFrame(frame);
      frame = 0;
    }
  }
  new IntersectionObserver((entries) => {
    onScreen = entries[entries.length - 1].isIntersecting;
    run();
  }).observe(canvas);
  document.addEventListener("visibilitychange", run);
  new ResizeObserver(resize).observe(canvas);

  // ---- Pointer: drag to turn, click a network to take it down -------------------

  let grab = null;
  canvas.addEventListener("pointerdown", (e) => {
    grab = { x: e.clientX, y: e.clientY, yaw: dragYaw, moved: false };
    canvas.setPointerCapture(e.pointerId);
  });
  canvas.addEventListener("pointermove", (e) => {
    if (!grab) return;
    if (Math.abs(e.clientX - grab.x) > 5) grab.moved = true;
    dragYaw = Math.max(-1.1, Math.min(1.1, grab.yaw - ((e.clientX - grab.x) / width) * 2.6));
  });
  canvas.addEventListener("pointercancel", () => { grab = null; });
  canvas.addEventListener("pointerup", (e) => {
    const click = grab && !grab.moved && Math.abs(e.clientY - grab.y) < 6;
    grab = null;
    if (!click || state.step !== 5) return;
    const box = canvas.getBoundingClientRect();
    const mouse = new THREE.Vector2(
      ((e.clientX - box.left) / box.width) * 2 - 1, 1 - ((e.clientY - box.top) / box.height) * 2,
    );
    const ray = new THREE.Raycaster();
    ray.setFromCamera(mouse, camera);
    const hit = ray.intersectObjects(Object.values(floors), true).find((h) => h.object.userData.net);
    if (hit) onPick(hit.object.userData.net);
  });

  resize();
  return {
    show(step, down = null) {
      state.step = step;
      state.down = down;
      dragYaw = 0;
    },
  };
}
