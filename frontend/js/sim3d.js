/*
 * sim3d.js - the three 3D simulations, drawn by hand on <canvas>.
 *
 *   1. Attack simulator page    : login attempts flying to the server
 *   2. Threat intelligence page : the max heap as a 3D tree
 *   3. Blocked IPs page         : the circular queue of bans as a 3D ring
 *
 * RULE: like app.js, this file only DISPLAYS what the C program computed. It
 * reads the variable `state` (the last /api/state answer) and detects nothing.
 *
 * How 3D works here, without any library:
 *   1. every object has a position (x, y, z);
 *   2. project() turns it around with sin/cos, then divides by the distance,
 *      so far things become smaller (perspective);
 *   3. draw far things first, near things last (painter's algorithm).
 */
"use strict";

const COLOR = { quiet: "#64748B", low: "#38BDF8", warn: "#F59E0B", bad: "#EF4444", ok: "#22C55E", line: "#273449", text: "#E2E8F0", muted: "#94A3B8" };
const camera = { turn: 0.5, tilt: 0.4 };          // changed by dragging the mouse
const stillMode = matchMedia("(prefers-reduced-motion: reduce)").matches;
let dragging = false;

/* ---------------- small 3D engine ---------------- */

// One frame of one canvas: collects shapes, then paints them far to near.
class Scene {
  // distance: how far away the viewer is; centerY: the height shown in the middle
  constructor(canvas, distance, centerY) {
    Object.assign(this, prepareCanvas(canvas));   // ctx, width, height (from app.js)
    this.distance = distance; this.centerY = centerY;
    this.zoom = Math.min(this.height * 1.5, this.width * 1.1);     // fits narrow screens too
    this.shapes = [];
  }

  // 3D point -> { x, y } on the canvas, scale (size factor), depth (distance)
  project([x, y, z]) {
    const sinT = Math.sin(camera.turn), cosT = Math.cos(camera.turn);
    const sinU = Math.sin(camera.tilt), cosU = Math.cos(camera.tilt);
    y -= this.centerY;
    const x1 = x * cosT - z * sinT, z1 = x * sinT + z * cosT;      // turn left/right
    const y1 = y * cosU - z1 * sinU, z2 = y * sinU + z1 * cosU;    // tilt up/down
    const depth = this.distance - z2;
    const scale = this.zoom / depth;                               // perspective
    return { x: this.width / 2 + x1 * scale, y: this.height / 2 - y1 * scale, scale, depth };
  }

  line(a, b, color, width = 1) {
    const p = this.project(a), q = this.project(b);
    this.shapes.push({ depth: (p.depth + q.depth) / 2 + 0.3, paint: (ctx) => {
      ctx.strokeStyle = color; ctx.lineWidth = width;
      ctx.beginPath(); ctx.moveTo(p.x, p.y); ctx.lineTo(q.x, q.y); ctx.stroke();
    } });
  }

  ball(position, radius, color) {
    const p = this.project(position), r = radius * p.scale;
    this.shapes.push({ depth: p.depth, paint: (ctx) => {
      const light = ctx.createRadialGradient(p.x - r * 0.35, p.y - r * 0.4, r * 0.1, p.x, p.y, r);
      light.addColorStop(0, "#FFFFFF"); light.addColorStop(0.3, color); light.addColorStop(1, "#0B1120");
      ctx.fillStyle = light;
      ctx.beginPath(); ctx.arc(p.x, p.y, r, 0, 2 * Math.PI); ctx.fill();
    } });
  }

  // Upright box standing on (x, base, z); `angle` turns it around its own axis.
  box([x, base, z], size, height, angle, color) {
    const corners = [0, 1, 2, 3].map((i) => {
      const a = angle + Math.PI / 4 + i * Math.PI / 2;
      return [x + size * Math.cos(a), z + size * Math.sin(a)];
    });
    const at = (i, y) => this.project([corners[i % 4][0], y, corners[i % 4][1]]);
    const top = base + height;
    const faces = [0, 1, 2, 3].map((i) => [at(i, base), at(i + 1, base), at(i + 1, top), at(i, top)]);
    faces.push([0, 1, 2, 3].map((i) => at(i, top)));
    const average = (f) => f.reduce((sum, p) => sum + p.depth, 0) / 4;
    const order = faces.map((f, i) => ({ f, shade: [0.45, 0.25, 0.45, 0.25, 0][i] })).sort((a, b) => average(b.f) - average(a.f));
    this.shapes.push({ depth: this.project([x, base + height / 2, z]).depth, paint: (ctx) => {
      for (const { f, shade } of order) {
        ctx.beginPath(); f.forEach((p) => ctx.lineTo(p.x, p.y)); ctx.closePath();
        ctx.fillStyle = color; ctx.fill();
        ctx.fillStyle = `rgba(11, 17, 32, ${shade})`; ctx.fill();
        ctx.strokeStyle = "rgba(11, 17, 32, 0.6)"; ctx.lineWidth = 1; ctx.stroke();
      }
    } });
  }

  // Text is painted last (depth -1), so shapes never cover it.
  text(position, message, color, below = 0) {
    const p = this.project(position);
    this.shapes.push({ depth: -1, paint: (ctx) => {
      ctx.textAlign = "center"; ctx.lineWidth = 3; ctx.strokeStyle = "#0B1120"; ctx.fillStyle = color;
      ctx.strokeText(message, p.x, p.y + below); ctx.fillText(message, p.x, p.y + below);
    } });
  }

  ring(radius, y, color) {
    const point = (i) => [radius * Math.cos(i * Math.PI / 24), y, radius * Math.sin(i * Math.PI / 24)];
    for (let i = 0; i < 48; i++) this.line(point(i), point(i + 1), color);
  }

  paint() { this.shapes.sort((a, b) => b.depth - a.depth).forEach((s) => s.paint(this.ctx)); }
}

/* ---------------- 1. attack simulation ---------------- */

const packets = [];            // login attempts in flight: { ip, color, blocked, start }
let lastProcessed = null;      // how many events we had already seen
const FLIGHT_MS = 900;

function eventColor(e) {
  if (e.blocked || e.label === "Blocked now") return COLOR.bad;
  return e.status === "FAILED" ? COLOR.warn : COLOR.ok;
}

// Compare the event counter with the previous one; each new event is a packet.
function launchPackets(now) {
  const processed = state.counters.total_attempts;   // simulated and real logins
  const fresh = lastProcessed === null ? 0 : Math.min(40, Math.max(0, processed - lastProcessed));
  lastProcessed = processed;
  state.events.slice(0, fresh).reverse().forEach((e, i) =>
    packets.push({ ip: e.ip, color: eventColor(e), blocked: e.blocked, start: now + i * 1000 / fresh }));
}

function drawAttack(canvas, now) {
  launchPackets(now);
  const scene = new Scene(canvas, 8.3, -0.35);
  const newest = new Map();                       // IP -> its newest event (max 24 IPs)
  for (const e of state.events) if (!newest.has(e.ip) && newest.size < 24) newest.set(e.ip, e);

  // Sort by IP so a computer keeps its neighbours while new events arrive.
  const place = new Map([...newest.keys()].sort().map((ip, i) => {
    const angle = i * 2 * Math.PI / newest.size;
    return [ip, [3 * Math.cos(angle), i % 2 ? 0.5 : -0.4, 3 * Math.sin(angle)]];
  }));

  scene.ring(3, -0.9, COLOR.line);
  scene.ring(1.15, -0.9, COLOR.low);              // the shield around the server
  scene.box([0, -0.9, 0], 0.55, 1.5, 0, COLOR.low);
  scene.text([0, 0.95, 0], "Login server", COLOR.text);
  for (const [ip, position] of place) {
    const color = eventColor(newest.get(ip));
    scene.line([0, -0.2, 0], position, COLOR.line);
    scene.ball(position, 0.17, color);
    if (color === COLOR.bad) scene.text(position, ip, COLOR.text, -16);
  }
  for (let i = packets.length - 1; i >= 0; i--) {
    const p = packets[i], t = (now - p.start) / FLIGHT_MS, from = place.get(p.ip);
    if (t > 1 || !from) { packets.splice(i, 1); continue; }
    if (t < 0) continue;                          // not launched yet
    // Allowed attempts reach the server; blocked ones bounce off the shield.
    const way = p.blocked ? 0.6 * (1 - Math.abs(2 * t - 1)) : t;
    scene.ball([from[0] * (1 - way), from[1] * (1 - way) - 0.2 * way, from[2] * (1 - way)], 0.08, p.color);
  }
  scene.paint();
}

/* ---------------- 2. max heap ---------------- */

function drawHeap(canvas) {
  const scene = new Scene(canvas, 15, -1), heap = state.heap3d, limit = state.settings.score_threshold;
  // Array index -> tree position. Level = floor(log2(i + 1)); each level is a wider circle.
  const place = (i) => {
    const level = Math.floor(Math.log2(i + 1)), inLevel = 2 ** level;
    const angle = (i + 1 - inLevel + 0.5) * 2 * Math.PI / inLevel, radius = [0, 1.9, 3.6, 5.2][level];
    return [radius * Math.cos(angle), 2.3 - level * 1.55, radius * Math.sin(angle)];
  };
  heap.forEach((item, i) => {
    const color = item.score >= limit ? COLOR.bad : item.score >= 0.7 * limit ? COLOR.warn : item.score >= 0.4 * limit ? COLOR.low : COLOR.quiet;
    if (i > 0) scene.line(place(i), place(Math.floor((i - 1) / 2)), COLOR.quiet, 1.5);   // parent = (i - 1) / 2
    scene.ball(place(i), 0.26 + 0.2 * Math.min(1, item.score / limit), color);
    scene.text(place(i), item.score.toFixed(1), COLOR.text, 4);
    if (i < 7) scene.text(place(i), `[${i}] ${item.ip}`, COLOR.muted, -22);
  });
  scene.paint();
}

/* ---------------- 3. circular queue ---------------- */

function drawQueue(canvas) {
  const scene = new Scene(canvas, 8.5, -0.2), bans = state.blocked.slice(0, 24);
  const slots = Math.max(12, bans.length + 1);    // at least one free slot stays visible
  for (let i = 0; i < slots; i++) {
    const angle = i * 2 * Math.PI / slots, ban = bans[i];
    const position = [2.6 * Math.cos(angle), -0.7, 2.6 * Math.sin(angle)];
    if (!ban) { scene.box(position, 0.36, 0.06, angle, COLOR.line); continue; }
    const left = ban.remaining / ban.duration;    // 1 = just banned, 0 = about to end
    scene.box(position, 0.36, 0.15 + 1.4 * left, angle, i === 0 ? COLOR.warn : COLOR.bad);
    const top = [position[0], -0.4 + 1.4 * left, position[2]];
    scene.text(top, ban.ip, COLOR.text, -4);
    if (i === 0) scene.text(top, "FRONT", COLOR.warn, -20);
    else if (i === bans.length - 1) scene.text(top, "REAR", COLOR.bad, -20);
  }
  scene.paint();
}

/* ---------------- animation loop and mouse ---------------- */

const SIMULATIONS = {          // page name -> [canvas id, draw function, is there data?]
  simulator: ["sim3d-attack", drawAttack, () => state.events.length > 0],
  intel: ["sim3d-heap", drawHeap, () => state.heap3d.length > 0],
  blocked: ["sim3d-queue", drawQueue, () => state.blocked.length > 0],
};

function animate(now) {
  const simulation = SIMULATIONS[currentPage];
  if (state && simulation) {
    const [id, draw, hasData] = simulation;
    $(id).closest(".panel").hidden = !hasData();  // no data: the page looks as before
    if (hasData()) draw($(id), now);
    if (!dragging && !stillMode) camera.turn += 0.003;
  }
  if (currentPage !== "simulator") lastProcessed = null;
  requestAnimationFrame(animate);
}

document.querySelectorAll(".sim3d").forEach((canvas) => {
  canvas.addEventListener("pointerdown", (e) => { dragging = true; canvas.setPointerCapture(e.pointerId); });
  canvas.addEventListener("pointermove", (e) => {
    if (!dragging) return;
    camera.turn -= e.movementX * 0.01;
    camera.tilt = Math.min(1.3, Math.max(0.05, camera.tilt + e.movementY * 0.01));
  });
  for (const end of ["pointerup", "pointercancel"]) canvas.addEventListener(end, () => (dragging = false));
});
requestAnimationFrame(animate);
