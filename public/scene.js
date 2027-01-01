/* The picture behind the form: code rain, a circuit tree growing out of an ML-KEM chip, and its guardian.
   Decoration only. Everything is drawn here from a few numbers, so there are no image files to load.
   It follows <html data-scan="busy|yes|partly|no|unknown">, which app.js sets, and stands still for visitors
   who ask for less motion or press the pause button. */
(function () {
  "use strict";
  var canvas = document.getElementById("scene"), button = document.getElementById("motion");
  var ctx = canvas && canvas.getContext && canvas.getContext("2d");
  if (!ctx) return;

  var GROUND = "#020805", LINE = "#1fd870", PALE = "#e4ffee";
  var TONES = { yes: "#2bff88", busy: "#2bff88", partly: "#ffc247", no: "#ff5b52", unknown: "#7cc4ff" };
  var root = document.documentElement;
  function tone() { return TONES[root.dataset.scan] || TONES.yes; }

  // A fixed sequence, so the tree looks the same on every visit.
  var seed = 11;
  function rnd() { seed = (seed * 48271) % 2147483647; return seed / 2147483647; }
  function between(a, b) { return a + rnd() * (b - a); }

  /* ---- glyphs: strokes on a 4 by 5 grid, mirrored when drawn ---- */
  var GLYPHS = ["0 0 4 0 3 2|2 1 2 3 1 5", "4 0 0 3|2.5 1.5 2.5 5", "2 0 2 1|0 3 0 1 4 1 4 2 1 5", ".5 0 3.5 0|2 0 2 5|0 5 4 5",
    "0 1.5 4 1.5|2.8 0 2.8 5 2 5|2.8 1.5 0 4", "0 1.5 4 1.5 3.6 5 2.8 5|1.8 0 1.6 2.5 0 5", ".3 1.4 3.8 1|0 3 4 2.6|1.6 0 2.4 5",
    "1.5 0 0 2|1.2 1 4 1 3 3.5 1 5", "0 .5 4 .5 4 5|0 4.5 4 4.5", "0 1.5 4 1.5|1 0 1 3|3 0 3 3 1.5 5", "0 .5 1 1|0 2 1 2.5|0 5 2.5 4 4 1",
    ".3 .5 3.6 .5 2.5 3 0 5|2.4 3 4 5", "0 .5 .6 2|1.7 .3 2.2 1.8|4 .5 3.4 3 1 5", ".6 1 3.4 1|0 4.5 4 4.5", ".4 0 .4 4.6 4 4.6|.4 2.4 3.6 1.6",
    "0 1.4 4 1.4|2 0 2 5|1 2.6 0 4.2|3 2.6 4 4.2", "0 .6 4 .6 2 3|1 2.4 2.8 4.6", ".5 .5 3.5 1.2|.5 2.3 3.2 3|.3 4 3.8 5",
    ".5 .5 3.5 .5|0 2.5 4 2.5|1.8 .5 1.8 4.7 3.8 4.7", ".6 .4 3.4 .4|.2 1.8 4 1.8 3.2 3.6 1.2 5", ".6 .3 .6 3|3.5 .2 3.5 3 1.8 5",
    ".2 2.5 .2 .6 4 .6 3.5 3 1.4 5", ".5 0 3.5 0 3.5 5 .5 5 .5 0|3.5 0 .5 5", "3 1 2 0 2 5", "3.7 0 .3 0 2.5 5",
    ".3 0 3.7 0 3.7 2.5 .3 2.5 .3 5 3.7 5", ".3 0 3.7 0 3.7 5 .3 5 .3 0|.3 2.5 3.7 2.5"];
  var CELL = 17, sprites = {};
  function sheet(color) {                       // every glyph once, in one colour
    if (sprites[color]) return sprites[color];
    var s = document.createElement("canvas"), g = s.getContext("2d"), k = CELL * ratio;
    s.width = k * GLYPHS.length; s.height = k;
    g.strokeStyle = color; g.lineWidth = 1.5 * ratio; g.lineCap = g.lineJoin = "round";
    GLYPHS.forEach(function (strokes, i) {
      g.beginPath();
      strokes.split("|").forEach(function (stroke) {
        var n = stroke.split(" ").map(Number);
        for (var j = 0; j < n.length; j += 2) g[j ? "lineTo" : "moveTo"](i * k + (0.77 - n[j] * 0.135) * k, (0.14 + n[j + 1] * 0.145) * k);
      });
      g.stroke();
    });
    return (sprites[color] = s);
  }

  /* ---- the tree: bundles of circuit traces that bend by 45 degrees, split and end in a via ---- */
  // Scene units: the chip's top edge is y = 0, the trunk stands on x = 0, up is negative.
  var SPACE = 4.6, traces = [], taken = {};
  function heading(d) { var a = d * Math.PI / 4; return { x: Math.sin(a), y: -Math.cos(a) }; }   // 0 is up, 1 is up and right
  function side(d) { var v = heading(d); return { x: -v.y, y: v.x }; }                          // to the right of it
  function near(x, y, r, own, parent) {
    for (var i = Math.floor((x - r) / 6); i <= Math.floor((x + r) / 6); i++)
      for (var j = Math.floor((y - r) / 6); j <= Math.floor((y + r) / 6); j++)
        if (taken[i + "," + j] && taken[i + "," + j] !== own && taken[i + "," + j] !== parent) return true;
    return false;
  }
  function walk(a, b, visit) {
    var len = Math.hypot(b.x - a.x, b.y - a.y), n = Math.max(1, Math.ceil(len / 4));
    for (var i = 1; i <= n; i++) if (visit(a.x + (b.x - a.x) * i / n, a.y + (b.y - a.y) * i / n)) return true;
    return false;
  }
  function bend(list, at, from, to) {            // parallel traces stay parallel around a corner
    var p = side(from), q = side(to), k = 1 + p.x * q.x + p.y * q.y;
    list.forEach(function (t) { t.points.push({ x: at.x + (p.x + q.x) / k * t.off, y: at.y + (p.y + q.y) / k * t.off }); });
  }
  function part(list, from, to, at, d, name) {         // some of the traces, with their own centre
    var some = list.slice(from, to), mid = (some[0].off + some[some.length - 1].off) / 2, s = side(d);
    some = some.map(function (t) { t.off -= mid; return t; });
    return { list: some, at: { x: at.x + s.x * mid, y: at.y + s.y * mid }, d: d, name: name };
  }
  var names = 0, twigs = [];
  function run(b, d, len, name, placed) {        // one straight piece, if nothing is in the way
    var v = heading(d), end = { x: b.at.x + v.x * len, y: b.at.y + v.y * len }, r = b.list.length * SPACE / 2 + 3;
    if (!placed && (Math.abs(end.x) > 308 || end.y < -588)) return null;
    var start = { x: b.at.x + v.x * (r + 4), y: b.at.y + v.y * (r + 4) };
    if (!placed && walk(start, end, function (x, y) { return near(x, y, r, name, b.name); })) return null;
    bend(b.list, b.at, b.d, d);
    walk(b.at, end, function (x, y) {
      var s = side(d);
      for (var o = -r + 3; o <= r - 3 + 0.1; o += 4) taken[Math.floor((x + s.x * o) / 6) + "," + Math.floor((y + s.y * o) / 6)] = name;
    });
    return { list: b.list, at: end, d: d, name: name };
  }
  function finish(b) { var s = side(b.d); b.list.forEach(function (t) { t.points.push({ x: b.at.x + s.x * t.off, y: b.at.y + s.y * t.off }); }); }

  function tree() {
    var all = [], i;
    for (i = 0; i < 36; i++) all.push({ off: (i - 17.5) * SPACE, points: [], bold: i % 9 === 0 || i === 35 });
    traces = all.slice();
    all.forEach(function (t) { t.points.push({ x: t.off, y: 0 }); });
    // The trunk and its limbs are placed by hand; the twigs grow by themselves.
    var trunk = run({ list: all, at: { x: 0, y: 0 }, d: 0 }, 0, 150, 1, true), queue = [];
    trunk = run(trunk, -1, 46, 1, true); trunk = run(trunk, 0, 62, 1, true);
    var low = part(trunk.list, 27, 36, trunk.at, 0, 1), rest = part(trunk.list, 0, 27, trunk.at, 0, 1);
    queue.push([run(low, 1, 120, 2, true), 2]);
    rest = run(rest, 0, 56, 1, true);
    var left = part(rest.list, 0, 9, rest.at, 0, 1), crown = part(rest.list, 9, 27, rest.at, 0, 1);
    queue.push([run(left, -1, 96, 3, true), 3]);
    crown = run(crown, 1, 52, 1, true); crown = run(crown, 0, 30, 1, true);
    queue.push([run(part(crown.list, 0, 9, crown.at, 0, 1), -1, 50, 4, true), 4], [run(part(crown.list, 9, 18, crown.at, 0, 1), 1, 62, 5, true), 5]);
    while (queue.length) {
      var item = queue.shift(), b = item[0], name = item[1], n = b.list.length;
      if (n === 1) { twigs.push([b, 0]); continue; }
      var cut = n > 3 ? Math.round(n * between(0.35, 0.65)) : 1;
      [[0, cut, [-1, 0, -2]], [cut, n, [1, 0, 2]]].forEach(function (half) {
        var p = part(b.list, half[0], half[1], b.at, b.d, name), m = p.list.length, got = null, label = 10 + names++;
        // Lean back towards the light, so that branches do not creep along the ground.
        var turns = half[2].map(function (t) { return Math.max(-2, Math.min(2, b.d + t)); }).sort(function (x, y) { return Math.abs(x) * (b.d ? 0.4 : 0) - Math.abs(y) * (b.d ? 0.4 : 0); });
        for (var k = 0; k < turns.length * 3 && !got; k++) got = run(p, turns[k % turns.length], between(16, 34) + m * 5 - (k / turns.length | 0) * 9, label);
        if (got) queue.push([got, label]); else finish(p);
      });
    }
    while (twigs.length) { var next = twigs.shift(); twig(next[0], next[1]); }
  }
  function twig(b, age) {                        // a single trace wanders on for a few steps, and forks
    for (var step = 0, most = 2 + Math.floor(rnd() * 3); step < most; step++) {
      if (age < 3 && rnd() < 0.8) {
        var fork = { list: [{ off: 0, points: [], bold: false }], at: b.at, d: b.d, name: b.name }, shoot = null;
        for (var f = 0; f < 4 && !shoot; f++) shoot = run(fork, Math.max(-2, Math.min(2, b.d + (f % 2 ? 1 : -1))), between(9, 22) - f, 10 + names++);
        if (shoot) { traces.push(fork.list[0]); twigs.push([shoot, age + 1]); }
      }
      var got = null, label = 10 + names++;
      for (var k = 0; k < 6 && !got; k++) {
        var d = Math.max(-2, Math.min(2, b.d + (k < 1 && step ? 0 : rnd() < 0.5 ? -1 : 1)));
        got = run(b, d, between(10, 30) - k * 2, label);
      }
      if (!got) break;
      b = got;
    }
    finish(b);
  }
  function roots() {
    for (var i = 0; i < 24; i++) {
      var s = i < 12 ? -1 : 1, rank = i < 12 ? 11 - i : i - 12, x = s * (9 + rank * 14), y = 40 + (11 - rank) * 5 + 4, out = 10 + rank * 5 + between(0, 6);
      var t = [{ x: x, y: 38 }, { x: x, y: y }, { x: x + s * out, y: y + out }, { x: x + s * out, y: y + out + between(14, 50) }];
      traces.push({ points: t, root: true, bold: rank % 4 === 1 });
    }
  }
  tree(); roots();
  traces.forEach(function (t) {
    t.at = [0];
    for (var i = 1; i < t.points.length; i++) t.at.push(t.at[i - 1] + Math.hypot(t.points[i].x - t.points[i - 1].x, t.points[i].y - t.points[i - 1].y));
    t.len = t.at[t.at.length - 1];
  });

  /* ---- drawing ---- */
  var ratio = 1, W = 0, H = 0, scale = 1, cx = 0, cy = 0, art = null, artTone = "", drops = [], pulses = [];
  function ink(g, d, fill, stroke, width) {
    var p = new Path2D(d);
    if (fill) { g.fillStyle = fill; g.fill(p); }
    if (stroke) { g.strokeStyle = stroke; g.lineWidth = width || 1.4; g.stroke(p); }
  }
  function drawTree(g) {
    traces.forEach(function (t) {
      g.beginPath();
      t.points.forEach(function (p, i) { g[i ? "lineTo" : "moveTo"](p.x, p.y); });
      g.strokeStyle = GROUND; g.lineWidth = 7; g.stroke();          // keeps the rain out of the wood
    });
    traces.forEach(function (t, i) {
      g.beginPath();
      t.points.forEach(function (p, j) { g[j ? "lineTo" : "moveTo"](p.x, p.y); });
      g.strokeStyle = LINE; g.globalAlpha = t.root ? 0.7 : 0.95; g.lineWidth = t.bold ? 2.7 : 1.15; g.stroke();
      var end = t.points[t.points.length - 1];
      g.beginPath(); g.arc(end.x, end.y, t.bold ? 3.6 : 2.7, 0, 7); g.fillStyle = i % 5 === 2 ? PALE : GROUND; g.fill(); g.lineWidth = 1.3; g.stroke();
      g.globalAlpha = 1;
    });
  }
  function drawChip(g) {
    for (var x = -163; x <= 163; x += 14) { g.fillStyle = "#0a3a20"; g.fillRect(x - 3, 30, 6, 9); g.strokeStyle = LINE; g.lineWidth = 1; g.strokeRect(x - 3, 30, 6, 9); }
    ink(g, "M-182 0 H182 V31 H-182 Z", "#051a0e", LINE, 2.4);
    ink(g, "M-176 5 H176", null, "#1fd87066", 1);
    ink(g, "M-182 9 a7 7 0 0 1 0 14", GROUND, LINE, 1.6);
    g.fillStyle = PALE; g.font = "700 15px 'Chakra Petch', ui-monospace, monospace"; g.textBaseline = "middle"; g.textAlign = "left"; g.fillText("ML-KEM-768", -160, 18);
    g.textAlign = "right"; g.fillStyle = LINE; g.fillText("FIPS 203", 168, 18);
  }
  function hatch(g, clip, x0, x1, y0, y1, gap, slope, color, width) {
    g.save(); g.clip(new Path2D(clip)); g.strokeStyle = color; g.lineWidth = width; g.beginPath();
    for (var x = x0; x <= x1; x += gap) { g.moveTo(x, y0); g.lineTo(x + slope, y1); }
    g.stroke(); g.restore();
  }
  function drawGuardian(g, glow) {
    var COAT = "#030d07", i;
    // Scarf and the far side of the coat, both caught by the wind.
    ink(g, "M18 -150 C52 -160 66 -136 96 -148 C112 -154 120 -166 138 -164 C126 -152 124 -138 104 -132 C78 -124 58 -142 24 -134 Z", "#0b3d22", PALE, 1.5);
    ink(g, "M44 -146 C66 -142 82 -138 116 -150 M60 -140 C78 -134 92 -134 112 -142", null, "#e4ffee88", 0.8);
    // Legs
    ink(g, "M-24 -46 L-27 -8 L-36 -1 H-12 L-8 -46 Z M24 -46 L27 -8 L36 -1 H12 L8 -46 Z", COAT, PALE, 1.5);
    ink(g, "M-26 -34 L-11 -31 M-26 -26 L-11 -23 M-27 -18 L-11 -15 M26 -34 L11 -31 M26 -26 L11 -23 M27 -18 L11 -15", null, PALE, 0.9);
    // Coat
    var coat = "M-30 -146 C-50 -140 -58 -120 -63 -92 C-69 -62 -80 -44 -90 -22 L-74 -27 L-69 -17 L-56 -27 L-46 -15 L-36 -29 L-22 -20 L-14 -44 L14 -44 L24 -19 L38 -29 L48 -13 L60 -26 L74 -17 L84 -28 L108 -24 C92 -44 74 -62 66 -92 C60 -120 50 -140 30 -146 C12 -152 -12 -152 -30 -146 Z";
    ink(g, coat, COAT, PALE, 2);
    hatch(g, coat, -110, -20, -150, -10, 3.4, -16, "#1fd87066", 0.8);
    ink(g, "M-28 -128 C-34 -100 -38 -66 -52 -30 M-40 -118 C-46 -90 -54 -62 -70 -32 M26 -128 C34 -100 40 -66 52 -28 M40 -118 C48 -92 58 -64 80 -34 M-16 -84 L-20 -28 M16 -84 L20 -28", null, "#e4ffeeb0", 0.9);
    // Two bands on each sleeve, like circuit traces
    ink(g, "M-61 -98 L-38 -91 M-63 -90 L-40 -83 M61 -98 L38 -91 M63 -90 L40 -83", null, PALE, 2.6);
    // Belt
    ink(g, "M-32 -88 Q0 -80 32 -88 L33 -78 Q0 -70 -33 -78 Z", "#0b3d22", PALE, 1.2);
    // The sword: a key. Its teeth stand in the chip.
    ink(g, "M-9 -96 H9 V-12 L0 1 L-9 -12 Z", PALE, PALE, 1);
    ink(g, "M0 -96 H9 V-12 L0 1 Z", "#5fae7e", null);
    ink(g, "M9 -54 H21 V-45 H15 V-38 H23 V-28 H9 Z", PALE, GROUND, 1.2);
    ink(g, "M-9 -96 H9 V-12 L0 1 L-9 -12 Z M0 -92 V-4", null, GROUND, 1.2);
    ink(g, "M-25 -102 H25 L21 -94 H-21 Z", "#0b3d22", PALE, 1.5);
    ink(g, "M-4 -136 H4 V-102 H-4 Z", COAT, PALE, 1.3);
    // Sleeves and gloves on the hilt
    ink(g, "M-46 -128 C-44 -106 -28 -96 -9 -104 L-6 -120 C-18 -116 -24 -124 -26 -138 Z", COAT, PALE, 1.6);
    ink(g, "M46 -128 C44 -106 28 -96 9 -104 L6 -120 C18 -116 24 -124 26 -138 Z", COAT, PALE, 1.6);
    hatch(g, "M-46 -128 C-44 -106 -28 -96 -9 -104 L-6 -120 C-18 -116 -24 -124 -26 -138 Z", -60, 0, -140, -96, 3.4, -6, "#1fd87066", 0.8);
    ink(g, "M-11 -121 H10 Q13 -117 10 -113 H-11 Q-14 -117 -11 -121 Z M-10 -112 H11 Q14 -108 11 -104 H-10 Q-13 -108 -10 -112 Z", "#0b3d22", PALE, 1.3);
    // Neck, mask, collar and hat
    ink(g, "M0 -207 C15 -207 20 -194 19 -180 C18 -165 9 -154 0 -154 C-9 -154 -18 -165 -19 -180 C-20 -194 -15 -207 0 -207 Z", PALE, GROUND, 1.2);
    ink(g, "M-19 -180 C-18 -165 -9 -154 0 -154 C-8 -164 -12 -180 -11 -200 C-17 -196 -20 -190 -19 -180 Z", "#8fc9a6", null);
    g.save(); g.shadowColor = glow; g.shadowBlur = 9 * scale * ratio;
    ink(g, "M-15 -181 C-10 -182 -6 -180 -3 -176 C-7 -174 -13 -174 -15 -181 Z M15 -181 C10 -182 6 -180 3 -176 C7 -174 13 -174 15 -181 Z", glow, "#03130a", 0.9);
    g.restore();
    ink(g, "M-34 -142 C-30 -160 -16 -164 0 -159 C16 -164 30 -160 34 -142 C22 -132 -22 -132 -34 -142 Z", "#0b3d22", PALE, 1.6);
    ink(g, "M-28 -146 C-14 -152 14 -152 28 -146 M-30 -141 C-14 -146 14 -146 30 -141", null, "#e4ffee99", 0.8);
    var hat = "M-70 -184 C-44 -198 -18 -222 0 -240 C18 -222 44 -198 70 -184 C44 -191 24 -193 0 -193 C-24 -193 -44 -191 -70 -184 Z";
    ink(g, hat, COAT, null);
    g.save(); g.clip(new Path2D(hat)); g.beginPath();
    for (i = -72; i <= 72; i += i < 0 ? 4 : 7) { g.moveTo(0, -240); g.lineTo(i, -182); }
    g.strokeStyle = "#e4ffeea0"; g.lineWidth = 0.8; g.stroke(); g.restore();
    ink(g, hat, null, PALE, 2);
    ink(g, "M-38 -203 C-16 -208 16 -208 38 -203", null, PALE, 1.2);
  }
  function paint() {                             // everything that stands still, once
    art = document.createElement("canvas"); art.width = canvas.width; art.height = canvas.height; artTone = tone();
    var g = art.getContext("2d");
    g.setTransform(ratio * scale, 0, 0, ratio * scale, ratio * cx, ratio * cy); g.lineCap = g.lineJoin = "round";
    drawTree(g); drawChip(g); drawGuardian(g, artTone);
  }

  function size() {
    var box = canvas.parentNode.getBoundingClientRect(), wide = box.width >= 900;
    if (!box.width || (box.width === W && box.height === H)) return;
    W = box.width; H = box.height; ratio = Math.min(2, window.devicePixelRatio || 1); sprites = {};
    canvas.width = Math.round(W * ratio); canvas.height = Math.round(H * ratio);
    // Beside the form on a wide screen, below it on a narrow one.
    scale = wide ? Math.min(H / 690, W / 1180) : Math.min(W / 600, 1);
    cx = wide ? W * 0.74 : W / 2; cy = H - 92 * scale;
    drops = [];
    for (var x = 0; x < W / CELL; x++) for (var k = 0; k < 2; k++) drops.push({ x: x, y: Math.random() * (H / CELL + 30) - 20, v: 0.13 + Math.random() * 0.3, len: 7 + Math.random() * 15, salt: Math.floor(Math.random() * 997) });
    paint(); frame(0, true);
  }
  function quiet(x, y) {                         // how strong the rain may be: faint behind the words
    if (W >= 900) return Math.max(0.2, Math.min(1, (x - W * 0.42) / (W * 0.16)));
    return Math.max(0.2, Math.min(1, (y - (cy - 600 * scale)) / (110 * scale)));
  }
  function frame(beat, still) {
    var busy = root.dataset.scan === "busy", color = tone();
    if (color !== artTone) paint();
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.fillStyle = GROUND; ctx.fillRect(0, 0, canvas.width, canvas.height);
    var tail = sheet(color), head = sheet(PALE), k = CELL * ratio, rows = H / CELL;
    drops.forEach(function (d) {
      if (!still) d.y += d.v * (busy ? 2.6 : 1);
      if (d.y - d.len > rows) { d.y = -Math.random() * 12; d.v = 0.13 + Math.random() * 0.3; }
      var top = Math.floor(d.y);
      for (var i = 0; i < d.len; i++) {
        var row = top - i; if (row < 0 || row > rows) continue;
        var pick = ((d.salt * (row + 3)) ^ (row * 131) + ((row * 7 + d.salt) % 11 === 0 ? beat >> 3 : 0)) % GLYPHS.length;
        ctx.globalAlpha = quiet(d.x * CELL, row * CELL) * (i ? 0.62 * (1 - i / d.len) : 0.9);
        ctx.drawImage(i ? tail : head, pick * k, 0, k, k, d.x * k, row * k, k, k);
      }
    });
    ctx.globalAlpha = 1;
    ctx.drawImage(art, 0, 0);
    // Light running up from the roots to the tips
    while (pulses.length < (busy ? 46 : 12)) { var t = traces[Math.floor(Math.random() * traces.length)]; pulses.push({ t: t, at: still ? Math.random() * t.len : 0, v: 3 + Math.random() * 4 }); }
    ctx.setTransform(ratio * scale, 0, 0, ratio * scale, ratio * cx, ratio * cy); ctx.fillStyle = PALE;
    pulses = pulses.filter(function (p) {
      if (!still) p.at += p.v * (busy ? 2 : 1);
      for (var i = 0; i < 6; i++) {
        var at = (p.t.root ? p.t.len - p.at : p.at) + (p.t.root ? i : -i) * 4, j = 1;
        if (at < 0 || at > p.t.len) continue;
        while (p.t.at[j] < at) j++;
        var a = p.t.points[j - 1], b = p.t.points[j], f = (at - p.t.at[j - 1]) / (p.t.at[j] - p.t.at[j - 1] || 1), x = a.x + (b.x - a.x) * f, y = a.y + (b.y - a.y) * f;
        if (Math.abs(x) < 72 && y > -236 && y < 32) continue;         // behind the guardian
        ctx.globalAlpha = 1 - i / 6; ctx.beginPath(); ctx.arc(x, y, 2.5 - i * 0.28, 0, 7); ctx.fill();
      }
      return p.at - 24 < p.t.len;
    });
    ctx.globalAlpha = 1;
  }

  /* ---- motion: about 20 pictures a second, and none when nobody can see them ---- */
  var calm = window.matchMedia("(prefers-reduced-motion: reduce)"), paused = calm.matches, visible = true, last = 0, beat = 0;
  try { var kept = localStorage.getItem("qguard.motion"); if (kept) paused = kept === "off"; } catch (e) { /* storage blocked */ }
  function label() { if (button) { button.hidden = false; button.textContent = paused ? "Play" : "Pause"; button.setAttribute("aria-label", button.textContent + " animation"); } }
  function loop(now) {
    requestAnimationFrame(loop);
    if (!visible || document.hidden || now - last < 48) return;
    last = now;
    if (!paused) frame(++beat); else if (tone() !== artTone) frame(beat, true);
  }
  if (button) button.addEventListener("click", function () {
    paused = !paused; label();
    try { localStorage.setItem("qguard.motion", paused ? "off" : "on"); } catch (e) { /* storage blocked */ }
  });
  if (window.IntersectionObserver) new IntersectionObserver(function (seen) { visible = seen[seen.length - 1].isIntersecting; }).observe(canvas);
  if (window.ResizeObserver) new ResizeObserver(size).observe(canvas.parentNode); else window.addEventListener("resize", size);
  if (document.fonts && document.fonts.load) document.fonts.load("700 15px 'Chakra Petch'").then(function () { if (W) { paint(); frame(beat, true); } }, function () {});
  label(); size(); requestAnimationFrame(loop);
})();
