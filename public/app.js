/* QGuard front end. Everything rendered from data/results.json.
   Scan data contains strings chosen by remote servers (headers, certificate
   names), so the DOM is built with textContent only; never innerHTML. */
(function () {
  "use strict";

  var state = { report: null, text: "", chip: "all" };
  var $ = function (id) { return document.getElementById(id); };

  function h(tag, attrs) {
    var el = document.createElement(tag);
    if (attrs) Object.keys(attrs).forEach(function (k) {
      if (k === "class") el.className = attrs[k];
      else if (k === "text") el.textContent = attrs[k];
      else el.setAttribute(k, attrs[k]);
    });
    for (var i = 2; i < arguments.length; i++) {
      var child = arguments[i];
      if (child == null || child === false) continue;
      el.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
    }
    return el;
  }

  // The guardian's mask from index.html, with the face for this answer.
  function mask(answer) {
    var ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg"), use = document.createElementNS(ns, "use");
    svg.setAttribute("class", "mask " + answer); svg.setAttribute("aria-hidden", "true");
    use.setAttribute("href", "#mask-" + answer);
    svg.appendChild(use);
    return svg;
  }
  // What the picture behind the form shows: "busy", an answer, or nothing.
  function mood(name) { if (name) document.documentElement.dataset.scan = name; else delete document.documentElement.dataset.scan; }

  function tag(text, cls) { return h("span", { class: "tag" + (cls ? " " + cls : ""), text: text }); }
  function gradeClass(g) { return "g-" + (g === "A+" ? "Ap" : !g || g === "?" ? "err" : g); }
  function fmtDate(iso) {
    var d = new Date(iso);
    return isNaN(d) ? (iso || "") : d.toISOString().slice(0, 16).replace("T", " ") + " UTC";
  }
  function day(iso) { return (iso || "").slice(0, 10); }

  function table(headers, rows) {
    var thead = h("tr");
    headers.forEach(function (t) { thead.appendChild(h("th", { text: t })); });
    var tbody = h("tbody");
    rows.forEach(function (cells) {
      var tr = h("tr");
      cells.forEach(function (c) {
        tr.appendChild(c instanceof Node ? h("td", null, c) : h("td", { class: c && c.mono ? "mono" : "", text: c && c.mono ? c.mono : String(c == null ? "" : c) }));
      });
      tbody.appendChild(tr);
    });
    return h("div", { class: "scroll" }, h("table", null, h("thead", null, thead), tbody));
  }
  function kv(pairs) {
    var dl = h("dl", { class: "kv" });
    pairs.forEach(function (p) {
      if (p[1] == null || p[1] === "") return;
      dl.appendChild(h("dt", { text: p[0] }));
      dl.appendChild(h("dd", { text: String(p[1]) }));
    });
    return dl;
  }

  var KIND_LABEL = { "pq-hybrid": "post-quantum hybrid", "pq": "post-quantum", "pq-draft": "obsolete draft", "classical": "classical" };
  var KIND_CLASS = { "pq-hybrid": "good", "pq": "good", "pq-draft": "warn", "classical": "" };

  function category(r) {
    if (r.status !== "ok" || answerOf(r).value === "unknown") return "error";
    return r.assessment.key_exchange === "pq" ? "pq" : "classical";
  }

  function pqHandshakeText(p) {
    if (!p) return null;
    if (p.verified === true) return "Verified: completed a real ML-KEM key exchange with " + p.group;
    if (p.verified === false) return "Failed with " + p.group + ": " + (p.error || "unknown error");
    return "Could not be tested (" + (p.error || "no handshake completed") + ")";
  }

  function browserRows(r) {
    var m = r.modern_client, h3 = r.http3, others = r.other_addresses || [];
    if (!m) return [];
    var hello = { ok: "Accepted, also when it arrives in two pieces", split: "Only when it arrives in one piece", size: "Dropped; a smaller request works" };
    if (m.error && !m.group) hello.ok = "Arrives, but the server refuses the connection";
    var got = function (x) { return x.group || (x.error ? "No answer (" + x.error + ")" : "no TLS 1.3 group"); };
    return [
      ["Key exchange a current browser gets", m.error ? "None: " + m.error : m.large_hello === "size" ? "None: the request is dropped (a smaller one gets " + m.group + ")" : m.group || (m.version + ", classical")],
      ["Browser-sized request with an ML-KEM key", hello[m.large_hello] || "Could not be tested"],
      ["Over HTTP/3 (QUIC)", h3 ? got(h3) : null],
      ["At the other addresses", others.map(function (a) { return a.address + ": " + got(a); }).join("; ") || null],
      ["Key exchange keys", r.key_reuse == null ? null : (r.key_reuse ? "Reused between connections" : "New for every connection seen")]
    ];
  }

  function cipherRows(list) {
    return list.map(function (c) {
      var notes = c.weak.length ? tag(c.weak.join(", "), "bad") : (c.forward_secrecy ? "" : tag("no forward secrecy", "warn"));
      return [{ mono: c.name }, c.kex, c.key_bits + "-bit", "~" + c.quantum_bits + "-bit", notes];
    });
  }

  // The same file `qguard --cbom` writes: an inventory other security tools can read.
  function inventoryButton(r) {
    var button = h("button", { type: "button", class: "small", text: "Download crypto inventory (CycloneDX)" });
    button.addEventListener("click", function () {
      import("./cbom.js").then(function (m) {
        var report = { generated_at: r.scanned_at, scanner_version: state.report.scanner_version, results: [r] };
        var url = URL.createObjectURL(new Blob([JSON.stringify(m.cbom(report), null, 1)], { type: "application/vnd.cyclonedx+json" }));
        h("a", { href: url, download: "qguard-" + r.target.replace(/[^a-z0-9.-]+/gi, "-") + ".cdx.json" }).click();
        setTimeout(function () { URL.revokeObjectURL(url); }, 10000);
      }).catch(function () { button.textContent = "The inventory could not be created"; });
    });
    return button;
  }

  function adviceSection(a) {
    var box = h("div", { class: "advice" }, h("h3", { text: "How to add post-quantum key exchange" }), h("p", { text: a.text }));
    a.settings.forEach(function (s) {
      box.appendChild(h("div", { class: "fix" },
        h("p", null, h("strong", { text: s.software }), ", " + s.where + ":"),
        h("pre", null, h("code", { text: s.setting })),
        h("p", { class: "muted", text: "Needs " + s.needs + "." })));
    });
    if (a.source) {
      box.appendChild(h("p", { class: "muted" }, "Groups as recommended by TLSRef. Complete configurations: ",
        h("a", { href: a.source, rel: "noopener", text: a.source.replace("https://", "") }), "."));
    }
    return box;
  }

  // The plain answer. Results saved by a version before 2.4 have none, so their verdict stands in.
  function answerOf(r) {
    var a = r.assessment || {};
    return a.answer || { value: a.key_exchange === "pq" ? (/^Partly|^Insecure/.test(a.verdict) ? "partly" : "yes") : "no", text: a.verdict };
  }

  function findingList(findings) {
    var ul = h("ul", { class: "findings" });
    findings.forEach(function (f) {
      ul.appendChild(h("li", { class: "finding " + f.severity },
        h("span", { class: "sev", text: f.severity }),
        h("div", null, h("strong", { text: f.title }), f.detail ? h("p", { text: f.detail }) : null)));
    });
    return ul;
  }

  function fold(title, content) {
    return h("details", { class: "fold" }, h("summary", { text: title }), content);
  }

  function details(r) {
    var body = h("div", { class: "body" });
    if (r.status !== "ok") {
      body.appendChild(h("p", { class: "errbox", text: r.error || "Scan failed." }));
      body.appendChild(kv([["Scanned", fmtDate(r.scanned_at)], ["Address", r.address]]));
      return body;
    }
    // First the answer, the reason and the fix; everything measured is folded away below.
    var a = r.assessment, said = answerOf(r);
    body.appendChild(h("div", { class: "answer " + said.value }, mask(said.value), h("div", null, h("strong", { text: said.text }), h("p", { text: a.summary }))));
    var problems = a.findings.filter(function (f) { return f.severity === "bad" || f.severity === "warn"; });
    var notes = a.findings.filter(function (f) { return problems.indexOf(f) === -1; });
    if (said.value === "unknown") { notes = problems.slice(1).concat(notes); problems = problems.slice(0, 1); }
    if (problems.length) {
      body.appendChild(h("h3", { text: said.value === "unknown" ? "What happened" : "What to improve" }));
      body.appendChild(findingList(problems));
    }
    if (a.advice) body.appendChild(adviceSection(a.advice));
    if (a.limits && a.limits.length && said.value !== "unknown") {
      body.appendChild(h("h3", { text: "What this scan cannot see" }));
      var limits = h("ul", { class: "limits" });
      a.limits.forEach(function (text) { limits.appendChild(h("li", { text: text })); });
      body.appendChild(limits);
    }
    if (notes.length) {
      body.appendChild(fold((said.value === "unknown" ? "What was measured instead (" : "What works, and other notes (") + notes.length + ")", findingList(notes)));
    }
    if (a.features && a.features.length) {
      var STATUS = { yes: ["Yes", "good"], partial: ["Partly", "warn"], no: ["No", "bad"], unknown: ["Not visible", ""] };
      var list = h("div", { class: "features" });
      a.features.forEach(function (f) {
        var st = STATUS[f.status] || STATUS.unknown;
        list.appendChild(h("div", { class: "feature" },
          h("div", { class: "feature-head" }, tag(st[0], st[1]), h("strong", { text: f.name })),
          h("p", { class: "feature-found", text: f.detail }),
          h("p", { class: "feature-what" }, h("span", { text: "What it does: " }), f.what)));
      });
      body.appendChild(fold("Quantum-safe features, explained (" + a.features.length + ")", list));
    }
    var tech = h("div", null, inventoryButton(r));
    body.appendChild(fold("Technical details", (r.ssh ? sshDetails : r.ike ? ikeDetails : tlsDetails)(r, tech)));
    return body;
  }

  function tlsDetails(r, body) {
    body.appendChild(h("h3", { text: "Protocol versions" }));
    body.appendChild(table(["Version", "Accepted", "Server response"], r.protocols.map(function (p) {
      return [p.id, h("span", { class: p.supported ? "yes" : "no", text: p.supported ? "Yes" : "No" }), p.detail || ""];
    })));

    if (r.modern_client) {
      body.appendChild(h("h3", { text: "What current browsers get" }));
      body.appendChild(kv(browserRows(r)));
    }
    body.appendChild(h("h3", { text: "TLS 1.3 key exchange groups" }));
    if (r.tls13) {
      var sup = r.tls13.groups.filter(function (g) { return g.supported; });
      var unsup = r.tls13.groups.filter(function (g) { return !g.supported; });
      body.appendChild(kv([
        ["Chosen when every group is offered", r.tls13.selected_pq_first],
        ["Chosen when classical is listed first", r.tls13.selected_classical_first],
        ["Server enforces PQ preference", r.tls13.selected_classical_first ? (r.tls13.pq_enforced ? "Yes" : "No") : null],
        ["Post-quantum handshake", pqHandshakeText(r.tls13.pq_handshake)]
      ]));
      body.appendChild(table(["Group", "Code point", "Type", "Notes", "Handshake"], sup.map(function (g) {
        return [{ mono: g.name }, { mono: g.id }, tag(KIND_LABEL[g.kind], KIND_CLASS[g.kind]), g.note,
          g.verified === true ? tag("verified", "good") : g.verified === false ? tag("failed", "bad") : ""];
      })));
      if (unsup.length) {
        var det = h("details", null, h("summary", { class: "muted", text: "Probed but not accepted (" + unsup.length + ")" }));
        var pills = h("div", { class: "pills" });
        unsup.forEach(function (g) { pills.appendChild(tag(g.name)); });
        det.appendChild(pills);
        body.appendChild(det);
      }
      body.appendChild(h("h3", { text: "TLS 1.3 cipher suites (server order)" }));
      body.appendChild(table(["Suite", "Key exchange", "Key", "vs. Grover", ""], cipherRows(r.tls13.ciphers)));
    } else {
      body.appendChild(h("p", { class: "muted", text: "TLS 1.3 is not enabled, so no ML-KEM group can be negotiated." }));
    }

    if (r.tls12) {
      body.appendChild(h("h3", { text: r.tls12.version + " cipher suites (server order)" }));
      body.appendChild(table(["Suite", "Key exchange", "Key", "vs. Grover", ""], cipherRows(r.tls12.ciphers)));
      body.appendChild(kv([
        ["ECDHE curves", r.tls12.curves.join(", ")],
        ["Default curve", r.tls12.default_curve],
        ["DHE prime size", r.tls12.dh_bits ? r.tls12.dh_bits + " bits" : null],
        ["Key exchange signature", r.tls12.kex_signature],
        ["TLS 1.3 downgrade marker", !r.tls13 || r.tls12.downgrade_marker == null ? null : (r.tls12.downgrade_marker ? "Present" : "Missing")]
      ]));
    }

    var cert = r.certificate || {};
    body.appendChild(h("h3", { text: "Certificate chain" }));
    if (cert.chain && cert.chain.length) {
      body.appendChild(kv([["Trusted by scanner", cert.trusted == null ? "Name and dates valid; chain to a root CA not verified" : (cert.trusted ? "Yes" : "No: " + (cert.trust_error || "validation failed"))]]));
      body.appendChild(table(["#", "Subject", "Issuer", "Public key", "Signature", "Valid until"], cert.chain.map(function (c, i) {
        if (c.error) return [i, c.error, "", "", "", ""];
        var key = c.key_type + (c.key_bits ? " " + c.key_bits : "");
        return [i, c.subject_cn || c.subject, c.issuer_cn || c.issuer,
          tag(key, c.key_post_quantum ? "good" : ""), tag(c.signature_algorithm, c.signature_post_quantum ? "good" : ""), day(c.not_after)];
      })));
      var leaf = cert.chain[0];
      if (!leaf.error) body.appendChild(kv([
        ["Names", leaf.san.slice(0, 12).join(", ") + (leaf.san_count > 12 ? " (+" + (leaf.san_count - 12) + " more)" : "")],
        ["SHA-256 fingerprint", leaf.sha256]
      ]));
    } else {
      body.appendChild(h("p", { class: "muted", text: "Certificate could not be retrieved" + (r.connection && r.connection.error ? ": " + r.connection.error : ".") }));
    }

    body.appendChild(h("h3", { text: "Serving stack" }));
    var http = r.http || {}, conn = r.connection || {};
    body.appendChild(kv([
      ["Service", r.service], ["Greeting", r.banner]]));
    body.appendChild(kv([
      ["Identified as", (http.stack || []).join(", ")],
      ["Server header", http.server], ["X-Powered-By", http.powered_by], ["Via", http.via],
      ["HTTP status", http.status], ["ALPN", conn.alpn],
      ["HTTP/3 advertised", http.status ? (http.http3 ? "Yes" : "No") : null],
      ["Alt-Svc", http.alt_svc], ["HSTS", http.hsts],
      ["Scanner's own handshake", conn.version ? conn.version + ", " + conn.cipher + (conn.group ? ", " + conn.group : "") : null],
      ["IP address scanned", r.address + (r.addresses && r.addresses.length > 1 ? " (of " + r.addresses.length + ")" : "")],
      ["Scanned", fmtDate(r.scanned_at) + " in " + r.duration_s + " s"]
    ]));
    return body;
  }

  function footKv(r) {
    return kv([
      ["IP address scanned", r.address + (r.addresses && r.addresses.length > 1 ? " (of " + r.addresses.length + ")" : "")],
      ["Scanned", fmtDate(r.scanned_at) + " in " + r.duration_s + " s"]
    ]);
  }
  function weakTag(text) { return text ? tag(text, "warn") : ""; }

  function sshHandshakeText(p) {
    if (!p) return null;
    if (p.verified === true) return "Verified: completed " + p.method + ", signed by the " + p.host_key + " host key (" + p.host_key_bits + " bits)";
    return (p.verified === false ? "Failed with " + p.method + ": " : "Could not be tested: ") + (p.error || "no handshake completed");
  }

  function sshDetails(r, body) {
    var s = r.ssh;
    body.appendChild(h("h3", { text: "Server" }));
    body.appendChild(kv([["Software", s.software], ["Banner", s.banner], ["Protocol", "SSH " + s.protocol_version],
      ["Chosen by a current OpenSSH client", s.modern_client_kex],
      ["Post-quantum handshake", sshHandshakeText(s.pq_handshake)],
      ["Strict key exchange (Terrapin fix)", s.kex ? (s.strict_kex ? "Yes" : "No") : null]]));
    if (!s.kex) return body;
    body.appendChild(h("h3", { text: "Key exchange methods (server order)" }));
    body.appendChild(table(["Method", "Type", "Notes", ""], s.kex.map(function (k) {
      return [{ mono: k.name }, tag(KIND_LABEL[k.kind], KIND_CLASS[k.kind]), k.note, weakTag(k.weak)];
    })));
    body.appendChild(h("h3", { text: "Host key algorithms" }));
    body.appendChild(table(["Algorithm", "Type", ""], s.host_keys.map(function (k) {
      return [{ mono: k.name }, tag(k.kind === "pq" ? "post-quantum" : "classical", k.kind === "pq" ? "good" : ""), weakTag(k.weak)];
    })));
    body.appendChild(h("h3", { text: "Ciphers" }));
    body.appendChild(table(["Cipher", "Key", "vs. Grover", ""], s.ciphers.map(function (c) {
      return [{ mono: c.name }, c.key_bits ? c.key_bits + "-bit" : "", c.key_bits ? "~" + c.quantum_bits + "-bit" : "", weakTag(c.weak)];
    })));
    body.appendChild(h("h3", { text: "MACs" }));
    var pills = h("div", { class: "pills" });
    s.macs.forEach(function (m) { pills.appendChild(tag(m.name + (m.weak ? " (" + m.weak + ")" : ""), m.weak ? "warn" : "")); });
    body.appendChild(pills);
    body.appendChild(h("h3", { text: "Scan" }));
    body.appendChild(footKv(r));
    return body;
  }

  function ikeDetails(r, body) {
    var k = r.ike, n = k.negotiated || {};
    body.appendChild(h("h3", { text: "Negotiated with a free choice" }));
    if (k.negotiated) {
      body.appendChild(kv([["Key exchange", n.group], ["Additional key exchange", n.additional_key_exchange || "none"],
        ["Encryption", n.encryption], ["PRF", n.prf], ["Integrity", n.integrity]]));
    } else {
      body.appendChild(h("p", { class: "muted", text: "The gateway did not accept the general proposal" + (k.rejection ? " (" + k.rejection + ")." : ".") }));
    }
    if (k.mlkem.length) {
      body.appendChild(h("h3", { text: "Post-quantum additional key exchange (RFC 9370)" }));
      body.appendChild(table(["Method", "Accepted"], k.mlkem.map(function (m) {
        return [{ mono: m.name }, h("span", { class: m.supported ? "yes" : "no", text: m.supported ? "Yes" : "No" })];
      })));
    }
    if (k.groups.length) {
      body.appendChild(h("h3", { text: "Classical key exchange groups" }));
      body.appendChild(table(["Group", "Accepted", ""], k.groups.map(function (g) {
        return [{ mono: g.name }, h("span", { class: g.supported ? "yes" : "no", text: g.supported ? "Yes" : "No" }),
          g.supported && g.weak ? tag("weak", "warn") : ""];
      })));
    }
    body.appendChild(h("h3", { text: "Gateway" }));
    var yn = function (v) { return v ? "Yes" : "No"; };
    body.appendChild(kv([["Protocol", k.ike_version], ["Vendor IDs", k.vendor_ids.join(", ")],
      ["Post-quantum preshared keys (RFC 8784)", yn(k.ppk)], ["Intermediate exchange (RFC 9242)", yn(k.intermediate)],
      ["Fragmentation", yn(k.fragmentation)], ["Accepts 3DES", yn(k.accepts_3des)],
      ["Requests a certificate", yn(k.cert_auth_requested)], ["Signature hashes", k.signature_hashes.join(", ")],
      ["UDP port", r.port], ["Packets sent", k.packets]]));
    body.appendChild(footKv(r));
    return body;
  }

  function card(r) {
    var ok = r.status === "ok";
    var a = r.assessment || {};
    var tags = h("div", { class: "tags" });
    if (ok && answerOf(r).value !== "unknown") {     // those would describe whatever answered instead
      var pq = a.key_exchange === "pq";
      tags.appendChild(tag(a.default_group || (r.protocols ? "no TLS 1.3" : "no key exchange"), pq ? "good" : (a.key_exchange === "pq-draft" ? "warn" : "bad")));
      (r.protocols || []).forEach(function (p) {
        if (p.supported) tags.appendChild(tag(p.id, /1\.[23]/.test(p.id) ? "" : "warn"));
      });
      if (r.ssh) tags.appendChild(tag(r.ssh.software || "SSH", "info"));
      if (r.ike) tags.appendChild(tag(r.ike.ike_version, "info"));
      if (r.protocol === "starttls") tags.appendChild(tag(r.service, "info"));
      var leaf = r.certificate && r.certificate.chain && r.certificate.chain[0];
      if (leaf && !leaf.error) tags.appendChild(tag(leaf.key_type + (leaf.key_bits ? " " + leaf.key_bits : ""), leaf.key_post_quantum ? "good" : ""));
      ((r.http && r.http.stack) || []).slice(0, 1).forEach(function (s) { tags.appendChild(tag(s, "info")); });
    }
    var el = h("details", { class: "site", id: "site-" + r.target },
      h("summary", null,
        h("span", { class: "grade " + gradeClass(ok ? a.grade : null), "aria-label": ok ? "Grade " + a.grade : "Scan error", text: ok ? a.grade : "!" }),
        h("div", null, h("div", { class: "host", text: r.target }),
          h("div", { class: "verdict", text: ok ? (a.answer ? "Quantum-safe? " : "") + answerOf(r).text : "Scan failed: " + (r.error || "") })),
        tags));
    // Build the heavy detail DOM only when first opened.
    el.addEventListener("toggle", function () {
      if (el.open && !el.dataset.built) { el.appendChild(details(r)); el.dataset.built = "1"; }
      if (el.open) history.replaceState(null, "", "#" + encodeURIComponent(r.target));
    });
    return el;
  }

  function haystack(r) {
    if (!r._hay) {
      var a = r.assessment || {}, http = r.http || {};
      var groups = r.tls13 ? r.tls13.groups.filter(function (g) { return g.supported; }).map(function (g) { return g.name; }) : [];
      r._hay = [r.target, r.service, r.ssh && r.ssh.software, a.grade, { pq: "post-quantum pq", classical: "classical", error: "error" }[category(r)], a.verdict, answerOf(r).text, a.default_group, http.server, (http.stack || []).join(" "), groups.join(" "),
        (r.protocols || []).filter(function (p) { return p.supported; }).map(function (p) { return p.id; }).join(" "), r.error]
        .join(" ").toLowerCase();
    }
    return r._hay;
  }

  function render() {
    var results = state.report ? state.report.results : [];
    var box = $("results");
    box.textContent = "";
    var words = state.text.toLowerCase().split(/\s+/).filter(Boolean);
    var shown = results.filter(function (r) {
      if (state.chip !== "all" && category(r) !== state.chip) return false;
      var hay = haystack(r);
      return words.every(function (w) { return hay.indexOf(w) !== -1; });
    });
    shown.forEach(function (r) { box.appendChild(card(r)); });
    var empty = $("empty");
    empty.hidden = shown.length > 0;
    empty.textContent = results.length ? "No sites match this filter." : "No scan results yet. Enter a site above and press Scan.";
  }

  function openHash() {
    var want;
    try { want = decodeURIComponent(location.hash.slice(1)); } catch (e) { return; }
    var target = want && document.getElementById("site-" + want);
    if (target) { target.open = true; target.scrollIntoView({ block: "start" }); }
  }

  function renderSummary() {
    var results = state.report.results, counts = { pq: 0, classical: 0, error: 0 };
    results.forEach(function (r) { counts[category(r)]++; });
    $("summary").hidden = $("toolbar").hidden = !results.length;
    var box = $("summary");
    box.textContent = "";
    [[results.length, "sites scanned"], [counts.pq, "with post-quantum key exchange"],
     [counts.classical, "classical only"], [counts.error, "could not be checked"]].forEach(function (s) {
      box.appendChild(h("div", { class: "stat" }, h("b", { text: String(s[0]) }), h("span", { text: s[1] })));
    });
    var chips = $("chips");
    chips.textContent = "";
    [["all", "All"], ["pq", "Post-quantum"], ["classical", "Classical only"], ["error", "Not checked"]].forEach(function (c) {
      var b = h("button", { type: "button", class: "chip", "aria-pressed": String(state.chip === c[0]), text: c[1] });
      b.addEventListener("click", function () { state.chip = c[0]; renderSummary(); render(); });
      chips.appendChild(b);
    });
    $("foot-meta").textContent = state.report.generated_at
      ? "Last scan " + fmtDate(state.report.generated_at) + " · qguard " + (state.report.scanner_version || "")
      : (state.instant ? "Your recent scans are kept in this browser only." : "");
    $("foot-json").hidden = !state.report.generated_at;
    if (/^https:\/\//.test(state.report.project_url || "")) {
      $("foot-src").href = state.report.project_url;
      $("foot-src").hidden = false;
    }
  }

  // Mirrors parseTarget and targetKey in src/scan.js.
  var SCHEMES = { https: ["tls", 443], http: ["tls", 443], tls: ["tls", 443], ssl: ["tls", 443],
    smtps: ["tls", 465], imaps: ["tls", 993], pop3s: ["tls", 995], ldaps: ["tls", 636], ftps: ["tls", 990],
    ssh: ["ssh", 22], sftp: ["ssh", 22], ike: ["ike", 500], ikev2: ["ike", 500], ipsec: ["ike", 500],
    smtp: ["smtp", 25], submission: ["smtp", 587], imap: ["imap", 143], pop3: ["pop3", 110], ftp: ["ftp", 21], ldap: ["ldap", 389] };
  var DEFAULT_PORT = { tls: 443, ssh: 22, ike: 500, smtp: 25, imap: 143, pop3: 110, ftp: 21, ldap: 389 };
  function parseTarget(text) {
    var m = /^(?:([a-z][a-z0-9+.-]*):\/\/)?([^\/:?#\s]+)(?::(\d{1,5}))?(?:[\/?#].*)?$/i.exec(text.trim());
    if (!m) return null;
    var scheme = SCHEMES[(m[1] || "tls").toLowerCase()];
    if (!scheme) return null;
    var host = m[2].toLowerCase().replace(/\.$/, "");
    if (!/^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(host)) return null;
    var port = m[3] ? Number(m[3]) : scheme[1];
    if (port < 1 || port > 65535) return null;
    var name = port === DEFAULT_PORT[scheme[0]] ? host : host + ":" + port;
    return scheme[0] === "tls" ? name : scheme[0] + "://" + name;
  }

  var direct = { widget: null, busy: false };

  function setHelp(text, isError) {
    var help = $("scan-help");
    help.className = "help" + (isError ? " err" : "");
    help.textContent = text || "";
    return help;
  }

  function showTarget(target) {
    state.text = ""; $("filter").value = ""; state.chip = "all";
    renderSummary(); render();
    history.replaceState(null, "", "#" + encodeURIComponent(target));
    openHash();
  }

  // ---- live scanning: the site itself has /api/scan (Cloudflare Worker, Vercel or bin/serve.mjs) ----
  var instant = { on: false, sitekey: "", protocols: ["tls"], info: null, loadedAt: 0 };
  var STORE_KEY = "qguard.results.v1";

  function loadSaved() {
    try {
      var list = JSON.parse(localStorage.getItem(STORE_KEY) || "[]");
      return Array.isArray(list) ? list.filter(function (r) { return r && typeof r.target === "string"; }) : [];
    } catch (e) { return []; }
  }
  function addResult(result) {
    var list = state.report.results.filter(function (r) { return r.target !== result.target; });
    list.unshift(result);
    state.report.results = list;
    try {
      var saved = loadSaved().filter(function (r) { return r.target !== result.target; }).concat([result]).slice(-30);
      localStorage.setItem(STORE_KEY, JSON.stringify(saved));
    } catch (e) { /* storage full or disabled */ }
  }

  // Proof of work: find a nonce so SHA-256(challenge:nonce) starts with `bits` zero bits.
  function solve(challenge, bits) {
    var enc = new TextEncoder(), nonce = 0;
    function zeros(buf) {
      var view = new Uint8Array(buf), n = 0;
      for (var i = 0; i < view.length; i++) {
        if (view[i] === 0) { n += 8; continue; }
        return n + Math.clz32(view[i]) - 24;
      }
      return n;
    }
    function step() {
      var batch = [];
      for (var i = 0; i < 512; i++) batch.push(crypto.subtle.digest("SHA-256", enc.encode(challenge + ":" + (nonce + i))));
      return Promise.all(batch).then(function (digests) {
        for (var j = 0; j < digests.length; j++) if (zeros(digests[j]) >= bits) return String(nonce + j);
        nonce += 512;
        return step();
      });
    }
    return step();
  }

  function showCaptcha(info) {
    instant.info = info;
    instant.loadedAt = Date.now();
    if (info.captcha_image && /^data:image\/png;base64,[A-Za-z0-9+\/=]+$/.test(info.captcha_image)) {
      $("captcha-img").src = info.captcha_image;
      $("captcha-input").value = "";
      $("captcha-row").hidden = false;
    }
  }
  function refreshCaptcha() {
    return fetch("api/scan", { cache: "no-store" })
      .then(function (resp) { return resp.json(); })
      .then(function (info) { showCaptcha(info); return info; });
  }

  function setupInstant(info) {
    instant.on = true;
    instant.protocols = info.protocols || ["tls"];
    showCaptcha(info);
    $("captcha-new").addEventListener("click", function () { refreshCaptcha().then(function () { $("captcha-input").focus(); }); });
    if (info.turnstile_sitekey && /^[\w-]{10,80}$/.test(info.turnstile_sitekey)) {
      instant.sitekey = info.turnstile_sitekey;
      window.pqTurnstileReady = function () {
        direct.widget = window.turnstile.render("#scan-check", { sitekey: instant.sitekey, theme: "dark" });
      };
      var script = document.createElement("script");
      script.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=pqTurnstileReady";
      script.async = true;
      document.head.appendChild(script);
    }
  }

  function instantScan(target) {
    var token = "", info = instant.info, answer = $("captcha-input").value.trim();
    if (instant.sitekey) {
      token = direct.widget != null && window.turnstile ? window.turnstile.getResponse(direct.widget) : "";
      if (!token) { setHelp("Complete the verification below, then press Scan.", true); return; }
    } else if (info && info.captcha_id) {
      if (!answer) { setHelp("Type the characters from the image, then press Scan.", true); $("captcha-input").focus(); return; }
      if (Date.now() - instant.loadedAt > ((info.valid_seconds || 600) - 30) * 1000) {
        refreshCaptcha().then(function () { setHelp("That image had expired. Type the new one and press Scan.", true); $("captcha-input").focus(); });
        return;
      }
    }
    direct.busy = true; $("scan-button").disabled = true; mood("busy");
    setHelp("Preparing scan of " + target + "...");
    var done = function () { direct.busy = false; $("scan-button").disabled = false; mood(""); };
    solve(info.challenge, info.difficulty)
      .then(function (nonce) {
        setHelp("Scanning " + target + "... this usually takes 5 to 30 seconds.");
        return fetch("api/scan", { method: "POST", headers: { "content-type": "application/json" },
          body: JSON.stringify({ target: target, challenge: info.challenge, nonce: nonce, token: token,
            captcha_id: info.captcha_id, captcha: answer }) });
      })
      .then(function (resp) { return resp.json().catch(function () { return {}; }).then(function (data) { return { ok: resp.ok, data: data }; }); })
      .then(function (out) {
        if (instant.sitekey && window.turnstile) window.turnstile.reset(direct.widget);
        // The puzzle and image are single-use: always fetch fresh ones.
        return refreshCaptcha().catch(function () {}).then(function () { return out; });
      })
      .then(function (out) {
        done();
        if (!out.ok || !out.data.result) {
          setHelp(out.data.error || "The scan could not be completed.", true);
          if (out.data.captcha_failed) $("captcha-input").focus();
          return;
        }
        var r = out.data.result;
        addResult(r); mood(r.status === "ok" ? answerOf(r).value : "");
        setHelp(r.status === "ok" ? "Scan of " + r.target + " finished" + (out.data.cached ? " (result from the last 30 minutes)." : ".")
          : "Could not scan " + r.target + ": " + (r.error || "unknown error"), r.status !== "ok");
        showTarget(r.target);
      })
      .catch(function () { done(); setHelp("Could not reach the scan service. Try again.", true); });
  }

  function onScan(ev) {
    ev.preventDefault();
    if (direct.busy) return;
    var help = setHelp("");
    var target = parseTarget($("scan-input").value);
    if (!target) {
      setHelp("Enter a public host such as example.com, example.com:8443, ssh://host, ike://vpn-host or smtp://mail-host:587.", true);
      return;
    }
    if (instant.on) { instantScan(target); return; }
    var existing = state.report && state.report.results.some(function (r) { return r.target === target; });
    var project = state.report && /^https:\/\//.test(state.report.project_url || "") ? state.report.project_url : null;
    if (existing) {
      help.appendChild(document.createTextNode("Already scanned, shown below. "));
      showTarget(target);
    }
    if (project) {
      var url = project.replace(/\/$/, "") + "/-/pipelines/new?ref=" + encodeURIComponent(state.report.ref || "main") +
        "&var[TARGETS]=" + encodeURIComponent(target);
      help.appendChild(h("a", { href: url, target: "_blank", rel: "noopener", text: (existing ? "Rescan " : "Start a scan of ") + target }));
      help.appendChild(document.createTextNode(" opens this project's pipeline form with the host filled in. Press \"New pipeline\" there (project members only); the result appears here in a couple of minutes."));
    } else {
      help.appendChild(document.createTextNode("Scans run in the project's CI pipeline. Locally, run "));
      help.appendChild(h("code", { text: "node bin/qguard.mjs " + target }));
      help.appendChild(document.createTextNode("."));
    }
  }

  $("scan-form").addEventListener("submit", onScan);
  $("filter").addEventListener("input", function (e) { state.text = e.target.value; render(); });
  window.addEventListener("hashchange", openHash);

  function loadReport() {
    return fetch("data/results.json", { cache: "no-store" })
      .then(function (resp) { if (!resp.ok) throw new Error("HTTP " + resp.status); return resp.json(); })
      .catch(function () { return { results: [], project_url: "" }; });
  }
  // Does this site have its own scan API? (Yes on a Cloudflare Worker, Vercel or bin/serve.mjs; no on GitLab Pages.)
  function probeInstant() {
    return fetch("api/scan", { cache: "no-store" })
      .then(function (resp) { return resp.ok ? resp.json() : null; })
      .then(function (info) { return info && info.instant ? info : null; })
      .catch(function () { return null; });
  }

  Promise.all([loadReport(), probeInstant()]).then(function (both) {
    var report = both[0], info = both[1];
    if (!Array.isArray(report.results)) report.results = [];
    state.report = report;
    if (info) {
      setupInstant(info);
      var have = {};
      report.results.forEach(function (r) { have[r.target] = true; });
      loadSaved().reverse().forEach(function (r) { if (!have[r.target]) report.results.push(r); });
      state.instant = true;
    }
    renderSummary(); render(); openHash();
  });
})();
