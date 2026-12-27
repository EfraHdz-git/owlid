// Owlid hub UI. Agent-controlled values (commands, paths, reasons) are only
// ever inserted as text, never as HTML.

const main = document.getElementById("main");
const nav = document.getElementById("nav");

function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat(Infinity)) if (kid != null && kid !== false) el.append(kid instanceof Node ? kid : String(kid));
  return el;
}

// fill replaces el's children; lists are flattened and null/false skipped
// (replaceChildren would print them as text).
function fill(el, ...kids) {
  el.replaceChildren(...kids.flat(Infinity).filter((k) => k != null && k !== false).map((k) => (k instanceof Node ? k : String(k))));
}

async function api(path, opts = {}) {
  const res = await fetch(path, { ...opts, headers: { "Content-Type": "application/json" } });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(body.error || res.statusText), { status: res.status });
  return body;
}

// sentence capitalizes a server message and ends it with a period.
const sentence = (m) => { m = m.trim(); if (!m) return m; m = m[0].toUpperCase() + m.slice(1); return /[.!?]$/.test(m) ? m : m + "."; };

let noticeTimer = null;
function notify(msg, ok = false) {
  const n = document.getElementById("notice");
  n.classList.toggle("good", ok);
  n.textContent = sentence(String(msg).replace(/`/g, ""));
  n.hidden = false;
  clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => { n.hidden = true; }, 8000);
}

const ago = (t) => {
  const s = Math.max(0, (Date.now() - new Date(t)) / 1000);
  return s < 60 ? "just now" : s < 3600 ? Math.round(s / 60) + " min ago" : s < 86400 ? Math.round(s / 3600) + " h ago" : Math.round(s / 86400) + " d ago";
};
const pill = (cls, text) => h("span", { class: "pill " + cls }, text);
const go = (path) => { history.pushState(null, "", path); route(); };

// ---- WebAuthn: base64url <-> ArrayBuffer (works without parse*FromJSON) ----
const b64 = {
  dec: (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "=")), (c) => c.charCodeAt(0)).buffer,
  enc: (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""),
};

async function createPasskey(options) {
  const pk = options.publicKey;
  pk.challenge = b64.dec(pk.challenge);
  pk.user.id = b64.dec(pk.user.id);
  (pk.excludeCredentials || []).forEach((c) => { c.id = b64.dec(c.id); });
  const cred = await navigator.credentials.create({ publicKey: pk });
  return {
    id: cred.id, rawId: b64.enc(cred.rawId), type: cred.type, authenticatorAttachment: cred.authenticatorAttachment,
    clientExtensionResults: cred.getClientExtensionResults(),
    response: { clientDataJSON: b64.enc(cred.response.clientDataJSON), attestationObject: b64.enc(cred.response.attestationObject),
      transports: cred.response.getTransports ? cred.response.getTransports() : [] },
  };
}

async function usePasskey(options) {
  const pk = options.publicKey;
  pk.challenge = b64.dec(pk.challenge);
  (pk.allowCredentials || []).forEach((c) => { c.id = b64.dec(c.id); });
  const cred = await navigator.credentials.get({ publicKey: pk, mediation: options.mediation || undefined });
  const r = cred.response;
  return {
    id: cred.id, rawId: b64.enc(cred.rawId), type: cred.type, clientExtensionResults: cred.getClientExtensionResults(),
    response: { clientDataJSON: b64.enc(r.clientDataJSON), authenticatorData: b64.enc(r.authenticatorData),
      signature: b64.enc(r.signature), userHandle: r.userHandle ? b64.enc(r.userHandle) : undefined },
  };
}

// In-app browsers (WhatsApp, Facebook, Instagram, LINE) cannot use passkeys.
const inAppBrowser = /WAiOS|WhatsApp|FBAN|FBAV|Instagram|Line\//.test(navigator.userAgent);
const inAppHelp = "This page opened inside an app's built-in browser, which cannot use passkeys. Open it in Safari or Chrome: long-press the link and choose Open in Safari (or the share icon, then Open in browser).";
const inAppNote = () => inAppBrowser ? h("p", { class: "err" }, inAppHelp) : null;

// passkeyError explains the browser's errors in plain words.
function passkeyError(e) {
  if (e.name === "NotAllowedError" && inAppBrowser) return inAppHelp;
  if (e.name === "NotAllowedError") return "The passkey prompt was cancelled or timed out.";
  if (e.name === "InvalidStateError") return "This device already has a passkey for you.";
  return e.message || String(e);
}

// Sign-in and invite pages: a split screen, the brand on the left.
function authPage(...kids) {
  document.body.classList.add("auth");
  const point = (title, text) => h("li", {}, h("strong", {}, title), h("span", {}, text));
  fill(main, h("div", { class: "auth-grid" },
    h("section", { class: "auth-brand" },
      h("img", { class: "auth-logo", src: "/assets/logo-on-dark.svg", alt: "owlid" }),
      h("p", { class: "auth-tag" }, "Your AI agents, supervised."),
      h("p", { class: "auth-lede" }, "One supervision layer for Claude Code, Codex and Cursor: what agents may do, who decides, and proof of every decision."),
      h("ul", { class: "auth-points" },
        point("User plane: agents keep working, people decide what is risky.",
          "Rules, lead agent triage, passkey approvals from a phone, WhatsApp, Claude or ChatGPT."),
        point("Company plane: one policy, one set of tools for every agent.",
          "Role profiles, company MCP tools, shared knowledge, routing to the right approvers."),
        point("Security plane: every action traceable, every risk contained.",
          "Signed audit trail, threat hunts, kill switches, export to your SIEM.")),
      h("img", { class: "auth-eye", src: "/assets/eye-on-dark.svg", alt: "" })),
    h("section", { class: "auth-form" }, h("div", { class: "auth-card" }, ...kids))));
}

// sameOrigin accepts only a path on this hub ("/x", not "//host" or "/\host",
// which browsers treat as another site).
function sameOrigin(next) {
  try {
    const u = new URL(next, location.origin);
    return u.origin === location.origin && next.startsWith("/") && !next.startsWith("//") && !next.includes("\\");
  } catch { return false; }
}

// ---- pages ----
const pages = {
  async login() {
    nav.hidden = true;
    // Signing in opens the console unless a link asked for a page (a request from WhatsApp or an assistant).
    const next = new URLSearchParams(location.search).get("next") || "/console/";
    const btn = h("button", { class: "primary wide", onclick: async () => {
      btn.disabled = true;
      try {
        const begin = await api("/api/login/begin", { method: "POST", body: "{}" });
        const assertion = await usePasskey(begin.options);
        await api("/api/login/finish?ceremony=" + begin.ceremony, { method: "POST", body: JSON.stringify(assertion) });
        location.replace(sameOrigin(next) ? next : "/console/");
      } catch (e) { notify(e.status ? e.message : passkeyError(e)); btn.disabled = false; }
    } }, "Sign in with a passkey");
    authPage(h("h1", {}, "Sign in"), h("p", { class: "sub" }, "Approve your team's AI agents' risky actions."), inAppNote(), btn,
      h("p", { class: "meta" }, "No passkey yet? Open the invite link your Owlid admin sent you; it creates one. Sign in only works on a device where you already created a passkey."));
  },

  async invite(token) {
    nav.hidden = true;
    const btn = h("button", { class: "primary wide", onclick: async () => {
      btn.disabled = true;
      try {
        const begin = await api("/api/register/begin", { method: "POST", body: JSON.stringify({ invite: token }) });
        const cred = await createPasskey(begin.options);
        await api(`/api/register/finish?ceremony=${begin.ceremony}&invite=${encodeURIComponent(token)}`, { method: "POST", body: JSON.stringify(cred) });
        authPage(h("h1", {}, "Passkey created"),
          h("p", { class: "sub" }, "You will confirm every approval with it. You can close this page."),
          h("button", { class: "primary wide", onclick: () => go("/") }, "Open the inbox"));
      } catch (e) { notify(e.status ? e.message : passkeyError(e)); btn.disabled = false; }
    } }, "Create my passkey");
    authPage(h("h1", {}, "Welcome to Owlid"),
      h("p", { class: "sub" }, "Create a passkey on this phone or computer. It stays on your device; Owlid never sees it."), inAppNote(), btn);
  },

  async inbox() {
    const data = await api("/api/inbox");
    const card = (v) => {
      const tc = (v.data && v.data.tool_call) || {};
      const n = tc.normalized || {};
      return h("a", { class: "card", href: "/r/" + v.id, onclick: (e) => { e.preventDefault(); go("/r/" + v.id); } },
        h("div", { class: "row" }, pill(v.status === "open" ? v.tier : v.status, v.status === "open" ? v.tier : v.status),
          h("strong", {}, (v.data.hit && v.data.hit.message) || "Needs a decision")),
        h("p", { class: "purpose" }, v.explain || (v.intent ? `The agent says: ${v.intent}` : (v.sees || ""))),
        h("div", { class: "meta" }, `${v.owner || "?"} on ${v.device || "a device"} · ${tc.agent || "agent"} · ${ago(v.created)}`));
    };
    fill(main, h("h1", {}, "Inbox"), h("p", { class: "sub" }, "Requests waiting for your decision."),
      data.open.length ? data.open.map(card) : h("div", { class: "empty" }, "Nothing is waiting for you."),
      data.recent.length ? [h("h2", {}, "Recent"), data.recent.map(card)] : null);
  },

  async request(id) {
    const v = await api("/api/requests/" + encodeURIComponent(id));
    const tc = v.data.tool_call || {};
    const n = tc.normalized || {};
    const hit = v.data.hit || {};
    const decide = (action) => async (e) => {
      const buttons = main.querySelectorAll(".actions button");
      buttons.forEach((b) => { b.disabled = true; });
      try {
        const begin = await api(`/api/requests/${encodeURIComponent(id)}/decide/begin`, { method: "POST", body: JSON.stringify({ action }) });
        const assertion = await usePasskey(begin.options);
        await api(`/api/requests/${encodeURIComponent(id)}/decide/finish?ceremony=${begin.ceremony}&action=${action}`, { method: "POST", body: JSON.stringify(assertion) });
        route();
      } catch (err) { notify(err.status ? err.message : passkeyError(err)); buttons.forEach((b) => { b.disabled = false; }); }
    };
    const questions = n.questions || [];
    if (questions.length) return pages.question(id, v, questions);
    const rows = [["Requested by", v.owner], ["Device", v.device], ["Agent", tc.agent], ["Tool", tc.tool + (n.shell ? ` (${n.shell})` : "")],
      ["Project", tc.cwd], ["Rule", hit.rule_id || "policy default"], ["Approvers", (v.approvers || []).join(", ") || "the owner"],
      ["Two-person rule", v.quorum ? `${(v.approvals || []).length} of ${v.quorum} approvals` + ((v.approvals || []).length ? ` (${v.approvals.join(", ")})` : "") : ""],
      ["Asked", ago(v.created)]];
    fill(main, 
      h("div", { class: "row" }, pill(v.status === "open" ? v.tier : v.status, v.status === "open" ? `${v.tier} risk` : v.status)),
      h("h1", {}, hit.message || "Needs a decision"),
      h("div", { class: "card" },
        v.explain ? h("div", { class: "purpose" }, h("span", { class: "label" }, "Owlid's assistant explains"), h("p", {}, v.explain)) : null,
        v.intent ? h("div", { class: "purpose" }, h("span", { class: "label" }, "The agent says"), h("p", {}, v.intent)) : null,
        v.sees ? h("div", { class: "purpose" }, h("span", { class: "label" }, "Owlid sees"), h("p", {}, v.sees)) : null,
        h("details", { class: "exact", open: !v.intent },
          h("summary", {}, "Exact action"),
          h("div", { class: "cmd" }, n.command || (n.paths || []).join("\n") || (n.urls || []).join("\n") || "(no target)")),
        h("dl", {}, rows.filter(([, val]) => val).map(([k, val]) => [h("dt", {}, k), h("dd", {}, val)]))),
      v.status !== "open"
        ? h("p", { class: "sub" }, v.decided_by ? sentence(`${v.status} by ${v.decided_by} ${ago(v.decided_at)}`) : `This request is ${v.status}.`)
        : v.can_decide
          ? [h("div", { class: "actions" },
              h("button", { class: "danger", onclick: decide("deny") }, "Deny"),
              h("button", { class: "primary", onclick: decide("approve") }, "Approve")),
            h("p", { class: "meta" }, v.quorum
              ? `You will confirm with your passkey. This needs ${v.quorum} different people to approve; the agent runs it once the last one does.`
              : "You will confirm with your passkey. Approving lets the agent run this exact action once.")]
          : h("p", { class: "sub" }, v.why || "You cannot decide this request."));
  },

  // An agent's multiple-choice question: pick among its own options (never
  // free text). The answers go back to the agent, which continues.
  question(id, v, questions) {
    const tc = v.data.tool_call || {};
    let lead = null;
    try { lead = v.lead ? (typeof v.lead === "string" ? JSON.parse(v.lead) : v.lead) : null; } catch { lead = null; }
    const suggested = (lead && lead.answers) || {};
    const groups = questions.map((q, qi) => {
      const name = "q" + qi;
      const picks = (suggested[q.question] || "").split(", ");
      return h("fieldset", { class: "card" },
        h("legend", {}, q.question),
        q.options.map((label) => h("label", { class: "choice" },
          h("input", { type: q.multi_select ? "checkbox" : "radio", name, value: label, checked: picks.includes(label) || null }),
          " ", label)));
    });
    const send = async (e) => {
      const answers = {};
      for (const [qi, q] of questions.entries()) {
        const picked = [...main.querySelectorAll(`input[name="q${qi}"]:checked`)].map((i) => i.value);
        if (!picked.length) { notify(`Choose an answer for: ${q.question}`); return; }
        answers[q.question] = picked.join(", ");
      }
      e.currentTarget.disabled = true;
      try { await api(`/api/requests/${encodeURIComponent(id)}/answer`, { method: "POST", body: JSON.stringify({ answers }) }); route(); }
      catch (err) { notify(err.message); e.currentTarget.disabled = false; }
    };
    const answered = v.answers ? Object.entries(v.answers).map(([q, a]) => h("p", {}, h("strong", {}, q), " ", a)) : null;
    fill(main,
      h("div", { class: "row" }, pill(v.status === "open" ? "low" : v.status, v.status === "open" ? "question" : v.status)),
      h("h1", {}, `${v.owner || "An agent"}'s agent is asking`),
      h("p", { class: "sub" }, `${tc.agent || "Agent"} on ${v.device || "a device"}, ${tc.cwd || ""}, ${ago(v.created)}`),
      v.status === "open" && v.can_decide
        ? [groups,
            lead && lead.reason ? h("p", { class: "meta" }, `Lead agent suggestion (${Math.round((lead.confidence || 0) * 100)}%): ${lead.reason}`) : null,
            h("div", { class: "actions" }, h("button", { class: "primary", onclick: send }, "Send answers")),
            h("p", { class: "meta" }, "The agent continues with your answers. Only its own options can be chosen.")]
        : [answered || questions.map((q) => h("p", {}, h("strong", {}, q.question), " ", q.options.join(" / "))),
            h("p", { class: "sub" }, v.status !== "open" ? sentence(`${v.status} by ${v.decided_by} ${ago(v.decided_at)}`) : (v.why || "You cannot answer this question."))]);
  },

  async device() {
    let code = new URLSearchParams(location.search).get("code") || "";
    const input = h("input", { value: code, placeholder: "ABCD-EFGH", autocomplete: "off", maxlength: 9, "aria-label": "Code" });
    const out = h("div", {});
    const lookup = async () => {
      try {
        const info = await api("/api/device-codes/" + encodeURIComponent(input.value.trim()));
        const answer = (approve) => async () => {
          try {
            await api("/api/device-codes/" + encodeURIComponent(info.code), { method: "POST", body: JSON.stringify({ approve }) });
            input.remove(); document.querySelector("main button.wide")?.closest("p")?.remove();
            fill(out, h("p", { class: approve ? "ok" : "sub" }, approve ? `${info.device} is connected. You can close this page.` : "Refused."));
          } catch (e) { notify(e.message); }
        };
        const elsewhere = info.from && info.you && info.from !== info.you;
        fill(out, h("div", { class: "card" }, h("p", {}, "Connect ", h("strong", {}, info.device), " to your account? Its agents will send their risky actions here, and it receives your company tools."),
          h("p", { class: elsewhere ? "err" : "meta" }, `This login was started from ${info.from}${info.at ? " " + ago(info.at) : ""}; you are at ${info.you}.` +
            (elsewhere ? " The addresses differ: connect only if you started this login yourself, on that machine." : "")),
          h("div", { class: "actions" }, h("button", { class: "danger", onclick: answer(false) }, "Refuse"), h("button", { class: "primary", onclick: answer(true) }, "Connect"))));
      } catch (e) { notify(e.message); }
    };
    if (code) { // the link carried the code: confirm directly
      fill(main, h("h1", {}, "Connect a device"), h("p", { class: "sub" }, "Check that this is the machine where you just ran ", h("code", {}, "owlid login"), "."), out);
      lookup();
      return;
    }
    const go = h("p", {}, h("button", { class: "wide", onclick: lookup }, "Continue"));
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") lookup(); });
    fill(main, h("h1", {}, "Connect a device"), h("p", { class: "sub" }, "Enter the code ", h("code", {}, "owlid login"), " printed in your terminal."),
      input, go, out);
  },

  async authorize() {
    nav.hidden = true;
    const q = new URLSearchParams(location.search);
    const p = Object.fromEntries(["client_id", "redirect_uri", "code_challenge", "code_challenge_method", "state", "response_type"].map((k) => [k, q.get(k) || ""]));
    const info = await api("/api/oauth/client?" + q.toString());
    const allow = h("button", { class: "primary", onclick: async () => {
      allow.disabled = true;
      try { const r = await api("/api/oauth/consent", { method: "POST", body: JSON.stringify(p) }); location.assign(r.redirect); }
      catch (e) { notify(e.message); allow.disabled = false; }
    } }, "Allow");
    fill(main, h("div", { class: "hero" }, h("img", { src: "/assets/favicon.svg", alt: "" }), h("h1", {}, "Connect " + info.name)),
      h("div", { class: "card" },
        h("p", {}, "An app calling itself ", h("strong", {}, info.name), " wants to use your Owlid account. After you allow it, Owlid sends access to ",
          h("strong", {}, info.redirect_host), ". The name is the app's own claim; check that this address belongs to the assistant you are connecting. It will be able to:"),
        h("ul", {}, h("li", {}, "see the requests waiting for your decision, and explain them"), h("li", {}, "deny requests"),
          h("li", {}, "ask to approve low or medium risk requests, which still needs a code sent to your WhatsApp")),
        h("p", { class: "meta" }, "It can never approve on its own. High-risk approvals always need your passkey on this site."),
        h("div", { class: "actions" }, h("button", { class: "danger", onclick: () => {
          const back = new URL(p.redirect_uri); // tell the app the person declined (RFC 6749 access_denied)
          back.searchParams.set("error", "access_denied");
          if (p.state) back.searchParams.set("state", p.state);
          location.assign(back.toString());
        } }, "Cancel"), allow)));
  },

  async team() {
    const st = await api("/api/roster");
    const cur = st.current;
    const sign = h("button", { class: "primary wide", onclick: async () => {
      sign.disabled = true;
      try {
        const begin = await api("/api/roster/sign/begin", { method: "POST", body: "{}" });
        const assertion = await usePasskey(begin.options);
        await api("/api/roster/sign/finish?ceremony=" + begin.ceremony, { method: "POST", body: JSON.stringify(assertion) });
        notify("Team roster v" + begin.version + " signed. Devices pick it up within minutes.", true);
        route();
      } catch (e) { notify(e.status ? e.message : passkeyError(e)); sign.disabled = false; }
    } }, "Sign team roster with my passkey");
    const row = (e) => h("div", { class: "card row" },
      h("div", { class: "grow" }, h("strong", {}, e.display || e.user), h("div", { class: "meta" }, e.user + (e.groups && e.groups.length ? " · " + e.groups.join(", ") : ""))),
      pill(e.role === "admin" || e.role === "staff" ? "approved" : "open", e.role),
      h("span", { class: "meta" }, `${e.credentials.length} passkey${e.credentials.length === 1 ? "" : "s"}`));
    fill(main, h("h1", {}, "Team"),
      h("p", { class: "sub" }, "Who can approve what. Devices only trust approvals whose passkey is in a roster an admin signed, so a compromised hub cannot approve high-risk actions."),
      h("div", { class: "card" },
        cur ? h("div", {}, h("strong", {}, `Roster v${cur.version}`), ` signed by ${cur.signer} ${ago(cur.issued)}.`)
          : h("div", {}, h("strong", {}, "No signed roster yet."), " High-risk approvals from this hub are refused by devices until an admin signs one."),
        !cur ? null : st.pending ? h("p", { class: "err" }, "People or passkeys changed since the last signature.") : h("p", { class: "ok" }, "Up to date."),
        st.pending && st.can_sign ? sign : null,
        st.pending && !st.can_sign ? h("p", { class: "meta" }, "Ask an admin to sign the new roster.") : null),
      h("h2", {}, "People"),
      (st.draft.entries || []).map(row));
  },

  async devices() {
    const list = await api("/api/devices");
    fill(main, h("h1", {}, "Devices"), h("p", { class: "sub" }, "Machines whose agents report to you. Revoking one stops it immediately."),
      list.length ? list.map((d) => h("div", { class: "card row" }, h("div", {}, h("strong", {}, d.name), h("div", { class: "meta" }, "last seen " + (d.last_seen && new Date(d.last_seen).getFullYear() > 1971 ? ago(d.last_seen) : "never")),
          h("div", { class: "meta" }, d.audit && d.audit.seq ? `audit verified to entry ${d.audit.seq}, reported ${ago(d.audit.reported)}` : "audit not reported yet")),
        h("button", { class: "danger small", onclick: async (e) => {
          const b = e.currentTarget;
          if (!b.dataset.armed) { b.dataset.armed = "1"; b.textContent = "Confirm revoke"; return; } // two-step, no dialog
          try { await api("/api/devices/" + d.id, { method: "DELETE" }); route(); } catch (err) { notify(err.message); }
        } }, "Revoke"))) : h("div", { class: "empty" }, "No devices yet. Run owlid login on a machine."));
  },
};

let timer = null;
async function route() {
  clearTimeout(timer);
  document.body.classList.remove("auth");
  const p = location.pathname;
  nav.querySelectorAll("a").forEach((a) => a.classList.toggle("on", a.getAttribute("href") === p));
  try {
    if (p.startsWith("/invite/")) return await pages.invite(decodeURIComponent(p.slice(8)));
    if (p === "/login") return await pages.login();
    nav.hidden = false;
    if (p.startsWith("/r/")) await pages.request(decodeURIComponent(p.slice(3)));
    else if (p === "/device") await pages.device();
    else if (p === "/devices") await pages.devices();
    else if (p === "/team") await pages.team();
    else if (p === "/oauth/authorize") await pages.authorize();
    else { await pages.inbox(); timer = setTimeout(route, 10000); }
  } catch (e) {
    if (e.status === 401) { location.replace("/login?next=" + encodeURIComponent(p + location.search)); return; }
    fill(main, h("h1", {}, "Owlid hub"), h("p", { class: "sub" }, e.message));
  }
}

document.getElementById("signout").addEventListener("click", async () => {
  await api("/api/logout", { method: "POST", body: "{}" }).catch(() => {});
  location.replace("/login");
});
document.addEventListener("click", (e) => {
  const a = e.target.closest("nav a");
  // Only this app's own pages are routed here; the console is a separate
  // app and needs a real page load.
  if (a && !a.getAttribute("href").startsWith("/console")) { e.preventDefault(); go(a.getAttribute("href")); }
});
window.addEventListener("popstate", route);
route();
