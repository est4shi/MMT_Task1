"use strict";
// The page of one client program (rubric step 9). Plain JavaScript, no libraries.
//
// Every 400 ms it asks the client program what is new (GET /api/state?after=N)
// and draws it; buttons send small JSON requests (POST /api/...).
//
// Text that comes from other people (chat, names, file names) is only ever put
// on the page with textContent, never innerHTML: a message such as
// <script>alert(1)</script> then shows up as those characters and never runs.

const POLL_MS = 400;
let after = 0;        // number of the last event already shown
let session = -1;     // changes at every login: the chat area is then cleared
let me = "";
let lostShown = "";   // the "lost the server" reason already shown (shown once, not every poll)
// What the lists were last drawn from. They are redrawn only when this changes:
// redrawing every 400 ms would replace a button between mouse-down and
// mouse-up, and the click would be lost.
let drawnOnline = "", drawnTransfers = "";

const $ = (id) => document.getElementById(id);

// --- talking to the client program ------------------------------------------

async function api(method, path, body, contentType = "application/json") {
  // X-Bridge: the bridge refuses a POST without it, which stops other web sites.
  const options = { method, headers: { "X-Bridge": "1" } };
  if (body !== undefined) {
    options.headers["Content-Type"] = contentType;
    options.body = contentType === "application/json" ? JSON.stringify(body) : body;
  }
  const reply = await fetch(path, options);
  const data = await reply.json().catch(() => ({}));
  if (!reply.ok) throw new Error(data.text || "HTTP " + reply.status);
  return data;
}

async function poll() {
  try {
    show(await api("GET", "/api/state?after=" + after));
  } catch (err) {
    $("status").textContent = "no answer from the client program, retrying…";
  }
  setTimeout(poll, POLL_MS);
}

// --- drawing ------------------------------------------------------------------

function show(state) {
  $("login-screen").hidden = state.logged_in;
  $("main-screen").hidden = !state.logged_in;
  if (state.session !== session) {   // a new login: start with an empty chat
    session = state.session;
    $("messages").replaceChildren();
  }
  if (!state.logged_in) {
    if (state.lost && state.lost !== lostShown) {
      lostShown = state.lost;
      $("login-msg").textContent = "Lost the server (" + state.lost + "). Log in again.";
    }
    after = state.next;
    return;
  }
  lostShown = "";
  me = state.user;
  $("me").textContent = state.user + " @ " + state.ip;
  $("status").textContent = "connected";
  for (const event of state.events) {
    if (event.session === state.session) addLine(event);
  }
  after = state.next;
  showOnline(state.online);
  showTransfers(state.transfers);
}

function addLine(e) {
  const line = document.createElement("div");
  const time = new Date((e.ts || e.time) * 1000).toLocaleTimeString();
  if (e.kind === "chat") {
    const where = e.to === "ALL" ? "" : " → " + e.to + " (private)";
    let text = "[" + time + "] #" + e.chat_id + " " + e.from + where + ": " + e.text;
    if (e.delivered_ms !== null && e.delivered_ms !== undefined) text += "   ✓ " + e.delivered_ms + " ms";
    line.textContent = text;
    if (e.to !== "ALL") line.className = "private";
  } else if (e.kind === "presence") {
    line.textContent = "* " + e.user + (e.state === "ONLINE" ? " is online" : " went offline (" + e.reason + ")");
    line.className = "note";
  } else if (e.kind === "fail") {
    line.textContent = "! not delivered to " + e.to + ": " + e.to + " " + e.text;
    line.className = "bad";
  } else if (e.kind === "lost") {
    line.textContent = "! " + e.text;
    line.className = "bad";
  } else {  // info, notice (file news, a message without confirmation)
    line.textContent = e.text;
    line.className = "note";
  }
  const box = $("messages");
  const atBottom = box.scrollTop + box.clientHeight >= box.scrollHeight - 5;
  box.append(line);
  while (box.childElementCount > 500) box.firstElementChild.remove();
  if (atBottom) box.scrollTop = box.scrollHeight;  // follow new lines, unless you scrolled up
}

function showOnline(users) {
  if (JSON.stringify(users) === drawnOnline) return;
  drawnOnline = JSON.stringify(users);
  $("count").textContent = users.length;
  const list = $("online");
  list.replaceChildren();
  for (const user of users) {
    const item = document.createElement("li");
    item.textContent = user === me ? user + " (you)" : user;
    if (user !== me) {
      const button = document.createElement("button");
      button.type = "button";
      button.textContent = "message";
      button.onclick = () => { $("to").value = user; $("text").focus(); };
      item.append(button);
    }
    list.append(item);
  }
  fillSelect($("to"), users, "everyone");
  fillSelect($("file-to"), users, null);
}

// Rebuild a recipient list from the online users, keeping what was chosen.
function fillSelect(select, users, everyone) {
  const chosen = select.value;
  const names = users.filter((u) => u !== me);
  const wanted = JSON.stringify((everyone ? [""] : []).concat(names));
  if (JSON.stringify([...select.options].map((o) => o.value)) === wanted) return;  // nothing changed
  select.replaceChildren();
  if (everyone) select.append(new Option(everyone, ""));
  for (const name of names) select.append(new Option(name, name));
  if ([...select.options].some((o) => o.value === chosen)) select.value = chosen;
}

function showTransfers(transfers) {
  if (JSON.stringify(transfers) === drawnTransfers) return;
  drawnTransfers = JSON.stringify(transfers);
  const body = $("transfers");
  body.replaceChildren();
  for (const t of transfers.slice().reverse()) {   // newest first
    const row = body.insertRow();
    row.insertCell().textContent = t.name;
    row.insertCell().textContent = (t.sending ? "to " : "from ") + t.peer;
    const bar = document.createElement("progress");
    bar.max = 100;
    bar.value = t.percent;
    const cell = row.insertCell();
    cell.append(bar, " " + t.percent + " %");
    let state = t.state + (t.reason ? " (" + t.reason + ")" : "");
    if (t.attempt > 1) state += ", attempt " + t.attempt;
    if (t.state === "done" && t.seconds > 0) state += ", " + t.seconds + " s";
    row.insertCell().textContent = state;
    const actions = row.insertCell();
    if (!t.sending && t.state === "offered") {
      actions.append(button("Accept", () => answer(t.number, "accept")),
                     button("Reject", () => answer(t.number, "reject")));
    } else if (!t.sending && t.state === "done") {
      const link = document.createElement("a");
      link.href = "/api/files/" + t.number;
      link.textContent = "Save";
      actions.append(link);
    }
  }
}

function button(text, onclick) {
  const b = document.createElement("button");
  b.type = "button";
  b.textContent = text;
  b.onclick = onclick;
  return b;
}

// --- what the user does --------------------------------------------------------

async function enter(register) {
  $("login-msg").textContent = register ? "Signing up…" : "Logging in…";
  try {
    const reply = await api("POST", register ? "/api/register" : "/api/login",
                            { user: $("user").value, pw: $("pw").value });
    $("login-msg").textContent = reply.ok ? "" : reply.text;
    if (reply.ok) $("pw").value = "";
  } catch (err) {
    $("login-msg").textContent = err.message;
  }
}

async function answer(number, what) {
  try {
    await api("POST", "/api/files/" + number + "/" + what, {});
  } catch (err) {
    $("file-msg").textContent = err.message;
  }
}

$("login-form").onsubmit = (event) => { event.preventDefault(); enter(false); };
$("register").onclick = () => { if ($("login-form").reportValidity()) enter(true); };
$("logout").onclick = () => api("POST", "/api/logout", {});

$("send-form").onsubmit = async (event) => {
  event.preventDefault();
  const body = { text: $("text").value };
  if ($("to").value) body.to = $("to").value;
  $("text").value = "";
  await api("POST", "/api/send", body).catch(() => {});
};

$("file-form").onsubmit = async (event) => {
  event.preventDefault();
  const file = $("file").files[0];
  $("file-msg").textContent = "Uploading " + file.name + "…";
  try {
    const path = "/api/files?to=" + encodeURIComponent($("file-to").value) +
                 "&name=" + encodeURIComponent(file.name);
    const reply = await api("POST", path, file, "application/octet-stream");
    $("file-msg").textContent = reply.ok ? "" : reply.text;
    if (reply.ok) $("file").value = "";
  } catch (err) {
    $("file-msg").textContent = err.message;
  }
};

poll();
