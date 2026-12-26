"use strict";

const byId = (id) => document.getElementById(id);
const password = byId("password");
let timer;
let latest = 0; // Ignores replies that arrive after the input has changed.

async function post(url, body) {
  let response;
  try {
    response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
  } catch {
    throw new Error("Cannot reach the analyzer. Is the server still running?");
  }
  const data = await response.json();
  if (!response.ok) throw new Error(data.error);
  return data;
}

function fillList(name, texts) {
  byId(name).replaceChildren(...texts.map((text) => {
    const item = document.createElement("li");
    item.textContent = text;
    return item;
  }));
  byId(`${name}-block`).hidden = texts.length === 0;
}

function show(result) {
  byId("rating").textContent = result.rating;
  byId("score").textContent = result.score;
  byId("meter").value = result.score;
  byId("length").textContent = result.length_band;
  fillList("issues", result.issues.map((issue) => issue.message));
  fillList("suggestions", result.suggestions);
  byId("result").hidden = false;
}

async function analyze(id) {
  try {
    const result = await post("/api/analyze", { password: password.value });
    if (id === latest) show(result);
  } catch (error) {
    if (id !== latest) return;
    byId("result").hidden = true;
    byId("error").textContent = error.message;
  }
}

password.addEventListener("input", () => {
  clearTimeout(timer);
  const id = ++latest;
  byId("error").textContent = "";
  byId("result").hidden = true; // Never show a score for older input.
  if (password.value) timer = setTimeout(analyze, 200, id);
});

byId("toggle").addEventListener("click", (event) => {
  const reveal = password.type === "password";
  password.type = reveal ? "text" : "password";
  event.target.textContent = reveal ? "Hide" : "Show";
  event.target.setAttribute("aria-pressed", String(reveal));
});

byId("generate").addEventListener("click", async () => {
  byId("generate-error").textContent = "";
  byId("copy").textContent = "Copy";
  try {
    const data = await post("/api/generate", { length: Number(byId("size").value) });
    byId("generated").textContent = data.password;
    byId("generated-row").hidden = false;
  } catch (error) {
    byId("generated-row").hidden = true;
    byId("generate-error").textContent = error.message;
  }
});

byId("copy").addEventListener("click", async (event) => {
  try {
    await navigator.clipboard.writeText(byId("generated").textContent);
    event.target.textContent = "Copied";
  } catch {
    byId("generate-error").textContent = "Copy failed. Select the text instead.";
  }
});
