// The app's language. The list and the way one is chosen are shared by all
// RAGBAZ interfaces (languages/languages.js, pinned from ragbaz-common).
// Texts are English in index.html; languages/<code>.json holds the others,
// keyed by the English text, and languages.test.mjs fails when one is missing.
import { STORAGE_KEY, chooseLanguage, fallbackChain, languageOf, pickerGroups } from './languages/languages.js';
export const AVAILABLE = ["en", "sv", "fi", "ar", "fr", "zh", "ru", "es", "de"];
let texts = {}, chosen = "en";

/** Mark a text that is looked up later, where it is shown. */
export const say = (en) => en;
/** The text in the chosen language. `en` is a literal or one marked with say(). */
export function tr(en, values = {}) {
  const text = Object.hasOwn(texts, en) ? texts[en] : en;
  const rtl = document.documentElement.dir === "rtl";
  return text.replace(/\{(\w+)\}/g, (whole, name) => !Object.hasOwn(values, name) ? whole
    : rtl ? `\u2068${values[name]}\u2069` : String(values[name]));
}

// The page's own markup, collected before any data is shown.
const markup = [];
function collect(node) {
  for (const name of ["aria-label", "title"]) {
    const en = node.getAttribute(name);
    if (en) markup.push(() => node.setAttribute(name, tr(en)));
  }
  for (const child of node.childNodes) {
    if (child.nodeType === Node.ELEMENT_NODE) { if (!["SCRIPT", "STYLE", "CODE"].includes(child.tagName)) collect(child); }
    else if (child.nodeType === Node.TEXT_NODE) {
      const [, before, en, after] = child.data.match(/^(\s*)([\s\S]*?)(\s*)$/), key = en.replace(/\s+/g, " ");
      if (/[A-Za-z]{2}/.test(key)) markup.push(() => { child.data = before + tr(key) + after; });
    }
  }
}

async function show(code, picker, note) {
  chosen = code;
  const shown = fallbackChain(code, AVAILABLE)[0] ?? "en";
  let next = {};
  if (shown !== "en") {
    const response = await fetch(`./languages/${shown}.json`);
    if (!response.ok) throw new Error("Language texts unavailable");
    next = await response.json();
  }
  if (chosen !== code) return; // another choice was made meanwhile
  texts = next;
  document.documentElement.lang = shown;
  document.documentElement.dir = languageOf(shown).dir;
  markup.forEach((apply) => apply());
  picker.replaceChildren(...pickerGroups(AVAILABLE, shown).map((group) => {
    const element = document.createElement("optgroup");
    element.label = group.label;
    for (const l of group.languages) {
      const option = new Option(l.label + (l.available ? "" : " *"), l.code);
      option.lang = l.code; option.dir = l.dir;
      element.append(option);
    }
    return element;
  }));
  picker.value = code;
  note.hidden = shown === "en" && code === "en";
  note.textContent = code === shown
    ? tr("These texts are machine-translated and have not been reviewed. If something is unclear, the English text applies.")
    : tr("No texts in this language yet. Shown in {language}.", { language: languageOf(shown).name });
}

/** Show the chosen language and follow `picker`. `changed` shows live data again. */
export async function startLanguage(picker, note, changed) {
  collect(document.body);
  let stored = null;
  try { stored = localStorage.getItem(STORAGE_KEY); } catch {}
  const choice = chooseLanguage({ url: location.href, stored, browser: navigator.languages, available: AVAILABLE });
  const use = (code) => show(code, picker, note).catch(() => show("en", picker, note));
  picker.addEventListener("change", async () => {
    try { localStorage.setItem(STORAGE_KEY, picker.value); } catch {}
    await use(picker.value);
    changed();
  });
  await use(choice.code);
}
