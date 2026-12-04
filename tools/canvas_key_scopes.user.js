// ==UserScript==
// @name         Canvas developer key: paste scopes
// @namespace    https://github.com/hcientist/canvas-proxy
// @version      3.0.0
// @description  Tick an API developer key's scope boxes from a pasted list.
// @match        https://*.instructure.com/accounts/*/developer_keys*
// @include      /^https:\/\/canvas\.[^/]+\.edu\/accounts\/[^/]+\/developer_keys/
// @grant        none
// ==/UserScript==

/*
 * Adds a "Paste scopes" box to Canvas's API developer key form, just above the
 * scope checkboxes (it appears once *Enforce Scopes* is on). Paste scopes in
 * the format of docs/new_scopes.txt, one `url:GET|/api/v1/...` per line, and
 * click "Tick these scopes". The script then ticks exactly those boxes in the
 * form, the same as clicking each one, and unticks any others. Review, then
 * click the form's own Save. Nothing is saved until you do.
 *
 * How it reaches every box: Canvas renders scope groups lazily and collapsed.
 * Typing into the form's "Search endpoints" box expands every group with a
 * matching scope, so the script searches for "url:" (which every scope
 * contains), then scrolls the list from top to bottom so each group loads,
 * ticking the pasted scopes as they appear. Finally it clears the search.
 *
 * To start from an empty selection it uses the list's "Read only" box, which
 * selects every GET scope when ticked and clears every scope when unticked.
 *
 * Anything containing `url:METHOD|/path` is accepted, so the scope tables in
 * docs/canvas_keys.md can be pasted as-is (their `\|` escapes are handled).
 * Pasted scopes with no box in the form are listed when it finishes; either
 * this Canvas doesn't offer them, or Canvas has changed the form.
 *
 * Where it runs: Instructure-hosted Canvas (*.instructure.com), and any
 * https://canvas.<anything>.edu host via the regex @include. @match can't
 * express canvas.*.edu, since it allows a wildcard only at the start of the
 * host. The regex is used rather than an @include glob because a glob's `*`
 * also matches "/", so https://canvas.*.edu/... would match pages like
 * https://canvas.example.com/x.edu/accounts/... too. For another host, add
 * an @match line for it, e.g.
 *   // @match https://lms.example.edu/accounts/*\/developer_keys*
 */

(function () {
  "use strict";

  const SCOPE_RE = /url:(GET|HEAD|POST|PUT|PATCH|DELETE)\\?\|([^\s`'",|<>]+)/g;
  const SEARCH_DEBOUNCE_MS = 400; // Canvas waits this long after typing in the search box

  let pastedText = ""; // survives the box being re-rendered or the modal reopening
  let running = false;

  function parseScopes(text) {
    const found = new Set();
    for (const m of text.matchAll(SCOPE_RE)) found.add(`url:${m[1]}|${m[2]}`);
    return [...found];
  }

  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  /** Poll until `test()` is truthy; give up after `timeout` ms. */
  async function waitFor(test, timeout = 3000) {
    const start = Date.now();
    for (;;) {
      const value = test();
      if (value) return value;
      if (Date.now() - start > timeout) return null;
      await sleep(25);
    }
  }

  // ------------------------------------------------------ form pieces ----

  const scopesList = () => document.querySelector('[data-automation="scopes-list"]');

  /** The list's "Read only" box: the first checkbox, ahead of every group. */
  const readOnlyBox = () => {
    const list = scopesList();
    return list && list.querySelector('input[type="checkbox"]:not([value^="url:"])');
  };

  const scopeBoxes = () => {
    const list = scopesList();
    return list ? [...list.querySelectorAll('input[type="checkbox"][value^="url:"]')] : [];
  };

  function searchBox() {
    const list = scopesList();
    if (!list) return null;
    // The "Search endpoints" box sits in the same form section, above the list.
    let node = list.parentElement;
    while (node && node !== document.body) {
      const input = node.querySelector('input[type="search"]');
      if (input) return input;
      node = node.parentElement;
    }
    return null;
  }

  /** Type into a React-managed input so its onChange handler runs. */
  function setInputValue(input, value) {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
    setter.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  }

  /** The element that scrolls when the scope list does. */
  function scroller() {
    const list = scopesList();
    if (!list) return null;
    const scrolls = (el) => {
      const style = getComputedStyle(el);
      return /(auto|scroll)/.test(style.overflowY) && el.scrollHeight > el.clientHeight + 4;
    };
    for (const el of list.querySelectorAll("*")) if (scrolls(el)) return el;
    for (let el = list; el && el !== document.body; el = el.parentElement) if (scrolls(el)) return el;
    return document.scrollingElement;
  }

  /** Click a box and wait for Canvas to re-render it in the new state. */
  async function setBox(input, checked) {
    if (input.checked === checked) return true;
    // The attribute, not .value: a checkbox with no value attribute reports "on".
    const value = input.getAttribute("value");
    input.click();
    // The node can be replaced on re-render, so look it up again by value.
    return !!(await waitFor(() => {
      const current = value
        ? scopesList()?.querySelector(`input[type="checkbox"][value="${CSS.escape(value)}"]`)
        : readOnlyBox();
      return current && current.checked === checked;
    }));
  }

  // ------------------------------------------------------- the ticking ----

  async function tickScopes(wanted, report) {
    const want = new Set(wanted);
    const done = new Set();

    // 1. Start from nothing selected.
    report("Clearing the current selection…");
    const ro = readOnlyBox();
    if (!ro) throw new Error("Couldn't find the list's “Read only” box; has Canvas changed the form?");
    if (!ro.checked && !(await setBox(ro, true))) throw new Error("The “Read only” box didn't respond.");
    if (!(await setBox(readOnlyBox(), false))) throw new Error("Couldn't clear the selection.");

    // 2. Expand every group by searching for text every scope contains.
    const search = searchBox();
    if (!search) throw new Error("Couldn't find the “Search endpoints” box; has Canvas changed the form?");
    setInputValue(search, "url:");
    await sleep(SEARCH_DEBOUNCE_MS + 300);

    // 3. Scroll through the list, ticking wanted boxes as their groups load.
    const box = scroller();
    if (box) box.scrollTop = 0;
    let idleRounds = 0;
    while (idleRounds < 3) {
      let progressed = false;
      for (const input of scopeBoxes()) {
        if (want.has(input.value) && !done.has(input.value)) {
          if (!(await setBox(input, true))) throw new Error(`Couldn't tick ${input.value}`);
          done.add(input.value);
          progressed = true;
          report(`Ticked ${done.size} of ${want.size}…`);
        }
      }
      if (done.size === want.size) break;
      const before = box ? box.scrollTop : 0;
      if (box) box.scrollTop = before + Math.max(200, box.clientHeight - 50);
      box?.dispatchEvent(new Event("scroll"));
      window.dispatchEvent(new Event("scroll"));
      await sleep(150);
      const moved = box && box.scrollTop !== before;
      idleRounds = moved || progressed ? 0 : idleRounds + 1;
    }

    // 4. Put the search back as it was.
    setInputValue(searchBox() || search, "");
    await sleep(SEARCH_DEBOUNCE_MS + 100);
    if (box) box.scrollTop = 0;

    return { ticked: done.size, missing: wanted.filter((s) => !done.has(s)) };
  }

  // ------------------------------------------------------------ the box ----

  function buildBox() {
    const box = document.createElement("div");
    box.dataset.pasteScopes = "1";
    Object.assign(box.style, {
      margin: "0 0 12px", padding: "8px", border: "1px dashed #8d959f", borderRadius: "4px",
    });

    const label = document.createElement("label");
    label.textContent = "Paste scopes (one url:GET|/api/v1/… per line)";
    Object.assign(label.style, { display: "block", fontWeight: "bold", marginBottom: "4px" });

    const textarea = document.createElement("textarea");
    textarea.rows = 6;
    textarea.value = pastedText;
    textarea.placeholder = "url:GET|/api/v1/courses\nurl:GET|/api/v1/courses/:id\n…";
    Object.assign(textarea.style, {
      width: "100%", boxSizing: "border-box", fontFamily: "monospace", fontSize: "12px",
    });
    // Keep Canvas's modal from treating keystrokes here as its own shortcuts.
    textarea.addEventListener("keydown", (e) => e.stopPropagation());

    const button = document.createElement("button");
    button.type = "button";
    button.className = "Button";
    button.textContent = "Tick these scopes";
    button.style.marginTop = "6px";

    const status = document.createElement("pre");
    Object.assign(status.style, {
      whiteSpace: "pre-wrap", margin: "6px 0 0", fontSize: "12px", maxHeight: "10em", overflow: "auto",
    });

    const describe = () => {
      const n = parseScopes(pastedText).length;
      status.textContent = n
        ? `${n} scope${n === 1 ? "" : "s"} found. “Tick these scopes” ticks exactly these and unticks the rest.`
        : "Optional. Paste scopes here instead of ticking them one by one below.";
    };
    textarea.addEventListener("input", () => {
      pastedText = textarea.value;
      if (!running) describe();
    });
    describe();

    button.addEventListener("click", async () => {
      const wanted = parseScopes(pastedText);
      if (wanted.length === 0) {
        status.textContent = "No scopes found. Paste lines like url:GET|/api/v1/courses";
        return;
      }
      running = true;
      button.disabled = textarea.disabled = true;
      try {
        const { ticked, missing } = await tickScopes(wanted, (msg) => { status.textContent = msg; });
        status.textContent =
          `Ticked ${ticked} of ${wanted.length}.` +
          (missing.length
            ? ` These have no box in this form (this Canvas doesn't offer them, ` +
              `or the form has changed):\n  ${missing.join("\n  ")}`
            : "") +
          "\nReview the boxes, then click Save.";
      } catch (err) {
        status.textContent = `Stopped: ${err.message}\nNothing has been saved; review the boxes or cancel the form.`;
      } finally {
        running = false;
        button.disabled = textarea.disabled = false;
      }
    });

    box.append(label, textarea, button, status);
    return box;
  }

  /** Put the box above the scope list whenever the form shows one. */
  function ensureBox() {
    const list = scopesList();
    if (!list || !list.parentNode) return;
    const prev = list.previousElementSibling;
    if (prev && prev.dataset && prev.dataset.pasteScopes) return;
    list.parentNode.insertBefore(buildBox(), list);
  }

  new MutationObserver(ensureBox).observe(document.body, { childList: true, subtree: true });
})();
