// The site's only script: the ⌘K palette, the tabs, copy buttons on code
// blocks, the one hero type-in and the section reveals. Every piece works
// without it; it only adds behaviour.
document.documentElement.classList.add("js");

const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;

// ---------- ⌘K palette ----------
interface Item {
  t: string; // title
  k: string; // kind or parent page
  u: string; // url
}

function setupPalette(): void {
  const root = document.querySelector<HTMLElement>("[data-palette]");
  const input = document.querySelector<HTMLInputElement>("[data-palette-input]");
  const list = document.querySelector<HTMLUListElement>("[data-palette-list]");
  const empty = document.querySelector<HTMLElement>("[data-palette-empty]");
  const data = document.getElementById("search-index")?.textContent;
  if (!root || !input || !list || !empty || !data) return;
  const items = JSON.parse(data) as Item[];
  let shown: Item[] = [];
  let selected = 0;
  let opener: HTMLElement | null = null;

  const render = () => {
    const q = input.value.trim().toLowerCase();
    const words = q.split(/\s+/).filter(Boolean);
    shown = items.filter((it) => words.every((w) => `${it.t} ${it.k}`.toLowerCase().includes(w))).slice(0, 12);
    selected = Math.min(selected, Math.max(shown.length - 1, 0));
    list.replaceChildren(
      ...shown.map((it, i) => {
        const li = document.createElement("li");
        li.setAttribute("role", "option");
        li.setAttribute("aria-selected", String(i === selected));
        const a = document.createElement("a");
        a.href = it.u;
        const t = document.createElement("span");
        t.textContent = it.t;
        const k = document.createElement("span");
        k.className = "label";
        k.textContent = it.k;
        a.append(t, k);
        li.append(a);
        return li;
      }),
    );
    empty.hidden = shown.length > 0;
  };
  const open = () => {
    opener = document.activeElement as HTMLElement | null;
    root.hidden = false;
    input.value = "";
    selected = 0;
    render();
    input.focus();
  };
  const close = () => {
    root.hidden = true;
    opener?.focus();
  };

  document.querySelectorAll("[data-palette-open]").forEach((b) => b.addEventListener("click", open));
  document.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      if (root.hidden) open();
      else close();
    } else if (!root.hidden && e.key === "Escape") close();
  });
  root.addEventListener("click", (e) => {
    if (e.target === root) close();
  });
  input.addEventListener("input", () => {
    selected = 0;
    render();
  });
  input.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (shown.length === 0) return;
      selected = (selected + (e.key === "ArrowDown" ? 1 : shown.length - 1)) % shown.length;
      render();
      list.children[selected]?.scrollIntoView({ block: "nearest" });
    } else if (e.key === "Enter") {
      const it = shown[selected];
      if (!it) return;
      location.href = it.u;
      root.hidden = true;
    } else if (e.key === "Tab") {
      e.preventDefault(); // keep focus in the dialog; the list is reached with the arrows
    }
  });
}

// ---------- tabs ----------
function setupTabs(): void {
  document.querySelectorAll<HTMLElement>("[data-tabs]").forEach((box) => {
    const tabs = [...box.querySelectorAll<HTMLButtonElement>('[role="tab"]')];
    const select = (tab: HTMLButtonElement, focus: boolean) => {
      for (const t of tabs) {
        const on = t === tab;
        t.setAttribute("aria-selected", String(on));
        t.tabIndex = on ? 0 : -1;
        const panel = document.getElementById(t.getAttribute("aria-controls") ?? "");
        if (panel) panel.hidden = !on;
      }
      if (focus) tab.focus();
    };
    tabs.forEach((t, i) => {
      t.addEventListener("click", () => select(t, false));
      t.addEventListener("keydown", (e) => {
        const d = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
        if (d === 0) return;
        e.preventDefault();
        select(tabs[(i + d + tabs.length) % tabs.length]!, true);
      });
    });
  });
}

// ---------- copy buttons ----------
function setupCopy(): void {
  if (!navigator.clipboard) return;
  document.querySelectorAll<HTMLPreElement>(".prose pre").forEach((pre) => {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "copy";
    b.textContent = "Copy";
    b.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(pre.querySelector("code")?.textContent ?? pre.textContent ?? "");
        b.dataset.state = "done";
        b.textContent = "Copied";
      } catch {
        b.textContent = "Select and copy";
      }
      setTimeout(() => {
        delete b.dataset.state;
        b.textContent = "Copy";
      }, 1600);
    });
    pre.append(b);
  });
}

// ---------- motion: one type-in, section reveals ----------
function setupMotion(): void {
  const typed = document.querySelector<HTMLElement>("[data-type]");
  if (typed && !reduced) {
    typed.style.setProperty("--chars", String(typed.textContent?.length ?? 16));
    typed.classList.add("is-typing");
  }
  const targets = document.querySelectorAll<HTMLElement>(".reveal, [data-reveal-map]");
  if (reduced || !("IntersectionObserver" in window)) {
    targets.forEach((t) => t.classList.add("is-in"));
    return;
  }
  const io = new IntersectionObserver(
    (entries) => {
      for (const e of entries) {
        if (e.isIntersecting) {
          e.target.classList.add("is-in");
          io.unobserve(e.target);
        }
      }
    },
    { rootMargin: "0px 0px -10% 0px" },
  );
  targets.forEach((t) => io.observe(t));
}

setupPalette();
setupTabs();
setupCopy();
setupMotion();

// ---------- diagrams: the frame takes the height of the drawing ----------
{
  document.querySelectorAll<HTMLIFrameElement>("iframe[data-diagram]").forEach((frame) => {
    const fit = () => {
      const box = frame.contentDocument?.querySelector("svg")?.getBoundingClientRect();
      if (box?.height) frame.style.height = `${Math.ceil(box.bottom) + 24}px`;
    };
    frame.addEventListener("load", () => {
      fit();
      setTimeout(fit, 600);
    });
    if (frame.contentDocument?.readyState === "complete") fit();
  });
}
