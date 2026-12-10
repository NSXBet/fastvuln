<!--
  Buttons for working with an AI coding agent: copy a ready-to-paste setup
  prompt, copy the page as markdown (on a docs page), and a link to
  llms.txt. The landing page shows it by the install section; every docs
  page shows it above the content.
-->
<script setup lang="ts">
import check from "lucide-static/icons/check.svg?raw";
import copy from "lucide-static/icons/copy.svg?raw";
import fileText from "lucide-static/icons/file-text.svg?raw";
import { useData, withBase } from "vitepress";
import { computed, ref } from "vue";
import { setupPrompt } from "./prompt";

const props = defineProps<{ landing?: boolean }>();
const { page } = useData();

// The page's markdown, served beside it at <page>.md.
const mdPath = computed(() => withBase(`/${page.value.relativePath}`));

// `done` swaps a button's icon and label; `status` is read out by a screen
// reader, and shown only when the copy failed.
const done = ref("");
const status = ref("");
const failed = ref(false);
let timer: ReturnType<typeof setTimeout> | undefined;

function flash(id: string, message: string, error = false) {
  done.value = id;
  status.value = message;
  failed.value = error;
  clearTimeout(timer);
  timer = setTimeout(
    () => {
      done.value = "";
      status.value = "";
      failed.value = false;
    },
    error ? 4000 : 2000,
  );
}

/**
 * Put text on the clipboard. The text may come from a fetch: a ClipboardItem
 * takes the pending text, so Safari still sees the click that asked for it.
 */
async function toClipboard(text: string | Promise<string>) {
  if (typeof ClipboardItem !== "undefined" && typeof text !== "string") {
    const blob = text.then((t) => new Blob([t], { type: "text/plain" }));
    await navigator.clipboard.write([new ClipboardItem({ "text/plain": blob })]);
  } else {
    await navigator.clipboard.writeText(await text);
  }
}

async function copyPrompt() {
  try {
    await toClipboard(setupPrompt(new URL(withBase("/"), location.origin).href));
    flash("prompt", "Setup prompt copied");
  } catch {
    flash("", "Could not copy: the browser refused the clipboard", true);
  }
}

async function copyPage() {
  const text = fetch(mdPath.value, { headers: { Accept: "text/markdown" } }).then((r) => {
    if (!r.ok) throw new Error(String(r.status));
    return r.text();
  });
  try {
    await toClipboard(text);
    flash("page", "Page copied as markdown");
  } catch {
    flash("", "Could not copy the page", true);
  }
}
</script>

<template>
  <div class="fv-agent" :class="{ 'fv-agent--landing': props.landing }">
    <button class="fv-agent__btn" type="button" @click="copyPrompt">
      <span class="fv-icon" aria-hidden="true" v-html="done === 'prompt' ? check : copy"></span>
      {{ done === "prompt" ? "Copied" : "Copy setup prompt for an AI agent" }}
    </button>
    <button v-if="!props.landing" class="fv-agent__btn" type="button" @click="copyPage">
      <span class="fv-icon" aria-hidden="true" v-html="done === 'page' ? check : copy"></span>
      {{ done === "page" ? "Copied" : "Copy page as markdown" }}
    </button>
    <a class="fv-agent__link" :href="withBase('/llms.txt')" target="_self">
      <span class="fv-icon" aria-hidden="true" v-html="fileText"></span>llms.txt
    </a>
    <span class="fv-agent__status" :class="{ 'is-error': failed }" role="status" aria-live="polite">{{ status }}</span>
  </div>
</template>
