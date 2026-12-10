<!--
  An interactive diagram rendered by Archify (content/public/diagrams/<name>.html,
  see diagrams/README.md), shown in a frame that follows the site's theme and
  takes the height of the drawing once it has loaded. "Open full page" shows
  the whole Archify page over this one; Escape goes back.
-->
<script setup lang="ts">
import maximize from "lucide-static/icons/maximize-2.svg?raw";
import minimize from "lucide-static/icons/minimize-2.svg?raw";
import { useData, withBase } from "vitepress";
import { computed, nextTick, ref } from "vue";

const props = defineProps<{ name: string; title: string }>();
const { isDark } = useData();
const theme = computed(() => (isDark.value ? "dark" : "light"));
const file = computed(() => withBase(`/diagrams/${props.name}.html`));
const src = computed(() => `${file.value}?embed=1&theme=${theme.value}`);
const fullSrc = computed(() => `${file.value}?theme=${theme.value}`);
const height = ref(416);
const full = ref(false);
const dialog = ref<HTMLDialogElement>();

function fit(e: Event) {
  const frame = e.currentTarget as HTMLIFrameElement;
  const measure = () => {
    const box = frame.contentDocument?.querySelector("svg")?.getBoundingClientRect();
    if (box?.height) height.value = Math.ceil(box.bottom) + 24;
  };
  measure();
  setTimeout(measure, 600);
}

/** A plain click opens the page here; a modified one still opens a new tab. */
async function open(e: MouseEvent) {
  if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
  e.preventDefault();
  full.value = true;
  await nextTick();
  dialog.value?.showModal();
}

function close() {
  dialog.value?.close();
}

/** Keys pressed inside the frame never reach the dialog, so Escape is heard there too. */
function listen(e: Event) {
  (e.currentTarget as HTMLIFrameElement).contentWindow?.addEventListener("keydown", (key) => {
    if (key.key === "Escape") close();
  });
}
</script>

<template>
  <figure class="fv-diagram">
    <ClientOnly>
      <iframe :key="src" :src="src" :title="title" loading="lazy" :style="{ height: `${height}px` }" @load="fit"></iframe>
      <template #fallback><div class="fv-diagram__hold"></div></template>
    </ClientOnly>
    <figcaption>
      <span>{{ title }}</span>
      <a :href="file" target="_blank" rel="noreferrer" @click="open"
        ><span class="fv-icon" aria-hidden="true" v-html="maximize"></span>Open full page</a
      >
    </figcaption>
    <dialog ref="dialog" class="fv-diagram__full" :aria-label="title" @close="full = false">
      <header>
        <span>{{ title }}</span>
        <button type="button" @click="close">
          <span class="fv-icon" aria-hidden="true" v-html="minimize"></span>Close <kbd>Esc</kbd>
        </button>
      </header>
      <iframe v-if="full" :key="fullSrc" :src="fullSrc" :title="title" @load="listen"></iframe>
    </dialog>
  </figure>
</template>
