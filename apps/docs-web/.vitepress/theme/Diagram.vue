<!--
  An interactive diagram rendered by Archify (content/public/diagrams/<name>.html,
  see diagrams/README.md), shown in a frame that follows the site's theme and
  takes the height of the drawing once it has loaded.
-->
<script setup lang="ts">
import maximize from "lucide-static/icons/maximize-2.svg?raw";
import { useData, withBase } from "vitepress";
import { computed, ref } from "vue";

const props = defineProps<{ name: string; title: string }>();
const { isDark } = useData();
const file = computed(() => withBase(`/diagrams/${props.name}.html`));
const src = computed(() => `${file.value}?embed=1&theme=${isDark.value ? "dark" : "light"}`);
const height = ref(416);

function fit(e: Event) {
  const frame = e.currentTarget as HTMLIFrameElement;
  const measure = () => {
    const box = frame.contentDocument?.querySelector("svg")?.getBoundingClientRect();
    if (box?.height) height.value = Math.ceil(box.bottom) + 24;
  };
  measure();
  setTimeout(measure, 600);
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
      <a :href="file" target="_blank" rel="noreferrer"><span class="fv-icon" aria-hidden="true" v-html="maximize"></span>Open full page</a>
    </figcaption>
  </figure>
</template>
