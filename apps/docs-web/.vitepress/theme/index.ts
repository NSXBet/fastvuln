// The site's theme: the VitePress default theme with the site's fonts and
// tokens, plus the two components the pages use, and the AI agent buttons
// above every docs page.
import type { Theme } from "vitepress";
import DefaultTheme from "vitepress/theme-without-fonts";
import { h } from "vue";
import AgentActions from "./AgentActions.vue";
import Diagram from "./Diagram.vue";
import Landing from "./Landing.vue";
import "./fonts.css";
import "./tokens.css";
import "./style.css";
import "./landing.css";

export default {
  extends: DefaultTheme,
  Layout: () => h(DefaultTheme.Layout, null, { "doc-before": () => h(AgentActions) }),
  enhanceApp({ app }) {
    app.component("Diagram", Diagram);
    app.component("Landing", Landing);
  },
} satisfies Theme;
