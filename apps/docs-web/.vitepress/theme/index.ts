// The site's theme: the VitePress default theme with the site's fonts and
// tokens, plus the two components the pages use.
import type { Theme } from "vitepress";
import DefaultTheme from "vitepress/theme-without-fonts";
import Diagram from "./Diagram.vue";
import Landing from "./Landing.vue";
import "./fonts.css";
import "./tokens.css";
import "./style.css";
import "./landing.css";

export default {
  extends: DefaultTheme,
  enhanceApp({ app }) {
    app.component("Diagram", Diagram);
    app.component("Landing", Landing);
  },
} satisfies Theme;
