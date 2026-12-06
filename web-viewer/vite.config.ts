import { defineConfig } from "vite";

export default defineConfig({
  base: "/gitiverse/open/",
  build: {
    outDir: "dist",
    sourcemap: false,
  },
});
