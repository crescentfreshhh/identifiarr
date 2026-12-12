import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: { outDir: "dist", chunkSizeWarningLimit: 2000 },
  server: {
    proxy: {
      "/api": { target: "http://127.0.0.1:8484", ws: true },
      "/healthz": "http://127.0.0.1:8484",
    },
  },
});
