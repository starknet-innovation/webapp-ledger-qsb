import { fileURLToPath } from "node:url";
import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv } from "vite";

const shim = (name: string) => fileURLToPath(new URL(`./src/shims/${name}.ts`, import.meta.url));

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "");
  // In development, /v1 is forwarded to the QSB service so the browser stays same-origin.
  const proxy = { "/v1": { target: env.QSB_API_ORIGIN || "https://qsbvault.app", changeOrigin: true } };
  return {
    // Relative asset paths, so the build works under a GitHub Pages project path.
    base: "./",
    plugins: [react()],
    // Vite replaces process.env in production. Preserve the SDK's explicit Bitcoin network.
    define: { "process.env.QSB_NETWORK": JSON.stringify("mainnet") },
    resolve: {
      // The QSB SDK is built for Node. These are the only Node pieces it imports.
      alias: {
        "node:crypto": shim("crypto"),
        "node:fs/promises": shim("fs"),
        pyodide: shim("pyodide"),
      },
    },
    server: { proxy },
  };
});
