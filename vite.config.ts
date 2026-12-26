import { fileURLToPath } from "node:url";
import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv, type Plugin } from "vite";

const shim = (name: string) => fileURLToPath(new URL(`./src/shims/${name}.ts`, import.meta.url));

/**
 * The built page's Content-Security-Policy. GitHub Pages can't send headers, so it is a <meta> tag,
 * first in <head>. Not in development, where Vite injects inline scripts.
 */
function contentSecurityPolicy(connect: string[]): Plugin {
  const policy = [
    "default-src 'none'",
    "script-src 'self'",
    "style-src 'self'",
    `connect-src ${["'self'", ...new Set(connect.map((url) => new URL(url).origin))].join(" ")}`,
    "base-uri 'none'",
    "form-action 'none'",
  ].join("; ");
  return {
    name: "content-security-policy",
    apply: "build",
    transformIndexHtml: () => [{ tag: "meta", attrs: { "http-equiv": "Content-Security-Policy", content: policy }, injectTo: "head-prepend" }],
  };
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "");
  // In development, /v1 is forwarded to the QSB service so the browser stays same-origin.
  const proxy = { "/v1": { target: env.QSB_API_ORIGIN || "https://qsbvault.app", changeOrigin: true } };
  return {
    // Relative asset paths, so the build works under a GitHub Pages project path.
    base: "./",
    plugins: [
      react(),
      contentSecurityPolicy([
        env.VITE_QSB_API || "https://qsbvault.app",
        "https://mempool.space",
        env.VITE_BROADCAST_URL || "https://mempool.space",
        // Ledger's own servers, which the Device Management Kit uses to install from the catalog.
        "https://manager.api.live.ledger.com",
        "wss://scriptrunner.api.live.ledger.com",
      ]),
    ],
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
