import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// 开发时把接口与 OAuth 端点代理到本地 SSO 服务，保持同源 Cookie 行为。
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": "http://localhost:8081",
      "/oauth": "http://localhost:8081",
    },
  },
});
