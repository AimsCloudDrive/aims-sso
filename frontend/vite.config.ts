import { defineConfig, type ProxyOptions } from "vite";
import react from "@vitejs/plugin-react";

// 开发环境把接口与 OAuth 端点直接代理到生产环境，用真实数据联调。
const target = "https://aims.nevermonarch.cn";

// 生产环境会话 Cookie 带 Secure 标记，本地 http 调试时去掉，避免浏览器丢弃 Cookie。
const proxy: ProxyOptions = {
  target,
  changeOrigin: true,
  secure: true,
  configure(server) {
    server.on("proxyRes", (proxyRes) => {
      const cookies = proxyRes.headers["set-cookie"];
      if (!cookies) return;
      proxyRes.headers["set-cookie"] = cookies.map((cookie) =>
        cookie.replace(/;\s*secure/gi, "").replace(/;\s*domain=[^;]*/gi, ""),
      );
    });
  },
};

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": proxy,
      "/oauth": proxy,
    },
  },
});
