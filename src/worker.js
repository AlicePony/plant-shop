// 화분가게 Worker: /api/* 는 서버 기능, /img/* 는 올린 사진, 나머지는 public/ 폴더의 화면 파일
import { handleApi } from "./api.js";
import { handleImage } from "./img.js";

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/api" || url.pathname.startsWith("/api/")) {
      return handleApi(request, env, "/" + url.pathname.slice(5).split("/").filter(Boolean).join("/"));
    }
    const img = url.pathname.match(/^\/img\/([^/]+)$/);
    if (img && request.method === "GET") return handleImage(img[1], env);
    return env.ASSETS.fetch(request);
  }
};
