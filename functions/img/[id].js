// 관리 화면에서 올린 상품 사진을 KV에서 꺼내 보여 줍니다. 주소: /img/<id>
export async function onRequestGet({params, env}) {
  const id = String(params.id || "");
  if (!/^[a-f0-9]{24}$/.test(id) || !env.STORE) return new Response("Not found", {status: 404});
  const {value, metadata} = await env.STORE.getWithMetadata("img:" + id, {type: "arrayBuffer", cacheTtl: 86400});
  if (!value) return new Response("Not found", {status: 404});
  return new Response(value, {headers: {
    "content-type": (metadata && metadata.type) || "image/jpeg",
    "cache-control": "public, max-age=31536000, immutable",
    "x-content-type-options": "nosniff"
  }});
}
