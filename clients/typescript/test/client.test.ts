// The API client: which hosts are sent the token, and that a bad token is never quoted.
import { test } from "node:test";
import assert from "node:assert/strict";

import { PvltClient, PvltError, sealedLength } from "../src/pvlt.ts";

const BASE = "https://vault.example.com:8443";
const TOKEN = "very-secret-token";
const DEK = "eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHg=";

type Call = { url: string; auth: string | null };

/** A client whose vault answers with `transfer` as the upload and the download address. */
function rig(transfer: { via: string; url: string }) {
  const calls: Call[] = [];
  const fake = async (input: string | URL | Request, init: RequestInit = {}) => {
    const url = String(input);
    calls.push({ url, auth: new Headers(init.headers).get("Authorization") });
    if (url === `${BASE}/v2/blobs`) {
      return Response.json({
        id: "b",
        chunk_size: 1024,
        domain_id: "07".repeat(16),
        object_id: "08".repeat(16),
        dek_generation: 0,
        dek: DEK,
        sealed_size: sealedLength(3, 1024),
        upload: transfer,
      });
    }
    if (url === `${BASE}/v2/blobs/b/access`) return Response.json({ dek: DEK, download: transfer });
    return new Response("", { status: url.includes("/object") ? 404 : 200 });
  };
  return { calls, client: new PvltClient({ baseUrl: BASE, token: TOKEN, fetch: fake as typeof fetch }) };
}

const data = new Uint8Array([1, 2, 3]);

test("a transfer address on another host is refused before anything is sent to it", async () => {
  for (const transfer of [
    { via: "vault", url: "@evil.example/object" },
    { via: "vault", url: ".evil.example/object" },
    { via: "vault", url: "https://evil.example/object" },
    { via: "vault", url: "0/object" },
    { via: "other", url: "/v2/blobs/b/object" },
  ]) {
    for (const act of ["download", "upload"]) {
      const { calls, client } = rig(transfer);
      await assert.rejects(act === "download" ? client.downloadBlob("b") : client.uploadBlob({ type: "t", scope: "s" }, data), PvltError);
      assert.equal(calls.length, 1, `${act} ${JSON.stringify(transfer)}`);
    }
  }
});

test("a transfer through the vault carries the token and one to the bucket does not", async () => {
  const vault = rig({ via: "vault", url: "/v2/blobs/b/object" });
  await assert.rejects(vault.client.downloadBlob("b"));
  assert.deepEqual(vault.calls[1], { url: `${BASE}/v2/blobs/b/object`, auth: `Bearer ${TOKEN}` });

  const bucket = rig({ via: "bucket", url: "https://bucket.example/put" });
  await bucket.client.uploadBlob({ type: "t", scope: "s" }, data);
  assert.deepEqual(bucket.calls[1], { url: "https://bucket.example/put", auth: null });
});

test("a token that cannot be a header is refused without being quoted", async () => {
  for (const bad of ["", `${TOKEN}\n`, `${TOKEN}\nx`, `${TOKEN}\u2026`]) {
    const client = new PvltClient({ baseUrl: BASE, token: bad, fetch: (async () => assert.fail("sent")) as typeof fetch });
    await assert.rejects(client.readFact("x"), (e: Error) => e instanceof PvltError && !e.message.includes(TOKEN));
  }
});
