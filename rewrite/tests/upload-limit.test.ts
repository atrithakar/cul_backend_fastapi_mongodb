import http from "node:http";
import type { AddressInfo } from "node:net";
import express from "express";
import { afterEach, describe, expect, it } from "vitest";
import { errorHandler } from "../src/middleware/error-handler.js";
import { createUploadLimit } from "../src/middleware/upload-limit.js";

describe("createUploadLimit middleware", () => {
  const closers: (() => Promise<void>)[] = [];

  afterEach(async () => {
    while (closers.length > 0) {
      const close = closers.pop();
      if (close) await close();
    }
  });

  async function startUploadTestServer(maxBytes: number) {
    let handlerCalls = 0;
    const app = express();

    app.post("/api/v1/test-upload", createUploadLimit(maxBytes), async (req, res) => {
      handlerCalls += 1;
      const chunks: Buffer[] = [];
      for await (const chunk of req) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      const body = Buffer.concat(chunks);
      res.status(200).json({ size: body.length, text: body.toString("utf8") });
    });

    app.use(errorHandler);

    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const srv = app.listen(0, "127.0.0.1", () => resolve(srv));
    });
    closers.push(
      () =>
        new Promise<void>((resolve, reject) => {
          server.close((err) => (err ? reject(err) : resolve()));
        }),
    );

    const addr = server.address() as AddressInfo;
    return {
      port: addr.port,
      baseUrl: `http://127.0.0.1:${addr.port}`,
      getHandlerCalls: () => handlerCalls,
    };
  }

  it("rejects early with 413 when Content-Length exceeds maxBytes", async () => {
    const { port, getHandlerCalls } = await startUploadTestServer(1024);

    const status = await new Promise<number>((resolve, reject) => {
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: "/api/v1/test-upload",
          method: "POST",
          headers: {
            "content-type": "application/octet-stream",
            "content-length": "2048",
          },
        },
        (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        },
      );
      req.on("error", () => {
        // Server may close socket early after sending 413
      });
      req.write("x".repeat(512));
      req.end();
      setTimeout(() => reject(new Error("Timed out")), 3000);
    });

    expect(status).toBe(413);
    expect(getHandlerCalls()).toBe(0);
  });

  it("aborts chunked upload with 413 when streamed bytes exceed maxBytes", async () => {
    const { baseUrl } = await startUploadTestServer(1024);

    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(600).fill(65));
        setTimeout(() => {
          try {
            controller.enqueue(new Uint8Array(600).fill(66));
            controller.close();
          } catch {
            // Stream may already be canceled on 413
          }
        }, 15);
      },
    });

    const res = await fetch(`${baseUrl}/api/v1/test-upload`, {
      method: "POST",
      headers: { "content-type": "application/octet-stream" },
      body: stream,
      // @ts-expect-error Node fetch requires duplex for ReadableStream request bodies
      duplex: "half",
    });

    expect(res.status).toBe(413);
  });

  it("allows valid small bodies within maxBytes", async () => {
    const { baseUrl, getHandlerCalls } = await startUploadTestServer(1024);

    const res = await fetch(`${baseUrl}/api/v1/test-upload`, {
      method: "POST",
      headers: { "content-type": "application/octet-stream" },
      body: "hello-cul-archive",
    });

    expect(res.status).toBe(200);
    expect(getHandlerCalls()).toBe(1);
    const json = (await res.json()) as { size: number; text: string };
    expect(json).toEqual({ size: 17, text: "hello-cul-archive" });
  });
});
