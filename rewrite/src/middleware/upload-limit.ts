import type { NextFunction, Request, RequestHandler, Response } from "express";
import { AppError, PayloadTooLargeError } from "../models/auth.types.js";

function rejectPayloadTooLarge(
  req: Request,
  res: Response,
  err: PayloadTooLargeError,
  next?: NextFunction,
): void {
  req.pause();
  res.setHeader("Connection", "close");
  res.once("finish", () => {
    req.destroy(err);
  });

  if (next) {
    next(err);
    return;
  }

  if (!res.headersSent) {
    if (req.path.startsWith("/api/")) {
      res.status(413).json({ error: err.message });
    } else {
      res.status(413).type("text/plain").send(err.message);
    }
  }
}

/**
 * Enforces a hard byte limit on raw/streaming upload bodies.
 * Rejects early with 413 when Content-Length exceeds maxBytes, and also
 * counts streamed bytes so chunked transfers without Content-Length abort
 * as soon as they cross maxBytes.
 */
export function createUploadLimit(maxBytes: number): RequestHandler {
  return (req: Request, res: Response, next: NextFunction): void => {
    const contentLengthHeader = req.headers["content-length"];
    if (contentLengthHeader !== undefined) {
      const parsed = Number(contentLengthHeader);
      if (!Number.isInteger(parsed) || parsed < 0) {
        next(new AppError(400, "BAD_REQUEST", "Invalid Content-Length header"));
        return;
      }
      if (parsed > maxBytes) {
        rejectPayloadTooLarge(
          req,
          res,
          new PayloadTooLargeError(`Upload exceeds maximum allowed size of ${maxBytes} bytes`),
          next,
        );
        return;
      }
    }

    let bytesSeen = req.readableLength;
    if (bytesSeen > maxBytes) {
      rejectPayloadTooLarge(
        req,
        res,
        new PayloadTooLargeError(`Upload exceeds maximum allowed size of ${maxBytes} bytes`),
        next,
      );
      return;
    }

    let aborted = false;
    const origPush = req.push.bind(req);

    req.push = ((chunk: unknown, encoding?: BufferEncoding): boolean => {
      if (chunk !== null && !aborted) {
        const chunkBytes = Buffer.isBuffer(chunk)
          ? chunk.length
          : Buffer.byteLength(String(chunk), encoding);
        bytesSeen += chunkBytes;

        if (bytesSeen > maxBytes) {
          aborted = true;
          rejectPayloadTooLarge(
            req,
            res,
            new PayloadTooLargeError(`Upload exceeds maximum allowed size of ${maxBytes} bytes`),
          );
          return false;
        }
      }
      return origPush(chunk, encoding);
    }) as typeof req.push;

    next();
  };
}
