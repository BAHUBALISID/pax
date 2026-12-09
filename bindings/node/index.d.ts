export interface RequestOptions {
  body?: string;
  followRedirects?: boolean;
  insecureTls?: boolean;
}

export interface PaxResponse {
  ok: boolean;
  statusCode: number;
  httpStatus: number;
  effectiveUrl: string;
  httpVersion: string;
  errorMessage: string;
  body: Buffer;
  text: string;
  json<T = unknown>(): T;
  executionGraph: Record<string, unknown>;
  diagnostics: Record<string, unknown>;
}

export class PaxClient {
  capabilities(): Record<string, unknown>;
  close(): void;
  request(method: string, url: string, options?: RequestOptions): PaxResponse;
  get(url: string, options?: RequestOptions): PaxResponse;
  post(url: string, options?: RequestOptions): PaxResponse;
}
