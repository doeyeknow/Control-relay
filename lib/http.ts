import { NextResponse } from "next/server";

/** An error the API returns verbatim: HTTP status + stable code. */
export class RelayError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export function fail(err: unknown): NextResponse {
  if (err instanceof RelayError) {
    return NextResponse.json(
      { error: err.code, message: err.message },
      { status: err.status },
    );
  }
  return NextResponse.json(
    { error: "unavailable", message: "Relay unavailable." },
    { status: 503 },
  );
}

export function badRequest(code: string, message: string): RelayError {
  return new RelayError(400, code, message);
}
