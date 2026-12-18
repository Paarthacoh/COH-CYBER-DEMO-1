import { resolve4, resolve6 } from "node:dns/promises";
import { domainToASCII } from "node:url";
import { NextResponse } from "next/server";
import { requireSentinelSession } from "../../../lib/server-auth";

export async function POST(request: Request) {
  const unauthorized = await requireSentinelSession(request);
  if (unauthorized) return unauthorized;
  let body: { domain?: unknown };
  try { body = await request.json(); }
  catch { return NextResponse.json({ error: "Send a JSON body with a domain field." }, { status: 400 }); }
  if (typeof body.domain !== "string" || !body.domain.trim()) {
    return NextResponse.json({ error: "Enter a domain name." }, { status: 400 });
  }

  const input = body.domain.trim().replace(/\.$/, "").toLowerCase();
  if (input.length > 253 || /[\s/:?#@]/.test(input)) {
    return NextResponse.json({ error: "Enter only a domain name, without a path or protocol." }, { status: 400 });
  }
  const domain = domainToASCII(input);
  const labels = domain.split(".");
  const valid = domain.length > 0 && labels.length >= 2 && labels.every((label) =>
    label.length >= 1 && label.length <= 63 && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label),
  );
  if (!valid || /\.(?:localhost|local|internal|test|invalid|example)$/i.test(domain)) {
    return NextResponse.json({ error: "Enter a valid public-style domain name." }, { status: 400 });
  }

  const [aResult, aaaaResult] = await Promise.allSettled([
    resolve4(domain),
    resolve6(domain),
  ]);
  const a = aResult.status === "fulfilled" ? aResult.value : [];
  const aaaa = aaaaResult.status === "fulfilled" ? aaaaResult.value : [];
  const records = [
    ...a.map((value) => ({ type: "A", value })),
    ...aaaa.map((value) => ({ type: "AAAA", value })),
  ];
  const resolverFailed = aResult.status === "rejected" && aaaaResult.status === "rejected";

  return NextResponse.json({
    domain,
    records,
    status: records.length ? "resolved" : resolverFailed ? "unavailable" : "no_records",
    checkedAt: new Date().toISOString(),
    source: "System-configured DNS resolver",
    limitations: "DNS records show where a name currently resolves; they do not establish whether a site is safe. DNS results can vary by resolver and change over time.",
  });
}
