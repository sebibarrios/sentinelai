/**
 * The client IP from a trusted header's value. "first" suits headers the platform sets
 * from scratch (Vercel's x-real-ip); "last" suits X-Forwarded-For behind an AWS
 * Application Load Balancer, which appends the address it saw to whatever the client
 * sent, so only the last entry is trustworthy and the first can be forged.
 */
export function pickClientIp(value: string | null, position: string | undefined): string | null {
  if (!value) return null;
  const entries = value
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const ip = position === "last" ? entries.at(-1) : entries[0];
  return ip ?? null;
}
