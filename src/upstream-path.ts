/**
 * Whether a request target the control plane asked for reaches the apiserver
 * UNCHANGED once it is turned into a URL.
 *
 * The agent builds its upstream URL by concatenation —
 * `${baseUrl}${path}?${query}` — and hands the string to a WHATWG URL parser
 * (undici; `ws` for streams). That parser does not treat the string as opaque:
 * some characters end the path, some are rewritten, and some segments are
 * resolved away. A target that contains them would be sent to the apiserver as
 * a different target than the one the control plane validated and recorded.
 *
 * Rather than re-encoding (which would change the bytes of requests that work
 * today), the agent declines such a target with `PATH_NOT_ALLOWED`, the same
 * wire failure it already uses for paths outside the allowlist. Every
 * well-formed request — names percent-encoded the way kubectl and the control
 * plane encode them — passes through bit for bit; `upstream-path.test.ts`
 * measures that against the parser itself.
 *
 * One form is declined even though the URL parser keeps it: an encoded slash
 * (`%2F`, either case) in the path. The apiserver decodes the path before
 * splitting it into segments, so for the apiserver `%2F` is a separator; no
 * Kubernetes name can contain `/`, and query parameters (where `%2F` is
 * ordinary) are not affected.
 *
 * This is a second line of defense. The control plane applies the same rule
 * before a request is ever sent, but an agent is updated separately from its
 * control plane and cannot assume which version it is talking to.
 */

/** C0 controls, space and DEL. Their percent-encoded forms are fine. */
const CONTROL_OR_SPACE = /[\u0000- \u007f]/;

/** `.` / `..` in any spelling the URL parser resolves (`%2e`, `.%2E`, …). */
function isDotSegment(segment: string): boolean {
  const normalized = segment.replace(/%2e/gi, ".");
  return normalized === "." || normalized === "..";
}

/** An encoded `/` in the path — a separator once the apiserver decodes it. */
const ENCODED_SLASH = /%2f/i;

/** `null` when the target is safe to concatenate; otherwise a short reason code. */
export function upstreamTargetProblem(
  path: string,
  query: string | undefined,
): "fragment" | "query-delimiter" | "backslash" | "control-character" | "dot-segment" | "encoded-slash" | null {
  if (path.includes("#")) return "fragment";
  if (path.includes("?")) return "query-delimiter";
  if (path.includes("\\")) return "backslash";
  if (CONTROL_OR_SPACE.test(path)) return "control-character";
  if (path.split("/").some(isDotSegment)) return "dot-segment";
  if (ENCODED_SLASH.test(path)) return "encoded-slash";
  if (query !== undefined) {
    if (query.includes("#")) return "fragment";
    if (CONTROL_OR_SPACE.test(query)) return "control-character";
  }
  return null;
}
