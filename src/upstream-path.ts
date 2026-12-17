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
 * The apiserver percent-decodes the path and the query once. A target whose
 * decoded form contains a control character (C0, DEL or C1) is declined as
 * well. The decoding follows the apiserver's: the target is first put in the
 * form it is sent in (non-ASCII as UTF-8 percent escapes, which is what the URL
 * parser produces), then every valid `%XX` becomes one byte, an invalid escape
 * stays as it is, and the bytes are read as UTF-8 (an invalid sequence becomes
 * U+FFFD, which is not a control character). `+` is not decoded, and a space
 * or a no-break space in decoded form is not a control character.
 *
 * This is a second line of defense. The control plane applies the same rule
 * before a request is ever sent, but an agent is updated separately from its
 * control plane and cannot assume which version it is talking to.
 */

/** Raw C0 controls, space and DEL. Encoded controls are handled by `hasDecodedControlCharacter`; an encoded space is fine. */
const CONTROL_OR_SPACE = /[\u0000- \u007f]/;

/** `.` / `..` in any spelling the URL parser resolves (`%2e`, `.%2E`, …). */
function isDotSegment(segment: string): boolean {
  const normalized = segment.replace(/%2e/gi, ".");
  return normalized === "." || normalized === "..";
}

/** An encoded `/` in the path — a separator once the apiserver decodes it. */
const ENCODED_SLASH = /%2f/i;

/** C0, DEL and C1 controls — looked for in the decoded target; space is not one. */
const CONTROL_CHARACTER = /[\u0000-\u001f\u007f-\u009f]/;

/** The target as it is sent: every non-ASCII character as UTF-8 percent escapes, the rest untouched. */
function toWireForm(value: string): string {
  return value.replace(/[^\u0000-\u007f]+/gu, (run) =>
    [...Buffer.from(run, "utf8")].map((byte) => `%${byte.toString(16).toUpperCase().padStart(2, "0")}`).join(""),
  );
}

/**
 * Decodes the wire form once, byte by byte: each valid `%XX` becomes one byte,
 * an invalid escape (`%ZZ`, a lone `%`) stays as it is, and the bytes are read
 * as UTF-8. Unlike `decodeURIComponent` it does not give up on the whole string
 * at the first invalid escape.
 */
function percentDecodeOnce(value: string): string {
  if (!value.includes("%")) return value;
  const out: number[] = [];
  for (let i = 0; i < value.length; ) {
    const hex = value[i] === "%" ? value.slice(i + 1, i + 3) : "";
    if (/^[0-9a-f]{2}$/i.test(hex)) {
      out.push(Number.parseInt(hex, 16));
      i += 3;
      continue;
    }
    const char = String.fromCodePoint(value.codePointAt(i) ?? 0);
    out.push(...Buffer.from(char, "utf8"));
    i += char.length;
  }
  return Buffer.from(out).toString("utf8");
}

/** Whether the target, decoded once the way the apiserver decodes it, contains a control character. */
function hasDecodedControlCharacter(value: string): boolean {
  return CONTROL_CHARACTER.test(percentDecodeOnce(toWireForm(value)));
}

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
  if (hasDecodedControlCharacter(path)) return "control-character";
  if (query !== undefined) {
    if (query.includes("#")) return "fragment";
    if (CONTROL_OR_SPACE.test(query)) return "control-character";
    if (hasDecodedControlCharacter(query)) return "control-character";
  }
  return null;
}
