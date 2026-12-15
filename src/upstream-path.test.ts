/**
 * `upstreamTargetProblem` against the parser that actually builds the upstream
 * URL: an accepted target must come out of `new URL(base + path + "?" + query)`
 * unchanged, and a declined one must not.
 *
 * Negative probe (2026-12-15): with the body of `upstreamTargetProblem`
 * replaced by `return null`, this file exits 1; restored, it exits 0.
 * (2026-12-16): with only the `encoded-slash` line removed, the encoded-slash
 * test exits 1; restored, 0.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { upstreamTargetProblem } from "./upstream-path.js";

const BASE = "https://apiserver.invalid";

function parsed(path: string, query?: string): { path: string; query: string } {
  const url = new URL(`${BASE}${path}${query ? `?${query}` : ""}`);
  return { path: url.pathname, query: url.search.replace(/^\?/, "") };
}

const ACCEPTED: Array<[string, string | undefined]> = [
  ["/api/v1/pods", "watch=true&resourceVersion=7"],
  ["/api/v1/namespaces/default/configmaps/cm-1", "dryRun=All&fieldManager=kubectl-patch"],
  ["/api/v1/namespaces/default/configmaps/cm-1/", undefined],
  ["/apis/rbac.authorization.k8s.io/v1/clusterroles/system:controller:job-controller", undefined],
  ["/apis/rbac.authorization.k8s.io/v1/clusterroles/name%23with%3Fencoded%5Cchars%20", "dryRun=All"],
  ["/apis/rbac.authorization.k8s.io/v1/clusterroles/%C3%A7", undefined],
  ["/api/v1/namespaces/default/pods/web/exec", "command=%2Fbin%2Fsh&stdin=1&stdout=1"],
  ["/api/v1/namespaces/monitoring/services/http:prom:9090/proxy/api/v1/query_range", "query=up&step=15"],
  ["/version", undefined],
];

const DECLINED: Array<[string, string | undefined]> = [
  ["/api/v1/nodes/node-1#x", "y=2"],
  ["/api/v1/namespaces/default/configmaps/cm-1?", "y=2"],
  ["/api/v1/namespaces/default/configmaps/cm-1\\", undefined],
  ["/api/v1/namespaces/def\tault/configmaps/cm-1", undefined],
  ["/api/v1/namespaces/default/configmaps/cm-1 ", undefined],
  ["/api/v1/namespaces/default/configmaps/%2e", undefined],
  ["/api/v1/namespaces/default/configmaps/%2E%2e", undefined],
  ["/api/v1/namespaces/default/configmaps/x/.%2e", undefined],
  ["/api/v1/nodes/node-1", "x=1#&y=2"],
  ["/api/v1/pods", "labelSelector=a\nb"],
];

test("accepted targets pass through the URL parser unchanged", () => {
  for (const [path, query] of ACCEPTED) {
    assert.equal(upstreamTargetProblem(path, query), null, path);
    assert.deepEqual(parsed(path, query), { path, query: query ?? "" }, path);
  }
});

/**
 * Declined although the URL parser keeps them: the apiserver decodes `%2F` into
 * a separator. Measured against a local k3s v1.31.5 (2026-12-16): a name
 * segment carrying `%2F` addressed a different object than the one named.
 */
const DECLINED_FOR_APISERVER: Array<[string, string | undefined]> = [
  ["/api/v1/namespaces/default/configmaps/a%2Fb", undefined],
  ["/api/v1/namespaces/default%2fconfigmaps", undefined],
  ["/api/v1/namespaces/default/configmaps/cm-1%2F", "y=2"],
];

test("an encoded slash in the path is declined; in the query it is ordinary", () => {
  for (const [path, query] of DECLINED_FOR_APISERVER) {
    assert.equal(upstreamTargetProblem(path, query), "encoded-slash", path);
    // The URL parser alone would not have caught it.
    assert.deepEqual(parsed(path, query), { path, query: query ?? "" }, path);
  }
  assert.equal(upstreamTargetProblem("/api/v1/pods", "labelSelector=app.kubernetes.io%2Fname%3Dweb"), null);
  // A doubly encoded slash reaches the apiserver as the literal `%2F` inside one name.
  assert.equal(upstreamTargetProblem("/api/v1/namespaces/default/configmaps/a%252Fb", undefined), null);
});

test("declined targets are exactly the ones the URL parser would rewrite", () => {
  for (const [path, query] of DECLINED) {
    assert.notEqual(upstreamTargetProblem(path, query), null, JSON.stringify([path, query]));
    const seen = parsed(path, query);
    assert.ok(seen.path !== path || seen.query !== (query ?? ""), JSON.stringify([path, query, seen]));
  }
});
