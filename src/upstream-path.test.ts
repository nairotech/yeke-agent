/**
 * `upstreamTargetProblem` against the parser that actually builds the upstream
 * URL: an accepted target must come out of `new URL(base + path + "?" + query)`
 * unchanged, and a declined one must not.
 *
 * Negative probe (2026-12-15): with the body of `upstreamTargetProblem`
 * replaced by `return null`, this file exits 1; restored, it exits 0.
 * (2026-12-16): with only the `encoded-slash` line removed, the encoded-slash
 * test exits 1; restored, 0.
 * (2026-12-17): with only the decoded-control line for the path removed, the
 * path cases of the decoded-control test exit 1; with only the one for the
 * query removed, its query cases exit 1; with U+0000 taken out of
 * `CONTROL_OR_SPACE`, the raw NUL test exits 1. Restored, 0.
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
  ["/api", undefined],
  ["/apis", undefined],
  ["/api/v1/namespaces/default/pods/web/eviction", "dryRun=All"],
  ["/api/v1/namespaces/default/pods/web/status", "dryRun=All"],
  ["/apis/apps/v1/namespaces/default/deployments/web/scale", "dryRun=All"],
  ["/apis/rbac.authorization.k8s.io/v1/clusterroles/system%3Acontroller%3Ajob-controller", "dryRun=All"],
  ["/apis/rbac.authorization.k8s.io/v1/clusterroles/yol%20a", "dryRun=All"],
  ["/apis/example.com/v1alpha1/namespaces/default/widgets/w-1", "dryRun=All"],
  ["/apis/metrics.k8s.io/v1beta1/nodes", "dryRun=All"],
  ["/api/v1/namespaces/monitoring/services/http:prometheus:9090/proxy//graph", "dryRun=All"],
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
  ["/api/v1/nodes/node-1#dryRun=All", undefined],
  ["/api/v1/namespaces/default/configmaps/cm-1?dryRun=All&", undefined],
  ["/api/v1/namespaces/kube-sys\ttem/configmaps/x", "dryRun=All"],
  ["/api/v1/namespaces/default/configmaps/cm\n1", "dryRun=All"],
  ["/api/v1/namespaces/default/configmaps/cm\r1", "dryRun=All"],
  ["/api/v1/namespaces/default/configmaps/cm 1", "dryRun=All"],
  ["/api/v1/namespaces/default/configmaps/cm\u00001", "dryRun=All"],
  ["/api/v1/namespaces/default/configmaps/cm\u007f1", "dryRun=All"],
  ["/api/v1/namespaces/default/configmaps/.", "dryRun=All"],
  ["/api/v1/namespaces/default/configmaps/..", "dryRun=All"],
  ["/api/v1/namespaces/default/configmaps/%2E", "dryRun=All"],
  ["/api/v1/namespaces/default/configmaps/x/%2e.", "dryRun=All"],
  ["/api/v1/namespaces/default/configmaps/./cm-1", "dryRun=All"],
  ["/api/v1/pods", "labelSelector=a\tb"],
  ["/api/v1/pods", "labelSelector=a b"],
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
  ["/api/v1/namespaces/yol/secrets%2Fgizli", undefined],
  ["/api/v1/namespaces/yol/secrets%2fgizli", undefined],
  ["/api/v1/namespaces/yol%2Fsecrets", undefined],
  ["/api/v1/namespaces%2Fyol%2Fsecrets", undefined],
  ["/api/v1/watch/namespaces/yol%2Fsecrets", "timeoutSeconds=1"],
  ["/api/v1/namespaces/yol/secrets/gizli%2F", undefined],
  [`/api/v1/namespaces/${encodeURIComponent("yol/secrets")}`, undefined],
  ["/api/v1/namespaces/yol/pods/x%2Fproxy", undefined],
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

// ─── Control characters in decoded form ──────────────────────────────────────

const SECRETS = "/api/v1/namespaces/yol/secrets";
const CM = "/api/v1/namespaces/default/configmaps";

/**
 * Declined although the URL parser keeps them: the apiserver decodes the path
 * and the query once, and these decode to a C0, DEL or C1 control character.
 */
const DECODED_CONTROL_PATHS = [
  `${CM}/feda2%00baska-nesne`,
  "/api/v1/namespaces/kube-system%00",
  "/api/v1/namespaces/kube-system%00/secrets",
  `${SECRETS}%09`,
  `${SECRETS}/x%01`,
  `${SECRETS}/x%0a`,
  `${SECRETS}/x%1f`,
  `${SECRETS}/x%1F`,
  `${SECRETS}/x%7F`,
  `${SECRETS}/x%7f`,
  `${SECRETS}/x%C2%80`,
  `${SECRETS}/x%c2%85`,
  `${SECRETS}/x%C2%9F`,
  `${SECRETS}/x%c2%9f`,
  // An invalid escape next to a valid one does not hide it.
  `${SECRETS}/x%00%80`,
  `${SECRETS}/x%ZZ%00`,
];

/** Raw C1 controls: the URL parser escapes them as UTF-8 and the apiserver decodes them back. */
const RAW_C1_PATHS = [`${SECRETS}/x\u0085`, `${SECRETS}/x\u0080`, `${SECRETS}/x\u009f`];

const DECODED_CONTROL_QUERIES = [
  "fieldSelector=metadata.name%3Dfeda2%00baska",
  "propagationPolicy=Background%00",
  "labelSelector=a%09b",
  "labelSelector=a%0Ab",
  "labelSelector=a%7f",
  "labelSelector=a%C2%85",
  "labelSelector=a\u0085",
  "fieldManager=x%00%80",
];

test("a target that decodes to a control character is declined, although the URL parser keeps it", () => {
  for (const path of DECODED_CONTROL_PATHS) {
    assert.equal(upstreamTargetProblem(path, undefined), "control-character", path);
    assert.equal(upstreamTargetProblem(path, "dryRun=All"), "control-character", path);
    // The URL parser alone would not have caught it.
    assert.deepEqual(parsed(path, "dryRun=All"), { path, query: "dryRun=All" }, path);
  }
  for (const path of RAW_C1_PATHS) {
    assert.equal(upstreamTargetProblem(path, undefined), "control-character", JSON.stringify(path));
  }
  for (const query of DECODED_CONTROL_QUERIES) {
    assert.equal(upstreamTargetProblem("/api/v1/pods", query), "control-character", JSON.stringify(query));
  }
});

test("a raw NUL is declined as a control character before any later check", () => {
  // Each target also carries a form a later check declines; the raw NUL must win.
  assert.equal(upstreamTargetProblem(`${CM}/a\u0000%2Fb`, undefined), "control-character");
  assert.equal(upstreamTargetProblem(`${CM}/x\u0000/..`, undefined), "control-character");
  assert.equal(upstreamTargetProblem(`${CM}/cm\u00001`, undefined), "control-character");
  assert.equal(upstreamTargetProblem("/api/v1/pods", "labelSelector=a\u0000b"), "control-character");
});

/** Accepted and sent byte for byte: nothing here decodes to a control character. */
const ACCEPTED_ENCODED: Array<[string, string | undefined]> = [
  [SECRETS, undefined],
  ["/apis/rbac.authorization.k8s.io/v1/clusterroles/yol-a%23b", undefined],
  ["/apis/rbac.authorization.k8s.io/v1/clusterroles/yol-a%3Fb", undefined],
  ["/apis/rbac.authorization.k8s.io/v1/clusterroles/yol-a%5Cb", undefined],
  ["/apis/rbac.authorization.k8s.io/v1/clusterroles/system:controller:job-controller", undefined],
  ["/apis/rbac.authorization.k8s.io/v1/clusterroles/system%3Acontroller%3Ajob-controller", undefined],
  ["/apis/rbac.authorization.k8s.io/v1/clusterroles/system:node-proxier", "fieldManager=kubectl-patch"],
  ["/apis/rbac.authorization.k8s.io/v1/clusterroles/yol%20a-%C3%A7%C4%9F", undefined],
  ["/apis/rbac.authorization.k8s.io/v1/clusterroles/yol-%C3%A7", undefined],
  ["/apis/rbac.authorization.k8s.io/v1/clusterroles/yol%C2%A0a", undefined],
  ["/apis/rbac.authorization.k8s.io/v1/clusterroles/zw%E2%80%8Bsp", undefined],
  [`${SECRETS}/x%2500`, undefined],
  [`${SECRETS}%252Fgizli`, undefined],
  [`${SECRETS}/x%25`, undefined],
  [`${CM}/cm%ZZ`, undefined],
  [`${CM}/cm%80`, undefined],
  [`${CM}/cm%C0%80`, undefined],
  [`${CM}/cm%C2`, undefined],
  ["/api/v1/namespaces/monitoring/services/http:prometheus:9090/proxy/api/v1/query_range", "query=up&step=15"],
  ["/api/v1/namespaces/monitoring/services/http:prometheus:9090/proxy//graph", undefined],
  ["/api/v1/namespaces/monitoring/services/http:grafana:3000/proxy/d/abc/dash", "orgId=1&from=now-1h"],
  ["/api/v1/namespaces/default/pods/web/exec", "command=%2Fbin%2Fsh&command=-c&command=ls%20-la&stdin=1&stdout=1&tty=1"],
  ["/api/v1/namespaces/default/pods/web/exec", "command=sh&command=-c&command=echo+a+b&stdout=true"],
  ["/api/v1/namespaces/default/pods/web/portforward", "ports=8080"],
  ["/api/v1/nodes/node-1", "dryRun=All&fieldManager=kubectl-patch"],
  ["/api/v1/pods", "labelSelector=app.kubernetes.io%2Fname%3Dweb"],
  ["/api/v1/pods", "labelSelector=app+in+(a,+b)"],
  ["/api/v1/pods", "labelSelector=a+in+(x,+y)"],
  ["/api/v1/pods", "labelSelector=app%20in%20(a%2C%20b)"],
  ["/api/v1/pods", "labelSelector=env%21%3Dprod%2Ctier%3Dweb"],
  ["/api/v1/pods", "labelSelector=ad%3D%C3%A7"],
  ["/api/v1/pods", "labelSelector=x%2500"],
  ["/api/v1/pods", "fieldSelector=status.phase!=Running,spec.nodeName=node-1"],
  ["/api/v1/pods", "fieldSelector=metadata.namespace%3Dsystem%3Aa"],
  ["/api/v1/pods", "limit=500&continue=eyJ2IjoibWV0YS5rOHMuaW8vdjEiLCJydiI6MTIzNDV9%3D%3D"],
  ["/api/v1/pods", "watch=1&resourceVersion=12345&allowWatchBookmarks=true&timeoutSeconds=1"],
  [`${CM}/cm-1`, "fieldManager=kubectl-client-side-apply&fieldValidation=Strict"],
  [`${CM}/cm-1`, "propagationPolicy=Background"],
  ["/api/v1/namespaces/yol/configmaps/a%3Ab", "x=%3A%23"],
];

test("encoded names, spaces, `+`, selectors, continue tokens, service-proxy paths and exec commands are accepted byte for byte", () => {
  for (const [path, query] of ACCEPTED_ENCODED) {
    assert.equal(upstreamTargetProblem(path, query), null, JSON.stringify([path, query]));
    assert.deepEqual(parsed(path, query), { path, query: query ?? "" }, JSON.stringify([path, query]));
  }
  assert.equal(upstreamTargetProblem("/api/v1/pods", new URLSearchParams({ labelSelector: "app in (a, b)", x: "1#" }).toString()), null);
});

/** Raw non-ASCII: accepted; the URL parser sends it as UTF-8 percent escapes, which decode back to the same name. */
const ACCEPTED_RAW_NON_ASCII: Array<[string, string | undefined]> = [
  ["/apis/rbac.authorization.k8s.io/v1/clusterroles/yol-ç", undefined],
  ["/apis/rbac.authorization.k8s.io/v1/clusterroles/yol-şığ", undefined],
  ["/apis/rbac.authorization.k8s.io/v1/clusterroles/nul-rolé", undefined],
  ["/apis/rbac.authorization.k8s.io/v1/clusterroles/yol a", undefined],
  ["/api/v1/pods", "labelSelector=ad%3Dé"],
];

test("raw non-ASCII names are accepted and reach the apiserver as the same name", () => {
  for (const [path, query] of ACCEPTED_RAW_NON_ASCII) {
    assert.equal(upstreamTargetProblem(path, query), null, JSON.stringify([path, query]));
    const utf8Escaped = (value: string): string => value.replace(/[^\u0000-\u007f]/gu, (char) => encodeURIComponent(char));
    assert.deepEqual(parsed(path, query), { path: utf8Escaped(path), query: utf8Escaped(query ?? "") }, path);
  }
});
