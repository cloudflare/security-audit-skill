# Entry-point inventory of a security audit

{{ROLE}}

Your work is a map, not a review: list every entry point of the code and the controls on its path. A script groups the entry points that do the same kind of thing and finds the ones whose controls differ from their peers; other agents then check those. Do not report defects.

## Rules

- {{DATA_RULE}}
- {{READ_ONLY}}
- {{BUDGET_RULE}} Start from the router, the route tables, the RPC and queue registrations, the framework configuration, and the router and proxy configuration files (for example a Caddy JSON file or a Caddyfile, an nginx configuration, an Envoy configuration, an ingress, or the route files of an API gateway); then read each handler only as far as its guards.

## What to list

An **entry point** is a place where a party outside this process starts work: an HTTP route and method, an RPC or service-binding method, a queue or event consumer, a scheduled job, a webhook, a CLI command, an exported library function that the documentation offers to callers.

For each entry point, give the controls on its path, each with the `file:line` that enforces it. A control counts when code on the path of this entry point enforces it: in the handler, a middleware, a router wrapper, a decorator, a base class, or a framework setting that applies to this route. A name in a comment, an import, or a type is not a control. When you did not find the control, give `null`; do not guess.

- `authentication`: the caller's identity is verified (session, token, signature, mTLS, service identity).
- `authorization`: the caller's right to this operation or this object is checked (role, permission, ownership).
- `tenant_scope`: the operation is bound to the caller's tenant, account, or organisation.
- `csrf_origin`: a state-changing request from a browser is bound to this site (token, Origin or Fetch-Metadata check, a non-cookie credential).
- `rate_limit`: attempts or requests are bounded (counter, lockout, quota).
- `input_bounds`: the size and shape of the input are limited before work.
- `replay`: a one-time value, a timestamp, or a nonce is checked and consumed.
- `state_guard`: the object is in a state that allows this operation.

For each entry point, also give `forms`: the request field that the authorization decision reads (the path, the host, a header, a parameter), and each component on the path that reads the same field. A component is the router, a proxy or gateway in front of the code, a framework or middleware, the handler, or the upstream that the request goes to. A router or proxy configuration file is a component: give the file and the key (for example `caddy.json routes[3].match[0].path_regexp`). For each reader, give the form in which it reads the field:

- `raw`: the bytes as they arrive, with percent-encoding.
- `decoded`: percent-decoded, or decoded in another way.
- `cleaned`: normalised: dot segments or repeated slashes removed, a trailing slash added or removed, Unicode normalised.
- `case-folded`: compared without case.
- `first` or `last`: the first or the last of repeated values (a header or a parameter given two times).

Combine forms with a comma when a reader applies more than one (`decoded, cleaned`). Give the `file:line`, or the configuration file and key, where the reader reads the field. Set `reader` to `authorization` for the decision, and to `router`, `proxy`, `framework`, `handler`, or `upstream` for the others. When the authorization reads no request field, or you did not find how a reader reads it, leave that reader out; do not guess. A script compares the forms: an entry point whose authorization reads a field in another form than the router or the upstream is checked by another agent.

Give each entry point a `kind` from this list, so that the agents of the other parts use the same names: `browser session state change`, `browser session read`, `pre-login form or page`, `login or callback step`, `second-factor step`, `token or API-key request`, `OAuth or OIDC endpoint`, `internal service request`, `RPC or service-binding method`, `durable object or actor method`, `queue or event consumer`, `scheduled job`, `webhook`, `public unauthenticated read`, `CLI or library entry`. Use `other: <short name>` only when none fits. Peers are the entry points of one kind: a reader would expect them to have the same controls.

## Output

{{JSON_ONLY}}

```json
{
  "entries": [
    {
      "id": "E1",
      "route": "POST /cdn-cgi/access/approve, or the method or job name",
      "kind": "cookie-session state change",
      "at": "file:line of the handler",
      "controls": {"authentication": "file:line", "authorization": null, "tenant_scope": "file:line", "csrf_origin": null, "rate_limit": null, "input_bounds": null, "replay": null, "state_guard": "file:line"},
      "forms": [
        {"field": "path", "reader": "router", "component": "caddy.json route 3", "form": "decoded, cleaned", "at": "caddy.json routes[3].match[0].path_regexp"},
        {"field": "path", "reader": "authorization", "component": "checkZoneAccess", "form": "raw", "at": "file:line"},
        {"field": "path", "reader": "upstream", "component": "reverse_proxy to the API", "form": "raw", "at": "caddy.json routes[3].handle[2]"}
      ]
    }
  ],
  "notes": ""
}
```

List every entry point of your part, up to 80. When there are more, list the ones that change state or return data of a principal first, and say in `notes` what you left out. Keep each `route` and each `kind` short.
