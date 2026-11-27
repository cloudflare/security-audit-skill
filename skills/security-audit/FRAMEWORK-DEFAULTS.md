# Framework and server security defaults

The planner of unit review and the packet builder of diff review (`framework-defaults.cjs`) put the section of a framework into a packet only when a file of the unit, or a changed file, is a configuration of that framework or server. A file is a configuration when its path matches a pattern of `Files:`, and, when the section has an `Imports:` line, its text holds one of those texts. A pattern without `/` matches the file name; a pattern with `/` matches the end of the path; `*` matches any characters except `/`.

Each section lists the security defaults to check. A default applies when the configuration does not set it. The default can change with the version: read the version in the lockfile or the build file. Cite each step as the `Candidate rules` say.

## Superset
Files: superset_config.py

- CSRF: `WTF_CSRF_ENABLED` is on by default. Each view or API that `WTF_CSRF_EXEMPT_LIST` adds has no CSRF check.
- Secrets: the default `SECRET_KEY` and the default `GUEST_TOKEN_JWT_SECRET` (`test-guest-secret-change-me`) are public. A key in the file is in the repository.
- Session cookie: `SESSION_COOKIE_SECURE` is off by default; `SESSION_COOKIE_SAMESITE` is `Lax`.
- Anonymous and new users: `AUTH_ROLE_PUBLIC` or `PUBLIC_ROLE_LIKE` give permissions to users who are not signed in. `AUTH_USER_REGISTRATION` lets anyone make an account with `AUTH_USER_REGISTRATION_ROLE`.
- Feature flags: `ENABLE_TEMPLATE_PROCESSING` runs Jinja in SQL; `EMBEDDED_SUPERSET` accepts guest tokens. `PREVENT_UNSAFE_DB_CONNECTIONS` (on by default) blocks SQLite and other local databases.
- CORS and headers: `ENABLE_CORS` with `CORS_OPTIONS` that allow credentials from any origin; `TALISMAN_ENABLED` off removes the CSP and the security headers.
- Debug and proxy: `DEBUG` or `FLASK_DEBUG` on; `ENABLE_PROXY_FIX` trusts the `X-Forwarded-*` headers.

## Django
Files: settings.py, settings/*.py
Imports: INSTALLED_APPS, django

- Debug and hosts: `DEBUG = True` shows settings and stack traces. `ALLOWED_HOSTS = ['*']` turns off the host check: password-reset links and absolute URLs take the `Host` header of the attacker.
- CSRF: `django.middleware.csrf.CsrfViewMiddleware` must be in `MIDDLEWARE`. Each `@csrf_exempt` view and each entry of `CSRF_TRUSTED_ORIGINS` has a weaker check. `CSRF_COOKIE_SECURE` is off by default.
- Session cookie: `SESSION_COOKIE_SECURE` is off by default; `SESSION_COOKIE_SAMESITE` is `Lax`. `SESSION_ENGINE` signed cookies with `PickleSerializer` run code from a leaked `SECRET_KEY`.
- Proxy and TLS: `SECURE_PROXY_SSL_HEADER` and `USE_X_FORWARDED_HOST` trust headers that the client can set when no proxy removes them. `SECURE_SSL_REDIRECT` and `SECURE_HSTS_SECONDS` are off by default.
- Admin: `django.contrib.admin` in `INSTALLED_APPS` and its URL in the URL configuration.
- Templates: `'autoescape': False` in the `OPTIONS` of `TEMPLATES` turns off HTML escaping in every template.
- CORS (`django-cors-headers`): `CORS_ALLOW_ALL_ORIGINS` or a broad `CORS_ALLOWED_ORIGIN_REGEXES` with `CORS_ALLOW_CREDENTIALS`.

## Flask
Files: *.py
Imports: Flask(__name__, app.config[, app.config.from_

- Debug: `debug=True` in `app.run`, `FLASK_DEBUG`, or `DEBUG` turns on the Werkzeug debugger, which runs code.
- CSRF: Flask has no CSRF protection. A form or a cookie-authenticated API needs `CSRFProtect` of Flask-WTF; each `@csrf.exempt` view has none.
- Session: the session is a cookie that the client can read, signed with `SECRET_KEY`; a key in the repository lets anyone forge a session. `SESSION_COOKIE_SECURE` is off and `SESSION_COOKIE_SAMESITE` is `None` by default.
- Limits and hosts: `MAX_CONTENT_LENGTH` is unlimited by default. There is no host check before Flask 3.1; `TRUSTED_HOSTS` is not set by default.
- Templates: Flask turns on escaping only for `render_template_string` and for templates whose names end in `.html`, `.htm`, `.xml`, or `.xhtml` (also `.svg` from Flask 2.2.3). Other templates are not escaped.
- Proxy: `ProxyFix` with more trusted hops than the real proxies trusts the `X-Forwarded-*` headers of the client.
- CORS (`flask-cors`): `CORS(app)` allows every origin; with `supports_credentials=True` any site reads the replies of a signed-in user.

## Rails
Files: config/application.rb, config/environments/*.rb, config/initializers/*.rb
Imports: Rails.application, Rails::Application

- CSRF: `protect_from_forgery` is on for `ActionController::Base` from Rails 5.2. Each `skip_forgery_protection`, `skip_before_action :verify_authenticity_token`, and `protect_from_forgery with: :null_session` weakens it. `ActionController::API` has none.
- Hosts: `config.hosts` checks the host in development only by default; production has no host check unless it sets one.
- Errors: `config.consider_all_requests_local = true` in production shows stack traces.
- TLS and cookies: `config.force_ssl` sets secure cookies and HSTS; check that production sets it. Check `same_site` and `secure` of `config.session_store`.
- Secrets: `secret_key_base` in a file of the repository lets anyone sign cookies. `cookies_serializer` is `:marshal` when the application does not set it and `load_defaults` is below 7.0. With `:marshal`, `:hybrid`, or a value that ends in `_allow_marshal`, a cookie signed with a known key runs code.
- CORS (`rack-cors`): `origins '*'` or a broad pattern with `credentials: true`.

## Spring Boot
Files: application.properties, application.yml, application.yaml, application-*.properties, application-*.yml, application-*.yaml, bootstrap.yml, bootstrap.properties

- Actuator: Spring Boot 2.5 and later expose only `health` over HTTP by default (earlier versions also `info`). `management.endpoints.web.exposure.include` with `*`, `env`, `heapdump`, `threaddump`, `loggers`, or `jolokia` gives secrets or control. Check `management.server.port` and whether a security rule covers the actuator path.
- Consoles: `spring.h2.console.enabled=true` runs SQL and can run code; `spring.h2.console.settings.web-allow-others=true` opens it to the network. `spring.devtools.remote.secret` turns on the remote devtools.
- CSRF: Spring Security checks CSRF by default. Search the security configuration for `csrf().disable()`, `csrf(c -> c.disable())`, or `ignoringRequestMatchers`.
- Session cookie: `server.servlet.session.cookie.secure` and `same-site` are not set by default.
- Errors: `server.error.include-stacktrace`, `include-message`, and `include-exception` show internals when set to `always`.
- Proxy: `server.forward-headers-strategy` trusts the `X-Forwarded-*` headers.

## Express
Files: *.js, *.mjs, *.cjs, *.ts, *.mts, *.cts
Imports: express()

- CSRF: Express has no CSRF protection. A cookie-authenticated route that changes state needs a token, an `Origin` check, or `SameSite` cookies.
- Proxy: `trust proxy` is off by default. `app.set('trust proxy', true)` takes `req.ip`, `req.protocol`, and `req.hostname` from headers that the client can set.
- Session (`express-session`): `cookie.secure` is off and `sameSite` is not set by default; the default `MemoryStore` is not for production. Check the `secret`.
- Errors: when `NODE_ENV` is not `production`, the default error handler sends stack traces.
- CORS (`cors`): `cors()` allows every origin; `origin: true` reflects any origin, and with `credentials: true` any site reads the replies of a signed-in user.
- Static files and parsers: `express.static` on a directory that holds source or secrets; the size limits of `express.json` and `express.urlencoded`.

## Vite-transformed code
Files: *.js, *.mjs, *.cjs, *.ts, *.mts, *.cts, *.jsx, *.tsx, *.astro, *.svelte, *.vue
Imports: import.meta.env.DEV, import.meta.env.PROD, import.meta.env.MODE
Kind: supplement

- Mode flags: `import.meta.env.DEV` is the opposite of `PROD`, and `PROD` is true only when `NODE_ENV` was `production` for the build. A plain `vite build` sets `production`; an explicit `NODE_ENV` with another value (shell, CI, image), or `NODE_ENV=development` in a `.env.[mode]` file, makes `DEV` true in the built code. Trace whether each shipped build registers or exposes what `DEV` gates.
- Mode name: `--mode` sets `MODE` and loads `.env.[mode]` but does not change `NODE_ENV`; checks on `MODE` and on `DEV` can disagree.
- Frameworks: Astro, SvelteKit, and Nuxt add their own flags and client prefixes (`PUBLIC_`, `$app/environment`, `import.meta.dev`); check the framework and its build target.
- Client variables: variables with the `envPrefix` prefix (`VITE_` by default) reach client code as strings; treat them as public.

## nginx
Files: nginx.conf, nginx/*.conf, conf.d/*.conf, sites-enabled/*, sites-available/*, *.nginx
Imports: server_name, proxy_pass, location, listen

- Paths: `alias` in a `location` without a trailing `/` (`location /static { alias /data/static/; }`) reads a parent directory with `/static../`. `proxy_pass` with a URI sends the decoded, cleaned path; without a URI it sends the raw path: check that the upstream decides on the same path as the `location`.
- Headers: `$uri` and `$document_uri` are decoded: in a `return`, a redirect, or a header they let `%0d%0a` add headers; use `$request_uri`. `$proxy_add_x_forwarded_for` keeps the `X-Forwarded-For` of the client. `set_real_ip_from` with a broad range trusts the client address that anyone sends.
- Inheritance: an `add_header` in a `location` drops every `add_header` of the `server` block, also the security headers.
- Hosts: a request with an unknown `Host` goes to the `default_server`, or to the first `server` block.
- Access: the order and scope of `allow`, `deny`, `auth_request`, and `internal`; `autoindex on`.

## Caddy
Files: Caddyfile, *.caddyfile, caddy.json, caddy*.json, caddy*.yaml, caddy*.yml

- Paths: the `path` matcher compares the decoded, cleaned path without case. An upstream that reads the raw path (`%2F`, a case difference) can reach a path that the matcher did not guard.
- Order: outside a `route` block, the Caddyfile sorts directives by a fixed order, not by the order in the file. Check that `forward_auth`, `basic_auth`, or a `respond` that denies runs before `reverse_proxy` for each path.
- Proxy headers: `reverse_proxy` takes `X-Forwarded-*` from the client only from `trusted_proxies`. A broad `trusted_proxies` trusts the client.
- Admin API: it listens on `localhost:2019` by default with no authentication. `admin` on another address opens it.
- Files: `file_server browse` lists directories; `hide` is the only filter.
- TLS: `auto_https off` or `http://` site addresses turn off HTTPS and the redirect.

## Envoy
Files: envoy.yaml, envoy.yml, envoy.json, envoy*.yaml, envoy*.yml, envoy*.json
Imports: static_resources, listeners, envoy.

- Paths: `normalize_path` and `merge_slashes` are off by default, and `path_with_escaped_slashes_action` keeps `%2F`. A route or an `RBAC` rule then decides on another path than the upstream reads.
- Client address: `use_remote_address` is off and `xff_num_trusted_hops` is 0 by default; check what an `RBAC` rule or the upstream takes as the client address.
- Filters: `ext_authz` with `failure_mode_allow: true` allows the request when the authorization service fails. Check that the authorization filters come before the router filter, and on each listener and route.
- Admin: the `admin` interface on an address other than loopback gives `/config_dump`, `/quitquitquit`, and runtime changes.
- Headers: `headers_with_underscores_action` allows names with `_` by default: an upstream can read `x_user` as `x-user`.

## Cloudflare Workers (wrangler)
Files: wrangler.toml, wrangler.json, wrangler.jsonc, wrangler.*.toml, wrangler.*.json, wrangler.*.jsonc
<!-- Sources: https://developers.cloudflare.com/workers/configuration/routing/workers-dev/ https://developers.cloudflare.com/workers/versions-and-deployments/version-urls/ https://developers.cloudflare.com/workers/wrangler/configuration/ https://developers.cloudflare.com/workers/configuration/secrets/ https://developers.cloudflare.com/workers/configuration/compatibility-flags/ https://developers.cloudflare.com/workers/runtime-apis/bindings/service-bindings/rpc/ https://developers.cloudflare.com/workers/static-assets/routing/worker-script/ https://developers.cloudflare.com/workers/configuration/cloudflare-access/ -->

- Hosts: each route, custom domain, `workers.dev` URL, and Preview URL runs the same code. `workers_dev` is on when no `routes` are set. `workers_dev = false` leaves Preview URLs on; `preview_urls = false` turns them off. Access, WAF rules, and headers set in front must cover each host.
- Secrets: a value in `vars` or in the file is in the repository. Secrets come from `wrangler secret put`. `.dev.vars` and `.env` must not be committed.
- Environments: `[env.*]` does not inherit bindings or `vars`. A preview or staging environment must not bind production data.
- Compatibility: dates and flags change runtime behaviour. Without `global_fetch_strictly_public`, a `fetch()` to the zone of the Worker skips its front door.
- Bindings: any Worker of the account can bind a named `entrypoint` and call its public methods.
- Assets: without `run_worker_first`, a static file is served without the Worker and its authentication.

## Cloudflare Pages and static assets
Files: _headers, _redirects, _routes.json
<!-- Sources: https://developers.cloudflare.com/workers/static-assets/headers/ https://developers.cloudflare.com/pages/configuration/headers/ https://developers.cloudflare.com/pages/configuration/redirects/ https://developers.cloudflare.com/pages/functions/routing/ https://developers.cloudflare.com/pages/configuration/preview-deployments/ -->

- Scope: `_headers` and `_redirects` do not apply to responses of Worker code, Pages Functions, or `_worker.js`. The code sets those headers.
- `_headers`: the rules that match a path merge; `! Name` removes a header; a rule with an absolute URL matches only that host. CSP, HSTS, and frame rules must cover each path and host.
- `_redirects`: a destination that starts with `:splat` or a placeholder can go to any host. The first match wins.
- `_routes.json`: `exclude` wins over `include`. An excluded path is a static asset: Functions and `_middleware` authentication do not run.
- Previews: preview and branch URLs on `pages.dev` are public unless Access is on for them.
- Fail open: at the Functions request limit, this setting serves static assets without Functions.

## Other serverless and static-hosting platforms
Files: vercel.json, netlify.toml, firebase.json, fly.toml, serverless.yml, serverless.yaml, amplify.yml, render.yaml, staticwebapp.config.json
<!-- Generic questions for platforms without a section of their own. They state no default: read the platform documentation for the version in use. -->

- Hosts: which names does the platform publish besides the configured domains (a default subdomain, preview or branch URLs, version URLs)? The access policy must cover each one.
- Bindings and environments: which resources and secrets does each environment get? A preview or test environment must not reach production data.
- Static paths: which paths does the platform serve without running the code, and so without its authentication?
- Secrets: a secret value in the file or in plain configuration variables is in the repository.

## cloudflared
Files: config.yml, config.yaml, cloudflared*.yml, cloudflared*.yaml, cloudflared/*.yml, cloudflared/*.yaml
Imports: ingress:, credentials-file:, tunnel:
<!-- Sources: https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/configure-tunnels/local-management/configuration-file/ https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/configure-tunnels/cloudflared-parameters/origin-parameters/ -->

- Ingress: rules match from first to last; the last is a catch-all. A catch-all to a service, not `http_status:404`, serves it for each hostname routed to the tunnel.
- Paths: `path` is a regular expression; without `^` and `$` it matches anywhere. The origin gets the full path; normalization before the match is off by default.
- TLS: `noTLSVerify: true` accepts any origin certificate. A top-level `originRequest` applies to every rule.
- Access: `originRequest.access` with `required: true`, `teamName`, and `audTag` makes cloudflared check the Access token. Without it, the origin depends on an Access application for each hostname.
- Services: `tcp://`, `ssh://`, `rdp://`, `unix:`, and private network routes reach internal hosts.
- Secrets: the credentials file and tunnel token run the tunnel. They must not be in the repository.

## Terraform (cloudflare provider)
Files: *.tf, *.tf.json
Imports: cloudflare/cloudflare, cloudflare_
<!-- Sources: https://developers.cloudflare.com/cloudflare-one/access-controls/policies/ https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/flexible/ https://developers.cloudflare.com/fundamentals/reference/http-headers/ https://developers.cloudflare.com/fundamentals/api/get-started/keys/ https://developers.cloudflare.com/terraform/ -->

- Access policies: `bypass` turns off authentication and logs. `everyone`, a broad `email_domain`, one-time PIN alone, and `any_valid_service_token` admit too much. Include is OR, require is AND.
- Access applications: the domains and paths must cover each host of the app, also `workers.dev` and preview hosts.
- State: service token and tunnel secrets, API tokens, and plain-text bindings go into the state file. Check who can read it.
- TLS: zone setting `ssl` `flexible` or `off` sends origin traffic over HTTP; Authenticated Origin Pulls does not work with them.
- Rules: a WAF `skip` rule, or a rule on a header such as `CF-Worker` or `X-Forwarded-For`, weakens the rules after it. Use `cf.worker.upstream_zone`.
- Exposure: broad Worker routes; `proxied = false` records that show an origin; broad API tokens; the Global API Key (`api_key` with `email`).

## Durable Objects
Files: *.js, *.mjs, *.cjs, *.ts, *.mts, *.cts
Imports: DurableObject, idFromName, getByName
<!-- Sources: https://developers.cloudflare.com/durable-objects/best-practices/rules-of-durable-objects/ -->

- Identity: `idFromName(name)` and `getByName(name)` give one object for one name. A name from request input reaches the object of another user; make it from the authenticated user and tenant.
- Reach: code with the binding reaches any object, and each public method is an RPC method. The object trusts its caller: the Worker must authenticate first and pass an identity, not a client header.
- Input: the object validates method arguments and WebSocket messages, also after hibernation.
- Concurrency: an `await` on I/O that is not storage, such as `fetch()`, lets other requests run. A check and its write can race.
- Lifecycle: an alarm can run more than once; the handler must be idempotent. Memory is lost on eviction. Storage stays until the code deletes it: check user and tenant deletion.

## Workers AI and AI Gateway
Files: *.js, *.mjs, *.cjs, *.ts, *.mts, *.cts
Imports: env.AI, @cf/, workers-ai-provider, gateway.ai.cloudflare.com, AIChatAgent, McpAgent, routeAgentRequest, from "agents, from 'agents
<!-- Sources: https://developers.cloudflare.com/agents/model-context-protocol/protocol/authorization/ https://developers.cloudflare.com/agents/api-reference/routing/ https://developers.cloudflare.com/ai-gateway/configuration/authentication/ -->

- Injection: user text, fetched pages, mail, files, and tool results reach the model. A tool call from the model is untrusted input.
- Tools: a tool runs with the bindings of the Worker, not the rights of the user. Each tool checks the user and tenant.
- MCP: `requiredScopes` is advertised, not enforced; the tool checks the scope. `props` can hold upstream tokens: do not return or log them. Sign in and get consent before `completeAuthorization()`.
- Agents: `routeAgentRequest()` sends `/agents/:agent/:name` to the agent of that name. The Worker must authenticate first, and the name must belong to the user.
- Outbound: a fetch of a URL from the model or user can reach internal hosts. Markdown links and images can send data out.
- AI Gateway: without authentication (`cf-aig-authorization`) anyone with the URL can use it. Logs keep prompts.

## Cloudflare Workers services
Files: *.js, *.mjs, *.cjs, *.ts, *.mts, *.cts
Imports: MessageBatch, WorkflowEntrypoint, ForwardableEmailMessage, cloudflare:email, @cloudflare/puppeteer, @cloudflare/playwright, Hyperdrive, HYPERDRIVE, @cloudflare/containers
<!-- Sources: https://developers.cloudflare.com/queues/reference/delivery-guarantees/ https://developers.cloudflare.com/email-service/api/route-emails/email-handler/ https://developers.cloudflare.com/hyperdrive/configuration/connect-to-private-database/ -->

- Queues: delivery is at least once; any Worker with the producer binding can send. The consumer validates each message, checks identity in the body, and is idempotent.
- Workflows: instance parameters are input; a step can run again. An instance ID from the user can reach the instance of another user.
- Email Workers: the sender sets `message.from`, the headers, and the body. Check `Authentication-Results`, size limits, and replies or forwards to addresses from the mail.
- Browser Rendering: a URL from the user can reach internal hosts. Check the scheme, host, and redirects.
- Hyperdrive: the Worker reaches a private database with stored credentials. A Tunnel to it must admit only Hyperdrive, with an Access service token.
- Containers: a container must not trust identity headers that its Worker does not set from its own checks.

## Cloudflare Workers runtime
Files: *.js, *.mjs, *.cjs, *.ts, *.mts, *.cts
Imports: cloudflare:workers, @cloudflare/workers-types, ExportedHandler, PagesFunction, export const onRequest, export async function onRequest, export function onRequest, c.env., caches.default, ctx.waitUntil, hono/cloudflare-workers
<!-- Sources: https://developers.cloudflare.com/fundamentals/reference/http-headers/ https://developers.cloudflare.com/cloudflare-one/identity/authorization-cookie/validating-json/ https://developers.cloudflare.com/workers/configuration/cloudflare-access/ https://developers.cloudflare.com/turnstile/get-started/server-side-validation/ https://developers.cloudflare.com/workers/best-practices/workers-best-practices/ https://developers.cloudflare.com/workers/runtime-apis/cache/ https://developers.cloudflare.com/workers/runtime-apis/request/ https://developers.cloudflare.com/d1/worker-api/prepared-statements/ https://developers.cloudflare.com/workers/runtime-apis/context/ -->

- Identity: the edge sets `CF-Connecting-IP`, `CF-IPCountry`, and `Cf-Access-Jwt-Assertion` for internet requests. A service binding, a Durable Object stub, or another Worker can send any value.
- Access: the header or cookie alone proves nothing. Verify the signature with the team certificates (`/cdn-cgi/access/certs`), and check `aud` and `iss`. `ctx.access` does not cross a service binding.
- Turnstile: the server calls siteverify with the secret and checks `success`, `action`, and `hostname`. A token is valid once.
- Shared state: an isolate serves many users. A module-level variable or cache with request data leaks to the next request.
- Cache: `cache.put` keys on the URL. `cf.cacheKey`, `cacheTtl`, and `cacheEverything` share a response with all users.
- Storage: a KV, R2, or Durable Object name from input needs a tenant prefix from the session. D1 values go through `bind()`.
- Other: `fetch()` follows redirects with the same headers. `ctx.waitUntil` work runs after the response. `passThroughOnException()` fails open to the origin.

## Cloudflare API in CI
Files: .github/workflows/*.yml, .github/workflows/*.yaml, .gitlab-ci.yml, .gitlab-ci.yaml
Imports: api.cloudflare.com, wrangler-action, CLOUDFLARE_API_TOKEN, CLOUDFLARE_API_KEY, wrangler deploy
<!-- Sources: https://developers.cloudflare.com/workers/ci-cd/external-cicd/github-actions/ https://developers.cloudflare.com/fundamentals/api/get-started/create-token/ https://developers.cloudflare.com/fundamentals/api/get-started/keys/ -->

- Token scope: the API token has only the permissions, accounts, and zones of the job, with expiry and client IP filtering. The Global API Key (`CLOUDFLARE_API_KEY` with an email) has all permissions of the user.
- Triggers: a job that runs code from a fork or a pull request must not get the token.
- Environments: a branch or preview deploy must not bind production resources or routes.
- Logs: `curl -v`, `set -x`, and printed responses must not show the token or secret values.
