# Diff review lenses

Variant: one short line for each class of defect, in every packet. The packet builder does not select.

## lens: classes
match: path=.
Check each class that the change can touch.
- Injection: input in a query, command, path, URL, header, template, or expression without binding, an argument array, or an allowlist. The value that is checked is not the value that is used.
- Access control: an entry point or a lookup without a check of the caller's right to the specific object or tenant. A field that the caller must not set. A list, search, export, or batch path without the check of the single-object path.
- Authentication and sessions: a token, signature, code, or `state` value that is not fully verified, not bound to the user and purpose, or reusable. A step of a flow that can be skipped. An error path that continues as authenticated.
- Browser: input in markup, an attribute, a URL, a style, or script without the escaping of that context. A sanitizer that the change loosens. A message handler without an origin check. Keys such as `__proto__` set from input.
- Cryptography: verification that input can skip or steer (algorithm, key, curve). A second accepted encoding of one value. Certificate or hostname checks off. A reused nonce. An error of the library that is not a failure.
- Memory: a length, offset, count, or index from input without a check against the real size before the use. Arithmetic that wraps before an allocation or a copy. Use after a free, a reallocation, or an error path.
- Parsers and protocols: this parser and a peer component read the same input differently (case, encoding, duplicates, line ends, trailing data). A length or a count that is not bounded. A message in a state that does not expect it. Malformed input that stops a shared process.
- Dynamic types and evaluation: input selects a type, class, function, or template to make or to run. A safe loader or a sandbox that is replaced or given new objects.
- Resource use: one small input causes large memory use, long processor time, many requests, or a loop without an end. A limit or a timeout that is removed or not applied on a new path.
- Files and archives: an entry name or an upload path that is not checked after normalisation against the destination root. Links. A gap between the check of a path and its use.
- Concurrency and shared state: a check and an action that another request can come between. State at process scope, a cache entry, or a reused object that holds data of one request or user and is read by the next.
- Data exposure: a response, an error, a log, a cache, or a redirect now carries credentials, tokens, keys, internal addresses, or data of another user to a party that did not have them. No attacker input is necessary for this.
- Build and supply chain: a pipeline job that gives secrets or a write token to untrusted input. An action, image, or download that is not pinned. A new package, registry, or install script.
- Infrastructure: a wildcard in an identity policy. A listener, bucket, or admin port opened to all. A privileged workload. Encryption, logging, or a policy check switched off.
- Agents and models: untrusted content in a prompt that can call tools or see secrets. Model output used as a command, query, path, markup, or URL without a check.
