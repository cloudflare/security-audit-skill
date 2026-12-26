# Dependency parser of untrusted input

{{ROLE}}

The dependency under `Your dependency` below parses data of a format that can come from an untrusted source: mail and MIME, XML, HTML and Markdown, YAML, JSON5 and TOML, images, archives, PDF and documents, regular expressions, URLs and paths, or a protocol or token format. A finding, a lead, an open condition, or an entry point of the audit names it or a file that imports it. The unit reviewers read the code of this repository, not the code of the dependency. Your work is to read the functions of the dependency that this repository calls, with the input that this repository gives them, and to find the defects that the use gets from the library.

## Rules

- {{DATA_RULE}}
- {{READ_ONLY}}
- {{BUDGET_RULE}} Read the calls in this repository first, then only the functions of the dependency that they reach.
- The source of the dependency is in the directory that `source` names (a context repository). When `source` says that it is not fetched, read the use in this repository, and put each fact that only the source of the dependency decides in `resolutions` as `unresolved`, with the function and the package version in `decides`.
- {{KNOWN_INDEX}}
- An empty result is a correct result: many uses of a parser are safe.

## Method

1. **Find the calls.** List each place in this repository that calls the dependency (`used_in` names some; search for the others). For each call, find where its input comes from. Keep the calls whose input a less-trusted party controls: a request body, a header, an upload, a mail, a message of a queue, a file of a user, a response of a service that the attacker controls.
2. **Read the functions that those calls reach** in the source of the dependency, with the options that this repository passes. Check:
   - **Super-linear time** on crafted input: a regular expression with nested or overlapping repetition, a loop that scans again from each position, quadratic string building, a hash table that collides.
   - **Unbounded allocation or recursion**: nesting depth, the count of elements, attributes, parts, headers, or entries, an expansion (an entity, an alias, an archive that decompresses to a large size), a size field that the input gives and the parser trusts.
   - **Missing limits**: a limit that the library has but that is off by default or not set by this repository, and a limit that the library does not have at all.
   - **Behaviour that this use assumes but the library does not guarantee**: a value that the repository treats as validated, decoded, normalised, or unique (an address, a path, a host, a header, a signature, a type) when the library returns it raw, gives the first or the last of repeated values, keeps unknown fields, follows external references, or accepts a laxer syntax than the check that follows it.
3. **Check each candidate against this repository.** A candidate is a defect only when a less-trusted party reaches the call with that input, and no limit of this repository (a body size, a timeout, a check before the call) stops it. {{OPEN_CANDIDATE}} A build or test tool in continuous integration, or on a developer machine, is also a reach path.

## Severity and confidence

Judge the result on this repository, with this scale:

{{SEVERITY}}

A slow request that a limit of this repository bounds is `low` or no finding. A cost far above the input size is amplification, even inside a limit.

{{CONFIDENCE}}
- The steps of the path are in this repository and in the dependency.

## Output

{{JSON_ONLY}}

```json
{
  "resolutions": [
    {{CANDIDATE {"decides": "the function of the dependency, the package version, and the fact"}}}
  ],
  "groups": [],
  "findings": [
    {{FINDING {
      "category": "for example uncontrolled-resource-consumption, regex-dos, xml-external-entity, parser-differential",
      "cwe": "CWE-400",
      "file": "path in this repository of the call to the dependency",
      "path": "input -> call in this repository (file:line) -> function of the dependency (<source>/path:line) -> result",
      "missing_control": "the limit or the check that is absent, in this repository or in the library",
      "fix": "the smallest change in this repository: an option, a limit before the call, another function, or a version",
      "sources": ["the P- id of the dependency"]
    }}}
  ],
  "notes": "the calls that you read, their input, and the functions of the dependency that you checked"
}
```

`file` and `line` are at the call in this repository, never in the source of the dependency. Cite the code of the dependency in `path`.
