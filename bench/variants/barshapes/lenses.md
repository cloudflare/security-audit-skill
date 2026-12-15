# Diff review lenses

Variant: the shapes of a change that adds a defect, in every packet. The packet builder does not select.

## lens: change-shapes
match: path=.
Most defects that a change adds have one of these shapes. For each changed hunk, decide which shapes it has, then do the check of the shape.
- A control is removed, narrowed, or moved: a check, a limit, a timeout, an escape, a verification, a lock, a cleanup. Find what the control stopped. Decide if that is possible now.
- A new path to an old operation: a new entry point, parameter, format, mode, or fallback reaches code that the older path reaches only after a check. Compare the new path with the older path, control by control.
- A value has a new source: a value that the code trusts (a host, a path, a type name, a length, a key, an identity, a flag) now comes from a request, a file, a peer, or a stored record that a less-trusted party can write.
- Data has a new reader: a response, an error, a log, a cache, a redirect, or a request to another host now carries data to a party that did not have it before. This needs no attacker input: a normal request is sufficient.
- State lives longer or is shared wider: a buffer, a connection, a session, a cached result, or an object at process scope is reused without a reset, and data of one request or user stays for the next.
- Two readers of one input: the change parses, normalises, compares, or decodes a value differently from the component that makes the decision on that value (case, encoding, Unicode forms, duplicates, trailing data, line ends).
- A condition changes: a comparison, a default, a loop bound, an error branch, or the order of two steps. Test the inputs at the edge of the old and of the new condition: empty, zero, negative, very large, repeated, malformed, absent.
- Work without a bound: input sets a size, a count, a depth, a repeat, or the end condition of a loop, and nothing limits it before the work starts.
- A failure continues: after an error, a timeout, or a value of an unexpected type, the code goes on as if the check passed.
- The change calls a helper or a dependency that it trusts to do a check: open the helper and confirm that it does the check for this input.
