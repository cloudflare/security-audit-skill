# Memory Safety, Binary, and Kernel Hunting

#### When to use this file

If the target processes untrusted bytes in a memory-unsafe context or a privileged context, then use this file. These contexts are:

- C/C++/Objective-C
- Rust `unsafe`
- FFI
- kernel modules and drivers
- parsers and decoders
- network daemons
- firmware
- binary loaders
- language runtimes
- JITs

For protocol authorization and state-machine logic, use `PROTOCOLS-RPC-AND-MESSAGING.md`. For process integrity, memory safety, ABI boundaries, and loader behavior, use this file.

Select the applicable classes from Phase 1. Divide a large target by parser, allocator/lifetime, FFI, concurrency, loader, runtime, or privileged interface.

## Core discipline (include in every agent prompt for this domain)

```
- Derive each bound and each lifetime again from the attacker-controlled inputs and from all callers. Validate against the worst accepted case. Do not validate against a typical test vector.
- If a realistic untrusted input reaches a panic, a sanitizer finding, or a crash, then that event proves a defect. If no realistic untrusted input reaches the event, then the event does not prove a defect. Do not conclude from a label alone that there is memory corruption, code execution, or shared availability impact.
- Validate in a local harness. Use sanitizers, deterministic concurrency tests, available fuzz targets, and debugger-assisted fault classification. After you prove the violated invariant and the observable impact, stop. Do not develop post-corruption techniques.
- Assembly, JIT code, custom allocators, intra-object accesses, and foreign libraries can be outside sanitizer coverage. Find which applicable instructions have instrumentation.
- Before you classify a finding as `confirmed`, source evidence and bounded local validation must prove the defect and the effect. If a fact about ABI, allocator, architecture, feature, deployment, or reachability stays unknown, then use `needs_validation`.
```

## Bounds, integer, and representation attack classes (subagent_type: `general`)

**Out-of-bounds read or write**
A length, an offset, an index, or a terminator reaches a fixed buffer or an allocated buffer without a correct bound. Calculate the available headroom again after prefixes, alignment, padding, and terminators. Examine the source capacity and the destination capacity. Find if the code reads a short input before the code trusts the declared length of that input.

**Integer overflow, underflow, truncation, and signedness**
Examine attacker-controlled arithmetic that occurs before allocation, copy, loop, index, and pointer operations. Patterns that frequently give findings include:

- `a - b` with `b > a`
- `count * element_size`
- additions near the type maximum
- negative values that the code converts to unsigned
- 64-bit lengths that the code narrows to 32-bit fields
- sentinel values such as `-1` that become a large size

Find which checked representation the code uses later.

**Unit and pointer-depth confusion**
The code mixes bytes, elements, code units, pages, words, wire units, or the element sizes of nested pointers. Compare the unit at the parse, the validation, the allocation, the API boundary, and the copy. If a bounds check uses the same wrong unit as the allocation, then the bounds check stays wrong.

**Uninitialized or partially initialized data**
The code uses a buffer, padding, a struct field, or a vector capacity before initialization. The code returns, compares, hashes, or serializes the data, or passes the data across a trust boundary. Make sure that there is an observable consumer and a realistic output length. Stack allocation alone is not disclosure.

## Lifetime, type, and concurrency attack classes (subagent_type: `general`)

**Use-after-free, stale view, and double free**
The code releases owners while callbacks, wait queues, timers, iterators, borrowed slices, or cached raw pointers can still use them. Examine each error path, cancellation path, close path, and realloc path. For embedded notification anchors, each free path must drain or detach all observers.

**Type confusion and invalid downcast**
The code checks a tag, a vtable, a union discriminator, an object kind, or a foreign handle. The check is different from the representation that the code reads later. Look for unchecked dynamic casts and stale tags after reuse. Also look for serialized types in which the validated element is different from the consumed element. Prove a wrong-type read or a wrong-type write locally. Do not extend the test beyond the violated invariant.

**Reference-count and ownership races**
Non-atomic retain/release, a check before an unlocked use, or inconsistent ownership across threads can free or mutate an object during access. Compare the fast path, the error path, the shutdown path, and the compatibility path. Find if all these paths obey the same lock rules and the same ownership rules.

**Shared-state races and TOCTOU**
Concurrent parser streams, global caches, lazy initialization, signal handlers, and resource teardown can invalidate bounds, policy, or pointers that the code established earlier. Prove the race with a repeatable local schedule, a barrier, or a thread sanitizer. If a hypothetical schedule has no state transition that affects security, then the finding stays `needs_validation`.

**Lock-order, deadlock, and starvation**
Externally reachable operations acquire locks in an inconsistent order, or hold the locks across callbacks and blocking I/O. If bounded input can stop shared progress, then report the defect under availability. If bounded input cannot stop shared progress, then record the defect as a concurrency defect for correction.

## FFI and ABI attack classes (subagent_type: `general`)

**Pointer-length and ownership contract mismatch**
The caller and the callee disagree about one or more of these items:

- who allocates, frees, pins, or mutates a buffer
- how long a pointer stays valid
- whether a length is in bytes or in elements

Trace the two sides of each `extern`, each CGo/JNI/Python/native binding, and each generated wrapper. Examine null, zero length, aliases, and callback retention.

**Layout, alignment, and enum disagreement**
Foreign code receives an item that changes with the architecture or the build flag. The item is a struct, a bitfield, a packed record, a callback signature, an integer width, an enum, or a calling convention. Examine `repr`, packing, alignment, endianness, and ABI-specific types. You can prove an in-repo declaration mismatch locally. For an opaque foreign implementation, use `needs_validation`.

**Unwind, exception, and thread-affinity violations**
One or more of these events occur:

- Exceptions or panics cross an ABI that does not permit an unwind.
- Callbacks run after teardown.
- The code invokes an API that requires one runtime thread from a different thread.

Examine error conversion and cancellation. Before you assign an impact, find if the process aborts or if the state becomes corrupted.

## Binary loading and runtime attack classes (subagent_type: `general`)

**Library, plugin, and executable search-order trust**
A privileged process loads a library, a plugin, a runtime image, or a helper from a path that a less-trusted principal can write to. Or the privileged process resolves a bare name through a working directory or an environment that an attacker can influence. Compare the intended installation ownership with each fallback search path and each compatibility search path. If a user loads their own plugin into their own process, then this is not a boundary violation.

**Missing artifact identity or signature binding**
A loader verifies one file or one metadata record but maps a different image. The cause is that the loader does not bind path resolution, file replacement, architecture slices, or embedded resources to the check. Supply-channel authenticity belongs in `SUPPLY-CHAIN-AND-RELEASE.md`. This class covers the local verification-to-map gap.

**Malformed binary metadata and relocation handling**
The code trusts offsets, counts, sections, relocations, symbols, bytecode, or debug metadata before the range, overlap, and representation checks. Test the parsers with bounded local fixtures and sanitizers. Separate memory corruption from a malformed file that the parser rejects safely.

**JIT and generated-code consistency**
The validator, the interpreter, the optimizer, and the generated code disagree about types, bounds, side effects, or lifetime. Diff the optimized path and the unoptimized path. Use the same local input for the two paths. Prove a process-integrity effect. If an output variance stays in the language semantics, then the output variance is not a finding.

**Unload, reload, and teardown safety**
Live function pointers, callbacks, worker threads, or data views continue to exist after a module unload or a runtime reset. Examine shutdown and failed-load cleanup as carefully as startup.

## Kernel and privileged-interface attack classes (subagent_type: `general`)

**User-copy bounds and repeated reads**
A syscall, an ioctl, a driver, or a kernel parser derives a trusted fact from user memory. Then it reads the same mutable address again. Copy the full request one time or validate the later copy again. Also examine the size checks, the direction checks, and the access checks at each user-copy primitive.

**Privileged object lifecycle and dispatch consistency**
Externally reachable objects have unbalanced retain/release, teardown without observer drain, unchecked selector/table indices, or duplicated compatibility paths that omit a guard. Diff each dispatch path and each free path side by side.

**Under-authorized powerful interfaces**
A device node, an admin socket, a helper, or a management API validates shape. The interface does not validate the authority of the caller over the resource. Find the actual ownership and the actual reachability of the interface. If permissions or sandbox policy are outside the repository, then the finding is `needs_validation`.

## Universal moves (apply across the above)

- Examine fixes and duplicated paths for the same source-to-sink shape. A check in one caller, architecture, protocol role, feature flag, or compatibility path does not protect the other items of the same type.
- Make a table for each parser or FFI boundary. The table must show the accepted length/type, the checked representation, the allocation owner, the consumer, the thread, and the teardown. Most native findings are one disagreement in that table.
- Use available corpora and small boundary fixtures that you generate locally. Save the exact sanitizer/runtime output and the input property that triggers it. Do not cause large resource consumption. Do not use a live target.

## Validation rules (apply before reporting ANY finding here)

1. Find a realistic untrusted entry. Find the exact operation that violates a bounds, type, lifetime, ABI, concurrency, loader, or authority invariant.
2. Classify the observable effect as one of these effects:
   - invalid read
   - invalid write
   - stale alias
   - wrong object
   - uninitialized output
   - unauthorized image load
   - deadlock
   - safe process termination

   Do not claim a stronger effect than the observed effect.
3. Run the narrowest local harness, available test, sanitizer, or fuzzer that is necessary to reproduce the effect. Make sure that the sanitizer covers the operation that causes the fault. Record the architecture/build conditions.
4. For concurrency, use a deterministic schedule or a sanitizer trace. For binary loading, prove that the checked identity is different from the mapped identity. Give the name of the less-trusted writer.
5. If you return a `confirmed` finding, then include the exact input, the source trace, and the observed result. For a specific unresolved fact about reachability, ABI, build, deployment, or runtime, return `needs_validation`. Also give the bounded check that is necessary.
