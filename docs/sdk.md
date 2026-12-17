# Writing a component for Superior

A component is a program in an address space of its own. It can do exactly
what the capabilities in its CSpace allow, and it gets those from its
manifest. There is no global namespace, no ambient authority and no root.

The example here is [`user/hello`](../user/hello/src/main.rs): a service that
greets, and a client that calls it. Run it, on either architecture:

```powershell
cargo xtask hello-test x86_64
```

## The pieces

| What | Where |
|---|---|
| The program | a `no_std`, `no_main` binary under `user/`, entered at `_start(arg)`, with a `#[panic_handler]` |
| System calls | `superior-sys`: `syscall`, `syscall_x` (to lend or accept a capability), `print_line` |
| Numbers and types | `superior-objects`: `abi` (system calls, errors), `interfaces` (each server's protocol) |
| Who it is and what it holds | a manifest in `boot/` |
| The test | a function in `xtask/src/main.rs` that boots the manifest and reads the log |

Add the crate to `members` in the workspace's `Cargo.toml`, and to the list
of programs the system bundle is built from in `xtask/src/main.rs`.

## Capabilities and slots

A capability lives in a numbered slot of the component's CSpace, and every
system call names the slot it acts on. The manifest says what is in which
slot when the component starts: `uses hello 0` puts a capability to call the
`hello` service in slot 0. Slots the component fills itself (a frame it
makes, a capability it is lent) are its own business; keep them as constants
at the top of the program.

A new frame comes out of untyped memory the component was given
(`untyped 14 1`: 2^14 bytes, in slot 1) with `Retype`, and is mapped with
`FrameMap`.

## Calls

A call is one message: four words, and at most one capability.

- The client uses `Call` on its endpoint capability and waits for the reply.
- The service uses `Recv`, then `Reply` (or `ReplyRecv`, both at once).
- Bulk data goes in a frame lent with the call. The receiver must say which
  empty slot it accepts into, and delete what arrived before the next.

By convention word 0 of a request is the operation and word 0 of a reply is
a status.

## Rules that keep a service safe

- Check every word a caller sends. Lengths and offsets especially.
- Check that a lent capability is what you expect before using it: mapping it
  can fail.
- Answer every call. A caller has no time limit and waits until you do.
- Do not call a capability a caller handed you unless you trust them: if it
  is an endpoint, you wait for an answer that may never come.
- Do not call a server that may be waiting for you.
- A service can be restarted at any time (spec section 4): keep what must
  survive outside it (a `state` page, the filesystem), and make operations
  safe to repeat. A caller sees `PeerRestarted` and calls again.

## Manifests

One directive per line; `#` starts a comment. The full list, with what each
does, is at the top of
[`crates/objects/src/manifest.rs`](../crates/objects/src/manifest.rs). The
ones you will meet first:

| Directive | Meaning |
|---|---|
| `component <name>` | starts a component's lines |
| `image <entry>` | the program in the bundle |
| `arg <n>` | passed to `_start` |
| `start boot\|lazy\|launch` | at boot (the default), on first call, or when a launcher asks |
| `priority <0-63>` | default 10 |
| `provides <service> <slot>` | the receiving side of a service |
| `uses <service> <slot>` | a capability to call it |
| `untyped <bits> <slot>` | memory to make objects from |
| `control <slot>` | an endpoint to the Component Manager |

## Testing

A test boots a manifest in QEMU and checks the log, in order. A component
says `[pass]` or `[fail]` for each thing it checked and ends the run with
`OP_SHUTDOWN` to the manager. See `hello_test` in `xtask/src/main.rs`. A
component that faults, panics or prints `[fail]` fails the test.

Every change is tested on x86-64 and AArch64.
