# ADR 0011 — Linux sandbox backend: ptrace, rlimits and /proc sampling

Date: 2026-12-26 · Status: accepted · Stage: S4 (D1) · revisable-por-miguel

## Context
ADR 0008 designed a Linux backend (`setrlimit`, `setsid`, `kill(-pgid)`) and did not ship it
because it could not be run. WSL and Docker are now authorized. Running it showed the design is
not enough to keep the Windows contract:

- `kill(-pgid)` misses any descendant that calls `setsid`.
- `RLIMIT_NPROC` counts every task of the real user, threads included, and is not applied to root:
  it cannot be a per-run process limit.
- rlimits end with an allocation error or a signal inside the child; the parent is not told which
  limit was hit, and memory and CPU are per process, not per tree.
- Sampling `/proc` for new processes misses a program that lives for a millisecond, so
  `spawn_process` could not be enforced.
- `RLIMIT_AS` breaks Node: `node -e` (v24.24.0) aborts under an address-space limit of 512 MiB and
  of 1088 MiB. With `RLIMIT_DATA`, a worker thread needs a limit between 1088 and 2112 MiB.

## Options
1. ADR 0008 as written: small, but the limits and the policy would not hold.
2. cgroups v2 and namespaces: exact limits, but need delegation or privileges that an ordinary
   user or an unprivileged container often lacks.
3. `ptrace` of the whole tree from the sandbox, rlimits as a backstop, `/proc` for measurement.
4. `seccomp` user notification: exact, much more code and architecture-specific filters.

## Decision
Option 3, raw libc FFI, no new dependency (`src/sandbox/linux.rs`), 64-bit x86 and ARM.

- One dedicated thread spawns and traces. `pre_exec`: `setsid`, `setrlimit`, `PTRACE_TRACEME`;
  only system calls on values computed before the fork.
- `PTRACE_O_TRACEFORK|VFORK|CLONE|EXEC|EXIT|EXITKILL`. Every new task is known before it runs,
  `setsid` does not detach it, and the tree dies if the sandbox dies.
- `--processes`: live processes of the tree (threads do not count), checked before a new one runs.
- `spawn_process`: decided at every `execve` after the launch, before the new program's first
  instruction. A fork without exec runs the program already allowed and is not a new decision.
- `--memory`: proportional set size plus swap of the tree, sampled every 10 ms, plus each
  process's peak (`VmHWM`) when it exits. Backstop: `RLIMIT_DATA` = max(4 x limit, 4096) MiB.
- `--cpu-seconds`: user time of all processes of the run, sampled and read again at exit. The
  total comes from the process CPU clock (nanoseconds); `/proc` ticks of 10 ms only give the
  system share, so short processes are not lost.
  Backstop: `RLIMIT_CPU` = limit + 1 s (user plus system), hard limit + 2 s.
- `RLIMIT_NPROC` = tasks of the user visible at launch + 4096: only a brake on a fork bomb.
- End of run: the tree is waited for until empty (as a Job Object); on a limit, `SIGKILL` to
  every traced process, then to whatever is left in the session the root created. One
  function sends signals: never to a pid of 1 or less (so never to a process group), and only
  after checking in `/proc` that the pid is still the same process and belongs to the run; a
  pidfd taken before the check keeps a reused pid from receiving the signal. Once the root has
  been waited for, its session is swept only while a member seen in it is still there.
- Memory is summed once per memory space. A new process shares its creator's space only if
  that is proven (`kcmp`, or the clone flags read from the registers of the stopped creator,
  which works for undumpable processes too); `execve` gives it a space of its own. The space
  counts while any process runs in it. A task seen before its creator's event stays stopped
  until the event arrives, at most 50 ms.
- With `clone3` and no `kcmp`, the flags are read from the creator's memory: another thread of
  the creator that rewrites them in that instant could hide the child's memory.
- A POSIX timer sends `SIGCONT` to the sandbox if the supervisor stops running (a tracee can
  send it `SIGSTOP`).
- Same report (`agent-auditor.sandbox.v1`) and exit codes; `backend` is `linux-ptrace-rlimit`.

`RLIMIT_DATA` replaces the `RLIMIT_AS` of ADR 0008. `PR_SET_CHILD_SUBREAPER` is not used: tracing
already follows orphans, and it would change a process-wide setting of a library user.

## Consequences
- Not an isolation boundary, as on Windows: same user, same filesystem and network.
- A child created with `clone(CLONE_UNTRACED)` is not traced. If it stays in the root's session
  it is killed at the end; if it also calls `setsid` it escapes. A test keeps this visible.
- Memory and CPU are sampled: a run can overshoot between samples, and the sandbox does not use
  the CPU time of the kernel (system time) against `--cpu-seconds`.
- `spawn_process` goes by the file name: a renamed copy, `ld.so <program>` or `memfd` evade a
  `forbid`. It is a help, not a boundary.
- While a sandbox runs, a `SIGCONT` handler of a program using the library would be called.
- Programs inside cannot use `ptrace` (strace, debuggers) and set-user-ID programs gain nothing.
- The sandbox needs to trace its own child; where that is forbidden (Yama `ptrace_scope` 3, a
  strict seccomp profile, the sandbox itself being traced) it exits 3.
- A process signalled with `SIGXCPU` is reported as `cpu-limit`, whoever sent the signal.
- `RLIMIT_NPROC` can deny a fork if the same user id runs over 4096 tasks that this `/proc` does
  not show (containers sharing a user id with the host).
