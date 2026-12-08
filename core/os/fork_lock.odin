package os

import "core:sync"

/*
Holds off `process_start` while a descriptor is between creation and being
marked close-on-exec.

Use it around creating a descriptor on a platform that cannot set close-on-exec
in the creating call (for example `socket` or `accept` on Darwin), and release
it once `FD_CLOEXEC` is set. `process_start` holds the lock exclusively across
`fork`, so the child never inherits a descriptor caught in that gap.

Hold it only for the create and mark calls, never across a call that can block
indefinitely, and pair every call with `fork_unlock_shared`.
*/
fork_lock_shared :: proc "contextless" () {
	sync.rw_mutex_shared_lock(&_fork_lock)
}

fork_unlock_shared :: proc "contextless" () {
	sync.rw_mutex_shared_unlock(&_fork_lock)
}

@(private)
_fork_lock: sync.RW_Mutex
