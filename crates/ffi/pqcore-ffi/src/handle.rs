//! Generation-checked module handle table.
//!
//! The table mutex protects only slot lookup and generation bookkeeping. Each
//! module has its own mutex, so operations on different handles run in
//! parallel. Destroying a handle first invalidates its generation in the
//! table, then waits for the module mutex, so it cannot race an in-flight
//! operation and no new operation can start with the stale handle.

use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use pqcore_module::Module;
use pqcore_types::{Error, Result};

const MAX_HANDLES: usize = 16;
const HANDLE_SLOT_MASK: u64 = 0xFFFF_FFFF;

const DETAIL_HANDLE_INVALID: u32 = 0x1101;
const DETAIL_HANDLE_TABLE_FULL: u32 = 0x1102;

static HANDLES: OnceLock<Mutex<HandleTable>> = OnceLock::new();

struct Entry {
    generation: u32,
    module: Arc<Mutex<Module>>,
}

struct HandleTable {
    slots: [Option<Entry>; MAX_HANDLES],
    next_generation: u32,
}

impl HandleTable {
    const fn new() -> Self {
        Self {
            slots: [const { None }; MAX_HANDLES],
            next_generation: 1,
        }
    }

    fn allocate(&mut self, module: Module) -> Result<u64> {
        for (index, slot) in self.slots.iter_mut().enumerate() {
            if slot.is_none() {
                let generation = self.next_generation;
                let next = generation.wrapping_add(1);
                self.next_generation = if next == 0 { 1 } else { next };
                *slot = Some(Entry {
                    generation,
                    module: Arc::new(Mutex::new(module)),
                });
                let index =
                    u64::try_from(index).map_err(|_| Error::internal(DETAIL_HANDLE_INVALID))?;
                return Ok((u64::from(generation) << 32) | index);
            }
        }
        Err(Error::out_of_range(DETAIL_HANDLE_TABLE_FULL))
    }

    fn entry(&mut self, handle: u64) -> Result<Arc<Mutex<Module>>> {
        let (index, generation) = decode(handle)?;
        let slot = self
            .slots
            .get_mut(index)
            .ok_or(Error::invalid_argument(DETAIL_HANDLE_INVALID))?;
        match slot {
            Some(entry) if entry.generation == generation => Ok(Arc::clone(&entry.module)),
            _ => Err(Error::invalid_argument(DETAIL_HANDLE_INVALID)),
        }
    }

    fn release(&mut self, handle: u64) -> Result<Arc<Mutex<Module>>> {
        let (index, generation) = decode(handle)?;
        let slot = self
            .slots
            .get_mut(index)
            .ok_or(Error::invalid_argument(DETAIL_HANDLE_INVALID))?;
        match slot {
            Some(entry) if entry.generation == generation => {
                let module = Arc::clone(&entry.module);
                *slot = None;
                Ok(module)
            }
            _ => Err(Error::invalid_argument(DETAIL_HANDLE_INVALID)),
        }
    }
}

fn decode(handle: u64) -> Result<(usize, u32)> {
    if handle == 0 {
        return Err(Error::invalid_argument(DETAIL_HANDLE_INVALID));
    }
    let generation = match u32::try_from(handle >> 32) {
        Ok(generation) => generation,
        Err(_) => return Err(Error::invalid_argument(DETAIL_HANDLE_INVALID)),
    };
    if generation == 0 {
        return Err(Error::invalid_argument(DETAIL_HANDLE_INVALID));
    }
    let index = usize::try_from(handle & HANDLE_SLOT_MASK)
        .map_err(|_| Error::invalid_argument(DETAIL_HANDLE_INVALID))?;
    Ok((index, generation))
}

fn table() -> MutexGuard<'static, HandleTable> {
    let mutex = HANDLES.get_or_init(|| Mutex::new(HandleTable::new()));
    match mutex.lock() {
        Ok(guard) => guard,
        // No Rust panic may cross a critical section.
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn lock_module(module: &Mutex<Module>) -> MutexGuard<'_, Module> {
    match module.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

pub(crate) fn create(module: Module) -> Result<u64> {
    table().allocate(module)
}

pub(crate) fn destroy(handle: u64) -> Result<()> {
    let module = {
        let mut table = table();
        table.release(handle)?
    };
    // Wait for an in-flight operation on this module before dropping it.
    drop(lock_module(&module));
    Ok(())
}

pub(crate) fn with_entry<T>(
    handle: u64,
    operation: impl FnOnce(&mut Module) -> Result<T>,
) -> Result<T> {
    let module = {
        let mut table = table();
        table.entry(handle)?
    };
    let mut module = lock_module(&module);
    operation(&mut module)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use std::sync::Arc;

    use pqcore_module::Module;

    use super::{create, destroy, table, with_entry};

    #[test]
    fn handles_have_independent_locks() {
        let first = create(Module::new()).expect("first handle");
        let second = create(Module::new()).expect("second handle");
        let first_module = table().entry(first).expect("first entry");
        let second_module = table().entry(second).expect("second entry");
        assert!(!Arc::ptr_eq(&first_module, &second_module));
        let held = first_module.lock().expect("lock first");
        assert!(
            second_module.try_lock().is_ok(),
            "a different handle must not be blocked"
        );
        assert!(
            first_module.try_lock().is_err(),
            "the same handle must be serialized"
        );
        drop(held);
        destroy(first).expect("destroy first");
        destroy(second).expect("destroy second");
    }

    #[test]
    fn destroy_invalidates_the_handle() {
        let handle = create(Module::new()).expect("create");
        destroy(handle).expect("destroy");
        assert!(with_entry(handle, |_module| Ok(())).is_err());
        assert!(destroy(handle).is_err());
    }
}
