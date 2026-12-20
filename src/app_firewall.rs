//! Очистка постоянных фильтров старых версий Foxray при обновлении Windows-клиента.

use std::ffi::c_void;
use std::ptr::{null, null_mut};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    FWP_E_FILTER_NOT_FOUND, FWP_E_PROVIDER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

const PROVIDER: GUID = GUID::from_u128(0x6a67a1b1_f605_4583_9d84_35858932d559);
const LEGACY_APPS: GUID = GUID::from_u128(0x567859a7_6057_419d_945c_2e66aa167cfb);
const LEGACY_LOCKDOWN: GUID = GUID::from_u128(0x17353c7c_6e13_4487_8adb_01fa1f3b5e6f);
const LEGACY_LOCKDOWN_FILTER_BASE: u128 = 0x17353c7c_6e13_4487_8adb_01fa1f3b5e70;
const LAYERS: [GUID; 4] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
];

struct Engine(HANDLE);

impl Engine {
    fn open() -> Result<Self, String> {
        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        session.txnWaitTimeoutInMSec = 2000;
        let mut handle = null_mut();
        check(unsafe {
            FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut handle)
        })?;
        Ok(Self(handle))
    }

    fn begin(&self) -> Result<(), String> {
        check(unsafe { FwpmTransactionBegin0(self.0, 0) })
    }

    fn commit(&self) -> Result<(), String> {
        check(unsafe { FwpmTransactionCommit0(self.0) })
    }

    fn transaction<T>(&self, work: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
        self.begin()?;
        let result = work().and_then(|value| self.commit().map(|()| value));
        if result.is_err() {
            unsafe { FwpmTransactionAbort0(self.0) };
        }
        result
    }

    fn owned_blocks(&self) -> Result<Vec<u64>, String> {
        let mut ids = Vec::new();
        let mut provider_key = PROVIDER;
        for layer in LAYERS {
            let mut template: FWPM_FILTER_ENUM_TEMPLATE0 = unsafe { std::mem::zeroed() };
            template.providerKey = &mut provider_key;
            template.layerKey = layer;
            template.actionMask = u32::MAX;
            template.flags = FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED;
            let mut enumeration = null_mut();
            check(unsafe { FwpmFilterCreateEnumHandle0(self.0, &template, &mut enumeration) })?;
            let result = loop {
                let mut results = null_mut();
                let mut count = 0;
                let result = check(unsafe {
                    FwpmFilterEnum0(self.0, enumeration, 128, &mut results, &mut count)
                });
                if result.is_ok() && count != 0 {
                    for entry in unsafe { std::slice::from_raw_parts(results, count as usize) } {
                        let filter = unsafe { &**entry };
                        if same_guid(filter.subLayerKey, LEGACY_APPS)
                            && filter.flags & FWPM_FILTER_FLAG_PERSISTENT != 0
                            && filter.action.r#type == FWP_ACTION_BLOCK
                        {
                            ids.push(filter.filterId);
                        }
                    }
                }
                free(results.cast());
                if result.is_err() || count == 0 {
                    break result;
                }
            };
            unsafe { FwpmFilterDestroyEnumHandle0(self.0, enumeration) };
            result?;
        }
        Ok(ids)
    }

    fn delete(&self, ids: &[u64]) -> Result<(), String> {
        for id in ids {
            check(unsafe { FwpmFilterDeleteById0(self.0, *id) })?;
        }
        Ok(())
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.0) };
    }
}

/// Миграция с прежних сборок. Удаляет только объекты Foxray с известными GUID.
pub fn remove_legacy_filters() -> Result<(), String> {
    let engine = Engine::open()?;
    engine.transaction(|| clear_legacy(&engine))
}

fn clear_legacy(engine: &Engine) -> Result<(), String> {
    for index in 0..LAYERS.len() * 2 {
        let key = GUID::from_u128(LEGACY_LOCKDOWN_FILTER_BASE + index as u128);
        skip_missing(
            unsafe { FwpmFilterDeleteByKey0(engine.0, &key) },
            FWP_E_FILTER_NOT_FOUND,
        )?;
    }
    let mut provider = null_mut();
    let code = unsafe { FwpmProviderGetByKey0(engine.0, &PROVIDER, &mut provider) };
    free(provider.cast());
    if code != FWP_E_PROVIDER_NOT_FOUND as u32 {
        check(code)?;
        engine.delete(&engine.owned_blocks()?)?;
    }
    for layer in [LEGACY_LOCKDOWN, LEGACY_APPS] {
        skip_missing(
            unsafe { FwpmSubLayerDeleteByKey0(engine.0, &layer) },
            FWP_E_SUBLAYER_NOT_FOUND,
        )?;
    }
    skip_missing(
        unsafe { FwpmProviderDeleteByKey0(engine.0, &PROVIDER) },
        FWP_E_PROVIDER_NOT_FOUND,
    )
}

fn free(mut ptr: *mut c_void) {
    if !ptr.is_null() {
        unsafe { FwpmFreeMemory0(&mut ptr) };
    }
}

fn check(code: u32) -> Result<(), String> {
    if code == 0 {
        Ok(())
    } else {
        Err(format!("Windows Filtering Platform: 0x{code:08X}"))
    }
}

fn skip_missing(code: u32, missing: i32) -> Result<(), String> {
    if code == missing as u32 {
        Ok(())
    } else {
        check(code)
    }
}

fn same_guid(a: GUID, b: GUID) -> bool {
    (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "требуются права администратора Windows"]
    fn legacy_cleanup_can_run_in_an_aborted_transaction() {
        let engine = Engine::open().unwrap();
        engine.begin().unwrap();
        clear_legacy(&engine).unwrap();
        check(unsafe { FwpmTransactionAbort0(engine.0) }).unwrap();
    }
}
