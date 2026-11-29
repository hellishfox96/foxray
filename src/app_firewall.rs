//! Экспериментальный фильтр сокетов Windows по пути приложения и интерфейсу.
//! Сокеты, открытые общей службой DNS от имени приложения, остаются сокетами службы.

use std::ffi::c_void;
use std::ptr::{null, null_mut};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    FWP_E_FILTER_NOT_FOUND, FWP_E_PROVIDER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
};
use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceAliasToLuid;
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

const PROVIDER: GUID = GUID::from_u128(0x6a67a1b1_f605_4583_9d84_35858932d559);
const LEGACY_APPS: GUID = GUID::from_u128(0x567859a7_6057_419d_945c_2e66aa167cfb);
const LEGACY_LOCKDOWN: GUID = GUID::from_u128(0x17353c7c_6e13_4487_8adb_01fa1f3b5e6f);
const LEGACY_LOCKDOWN_FILTER_BASE: u128 = 0x17353c7c_6e13_4487_8adb_01fa1f3b5e70;
const SUBLAYER: GUID = GUID::from_u128(0xfc68c3b0_8f67_44e7_9d15_44075d6f12e4);
const LAYERS: [(GUID, GUID); 4] = [
    (
        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
    ),
    (
        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
    ),
    (
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        FWPM_CONDITION_IP_ARRIVAL_INTERFACE,
    ),
    (
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        FWPM_CONDITION_IP_ARRIVAL_INTERFACE,
    ),
];

struct Engine(HANDLE);

impl Engine {
    fn open(dynamic: bool) -> Result<Self, String> {
        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        session.txnWaitTimeoutInMSec = 2000;
        if dynamic {
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        }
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

    fn register(&self) -> Result<(), String> {
        let mut name = wide("Foxray VPN app rules");
        let mut sublayer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
        sublayer.subLayerKey = SUBLAYER;
        sublayer.displayData.name = name.as_mut_ptr();
        sublayer.weight = 0xfffe;
        check(unsafe { FwpmSubLayerAdd0(self.0, &sublayer, null_mut()) })
    }

    fn owned_blocks(&self) -> Result<Vec<u64>, String> {
        let mut ids = Vec::new();
        let mut provider_key = PROVIDER;
        for (layer, _) in LAYERS {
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

    fn add_apps(&self, apps: &[String], tun: Option<u64>) -> Result<Vec<u64>, String> {
        let mut ids = Vec::new();
        let mut name = wide("Foxray VPN app rule");
        for path in apps {
            let mut blob = null_mut();
            check(unsafe { FwpmGetAppIdFromFileName0(wide(path).as_ptr(), &mut blob) })
                .map_err(|error| format!("{path}: {error}"))?;
            let result: Result<(), String> = (|| {
                for (layer, interface) in LAYERS {
                    let mut luid = tun.unwrap_or_default();
                    let mut conditions = [
                        FWPM_FILTER_CONDITION0 {
                            fieldKey: FWPM_CONDITION_ALE_APP_ID,
                            matchType: FWP_MATCH_EQUAL,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_BYTE_BLOB_TYPE,
                                Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: blob },
                            },
                        },
                        FWPM_FILTER_CONDITION0 {
                            fieldKey: interface,
                            matchType: FWP_MATCH_EQUAL,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_UINT64,
                                Anonymous: FWP_CONDITION_VALUE0_0 { uint64: &mut luid },
                            },
                        },
                    ];
                    let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
                    filter.displayData.name = name.as_mut_ptr();
                    filter.layerKey = layer;
                    filter.subLayerKey = SUBLAYER;
                    filter.filterCondition = conditions.as_mut_ptr();
                    filter.weight.r#type = FWP_UINT8;
                    if tun.is_some() {
                        // Разрешение выше запрета внутри нашей подгруппы. Остальные
                        // политики Windows сохраняют возможность заблокировать поток.
                        filter.weight.Anonymous.uint8 = 15;
                        filter.action.r#type = FWP_ACTION_PERMIT;
                        filter.numFilterConditions = 2;
                    } else {
                        filter.weight.Anonymous.uint8 = 1;
                        filter.action.r#type = FWP_ACTION_BLOCK;
                        filter.numFilterConditions = 1;
                    }
                    let mut id = 0;
                    check(unsafe { FwpmFilterAdd0(self.0, &filter, null_mut(), &mut id) })?;
                    ids.push(id);
                }
                Ok(())
            })();
            free(blob.cast());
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
    let engine = Engine::open(false)?;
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

/// Сессия Windows снимает разрешения и запреты при закрытии или завершении процесса.
pub struct AppFirewall {
    engine: Engine,
    blocks: Vec<u64>,
    permits: Vec<u64>,
}

impl AppFirewall {
    pub fn start(apps: &[String]) -> Result<Self, String> {
        let engine = Engine::open(true)?;
        let blocks = engine.transaction(|| {
            engine.register()?;
            engine.add_apps(apps, None)
        })?;
        Ok(Self {
            engine,
            blocks,
            permits: Vec::new(),
        })
    }

    pub fn replace(&mut self, apps: &[String]) -> Result<(), String> {
        self.blocks = self.engine.transaction(|| {
            self.engine.delete(&self.permits)?;
            self.engine.delete(&self.blocks)?;
            self.engine.add_apps(apps, None)
        })?;
        self.permits.clear();
        Ok(())
    }

    pub fn allow_tunnel(&mut self, apps: &[String], alias: &str) -> Result<(), String> {
        let mut luid = NET_LUID_LH { Value: 0 };
        check(unsafe { ConvertInterfaceAliasToLuid(wide(alias).as_ptr(), &mut luid) })?;
        self.permits = self.engine.transaction(|| {
            self.engine.delete(&self.permits)?;
            self.engine.add_apps(apps, Some(unsafe { luid.Value }))
        })?;
        Ok(())
    }

    pub fn block_outside_vpn(&mut self) -> Result<(), String> {
        if !self.permits.is_empty() {
            self.engine
                .transaction(|| self.engine.delete(&self.permits))?;
            self.permits.clear();
        }
        Ok(())
    }
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain([0]).collect()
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
    fn app_filters_are_removed_when_the_session_closes() {
        let exe = std::env::current_exe().unwrap();
        let apps = [exe.to_str().unwrap().to_owned()];
        let firewall = AppFirewall::start(&apps).unwrap();
        let observer = Engine::open(false).unwrap();
        let id = firewall.blocks[0];
        let mut filter = null_mut();
        check(unsafe { FwpmFilterGetById0(observer.0, id, &mut filter) }).unwrap();
        assert_eq!(unsafe { (*filter).flags } & FWPM_FILTER_FLAG_PERSISTENT, 0);
        free(filter.cast());
        drop(firewall);
        assert_eq!(
            unsafe { FwpmFilterGetById0(observer.0, id, &mut filter) },
            FWP_E_FILTER_NOT_FOUND as u32
        );
    }

    #[test]
    #[ignore = "требуются права администратора Windows"]
    fn legacy_cleanup_can_run_in_an_aborted_transaction() {
        let engine = Engine::open(false).unwrap();
        engine.begin().unwrap();
        clear_legacy(&engine).unwrap();
        check(unsafe { FwpmTransactionAbort0(engine.0) }).unwrap();
    }
}
