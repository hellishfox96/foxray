//! Меню на кнопке в панели задач (правый клик) — «список переходов» Windows.
//! Пункт запускает foxray-gui.exe с аргументом; запущенная копия получает команду
//! через single.rs (повторный запуск передаёт команду и сразу выходит).

use windows::core::{Interface, HSTRING, PROPVARIANT};
use windows::Win32::Storage::EnhancedStorage::PKEY_Title;
use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED};
use windows::Win32::UI::Shell::Common::{IObjectArray, IObjectCollection};
use windows::Win32::UI::Shell::PropertiesSystem::IPropertyStore;
use windows::Win32::UI::Shell::{DestinationList, EnumerableObjectCollection, ICustomDestinationList, IShellLinkW, ShellLink};

pub fn set_tasks(exe: &std::path::Path, connected: bool) -> windows::core::Result<()> {
    let exe = HSTRING::from(exe);
    let toggle = if connected { "Отключить VPN" } else { "Подключить VPN" };
    // Отрицательный индекс указывает на ID ресурса в EXE (см. build.rs).
    let tasks = [(toggle, "--toggle", -101), ("Выйти из Foxray", "--quit", -102)];
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let list: ICustomDestinationList = CoCreateInstance(&DestinationList, None, CLSCTX_INPROC_SERVER)?;
        let mut slots = 0u32;
        let _removed: IObjectArray = list.BeginList(&mut slots)?;
        let coll: IObjectCollection = CoCreateInstance(&EnumerableObjectCollection, None, CLSCTX_INPROC_SERVER)?;
        for (title, args, icon) in tasks {
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
            link.SetPath(&exe)?;
            link.SetArguments(&HSTRING::from(args))?;
            link.SetIconLocation(&exe, icon)?;
            let store: IPropertyStore = link.cast()?;
            store.SetValue(&PKEY_Title, &PROPVARIANT::from(title))?;
            store.Commit()?;
            coll.AddObject(&link)?;
        }
        let arr: IObjectArray = coll.cast()?;
        list.AddUserTasks(&arr)?;
        list.CommitList()
    }
}
