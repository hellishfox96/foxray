use super::{AppWindow, RowDetail};
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Platform, PointerEventButton, WindowAdapter, WindowEvent};
use slint::{ComponentHandle, LogicalPosition, PhysicalSize, PlatformError};
use slint::{ModelRc, VecModel};
use std::path::Path;
use std::{cell::Cell, rc::Rc};

#[test]
fn vpn_card_actions_are_independent() {
    struct Backend(Rc<MinimalSoftwareWindow>);
    impl Platform for Backend {
        fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
            Ok(self.0.clone())
        }
    }
    let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    slint::platform::set_platform(Box::new(Backend(window.clone()))).unwrap();
    let ui = AppWindow::new().unwrap();
    ui.on_ring_hit(super::traffic::ring_hit);
    super::reset_speed(&ui);
    ui.set_has_server(true);
    ui.set_cur_tag("MSK".into());
    ui.set_cur_name("MSK".into());
    ui.set_cur_desc("VLESS Reality".into());
    ui.set_entry_address("198.51.100.1".into());
    ui.set_state(2);
    ui.set_status_title("Подключено".into());
    ui.set_uptime("01:24:36".into());
    ui.set_cur_ping("61 мс".into());
    ui.set_public_ip("192.0.2.1".into());
    ui.set_internal_ip("172.19.0.1".into());
    ui.set_detected_dns(ModelRc::new(VecModel::from(vec![
        RowDetail {
            value: "192.0.2.2".into(),
            caption: "Германия · Франкфурт".into(),
        },
        RowDetail {
            value: "192.0.2.3".into(),
            caption: "Германия · Берлин".into(),
        },
    ])));
    let toggled = Rc::new(Cell::new(false));
    let flag = toggled.clone();
    ui.on_toggle_connection(move || flag.set(true));
    let checked = Rc::new(Cell::new(false));
    let flag = checked.clone();
    ui.on_check_network(move || flag.set(true));
    ui.show().unwrap();
    window.set_size(PhysicalSize::new(380, 760));
    let click = |x, y| {
        // Дождаться анимации входа Page и пересчитать раскладку ScrollView.
        slint::platform::update_timers_and_animations();
        std::thread::sleep(std::time::Duration::from_millis(220));
        slint::platform::update_timers_and_animations();
        window.draw_if_needed(|renderer| {
            let mut pixels = slint::SharedPixelBuffer::<slint::Rgb8Pixel>::new(380, 760);
            renderer.render(pixels.make_mut_slice(), 380);
            if let Ok(dir) = std::env::var("FOXRAY_TEST_SCREENSHOTS") {
                image::save_buffer(
                    Path::new(&dir).join(format!("card-{x}.png")),
                    pixels.as_bytes(),
                    380,
                    760,
                    image::ColorType::Rgb8,
                )
                .unwrap();
            }
        });
        let position = LogicalPosition::new(x, y);
        let button = PointerEventButton::Left;
        ui.window()
            .dispatch_event(WindowEvent::PointerMoved { position });
        ui.window()
            .dispatch_event(WindowEvent::PointerPressed { position, button });
        ui.window()
            .dispatch_event(WindowEvent::PointerReleased { position, button });
    };
    click(52., 117.);
    assert!(toggled.get());
    assert_eq!(ui.get_home_view(), 0);
    click(318., 117.);
    assert_eq!(ui.get_tab(), 0);
    assert_eq!(ui.get_home_view(), 2);
    click(45., 45.);
    assert_eq!(ui.get_home_view(), 0);
    click(155., 117.);
    assert_eq!(ui.get_home_view(), 2);
    click(349., 85.);
    assert!(checked.get());
    click(45., 45.);
    assert_eq!(ui.get_home_view(), 0);
    ui.set_detected_dns(ModelRc::default());
    ui.set_dns_status("Проверка…".into());
    click(140., 117.);
    assert_eq!(ui.get_home_view(), 2);
    click(46., 45.);
    assert_eq!(ui.get_home_view(), 0);
    ui.set_state(0);
    ui.set_status_title("Отключено".into());
    ui.set_has_server(false);
    click(310., 117.);
    assert_eq!(ui.get_tab(), 0);
    assert_eq!(ui.get_home_view(), 2);
    click(47., 45.);
    click(142., 728.);
    assert_eq!(ui.get_tab(), 1);
    ui.set_tab(0);
    ui.set_state(2);
    ui.set_has_server(true);
    ui.set_status_title("Подключено".into());
    ui.set_conns("54 соединения".into());
    ui.set_routes(ModelRc::new(VecModel::from(
        [
            ("Маршрут по умолчанию", "52 соединения · 3,5 МБ", "VPN", 0),
            ("Discord, YouTube", "2 соединения · 10,5 КБ", "zapret", 1),
            ("Российские сайты и ещё 1", "Нет соединений", "напрямую", 2),
        ]
        .into_iter()
        .map(|(title, sub, chip, kind)| super::RouteRow {
            title: title.into(),
            sub: sub.into(),
            chip: chip.into(),
            kind,
            target: kind,
        })
        .collect::<Vec<_>>(),
    )));
    super::traffic::update(&ui, 13314398617, 858993459);
    let mut speeds = super::traffic::SpeedHistory::default();
    for i in 0..40 {
        let down = [4, 6, 8, 5, 6, 4, 12, 24, 9, 5, 4, 6, 3, 5, 10, 7, 5];
        let up = [1, 2, 1, 1, 3, 4, 2, 1, 2, 1, 1, 2, 6, 3, 2, 1, 1, 3, 1];
        speeds.show(
            &ui,
            down[i % down.len()] * 1_000_000,
            up[i % up.len()] * 400_000,
        );
    }
    speeds.show(&ui, 14_889_779, 1_468_006);
    let route = Rc::new(Cell::new(None));
    let selected = route.clone();
    ui.on_route_clicked(move |target| selected.set(Some(target)));
    click(115., 191.);
    assert_eq!(route.get(), None);
    click(116., 237.);
    assert_eq!(route.get(), Some(1));
    click(113., 477.);
    assert_eq!(ui.get_traffic_selection(), 0);
    click(61., 440.);
    assert_eq!(ui.get_traffic_selection(), 1);
    click(75., 477.);
    assert_eq!(ui.get_traffic_selection(), -1);
    click(114., 477.);
    click(114., 477.);
    assert_eq!(ui.get_traffic_selection(), -1);
    speeds.show(&ui, 0, 0);
    click(81., 546.);
    assert!(ui.get_show_bits());
    super::traffic::SpeedHistory::default().show(&ui, 1_249_987_500, 125_000_000);
    click(186., 546.);
    assert!(!ui.get_show_bits());
    speeds.show(&ui, 14_889_779, 1_468_006);
    click(304., 546.);
    assert_eq!(ui.get_home_view(), 3);
    let report = super::stats_db::Report {
        down: 735_000_000,
        up: 119_000_000,
        count: 2,
        seconds: 7419,
        peak_down: 2_500_000,
        peak_up: 370_000,
        chart: (0..24)
            .map(|h| {
                (
                    format!("{h:02}:00"),
                    (h * 79 % 17) * 4000000,
                    (h * 7 % 11) * 800000,
                )
            })
            .collect(),
        rows: vec![("MSK".into(), "↓ 701 МБ   ↑ 113 МБ   ·   2:03:39".into())],
        ..Default::default()
    };
    super::statistics::display(&ui, report);
    click(153., 132.);
    assert_eq!(ui.get_stat_period(), 1);
    click(349., 85.);
    click(178., 530.);
    let cleared = Rc::new(Cell::new(None));
    let capture = cleared.clone();
    ui.on_stat_clear(move |p, m| capture.set(Some((p, m))));
    click(65., 618.);
    assert_eq!(cleared.get(), None);
    click(334., 135.);
    click(271., 638.);
    click(130., 239.);
    click(323., 285.);
    click(245., 618.);
    assert_eq!(cleared.get(), Some((0, 62)));
    click(48., 45.);
    assert_eq!(ui.get_home_view(), 0);
    click(59., 327.);
    assert_eq!(ui.get_home_view(), 0);
    ui.set_zapret_supported(true);
    ui.set_zapret_enabled(true);
    ui.set_zapret_installed(true);
    ui.set_zapret_home_title("Работает".into());
    ui.set_zapret_home_sub("Discord · YouTube".into());
    ui.set_zapret_home_strategy("FAKE TLS AUTO".into());
    let opened = Rc::new(Cell::new(false));
    let signal = opened.clone();
    ui.on_open_conns(move || signal.set(true));
    click(58., 417.);
    assert!(!opened.get());
    assert_eq!(ui.get_home_view(), 0);
    click(286., 417.);
    assert!(opened.get());
    ui.set_zapret_supported(false);
    checked.set(false);
    click(130., 384.);
    click(297., 139.);
    assert!(checked.get());
    click(180., 350.);
    assert_eq!(ui.get_home_view(), 0);
    ui.hide().unwrap();
}
