//! Optional Xray transport backend. The existing sing-box TUN remains the only
//! system-level router, so application rules, DNS, traffic accounting and WFP
//! remain shared. Xray receives only explicitly generated loopback SOCKS input.
use crate::link::{Profile, Proto, Security, Transport};
use serde_json::{json, Value};
use std::io::{self, Write};
use std::net::{TcpListener, TcpStream, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub const EXE: &str = if cfg!(windows) { "xray.exe" } else { "xray" };

pub fn path(dir: &Path) -> Option<PathBuf> {
    [dir.join("xray-core").join(EXE), dir.join(EXE)].into_iter().find(|p| p.is_file())
}

pub fn enabled(p: &Profile) -> bool {
    p.xray_outbound.is_some() || p.prefer_xray
}

fn allowed(v: &Value, fields: &[&str]) -> bool {
    v.as_object().is_some_and(|o| o.keys().all(|k| fields.contains(&k.as_str())))
}

/// Accept only a constrained single VLESS outbound from a subscription. Never
/// execute received inbounds, API, logs, routing hooks, file paths or external
/// commands. Reject unsupported fields instead of silently weakening security.
pub fn validate_native(v: &Value) -> Result<Value, String> {
    let bad = || "Неподдерживаемая конфигурация Xray".to_string();
    if !allowed(v, &["tag", "protocol", "settings", "streamSettings"]) { return Err(bad()); }
    if v["protocol"]=="hysteria" {return validate_hysteria(v);}
    if v["protocol"]!="vless" {return Err(bad());}
    let settings = &v["settings"];
    // New Xray releases use flat outbound settings. Normalize to the same
    // canonical representation used by the local store and legacy importer.
    if settings.get("address").is_some() {
        if !allowed(settings,&["address","port","id","encryption","flow","level"]) {return Err(bad());}
        let mut user=settings.clone();
        let o=user.as_object_mut().ok_or_else(bad)?;
        o.remove("address");o.remove("port");
        let mut legacy=v.clone();
        legacy["settings"]=json!({"vnext":[{"address":settings["address"],"port":settings["port"],"users":[user]}]});
        return validate_native(&legacy);
    }
    if !allowed(settings, &["vnext"]) { return Err(bad()); }
    let peers = settings["vnext"].as_array().filter(|a| a.len() == 1).ok_or_else(bad)?;
    let peer = &peers[0];
    if !allowed(peer, &["address","port","users"]) ||
        peer["address"].as_str().is_none_or(|s| s.is_empty() || s.len() > 253) ||
        peer["port"].as_u64().is_none_or(|x| !(1..=65535).contains(&x)) { return Err(bad()); }
    let users = peer["users"].as_array().filter(|a| a.len()==1).ok_or_else(bad)?;
    if !allowed(&users[0], &["id","encryption","flow","level","email"]) ||
        users[0]["id"].as_str().is_none_or(str::is_empty) || users[0]["encryption"]!="none" { return Err(bad()); }
    let ss = &v["streamSettings"];
    if !allowed(ss, &["network","security","realitySettings","tlsSettings","tcpSettings","rawSettings","grpcSettings","wsSettings","httpupgradeSettings","xhttpSettings"]) {return Err(bad());}
    let network = ss["network"].as_str().unwrap_or("tcp");
    let security = ss["security"].as_str().unwrap_or("none");
    if !matches!(network,"tcp"|"raw"|"grpc"|"ws"|"httpupgrade"|"xhttp") || !matches!(security,"tls"|"reality") {return Err(bad());}
    for (field, keys) in [
        ("realitySettings", &["serverName","publicKey","password","shortId","fingerprint","spiderX","mldsa65Verify"][..]),
        ("tlsSettings", &["serverName","fingerprint","alpn","pinnedPeerCertSha256","verifyPeerCertByName","allowInsecure"][..]),
        ("tcpSettings", &["header"][..]),
        ("rawSettings", &["header"][..]),
        ("grpcSettings", &["serviceName","multiMode","mode"][..]),
        ("wsSettings", &["path","host","headers"][..]),
        ("httpupgradeSettings", &["path","host"][..]),
        ("xhttpSettings", &["path","host","mode","extra"][..]),
    ] {
        if let Some(obj)=ss.get(field) {
            if !allowed(obj, keys) {return Err(bad());}
            if field == "tlsSettings" && obj["allowInsecure"] == true {return Err("Проверка TLS отключена в подписке; профиль не импортирован".into());}
            if matches!(field,"tcpSettings"|"rawSettings") && obj.get("header").is_some_and(|h| !allowed(h,&["type"]) || h["type"]!="none") {return Err(bad());}
            if field == "wsSettings" && obj.get("headers").is_some_and(|h| !allowed(h,&["Host","host"])) {return Err(bad());}
            // Flat known fields must be scalar; arrays are only permitted for ALPN.
            for (name,value) in obj.as_object().unwrap() {
                if matches!(name.as_str(),"headers"|"header") {continue;}
                if name=="extra" && field=="xhttpSettings" {if !validate_xhttp_extra(value){return Err(bad());}continue;}
                if name=="alpn" {if !value.as_array().is_some_and(|a|a.iter().all(Value::is_string)){return Err(bad());}}
                else if !(value.is_string() || value.is_boolean() || value.is_number() || value.is_null()) {return Err(bad());}
            }
        }
    }
    let mut result = v.clone();
    result["tag"] = json!("proxy");
    Ok(result)
}

fn scalar(v:&Value)->bool {v.is_string() || v.is_boolean() || v.is_number() || v.is_null()}
fn validate_xhttp_extra(v:&Value)->bool {
    if !allowed(v,&["xmux","xPaddingKey","xPaddingBytes","xPaddingHeader","xPaddingMethod","xPaddingObfsMode","xPaddingPlacement","scMaxEachPostBytes"]) {return false;}
    v.as_object().unwrap().iter().all(|(k,x)|{
        if k=="xmux" {
            allowed(x,&["maxConnections","hMaxRequestTimes","hMaxReusableSecs"]) && x.as_object().unwrap().values().all(scalar)
        }else if k=="scMaxEachPostBytes" {x.as_u64().is_some_and(|n|(1..=16_777_216).contains(&n))}else{scalar(x)}
    })
}
fn validate_hysteria(v:&Value)->Result<Value,String> {
    let bad=||"Неподдерживаемые параметры Hysteria/Xray".to_string();
    let s=&v["settings"];let ss=&v["streamSettings"];
    if !allowed(s,&["address","port","version"]) || s["version"]!=2 ||
        s["address"].as_str().is_none_or(|x|x.is_empty() || x.len()>253) ||
        s["port"].as_u64().is_none_or(|x|!(1..=65535).contains(&x)) ||
        !allowed(ss,&["network","security","hysteriaSettings","tlsSettings","finalmask"]) ||
        ss["network"]!="hysteria" || ss["security"]!="tls" {return Err(bad());}
    let h=&ss["hysteriaSettings"];let t=&ss["tlsSettings"];
    if !allowed(h,&["version","auth"]) || h["version"]!=2 || h["auth"].as_str().is_none_or(str::is_empty) ||
        !allowed(t,&["serverName","fingerprint","enableSessionResumption","alpn","pinnedPeerCertSha256"]) ||
        !t.as_object().unwrap().iter().all(|(k,x)|if k=="alpn"{x.as_array().is_some_and(|a|a.iter().all(Value::is_string))}else{scalar(x)}) {return Err(bad());}
    if let Some(mask)=ss.get("finalmask") {
        if !allowed(mask,&["udp","quicParams"]) {return Err(bad());}
        if let Some(udp)=mask.get("udp") {
            if !udp.as_array().is_some_and(|a|a.iter().all(|m|allowed(m,&["type","settings"]) && m["type"]=="salamander" &&
                allowed(&m["settings"],&["password"]) && m["settings"]["password"].as_str().is_some_and(|s|!s.is_empty()))) {return Err(bad());}
        }
        if let Some(q)=mask.get("quicParams") {
            if !allowed(q,&["debug","congestion"]) || !q.as_object().unwrap().values().all(scalar) {return Err(bad());}
        }
    }
    let mut result=v.clone();result["tag"]=json!("proxy");Ok(result)
}

pub fn outbound(p: &Profile) -> Result<Value,String> {
    if let Some(raw)= &p.xray_outbound {return validate_native(raw);}
    let Proto::Vless(v)= &p.proto else {return Err("Для этого протокола используйте sing-box".into());};
    let mut user=json!({"id":v.uuid,"encryption":"none"});
    if let Some(flow)=&v.flow {user["flow"]=json!(flow);}
    let mut ss=json!({});
    match &v.security {
        Security::Reality {sni,fingerprint,public_key,short_id} => {
            ss["security"]=json!("reality");
            ss["realitySettings"]=json!({"serverName":sni.clone().unwrap_or_default(),"fingerprint":fingerprint,"publicKey":public_key,"shortId":short_id.clone().unwrap_or_default()});
        }
        Security::Tls {sni,fingerprint,alpn,insecure} => {
            if *insecure {return Err("Для Xray требуется проверка TLS".into());}
            ss["security"]=json!("tls");
            ss["tlsSettings"]=json!({"serverName":sni.clone().unwrap_or_default(),"fingerprint":fingerprint.clone().unwrap_or_else(||"chrome".into()),"alpn":alpn});
        }
        Security::None => return Err("Для Xray требуется TLS или REALITY".into()),
    }
    match &v.transport {
        Transport::Tcp=>ss["network"]=json!("tcp"),
        Transport::Grpc {service_name}=>{ss["network"]=json!("grpc");ss["grpcSettings"]=json!({"serviceName":service_name});}
        Transport::Ws {path,host}=>{ss["network"]=json!("ws");ss["wsSettings"]=json!({"path":path,"host":host.clone().unwrap_or_default()});}
        Transport::HttpUpgrade {path,host}=>{ss["network"]=json!("httpupgrade");ss["httpupgradeSettings"]=json!({"path":path,"host":host.clone().unwrap_or_default()});}
    }
    validate_native(&json!({"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":p.server,"port":p.port,"users":[user]}]},"streamSettings":ss}))
}

pub fn fingerprint_changed(p: &mut Profile, value: &str) {
    if let Some(raw)=p.xray_outbound.as_mut() {
        let ss=&mut raw["streamSettings"];
        if ss["security"]=="reality" {ss["realitySettings"]["fingerprint"]=json!(value);}
    }
}

pub struct Session {
    child: Child,
    pub ports: Vec<u16>,
    pub secret: String,
}
impl Drop for Session {
    fn drop(&mut self) {let _=self.child.kill();let _=self.child.wait();}
}
impl Session {
    pub fn alive(&mut self)->bool {matches!(self.child.try_wait(),Ok(None))}
    pub fn singbox_outbound(&self)->Value {
        json!({"type":"socks","tag":"proxy","server":"127.0.0.1","server_port":self.ports[0],"version":"5","username":"foxray","password":self.secret})
    }
}
/// Preserve the existing TUN/DNS/routing configuration and change only the
/// selected transport. This is the compatibility mode, not a second TUN.
pub fn configure_tun(cfg:&mut Value, proxy:Value, executable:&Path)->Result<(),String> {
    let outs=cfg["outbounds"].as_array_mut().ok_or("Нет исходящих соединений")?;
    let out=outs.iter_mut().find(|o|o["tag"]=="proxy").ok_or("Нет исходящего proxy")?;
    *out=proxy;
    let route=cfg["route"]["rules"].as_array_mut().ok_or("Нет правил маршрутизации")?;
    route.insert(0,json!({"process_path":[executable.to_string_lossy()],"outbound":"direct"}));
    Ok(())
}
pub fn proxy_config(profiles:&[Profile],ports:&[u16],secret:&str)->Result<Value,String> {
    if profiles.is_empty() || ports.len()!=profiles.len() {return Err("Нет профилей Xray".into());}
    let mut ins=Vec::new();let mut outs=Vec::new();let mut rules=Vec::new();
    for (i,p) in profiles.iter().enumerate() {
        let mut ob=outbound(p)?;
        let tag=format!("proxy-{i}"); let inbound=format!("in-{i}");
        ob["tag"]=json!(tag);
        outs.push(ob);
        ins.push(json!({"tag":inbound,"protocol":"socks","listen":"127.0.0.1","port":ports[i],"settings":{"auth":"password","accounts":[{"user":"foxray","pass":secret}],"udp":true,"ip":"127.0.0.1"}}));
        rules.push(json!({"type":"field","inboundTag":[inbound],"outboundTag":tag}));
    }
    Ok(json!({"log":{"loglevel":"none"},"inbounds":ins,"outbounds":outs,"routing":{"rules":rules}}))
}
/// v26.12.22 removed VLESS settings.vnext. Preserve the native stream, pin,
/// fingerprint and peer credentials, changing only the configuration layout.
fn flat_vless(cfg:&mut Value)->Result<(),String> {
    for ob in cfg["outbounds"].as_array_mut().ok_or("Нет Xray outbounds")? {
        if ob["protocol"]!="vless" {continue;}
        let v=&ob["settings"]["vnext"][0];
        let mut user=v["users"][0].clone();
        let o=user.as_object_mut().ok_or("Нет пользователя VLESS")?;
        o.remove("email");o.insert("address".into(),v["address"].clone());o.insert("port".into(),v["port"].clone());
        ob["settings"]=user;
    }
    Ok(())
}
fn core_version(exe:&Path)->Result<(u32,u32,u32),String> {
    let mut cmd=Command::new(exe);cmd.arg("version").stderr(Stdio::null());
    crate::sys::hide_window(&mut cmd);
    let output=cmd.output().map_err(|_|"Не удалось прочитать версию Xray")?;
    if !output.status.success(){return Err("Не удалось прочитать версию Xray".into());}
    let line=String::from_utf8_lossy(&output.stdout);
    let mut parts=line.split_whitespace().nth(1).ok_or("Неизвестная версия Xray")?.split('.');
    let mut n=||parts.next().and_then(|v|v.parse::<u32>().ok()).ok_or("Неизвестная версия Xray".to_string());
    Ok((n()?,n()?,n()?))
}
fn configure_version(exe:&Path,mut cfg:Value)->Result<Value,String> {
    if core_version(exe)? >= (26,12,22){flat_vless(&mut cfg)?;}
    Ok(cfg)
}
pub fn start(exe:&Path, profiles:&[Profile])->Result<Session,String> {
    let listeners=(0..profiles.len()).map(|_|TcpListener::bind(("127.0.0.1",0))).collect::<io::Result<Vec<_>>>().map_err(|_|"Не удалось выделить порт Xray")?;
    let ports=listeners.iter().map(|l|l.local_addr().map(|a|a.port())).collect::<io::Result<Vec<_>>>().map_err(|_|"Не удалось прочитать порт Xray")?;
    let mut random=[0u8;16];getrandom::fill(&mut random).map_err(|_|"Не удалось создать пароль Xray")?;
    let secret=format!("{:032x}",u128::from_ne_bytes(random));
    let cfg=configure_version(exe,proxy_config(profiles,&ports,&secret)?)?;
    let mut cmd=Command::new(exe);cmd.args(["run","-c","stdin:"]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null());
    if let Some(dir)=exe.parent(){cmd.current_dir(dir);}
    crate::sys::hide_window(&mut cmd);
    #[cfg(target_os="linux")]
    crate::server_probe::stop_with_parent(&mut cmd);
    let mut session=Session{child:cmd.spawn().map_err(|_|"Не удалось запустить Xray")?,ports,secret};
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        if !crate::winjob::bind(session.child.as_raw_handle() as _){return Err("Не удалось привязать Xray к Foxray".into());}
    }
    drop(listeners);
    session.child.stdin.take().ok_or("Недоступен stdin Xray")?.write_all(cfg.to_string().as_bytes()).map_err(|_|"Не удалось передать конфигурацию Xray")?;
    let deadline=Instant::now()+Duration::from_secs(4);
    while Instant::now()<deadline {
        if !session.alive(){return Err("Xray отклонил конфигурацию или завершился".into());}
        if session.ports.iter().all(|port|TcpStream::connect_timeout(&SocketAddr::from(([127,0,0,1],*port)),Duration::from_millis(100)).is_ok()) {return Ok(session);}
        std::thread::sleep(Duration::from_millis(50));
    }
    Err("Xray не открыл локальный SOCKS".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn pin_kept_and_not_made_insecure(){
        let mut p=crate::parse("vless://00000000-0000-0000-0000-000000000001@example.com:443?security=tls&fp=edge#Test").unwrap();
        let mut raw=outbound(&p).unwrap(); raw["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"]=json!("abcd");
        p.xray_outbound=Some(raw.clone());
        assert_eq!(outbound(&p).unwrap()["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"],"abcd");
        raw["streamSettings"]["tlsSettings"]["allowInsecure"]=json!(true);
        assert!(validate_native(&raw).is_err());
    }
    #[test] fn foreign_options_are_rejected(){
        let p=crate::parse("vless://00000000-0000-0000-0000-000000000001@example.com:443?security=tls#Test").unwrap();
        let mut raw=outbound(&p).unwrap();raw["streamSettings"]["tlsSettings"]["masterKeyLog"]=json!("secret.txt");
        assert!(validate_native(&raw).is_err());
    }
    #[test] fn local_authenticated_ports_have_only_selected_outbounds(){
        let p=crate::parse("vless://00000000-0000-0000-0000-000000000001@example.com:443?security=tls#Test").unwrap();
        let c=proxy_config(&[p.clone(),p],&[12001,12002],"test").unwrap();
        assert_eq!(c["inbounds"][1]["listen"],"127.0.0.1");
        assert_eq!(c["inbounds"][1]["settings"]["auth"],"password");
        assert_eq!(c["routing"]["rules"][1]["outboundTag"],"proxy-1");
    }
    #[test] fn native_import_keeps_xhttp_and_certificate_pin() {
        let p=crate::parse("vless://00000000-0000-0000-0000-000000000001@example.com:443?security=tls#Test").unwrap();
        let mut ob=outbound(&p).unwrap(); ob["streamSettings"]["network"]=json!("xhttp");
        ob["streamSettings"]["xhttpSettings"]=json!({"path":"/test","mode":"auto"});
        ob["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"]=json!("abcd");
        let body=json!([{"remarks":"Test","inbounds":[{"protocol":"http","listen":"0.0.0.0"}],"outbounds":[ob]}]);
        let (parsed,skipped)=crate::subs::native_xray_profiles(&body.to_string()).unwrap();
        assert_eq!(skipped,0); assert_eq!(parsed.len(),1);
        assert!(enabled(&parsed[0]));
        assert_eq!(outbound(&parsed[0]).unwrap()["streamSettings"]["network"],"xhttp");
        let c=proxy_config(&parsed,&[12001],"test").unwrap();
        assert_eq!(c["inbounds"].as_array().unwrap().len(),1);
        assert_eq!(c["inbounds"][0]["listen"],"127.0.0.1");
        assert_eq!(c["outbounds"][0]["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"],"abcd");
    }

    /// Opt-in real-network smoke test: input is supplied privately in the
    /// process environment; nothing in this test prints endpoint credentials.
    #[test] #[ignore="requires explicit private test fixture and installed cores"]
    fn live_bridge_from_environment() {
        let dir=PathBuf::from(std::env::var("FOXRAY_TEST_CORE_DIR").expect("core directory"));
        let body=std::env::var("FOXRAY_TEST_XRAY_FIXTURE").expect("fixture");
        let (profiles,skipped)=crate::subs::native_xray_profiles(&body).unwrap();
        assert!(!profiles.is_empty(), "No accepted test profiles");
        println!("Accepted profiles: {}; skipped {}",profiles.len(),skipped);
        let exe=path(&dir).unwrap();
        for p in &profiles {
            let xr=start(&exe,std::slice::from_ref(p)).expect("Xray local start");
            let (mut full,_)=crate::config::build(p,&crate::config::Settings::default(),&crate::rules::Rules::default());
            configure_tun(&mut full,xr.singbox_outbound(),&exe).unwrap();
            let mut checker=Command::new(dir.join(crate::store::SINGBOX_EXE));
            checker.args(["check","-c","stdin"]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null());
            crate::sys::hide_window(&mut checker);
            let mut check=checker.spawn().unwrap();
            check.stdin.take().unwrap().write_all(full.to_string().as_bytes()).unwrap();
            assert!(check.wait().unwrap().success(),"TUN configuration check failed");
            let listener=TcpListener::bind(("127.0.0.1",0)).unwrap();
            let port=listener.local_addr().unwrap().port();
            let secret="local-smoke-test";
            let cfg=json!({"log":{"disabled":true},
                "inbounds":[{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":port,"users":[{"username":"foxray","password":secret}]}],
                "outbounds":[xr.singbox_outbound()],
                "route":{"auto_detect_interface":true,"final":"proxy"}});
            let mut cmd=Command::new(dir.join(crate::store::SINGBOX_EXE));
            cmd.args(["run","-c","stdin"]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null());
            crate::sys::hide_window(&mut cmd);
            let mut outer=Session{child:cmd.spawn().expect("sing-box local start"),ports:vec![port],secret:secret.into()};
            drop(listener);
            outer.child.stdin.take().unwrap().write_all(cfg.to_string().as_bytes()).unwrap();
            let deadline=Instant::now()+Duration::from_secs(3);
            while Instant::now()<deadline && TcpStream::connect(("127.0.0.1",port)).is_err(){
                assert!(outer.alive(),"outer core exited");
                std::thread::sleep(Duration::from_millis(50));
            }
            let client=reqwest::blocking::Client::builder().proxy(reqwest::Proxy::all(format!("socks5h://foxray:{secret}@127.0.0.1:{port}")).unwrap()).timeout(Duration::from_secs(10)).build().unwrap();
            let result=client.get("https://www.google.com/generate_204").send().map(|r|r.status().as_u16()).unwrap_or(0);
            let kind=p.xray_outbound.as_ref().and_then(|v|v["streamSettings"]["security"].as_str()).unwrap_or("unknown");
            let udp=udp_dns_via_socks(port,secret).unwrap_or(false);
            println!("Bridge {kind}/{}: HTTP {result}; UDP DNS: {udp}",p.xray_outbound.as_ref().and_then(|v|v["streamSettings"]["network"].as_str()).unwrap_or("unknown"));
            assert_eq!(result,204,"Bridge failed");
        }
    }

    #[test] #[ignore="requires explicit native subscription on stdin"]
    fn native_subscription_matrix_from_stdin() {
        use std::io::Read;
        let mut body=String::new();std::io::stdin().read_to_string(&mut body).unwrap();
        let (profiles,skipped)=crate::subs::native_xray_profiles(&body).unwrap();
        assert!(!profiles.is_empty());
        let mut counts=std::collections::BTreeMap::new();
        for p in &profiles {
            let raw=p.xray_outbound.as_ref().unwrap();
            let kind=format!("{}/{}",raw["streamSettings"]["security"].as_str().unwrap_or("?"),raw["streamSettings"]["network"].as_str().unwrap_or("?"));
            *counts.entry(kind).or_insert(0usize)+=1;
        }
        println!("Accepted unique: {}, skipped raw: {}, by type: {:?}",profiles.len(),skipped,counts);
        let ports=(20000..20000+profiles.len() as u16).collect::<Vec<_>>();
        let dir=PathBuf::from(std::env::var("FOXRAY_TEST_CORE_DIR").unwrap());
        let exe=path(&dir).unwrap();
        let cfg=configure_version(&exe,proxy_config(&profiles,&ports,"test-only").unwrap()).unwrap();
        let mut cmd=Command::new(exe);
        cmd.args(["run","-test","-c","stdin:"]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null());
        crate::sys::hide_window(&mut cmd);
        let mut child=cmd.spawn().unwrap();
        child.stdin.take().unwrap().write_all(cfg.to_string().as_bytes()).unwrap();
        assert!(child.wait().unwrap().success(),"Xray config check failed");
        println!("Xray matrix configuration check: OK");
    }

    #[test] fn native_hysteria_import_keeps_transport_and_mask(){
        let raw=json!({"tag":"proxy","protocol":"hysteria","settings":{"address":"example.com","port":443,"version":2},
            "streamSettings":{"network":"hysteria","security":"tls","hysteriaSettings":{"version":2,"auth":"test"},
                "tlsSettings":{"serverName":"example.com","alpn":["h3"]},"finalmask":{"udp":[{"type":"salamander","settings":{"password":"test-mask"}}],"quicParams":{"debug":false,"congestion":"bbr"}}}});
        let (p,skipped)=crate::subs::native_xray_profiles(&json!({"outbounds":[raw]}).to_string()).unwrap();
        assert_eq!(skipped,0);assert_eq!(p.len(),1);assert!(matches!(p[0].proto,Proto::Hysteria2(_)));
        assert_eq!(outbound(&p[0]).unwrap()["streamSettings"]["finalmask"]["udp"][0]["type"],"salamander");
    }

    fn udp_dns_via_socks(port:u16,password:&str)->io::Result<bool> {
        use std::io::Read;
        use std::net::UdpSocket;
        let mut tcp=TcpStream::connect(("127.0.0.1",port))?;
        tcp.set_read_timeout(Some(Duration::from_secs(5)))?;
        tcp.set_write_timeout(Some(Duration::from_secs(5)))?;
        tcp.write_all(&[5,1,2])?;
        let mut two=[0;2];tcp.read_exact(&mut two)?;
        if two!=[5,2] {return Ok(false);}
        let mut auth=vec![1,6];auth.extend_from_slice(b"foxray");auth.push(password.len() as u8);auth.extend_from_slice(password.as_bytes());
        tcp.write_all(&auth)?;tcp.read_exact(&mut two)?;
        if two!=[1,0] {return Ok(false);}
        let udp=UdpSocket::bind(("127.0.0.1",0))?;
        udp.set_read_timeout(Some(Duration::from_secs(5)))?;
        let bound=udp.local_addr()?.port().to_be_bytes();
        tcp.write_all(&[5,3,0,1,127,0,0,1,bound[0],bound[1]])?;
        let mut hdr=[0;4];tcp.read_exact(&mut hdr)?;
        if hdr[0]!=5 || hdr[1]!=0 || hdr[3]!=1 {return Ok(false);}
        let mut addr=[0;6];tcp.read_exact(&mut addr)?;
        let relay=SocketAddr::from(([127,0,0,1],u16::from_be_bytes([addr[4],addr[5]])));
        let mut datagram=vec![0,0,0,1,1,1,1,1,0,53,0x71,0x29,1,0,0,1,0,0,0,0,0,0];
        datagram.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        udp.send_to(&datagram,relay)?;
        let mut reply=[0;2048];let (n,_)=udp.recv_from(&mut reply)?;
        Ok(n>=22 && reply[3]==1 && reply[10]==0x71 && reply[11]==0x29 && reply[12]&0x80!=0)
    }

    #[test] fn new_version_flattens_only_vless_settings() {
        let p=crate::parse("vless://00000000-0000-0000-0000-000000000001@example.com:443?security=tls#Test").unwrap();
        let mut raw=outbound(&p).unwrap();raw["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"]=json!("abcd");
        let mut cfg=json!({"outbounds":[raw.clone()]});
        flat_vless(&mut cfg).unwrap();
        let migrated=&cfg["outbounds"][0];
        assert_eq!(migrated["settings"]["address"],"example.com");
        assert_eq!(migrated["streamSettings"],raw["streamSettings"]);
        assert_eq!(validate_native(migrated).unwrap(),raw);
        let (profiles,skipped)=crate::subs::native_xray_profiles(&json!({"outbounds":[migrated]}).to_string()).unwrap();
        assert_eq!(profiles.len(),1);assert_eq!(skipped,0);
    }

}
