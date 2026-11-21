//! Bounded wallet foreign RPC transport over the node's existing Arti client.
//! No public socket, owner RPC, transaction posting, or clearnet fallback.
use crate::ffi::LIB_CALLBACKS;
use mwc_crates::{serde_json::{self, json, Value}, zeroize::Zeroizing, arti_client::{ErrorKind,HasKind}, log::{info,warn}};
use mwc_p2p::tor::{arti, tcp_data_stream::TcpDataStream};
use mwc_util::StopState;
use std::{ffi::{CStr,CString}, io::{Read,Write}, sync::{Arc,Mutex,OnceLock,atomic::{AtomicBool,Ordering}}, thread, time::{Duration,Instant}};

const LIMIT:usize=1_000_000;

#[derive(Debug)]
enum ConnectFailure { NotReady, Restarting, Stopped, Timeout, Runtime, Arti(ErrorKind) }
impl ConnectFailure {
    fn runtime(error:&mwc_p2p::Error)->Self {
        match error {
            mwc_p2p::Error::TorRestarting=>Self::Restarting,
            mwc_p2p::Error::TorNotInitialized=>Self::Stopped,
            _=>Self::Runtime,
        }
    }
    fn code(&self)->String {
        match self {
            Self::Arti(kind)=>format!("{:?}",kind),
            Self::NotReady=>"ClientNotReady".into(),Self::Restarting=>"ClientRestarting".into(),
            Self::Stopped=>"ClientStopped".into(),Self::Timeout=>"ConnectTimeout".into(),Self::Runtime=>"ClientRuntime".into(),
        }
    }
    fn message(&self)->&'static str {
        match self {
            Self::NotReady | Self::Arti(ErrorKind::BootstrapRequired | ErrorKind::DirectoryExpired | ErrorKind::TorDirectoryUnusable)=>"This app’s Tor connection is not ready yet. Wait for it to reconnect.",
            Self::Restarting | Self::Arti(ErrorKind::ArtiShuttingDown | ErrorKind::ReactorShuttingDown)=>"This app’s Tor connection is restarting. Try again shortly.",
            Self::Stopped=>"This app’s Tor connection is stopped. Reconnect Tor and try again.",
            Self::Runtime=>"This app’s Tor client could not start the connection. Try again shortly.",
            Self::Arti(ErrorKind::LocalNetworkError)=>"This app’s connection to Tor was interrupted. Try again after it reconnects.",
            Self::Timeout | Self::Arti(ErrorKind::RemoteNetworkTimeout | ErrorKind::TorNetworkTimeout)=>"The Tor circuit timed out. Try again shortly.",
            Self::Arti(ErrorKind::OnionServiceNotFound)=>"Tor could not fetch the wallet’s onion descriptor. Try again shortly.",
            Self::Arti(ErrorKind::OnionServiceMissingClientAuth | ErrorKind::OnionServiceWrongClientAuth)=>"The wallet’s Tor service requires client authorization.",
            Self::Arti(ErrorKind::OnionServiceAddressInvalid | ErrorKind::InvalidStreamTarget)=>"Tor rejected this wallet address.",
            Self::Arti(ErrorKind::RemoteConnectionRefused)=>"The wallet’s Tor service refused the connection.",
            _=>"Tor could not establish a route to the wallet. Try again shortly.",
        }
    }
    fn public_error(&self)->String {
        format!("{} [{}] No wallet request was sent.",self.message(),self.code())
    }
}

struct Deadline<'a> { stream:&'a mut TcpDataStream, until:Instant }
impl Read for Deadline<'_> {
    fn read(&mut self, bytes:&mut [u8])->std::io::Result<usize> {
        let left=self.until.checked_duration_since(Instant::now()).filter(|d|!d.is_zero()).ok_or_else(||std::io::Error::new(std::io::ErrorKind::TimedOut,"Wallet read deadline"))?;
        self.stream.set_read_timeout(left.min(Duration::from_secs(15)));self.stream.read(bytes)
    }
}

struct Listener { stop:Arc<StopState>, ready:Arc<AtomicBool>, thread:thread::JoinHandle<()> }
static LISTENER:Mutex<Option<Listener>>=Mutex::new(None);
static CALLBACK_GATE:Mutex<()>=Mutex::new(());
static CONTEXT:OnceLock<u32>=OnceLock::new();

fn validate_body(body:&str)->Result<Value,String> {
    if body.len()>LIMIT {return Err("Wallet request too large".into());}
    let value:Value=serde_json::from_str(body).map_err(|_|"Invalid wallet JSON")?;
    if value["jsonrpc"]!="2.0" || value["id"].is_null() || !matches!(value["method"].as_str(),Some("check_version"|"receive_tx")) {
        return Err("Only wallet receive and version RPCs are allowed".into());
    }
    Ok(value)
}
fn read_message<R:Read>(stream:&mut R, incoming:bool)->Result<String,String> {
    let mut header=Vec::new();let mut byte=[0u8;1];
    while !header.ends_with(b"\r\n\r\n") {
        if header.len()>=16_384 {return Err("HTTP header too large".into());}
        stream.read_exact(&mut byte).map_err(|_|"Incomplete wallet HTTP header")?;header.push(byte[0]);
    }
    let text=std::str::from_utf8(&header).map_err(|_|"Invalid HTTP header")?;
    let mut lines=text.split("\r\n");let first=lines.next().unwrap_or("");
    if incoming {
        if !matches!(first,"POST /v2/foreign HTTP/1.1"|"POST /v2/foreign/ HTTP/1.1"|"POST /v2/foreign HTTP/1.0") {return Err("Wallet endpoint requires POST /v2/foreign".into());}
    } else if first.split_whitespace().nth(1)!=Some("200") {return Err("Recipient rejected wallet request".into());}
    let mut length=None;let mut chunked=false;
    for line in lines {
        if let Some((key,value))=line.split_once(':') {
            if key.eq_ignore_ascii_case("content-length") {
                if length.is_some() {return Err("Duplicate content length".into());}
                length=Some(value.trim().parse::<usize>().map_err(|_|"Invalid content length")?);
            }
            if key.eq_ignore_ascii_case("transfer-encoding") {
                if incoming || value.trim()!="chunked" {return Err("Unsupported transfer encoding".into());}chunked=true;
            }
        }
    }
    if chunked && length.is_some() {return Err("Ambiguous response framing".into());}
    let mut body=Vec::new();
    if chunked {
        loop {
            let mut line=Vec::new();
            while !line.ends_with(b"\r\n") {if line.len()>32 {return Err("Invalid chunk".into());}stream.read_exact(&mut byte).map_err(|_|"Incomplete chunk")?;line.push(byte[0]);}
            let size=usize::from_str_radix(std::str::from_utf8(&line[..line.len()-2]).map_err(|_|"Invalid chunk")?.split(';').next().unwrap_or(""),16).map_err(|_|"Invalid chunk size")?;
            if size==0 {break;}
            if size>LIMIT.saturating_sub(body.len()) {return Err("Wallet response too large".into());}
            let offset=body.len();body.resize(offset+size,0);stream.read_exact(&mut body[offset..]).map_err(|_|"Incomplete chunk")?;
            let mut ending=[0u8;2];stream.read_exact(&mut ending).map_err(|_|"Incomplete chunk")?;if ending!=*b"\r\n" {return Err("Invalid chunk ending".into());}
        }
    } else {
        let count=length.ok_or("Content length required")?;if count>LIMIT {return Err("Wallet body too large".into());}
        body.resize(count,0);stream.read_exact(&mut body).map_err(|_|"Incomplete wallet body")?;
    }
    String::from_utf8(body).map_err(|_|"Invalid wallet response text".into())
}
fn serve(mut stream:TcpDataStream, callback:&str) {
    stream.set_read_timeout(Duration::from_secs(15));stream.set_write_timeout(Duration::from_secs(15));
    let mut rpc_id=Value::Null;
    let response=(||->Result<String,String> {
        let body=read_message(&mut Deadline {stream:&mut stream,until:Instant::now()+Duration::from_secs(15)},true)?;
        let request=validate_body(&body)?;rpc_id=request["id"].clone();
        let input=CString::new(body).map_err(|_|"Invalid request")?;
        let _copy_guard=CALLBACK_GATE.lock().map_err(|_|"Wallet callback unavailable")?;
        let (cb,ctx)={let callbacks=LIB_CALLBACKS.read();*callbacks.get(callback).ok_or("Wallet is unavailable")?};
        // The host's wallet callback singleton lives for the process; stop
        // joins this receiver before unregistering and releasing its buffers.
        let pointer=cb(ctx as *mut _,input.as_ptr());if pointer.is_null() {return Err("Wallet is locked or busy".into());}
        // Callback contract keeps the response alive until this immediate copy.
        let text=unsafe {CStr::from_ptr(pointer)}.to_str().map_err(|_|"Invalid callback response")?;
        if text.len()>LIMIT {return Err("Wallet response too large".into());}
        serde_json::from_str::<Value>(text).map_err(|_|"Invalid callback JSON")?;Ok(text.to_owned())
    })();
    let body=response.unwrap_or_else(|_|json!({"jsonrpc":"2.0","id":rpc_id,"error":{"code":-32000,"message":"Wallet unavailable; retry when the recipient is unlocked"}}).to_string());
    let message=format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",body.len(),body);
    let _=stream.write_all(message.as_bytes());let _=stream.flush();let _=stream.shutdown();
}
pub fn request(method:&str,p:&Value)->Result<Value,String> {
    match method {
        "wallet_tor_post"=>{
            let onion=p["onion"].as_str().ok_or("Recipient onion required")?;
            if !arti::is_valid_onion_v3(onion) {return Err("Invalid recipient onion".into());}
            let body=p["body"].as_str().ok_or("Wallet request required")?;let rpc=validate_body(body)?;
            let attempt=arti::allocate_arti_object_id();let started=Instant::now();
            // Only fixed stage labels/error kinds are logged, never the address, keys or RPC body.
            info!("[WalletTor] id={} stage=connect rpc={} client_healthy={}",attempt,rpc["method"].as_str().unwrap_or(""),arti::is_arti_healthy());
            let connected=arti::access_arti(|client| {
                if !client.bootstrap_status().ready_for_traffic() {return Ok(Err(ConnectFailure::NotReady));}
                arti::arti_async_block(async {
                    match mwc_crates::tokio::time::timeout(Duration::from_secs(45),client.connect((onion,80))).await {
                        Ok(Ok(stream))=>Ok(stream),
                        _ if !client.bootstrap_status().ready_for_traffic()=>Err(ConnectFailure::NotReady),
                        Ok(Err(error))=>Err(ConnectFailure::Arti(error.kind())),
                        Err(_)=>Err(ConnectFailure::Timeout),
                    }
                })
            }).map_err(|error|ConnectFailure::runtime(&error)).and_then(|result|result)
                .map_err(|error| {
                    warn!("[WalletTor] id={} stage=connect_failed code={} elapsed_ms={} client_healthy={}",attempt,error.code(),started.elapsed().as_millis(),arti::is_arti_healthy());
                    error.public_error()
                })?;
            info!("[WalletTor] id={} stage=connected elapsed_ms={}",attempt,started.elapsed().as_millis());
            let mut stream=TcpDataStream::from_data(connected,format!("wallet-http-{}",arti::allocate_arti_object_id())).map_err(|_| {
                warn!("[WalletTor] id={} stage=stream_failed code=LocalStream",attempt);
                "Tor connected, but this app could not open the wallet stream. [LocalStream] No wallet request was sent."
            })?;
            stream.set_read_timeout(Duration::from_secs(45));stream.set_write_timeout(Duration::from_secs(15));
            let req=format!("POST /v2/foreign HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",onion,body.len(),body);
            stream.write_all(req.as_bytes()).and_then(|_|stream.flush()).map_err(|error| {
                warn!("[WalletTor] id={} stage=write_failed kind={:?} elapsed_ms={}",attempt,error.kind(),started.elapsed().as_millis());
                "Tor connected, but sending was interrupted. Review the pending send."
            })?;
            info!("[WalletTor] id={} stage=awaiting_reply elapsed_ms={}",attempt,started.elapsed().as_millis());
            let result=read_message(&mut Deadline {stream:&mut stream,until:Instant::now()+Duration::from_secs(45)},false);
            let _=stream.shutdown();
            match &result {
                Ok(_)=>info!("[WalletTor] id={} stage=reply_received elapsed_ms={}",attempt,started.elapsed().as_millis()),
                Err(reason)=>warn!("[WalletTor] id={} stage=reply_failed reason={} elapsed_ms={}",attempt,reason,started.elapsed().as_millis()),
            }
            Ok(json!({"body":result.map_err(|reason|format!("Tor connected, but the wallet reply failed: {}. Review the pending send.",reason))?}))
        },
        "wallet_tor_status"=>{
            let guard=LISTENER.lock().map_err(|_|"Listener unavailable")?;
            Ok(json!({"running":guard.as_ref().is_some_and(|l|!l.thread.is_finished()),"ready":guard.as_ref().is_some_and(|l|l.ready.load(Ordering::Relaxed)),"tor_healthy":arti::is_arti_healthy()}))
        },
        "wallet_tor_stop"=>{
            let old=LISTENER.lock().map_err(|_|"Listener unavailable")?.take();
            if let Some(old)=old {old.stop.stop();let _=old.thread.join();}Ok(json!({}))
        },
        "wallet_tor_listen"=>{
            let mut guard=LISTENER.lock().map_err(|_|"Listener unavailable")?;
            if guard.is_some() {return Err("Stop the previous wallet receiver first".into());}
            let callback=p["callback"].as_str().ok_or("Wallet callback required")?.to_owned();
            if !LIB_CALLBACKS.read().contains_key(&callback) {return Err("Wallet callback is not registered".into());}
            let key:Vec<u8>=serde_json::from_value(p["expanded_key"].clone()).map_err(|_|"Invalid wallet identity")?;
            let key:Zeroizing<[u8;64]>=Zeroizing::new(key.try_into().map_err(|_|"Invalid wallet identity size")?);
            let onion=arti::onion_address_from_expanded_key(&key).map_err(|_|"Invalid wallet identity")?;
            let context=if let Some(id)=CONTEXT.get() {*id} else {
                let id=mwc_node_workflow::context::allocate_new_context(mwc_core::global::ChainTypes::Mainnet,None,None).map_err(|_|"No Tor wallet context available")?;
                let _=CONTEXT.set(id);id
            };
            arti::init_arti_cancelling(context);
            let stop=Arc::new(StopState::new());let stop2=stop.clone();let ready=Arc::new(AtomicBool::new(false));let ready2=ready.clone();
            let thread=thread::Builder::new().name("wallet-onion-receiver".into()).spawn(move|| {
                let _=mwc_p2p::tor::listen_onion_service(context,stop2,key,"mobile-wallet",
                    None::<fn(Option<String>)>,Some(|_:&mwc_p2p::Error|true),Some(move|yes|{ready2.store(yes,Ordering::Relaxed);}),
                    move|stream,_|serve(stream,&callback));
            }).map_err(|_|"Could not start wallet receiver")?;
            *guard=Some(Listener{stop,ready,thread});Ok(json!({"onion":onion}))
        },_=>Err("Unknown wallet transport method".into())
    }
}

#[cfg(test)] mod tests {
    use super::*;
    #[test] fn connection_failures_distinguish_local_readiness_from_the_tor_route() {
        for error in [ConnectFailure::NotReady,ConnectFailure::Restarting,ConnectFailure::Stopped,ConnectFailure::Runtime,ConnectFailure::Arti(ErrorKind::BootstrapRequired),ConnectFailure::Arti(ErrorKind::LocalNetworkError)] {
            assert!(error.public_error().contains("This app’s"));
            assert!(error.public_error().contains("No wallet request was sent"));
        }
        for kind in [ErrorKind::OnionServiceConnectionFailed,ErrorKind::OnionServiceNotRunning,ErrorKind::CircuitCollapse] {
            let error=ConnectFailure::Arti(kind).public_error();
            assert!(error.contains("route to the wallet"));
            assert!(!error.contains("recipient is offline"));
            assert!(!error.contains("This app’s"));
        }
        assert!(ConnectFailure::Timeout.public_error().contains("ConnectTimeout"));
        assert!(ConnectFailure::Arti(ErrorKind::OnionServiceNotFound).public_error().contains("descriptor"));
        assert!(ConnectFailure::runtime(&mwc_p2p::Error::TorRestarting).public_error().contains("ClientRestarting"));
    }
    #[test] fn wallet_rpc_surface_never_posts_or_exposes_owner_calls() {
        assert!(validate_body(r#"{"jsonrpc":"2.0","id":1,"method":"receive_tx","params":[]}"#).is_ok());
        for method in ["push_transaction","post_tx","get_mnemonic","init_send_tx"] {assert!(validate_body(&json!({"jsonrpc":"2.0","id":1,"method":method,"params":[]}).to_string()).is_err());}
        assert!(validate_body("[]").is_err());
    }
    #[test] fn bounded_http_parsing_supports_recipient_chunked_responses() {
        assert_eq!(read_message(&mut &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"[..],false).unwrap(),"{}");
        assert!(read_message(&mut &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n"[..],false).is_err());
        assert!(read_message(&mut &b"POST /v2/owner HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}"[..],true).is_err());
        assert!(read_message(&mut &b"POST /v2/foreign HTTP/1.1\r\nContent-Length: 1000001\r\n\r\n"[..],true).is_err());
        assert!(read_message(&mut &b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n"[..],false).is_err());
    }
    #[test]
    #[ignore = "Explicit integration test: bootstraps Tor and reaches a disposable onion receiver"]
    fn live_tor_foreign_rpc_without_wallet_or_funds() {
        use mwc_crates::tor_llcrypto::pk::ed25519::{Keypair,ExpandedKeypair};
        static RESPONSE:OnceLock<CString>=OnceLock::new();
        extern "C" fn receiver(_: *mut std::ffi::c_void, _: *const mwc_crates::libc::c_char)->*const mwc_crates::libc::c_char {
            RESPONSE.get_or_init(||CString::new(r#"{"jsonrpc":"2.0","id":1,"result":{"Ok":{"foreign_api_version":2}}}"#).unwrap()).as_ptr()
        }
        let directory=std::env::temp_dir().join(format!("mwc-wallet-tor-smoke-{}",std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let mut config=mwc_p2p::types::TorConfig::default();config.tor_enabled=Some(true);
        arti::start_arti(&config,&directory,false,false).unwrap();
        LIB_CALLBACKS.write().insert("wallet-smoke".into(),(receiver,0));
        let expanded=ExpandedKeypair::from(&Keypair::from_bytes(&[41;32])).to_secret_key_bytes();
        let listener=request("wallet_tor_listen",&json!({"expanded_key":expanded.to_vec(),"callback":"wallet-smoke"})).unwrap();
        let params=json!({"onion":listener["onion"],"body":r#"{"jsonrpc":"2.0","id":1,"method":"check_version","params":[]}"#});
        let mut last=None;
        for _ in 0..4 {
            match request("wallet_tor_post",&params) {Ok(result)=>{last=Some(result);break;},Err(_)=>thread::sleep(Duration::from_secs(3))}
        }
        request("wallet_tor_stop",&json!({})).unwrap();LIB_CALLBACKS.write().remove("wallet-smoke");
        let _=arti::stop_arti();
        let result=last.expect("Disposable onion receiver did not become reachable");
        assert_eq!(serde_json::from_str::<Value>(result["body"].as_str().unwrap()).unwrap()["result"]["Ok"]["foreign_api_version"],2);
    }

}
