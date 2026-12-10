//! SYM-1 without the network: a local HTTP server on 127.0.0.1 stands in
//! for the symbol server.
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::Path;

use vect_symsrv::{Server, download, file_name, is_windows_module, put, store_key};

/// Serve one request: `status` and `body`; returns the request line.
fn serve_once(status: &'static str, body: Vec<u8>) -> (u16, std::thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let thread = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut first = String::new();
        reader.read_line(&mut first).unwrap();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                break;
            }
        }
        let mut stream = stream;
        write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .unwrap();
        stream.write_all(&body).unwrap();
        first
    });
    (port, thread)
}

const KEY: &str = "0123456789ABCDEF0123456789ABCDEF1";

#[test]
fn a_pdb_is_fetched_from_the_server_layout_path() {
    let body: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let (port, thread) = serve_once("200 OK", body.clone());
    let server = Server::parse(&format!("http://127.0.0.1:{port}/download/symbols")).unwrap();
    let got = download(&server, "ntdll.pdb", KEY).unwrap();
    assert_eq!(got, body);
    let request = thread.join().unwrap();
    assert_eq!(
        request.trim_end(),
        format!("GET /download/symbols/ntdll.pdb/{KEY}/ntdll.pdb HTTP/1.1")
    );
}

#[test]
fn a_missing_pdb_is_an_error_with_its_status() {
    let (port, thread) = serve_once("404 Not Found", Vec::new());
    let server = Server::parse(&format!("http://127.0.0.1:{port}")).unwrap();
    let err = download(&server, "ntdll.pdb", KEY).unwrap_err();
    assert!(err.contains("HTTP 404"), "{err}");
    thread.join().unwrap();
}

#[test]
fn guest_names_and_keys_that_do_not_fit_a_url_are_never_requested() {
    // A recorded path gives its last component; only that is ever sent.
    assert_eq!(file_name("..\\x.pdb"), Some("x.pdb"));
    for bad in ["..\\", "a b.pdb", "x.exe", ".pdb", "a%2f.pdb", "a?.pdb", ""] {
        assert_eq!(file_name(bad), None, "{bad}");
    }
    assert_eq!(file_name(r"D:\build\out\app.pdb"), Some("app.pdb"));
    assert_eq!(file_name("ntdll.pdb"), Some("ntdll.pdb"));
    // Refused before any connection: the port is closed.
    let server = Server::parse("http://127.0.0.1:9").unwrap();
    assert!(download(&server, "../x.pdb", KEY).unwrap_err().contains("not requested"));
    assert!(download(&server, "x.pdb", "../../etc").unwrap_err().contains("not a GUID"));
}

#[test]
fn the_store_key_is_the_symbol_server_folder_name() {
    // {00112233-4455-6677-8899-AABBCCDDEEFF}, age 0x1a.
    let guid = [
        0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    assert_eq!(store_key(&guid, 0x1a), "00112233445566778899AABBCCDDEEFF1A");
}

#[test]
fn a_stored_pdb_lands_in_the_microsoft_layout_and_leaves_no_part_file() {
    let dir = std::env::temp_dir().join(format!("vectre-symsrv-{}", std::process::id()));
    let path = put(&dir, "app.pdb", KEY, b"bytes").unwrap();
    assert_eq!(path, dir.join("app.pdb").join(KEY).join("app.pdb"));
    assert_eq!(std::fs::read(&path).unwrap(), b"bytes");
    let left: Vec<_> = std::fs::read_dir(path.parent().unwrap()).unwrap().collect();
    assert_eq!(left.len(), 1, "{left:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn only_files_inside_the_windows_directory_are_windows_modules() {
    let root = std::env::var_os("SystemRoot").unwrap();
    assert!(is_windows_module(&Path::new(&root).join("System32").join("kernel32.dll")));
    assert!(!is_windows_module(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml").as_path()));
    assert!(!is_windows_module(Path::new(&root)));
}

#[test]
fn server_urls_parse() {
    let s = Server::parse(vect_symsrv::MICROSOFT).unwrap();
    assert_eq!(
        (s.secure, s.host.as_str(), s.port, s.base.as_str()),
        (true, "msdl.microsoft.com", 443, "/download/symbols")
    );
    assert!(Server::parse("ftp://x").is_err());
    assert!(Server::parse("http://:80").is_err());
}

/// A `.pdb` the server does not have (404) is fetched as `.pd_` and
/// unpacked; the cabinet is made here by the system's `makecab.exe`.
#[test]
fn a_packed_pdb_is_fetched_and_unpacked_when_the_plain_one_is_missing() {
    let dir = std::env::temp_dir().join(format!("vectre-symsrv-cab-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let body: Vec<u8> = (0..50_000u32).map(|i| (i % 7) as u8).collect();
    std::fs::write(dir.join("app.pdb"), &body).unwrap();
    let root = std::env::var_os("SystemRoot").unwrap();
    let made = std::process::Command::new(Path::new(&root).join("System32").join("makecab.exe"))
        .arg(dir.join("app.pdb"))
        .arg(dir.join("app.pd_"))
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(made.success());
    let cab = std::fs::read(dir.join("app.pd_")).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let thread = std::thread::spawn(move || {
        let mut asked = Vec::new();
        for (status, payload) in [("404 Not Found", Vec::new()), ("200 OK", cab)] {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut first = String::new();
            reader.read_line(&mut first).unwrap();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
            }
            let mut stream = stream;
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            )
            .unwrap();
            stream.write_all(&payload).unwrap();
            asked.push(first.trim_end().to_owned());
        }
        asked
    });
    let server = Server::parse(&format!("http://127.0.0.1:{port}")).unwrap();
    assert_eq!(download(&server, "app.pdb", KEY).unwrap(), body);
    let asked = thread.join().unwrap();
    assert!(asked[0].contains(&format!("/app.pdb/{KEY}/app.pdb ")), "{asked:?}");
    assert!(asked[1].contains(&format!("/app.pdb/{KEY}/app.pd_ ")), "{asked:?}");
    let _ = std::fs::remove_dir_all(&dir);
}
