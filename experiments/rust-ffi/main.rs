//! Narrow FFI benchmark: validate one JSON document and hash its bytes.
//! This is not an OpenClaw node.
use std::ffi::{c_char, c_int, c_uchar, c_void, CString};
use std::io::{self, BufRead};

#[link(name = "json-c")]
unsafe extern "C" {
    fn json_tokener_parse(input: *const c_char) -> *mut c_void;
    fn json_object_put(obj: *mut c_void) -> c_int;
}
#[link(name = "crypto")]
unsafe extern "C" {
    fn SHA256(data: *const c_uchar, len: usize, digest: *mut c_uchar) -> *mut c_uchar;
}

fn main() -> io::Result<()> {
    let stdin = io::stdin();
    let mut line = String::new();
    let mut input = stdin.lock();
    while input.read_line(&mut line)? != 0 {
        let bytes = line.trim_end_matches(['\r', '\n']).as_bytes();
        let cstr = CString::new(bytes).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "NUL byte"))?;
        // SAFETY: CString is NUL-terminated; json_object_put releases the parsed object.
        let obj = unsafe { json_tokener_parse(cstr.as_ptr()) };
        if obj.is_null() {
            eprintln!("invalid JSON");
            std::process::exit(1);
        }
        let mut digest = [0u8; 32];
        // SAFETY: byte slice and digest buffer are valid for their stated lengths.
        let result = unsafe { SHA256(bytes.as_ptr(), bytes.len(), digest.as_mut_ptr()) };
        unsafe { json_object_put(obj) };
        if result.is_null() {
            eprintln!("SHA256 failed");
            std::process::exit(1);
        }
        for b in digest { print!("{b:02x}"); }
        println!();
        line.clear();
    }
    Ok(())
}
