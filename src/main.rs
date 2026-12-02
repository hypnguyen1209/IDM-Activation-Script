#![windows_subsystem = "windows"]
#![allow(non_snake_case)]

use std::cell::RefCell;
use std::ffi::c_void;
use std::net::ToSocketAddrs;
use std::net::TcpStream;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use chrono::Local;
use rand::Rng;

use native_windows_derive as nwd;
use native_windows_gui as nwg;

use nwg::NativeUi;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{BOOL, CloseHandle, HANDLE, HWND, LPARAM};
use windows::Win32::System::Diagnostics::ToolHelp::*;
use windows::Win32::System::Registry::*;
use windows::Win32::System::Threading::*;
use windows::Win32::UI::Shell::{ShellExecuteW, IsUserAnAdmin};
use windows::Win32::UI::WindowsAndMessaging::{EnumWindows, GetWindowTextW, IsWindowVisible, ShowWindow, SW_HIDE, SW_SHOWNORMAL};

// ══════════════════════════════════════════════════════════════════════════════
//  Raw FFI (undocumented / not in windows-rs)
// ══════════════════════════════════════════════════════════════════════════════

const OWNER_SECURITY_INFORMATION: u32 = 0x01;
const DACL_SECURITY_INFORMATION: u32 = 0x04;
const SECURITY_DESCRIPTOR_REVISION: u32 = 1;
const ACL_REVISION_V: u32 = 2;
const WRITE_OWNER_V: u32 = 0x00080000;
const WRITE_DAC_V: u32 = 0x00040000;
const READ_CONTROL_V: u32 = 0x00020000;

#[link(name = "ntdll")]
extern "system" {
    fn RtlAdjustPrivilege(priv_id: u32, enable: u8, thread: u8, prev: *mut u8) -> i32;
}

#[link(name = "advapi32")]
extern "system" {
    fn RegSetKeySecurity(hKey: isize, si: u32, sd: *const c_void) -> i32;
    fn OpenProcessToken(proc_h: isize, access: u32, token: *mut isize) -> i32;
    fn GetTokenInformation(token: isize, class: u32, info: *mut c_void, len: u32, ret_len: *mut u32) -> i32;
    fn ConvertSidToStringSidW(sid: *const c_void, out: *mut *mut u16) -> i32;
    fn ConvertStringSidToSidW(s: *const u16, sid: *mut *mut c_void) -> i32;
    fn GetLengthSid(sid: *const c_void) -> u32;
    fn InitializeSecurityDescriptor(sd: *mut c_void, rev: u32) -> i32;
    fn SetSecurityDescriptorOwner(sd: *mut c_void, owner: *const c_void, def: i32) -> i32;
    fn SetSecurityDescriptorDacl(sd: *mut c_void, present: i32, dacl: *const c_void, def: i32) -> i32;
    fn InitializeAcl(acl: *mut c_void, len: u32, rev: u32) -> i32;
    fn AddAccessAllowedAceEx(acl: *mut c_void, rev: u32, flags: u32, mask: u32, sid: *const c_void) -> i32;
    fn AddAccessDeniedAce(acl: *mut c_void, rev: u32, mask: u32, sid: *const c_void) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(hMem: *mut c_void) -> *mut c_void;
    fn GetCurrentProcess() -> isize;
}

#[repr(C)]
struct SID_AND_ATTRIBUTES { Sid: *mut c_void, Attributes: u32 }
#[repr(C)]
struct TOKEN_USER_S { User: SID_AND_ATTRIBUTES }

// ══════════════════════════════════════════════════════════════════════════════
//  Types & Global State
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Clone, Copy, PartialEq)]
enum Arch { X86, X64 }

#[derive(Clone)]
struct AppState {
    sid: String,
    hkcu_sync: bool,
    #[allow(dead_code)] arch: Arch,
    clsid: String,
    clsid2: String,
    hklm_idm: String,
    idm_path: PathBuf,
}

static STATE: OnceLock<AppState> = OnceLock::new();

// ══════════════════════════════════════════════════════════════════════════════
//  String Helpers
// ══════════════════════════════════════════════════════════════════════════════

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn from_wide(s: &[u16]) -> String {
    let len = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    String::from_utf16_lossy(&s[..len])
}

fn pcw(s: &str) -> (Vec<u16>, PCWSTR) {
    let w = to_wide(s);
    let p = PCWSTR(w.as_ptr());
    (w, p)
}

// ══════════════════════════════════════════════════════════════════════════════
//  Admin
// ══════════════════════════════════════════════════════════════════════════════

fn is_admin() -> bool { unsafe { IsUserAnAdmin().as_bool() } }

fn elevate() {
    let exe = std::env::current_exe().unwrap();
    let (wverb, pverb) = pcw("runas");
    let (wfile, pfile) = pcw(exe.to_str().unwrap_or(""));
    let (wargs, pargs) = pcw("");
    unsafe {
        ShellExecuteW(None, pverb, pfile, pargs, PCWSTR::null(), SW_SHOWNORMAL);
    }
    let _ = (wverb, wfile, wargs); // keep alive
}

// ══════════════════════════════════════════════════════════════════════════════
//  Registry Helpers (using windows-rs)
// ══════════════════════════════════════════════════════════════════════════════

fn reg_open(root: HKEY, path: &str, access: REG_SAM_FLAGS) -> Result<HKEY, u32> {
    let (w, p) = pcw(path);
    let mut hk = HKEY::default();
    let r = unsafe { RegOpenKeyExW(root, p, 0, access, &mut hk) };
    drop(w);
    if r.0 == 0 { Ok(hk) } else { Err(r.0) }
}

fn reg_create(root: HKEY, path: &str) -> Result<HKEY, u32> {
    let (w, p) = pcw(path);
    let mut hk = HKEY::default();
    let mut disp = REG_CREATE_KEY_DISPOSITION::default();
    let r = unsafe {
        RegCreateKeyExW(root, p, 0, PCWSTR::null(), REG_OPTION_NON_VOLATILE,
            KEY_ALL_ACCESS, None, &mut hk, Some(&mut disp))
    };
    drop(w);
    if r.0 == 0 { Ok(hk) } else { Err(r.0) }
}

fn reg_close(hk: HKEY) { unsafe { let _ = RegCloseKey(hk); } }

fn reg_key_exists(root: HKEY, path: &str) -> bool {
    match reg_open(root, path, KEY_READ) {
        Ok(hk) => { reg_close(hk); true }
        Err(_) => false,
    }
}

fn reg_query_string_hk(hk: HKEY, name: &str) -> Option<String> {
    let (wn, pn) = pcw(name);
    let mut dtype = REG_VALUE_TYPE(0);
    let mut size = 0u32;
    unsafe {
        let r = RegQueryValueExW(hk, pn, None, Some(&mut dtype), None, Some(&mut size));
        if r.0 != 0 && r.0 != 234 { drop(wn); return None; }
        if size == 0 { drop(wn); return Some(String::new()); }
        let mut buf = vec![0u8; size as usize];
        let r = RegQueryValueExW(hk, pn, None, Some(&mut dtype), Some(buf.as_mut_ptr()), Some(&mut size));
        drop(wn);
        if r.0 != 0 { return None; }
        match dtype {
            REG_SZ => {
                let wc: Vec<u16> = buf.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                Some(from_wide(&wc))
            }
            REG_DWORD if size >= 4 => Some(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]).to_string()),
            _ => None,
        }
    }
}

fn reg_query_string(root: HKEY, path: &str, name: &str) -> Option<String> {
    let hk = reg_open(root, path, KEY_QUERY_VALUE).ok()?;
    let v = reg_query_string_hk(hk, name);
    reg_close(hk);
    v
}

fn reg_set_string(root: HKEY, path: &str, name: &str, value: &str) -> bool {
    let hk = match reg_create(root, path) { Ok(h) => h, Err(_) => return false };
    let (wn, pn) = pcw(name);
    let wv = to_wide(value);
    let r = unsafe { RegSetValueExW(hk, pn, 0, REG_SZ, Some(std::slice::from_raw_parts(wv.as_ptr() as *const u8, wv.len() * 2))) };
    drop(wn);
    reg_close(hk);
    r.0 == 0
}

fn reg_set_dword(root: HKEY, path: &str, name: &str, value: u32) -> bool {
    let hk = match reg_create(root, path) { Ok(h) => h, Err(_) => return false };
    let (wn, pn) = pcw(name);
    let b = value.to_le_bytes();
    let r = unsafe { RegSetValueExW(hk, pn, 0, REG_DWORD, Some(&b)) };
    drop(wn);
    reg_close(hk);
    r.0 == 0
}

fn reg_delete_value(root: HKEY, path: &str, name: &str) -> bool {
    let hk = match reg_open(root, path, KEY_SET_VALUE) { Ok(h) => h, Err(_) => return false };
    let (wn, pn) = pcw(name);
    let r = unsafe { RegDeleteValueW(hk, pn) };
    drop(wn);
    reg_close(hk);
    r.0 == 0
}

fn reg_delete_tree(root: HKEY, path: &str) -> bool {
    let (w, p) = pcw(path);
    unsafe {
        let r = RegDeleteTreeW(root, p);
        if r.0 == 0 { let _ = RegDeleteKeyW(root, p); drop(w); return true; }
        let r2 = RegDeleteKeyW(root, p);
        drop(w);
        r2.0 == 0
    }
}

fn reg_value_exists(root: HKEY, path: &str, name: &str) -> bool {
    let hk = match reg_open(root, path, KEY_QUERY_VALUE) { Ok(h) => h, Err(_) => return false };
    let (wn, pn) = pcw(name);
    let mut sz = 0u32;
    let r = unsafe { RegQueryValueExW(hk, pn, None, None, None, Some(&mut sz)) };
    drop(wn);
    reg_close(hk);
    r.0 == 0 || r.0 == 234
}

fn reg_key_info(hk: HKEY) -> (u32, u32) {
    let (mut sc, mut vc) = (0u32, 0u32);
    unsafe {
        let _ = RegQueryInfoKeyW(hk, PWSTR::null(), None, None, Some(&mut sc), None, None, Some(&mut vc), None, None, None, None);
    }
    (sc, vc)
}

fn reg_enum_subkey_names(hk: HKEY) -> Vec<String> {
    let mut out = Vec::new();
    for i in 0u32.. {
        let mut buf = [0u16; 256];
        let mut len = 256u32;
        let r = unsafe { RegEnumKeyExW(hk, i, PWSTR(buf.as_mut_ptr()), &mut len, None, PWSTR::null(), None, None) };
        if r.0 == 259 { break; }
        if r.0 == 0 || r.0 == 234 { out.push(from_wide(&buf[..len as usize])); }
    }
    out
}

fn reg_enum_value_names(hk: HKEY) -> Vec<String> {
    let mut out = Vec::new();
    for i in 0u32.. {
        let mut buf = [0u16; 16384];
        let mut len = 16384u32;
        let r = unsafe { RegEnumValueW(hk, i, PWSTR(buf.as_mut_ptr()), &mut len, None, None, None::<*mut u8>, None) };
        if r.0 == 259 { break; }
        if r.0 == 0 || r.0 == 234 { out.push(from_wide(&buf[..len as usize])); }
    }
    out
}

const CREATE_NO_WINDOW: u32 = 0x08000000;

fn reg_export(key_path: &str, file_path: &str) {
    let _ = Command::new("reg").args(["export", key_path, file_path, "/y"])
        .creation_flags(CREATE_NO_WINDOW).output();
}

// ══════════════════════════════════════════════════════════════════════════════
//  Security & Permissions
// ══════════════════════════════════════════════════════════════════════════════

fn adjust_privileges() {
    unsafe {
        let mut prev: u8 = 0;
        RtlAdjustPrivilege(9, 1, 0, &mut prev);
        RtlAdjustPrivilege(17, 1, 0, &mut prev);
        RtlAdjustPrivilege(18, 1, 0, &mut prev);
    }
}

fn sid_from_str(s: &str) -> *mut c_void {
    let w = to_wide(s);
    let mut p: *mut c_void = ptr::null_mut();
    unsafe { if ConvertStringSidToSidW(w.as_ptr(), &mut p) != 0 { p } else { ptr::null_mut() } }
}

fn take_permissions(root: HKEY, reg_path: &str, lock: bool) {
    adjust_privileges();
    let admin = sid_from_str("S-1-5-32-544");
    let everyone = sid_from_str("S-1-1-0");
    let nobody = sid_from_str("S-1-0-0");
    if admin.is_null() || everyone.is_null() || nobody.is_null() { return; }

    let root_raw = root.0 as isize;
    let wp = to_wide(reg_path);

    unsafe {
        // Take ownership -> Administrators
        let mut hk: isize = 0;
        if raw_reg_open(root_raw, wp.as_ptr(), WRITE_OWNER_V, &mut hk) {
            let mut sd = [0u8; 64];
            InitializeSecurityDescriptor(sd.as_mut_ptr() as _, SECURITY_DESCRIPTOR_REVISION);
            SetSecurityDescriptorOwner(sd.as_mut_ptr() as _, admin, 0);
            RegSetKeySecurity(hk, OWNER_SECURITY_INFORMATION, sd.as_ptr() as _);
            let _ = windows::Win32::System::Registry::RegCloseKey(HKEY(hk as _));
        }

        // Grant Everyone FullControl
        if raw_reg_open(root_raw, wp.as_ptr(), WRITE_DAC_V, &mut hk) {
            let sl = GetLengthSid(everyone);
            let asz = 8 + 12 + sl + 64;
            let mut ab = vec![0u8; asz as usize];
            InitializeAcl(ab.as_mut_ptr() as _, asz, ACL_REVISION_V);
            AddAccessAllowedAceEx(ab.as_mut_ptr() as _, ACL_REVISION_V, 2, 0xF003F, everyone);
            let mut sd = [0u8; 64];
            InitializeSecurityDescriptor(sd.as_mut_ptr() as _, SECURITY_DESCRIPTOR_REVISION);
            SetSecurityDescriptorDacl(sd.as_mut_ptr() as _, 1, ab.as_ptr() as _, 0);
            RegSetKeySecurity(hk, DACL_SECURITY_INFORMATION, sd.as_ptr() as _);
            let _ = windows::Win32::System::Registry::RegCloseKey(HKEY(hk as _));
        }

        if lock {
            if raw_reg_open(root_raw, wp.as_ptr(), WRITE_OWNER_V, &mut hk) {
                let mut sd = [0u8; 64];
                InitializeSecurityDescriptor(sd.as_mut_ptr() as _, SECURITY_DESCRIPTOR_REVISION);
                SetSecurityDescriptorOwner(sd.as_mut_ptr() as _, nobody, 0);
                RegSetKeySecurity(hk, OWNER_SECURITY_INFORMATION, sd.as_ptr() as _);
                let _ = windows::Win32::System::Registry::RegCloseKey(HKEY(hk as _));
            }
            if raw_reg_open(root_raw, wp.as_ptr(), WRITE_DAC_V | READ_CONTROL_V, &mut hk) {
                let sl = GetLengthSid(everyone);
                let asz = 8 + 12 + sl + 64;
                let mut ab = vec![0u8; asz as usize];
                InitializeAcl(ab.as_mut_ptr() as _, asz, ACL_REVISION_V);
                AddAccessDeniedAce(ab.as_mut_ptr() as _, ACL_REVISION_V, 0xF003F, everyone);
                let mut sd = [0u8; 64];
                InitializeSecurityDescriptor(sd.as_mut_ptr() as _, SECURITY_DESCRIPTOR_REVISION);
                SetSecurityDescriptorDacl(sd.as_mut_ptr() as _, 1, ab.as_ptr() as _, 0);
                RegSetKeySecurity(hk, DACL_SECURITY_INFORMATION, sd.as_ptr() as _);
                let _ = windows::Win32::System::Registry::RegCloseKey(HKEY(hk as _));
            }
        }
        LocalFree(admin); LocalFree(everyone); LocalFree(nobody);
    }
}

fn raw_reg_open(root: isize, sub: *const u16, access: u32, out: *mut isize) -> bool {
    #[link(name = "advapi32")]
    extern "system" { fn RegOpenKeyExW(k: isize, s: *const u16, o: u32, a: u32, r: *mut isize) -> i32; }
    unsafe { RegOpenKeyExW(root, sub, 0, access, out) == 0 }
}

// ══════════════════════════════════════════════════════════════════════════════
//  System Info
// ══════════════════════════════════════════════════════════════════════════════

fn get_arch() -> Arch {
    reg_query_string(HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", "PROCESSOR_ARCHITECTURE")
        .map(|a| if a.eq_ignore_ascii_case("x86") { Arch::X86 } else { Arch::X64 })
        .unwrap_or(Arch::X64)
}

fn get_user_sid() -> Result<String, String> {
    unsafe {
        let proc = GetCurrentProcess();
        let mut token: isize = 0;
        if OpenProcessToken(proc as isize, 0x0008, &mut token) == 0 {
            return Err("Failed to open process token".into());
        }
        let mut ret_len = 0u32;
        GetTokenInformation(token, 1, ptr::null_mut(), 0, &mut ret_len);
        let mut buf = vec![0u8; ret_len as usize];
        if GetTokenInformation(token, 1, buf.as_mut_ptr() as _, ret_len, &mut ret_len) == 0 {
            let _ = CloseHandle(HANDLE(token as _));
            return Err("Failed to get token info".into());
        }
        let _ = CloseHandle(HANDLE(token as _));
        let tu = &*(buf.as_ptr() as *const TOKEN_USER_S);
        let mut sid_str: *mut u16 = ptr::null_mut();
        if ConvertSidToStringSidW(tu.User.Sid, &mut sid_str) == 0 {
            return Err("Failed to convert SID".into());
        }
        let sid = from_wide(std::slice::from_raw_parts(sid_str, 128));
        LocalFree(sid_str as _);
        Ok(sid)
    }
}

fn check_hkcu_sync(sid: &str) -> bool {
    let _ = reg_delete_tree(HKEY_CURRENT_USER, "IAS_TEST");
    let _ = reg_delete_tree(HKEY_USERS, &format!("{sid}\\IAS_TEST"));
    let synced = if let Ok(hk) = reg_create(HKEY_CURRENT_USER, "IAS_TEST") {
        reg_close(hk);
        reg_key_exists(HKEY_USERS, &format!("{sid}\\IAS_TEST"))
    } else { false };
    let _ = reg_delete_tree(HKEY_CURRENT_USER, "IAS_TEST");
    let _ = reg_delete_tree(HKEY_USERS, &format!("{sid}\\IAS_TEST"));
    synced
}


// ══════════════════════════════════════════════════════════════════════════════
//  Process Management (using windows-rs ToolHelp)
// ══════════════════════════════════════════════════════════════════════════════

fn find_process(name: &str) -> Vec<u32> {
    let mut pids = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if let Ok(snap) = snap {
            let mut entry = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
            if Process32FirstW(snap, &mut entry).is_ok() {
                loop {
                    let pname = from_wide(&entry.szExeFile);
                    if pname.eq_ignore_ascii_case(name) { pids.push(entry.th32ProcessID); }
                    if Process32NextW(snap, &mut entry).is_err() { break; }
                }
            }
            let _ = CloseHandle(snap);
        }
    }
    pids
}

fn is_idm_running() -> bool { !find_process("IDMan.exe").is_empty() }

fn kill_idm() {
    let pids = find_process("IDMan.exe");
    if pids.is_empty() { return; }
    for pid in pids {
        unsafe {
            if let Ok(h) = OpenProcess(PROCESS_TERMINATE, false, pid) {
                let _ = TerminateProcess(h, 0);
                let _ = CloseHandle(h);
            }
        }
    }
    std::thread::sleep(Duration::from_millis(500));
}

// ══════════════════════════════════════════════════════════════════════════════
//  Network / IDM
// ══════════════════════════════════════════════════════════════════════════════

fn check_internet() -> bool {
    "internetdownloadmanager.com:80".to_socket_addrs().ok()
        .and_then(|mut a| a.next())
        .map(|addr| TcpStream::connect_timeout(&addr, Duration::from_secs(10)).is_ok())
        .unwrap_or(false)
}

fn find_idm(arch: Arch, sid: &str) -> PathBuf {
    for (root, path) in [(HKEY_USERS, format!("{sid}\\Software\\DownloadManager")), (HKEY_CURRENT_USER, "Software\\DownloadManager".into())] {
        if let Some(exe) = reg_query_string(root, &path, "ExePath") {
            let p = PathBuf::from(&exe);
            if p.exists() { return p; }
        }
    }
    let pf = match arch {
        Arch::X64 => std::env::var("ProgramFiles(x86)").unwrap_or_default(),
        Arch::X86 => std::env::var("ProgramFiles").unwrap_or_default(),
    };
    PathBuf::from(pf).join("Internet Download Manager").join("IDMan.exe")
}

fn get_idm_version(sid: &str) -> Option<String> {
    reg_query_string(HKEY_USERS, &format!("{sid}\\Software\\DownloadManager"), "idmvers")
        .or_else(|| reg_query_string(HKEY_CURRENT_USER, "Software\\DownloadManager", "idmvers"))
}

// ══════════════════════════════════════════════════════════════════════════════
//  CLSID Scanning
// ══════════════════════════════════════════════════════════════════════════════

fn is_guid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 38 && b[0] == b'{' && b[37] == b'}'
        && b[9] == b'-' && b[14] == b'-' && b[19] == b'-' && b[24] == b'-'
        && b[1..9].iter().chain(b[10..14].iter()).chain(b[15..19].iter())
           .chain(b[20..24].iter()).chain(b[25..37].iter()).all(|c| c.is_ascii_hexdigit())
}

fn is_idm_clsid(root: HKEY, base: &str, guid: &str) -> bool {
    let path = format!("{base}\\{guid}");
    let hk = match reg_open(root, &path, KEY_READ) { Ok(h) => h, Err(_) => return false };
    let (sc, vc) = reg_key_info(hk);
    let subs = reg_enum_subkey_names(hk);
    let exclude = ["LocalServer32", "InProcServer32", "InProcHandler32"];
    if subs.iter().any(|n| exclude.iter().any(|e| e.eq_ignore_ascii_case(n))) { reg_close(hk); return false; }
    let dv = reg_query_string_hk(hk, "").unwrap_or_default();
    let dt = dv.trim();
    if !dt.is_empty() && dt.chars().all(|c| c.is_ascii_digit()) && sc == 0 { reg_close(hk); return true; }
    if (dt.contains('+') || dt.contains('=')) && sc == 0 { reg_close(hk); return true; }
    if sc == 1 {
        if let Some(vv) = reg_query_string(root, &format!("{path}\\Version"), "") {
            if !vv.trim().is_empty() && vv.trim().chars().all(|c| c.is_ascii_digit()) { reg_close(hk); return true; }
        }
    }
    let vn = reg_enum_value_names(hk);
    let suspect = ["MData", "Model", "scansk", "Therad"];
    if vn.iter().any(|n| suspect.iter().any(|s| s.eq_ignore_ascii_case(n))) { reg_close(hk); return true; }
    if vc == 0 && sc == 0 { reg_close(hk); return true; }
    reg_close(hk);
    false
}

fn scan_clsid(root: HKEY, clsid_path: &str) -> Vec<String> {
    let mut guids = Vec::new();
    let hk = match reg_open(root, clsid_path, KEY_READ | KEY_ENUMERATE_SUB_KEYS) {
        Ok(h) => h, Err(_) => return guids,
    };
    for i in 0u32.. {
        let mut buf = [0u16; 256];
        let mut len = 256u32;
        let r = unsafe { RegEnumKeyExW(hk, i, PWSTR(buf.as_mut_ptr()), &mut len, None, PWSTR::null(), None, None) };
        if r.0 == 259 { break; }
        let name = from_wide(&buf[..len as usize]);
        if !is_guid(&name) { continue; }
        let sub_path = format!("{clsid_path}\\{name}");
        match reg_open(root, &sub_path, KEY_READ) {
            Err(5) => { guids.push(name); }
            Err(_) => {}
            Ok(sub_hk) => {
                reg_close(sub_hk);
                if is_idm_clsid(root, clsid_path, &name) { guids.push(name); }
            }
        }
    }
    reg_close(hk);
    guids
}

fn regscan(st: &AppState, lock_key: bool, delete_key: bool, toggle: bool) {
    let mut all: Vec<String> = scan_clsid(HKEY_CURRENT_USER, &st.clsid);
    if !st.hkcu_sync { all.extend(scan_clsid(HKEY_USERS, &st.clsid2)); }
    all.sort(); all.dedup();
    if all.is_empty() { return; }

    let (mut do_lock, mut do_delete) = (lock_key, delete_key);
    if all.len() > 20 && toggle { do_lock = false; do_delete = true; }

    let roots: Vec<(HKEY, &str)> = {
        let mut v = vec![(HKEY_CURRENT_USER, st.clsid.as_str())];
        if !st.hkcu_sync { v.push((HKEY_USERS, st.clsid2.as_str())); }
        v
    };
    for (root, base) in &roots {
        for guid in &all {
            let path = format!("{base}\\{guid}");
            if do_lock {
                let _ = reg_create(*root, &path);
                take_permissions(*root, &path, true);
                let _ = reg_delete_tree(*root, &path);
            }
            if do_delete {
                if !reg_key_exists(*root, &path) { continue; }
                if !reg_delete_tree(*root, &path) {
                    take_permissions(*root, &path, false);
                    let _ = reg_delete_tree(*root, &path);
                }
            }
        }
    }
}

// ══════════════════════════════════════════════════════════════════════════════
//  Core Operations
// ══════════════════════════════════════════════════════════════════════════════

fn delete_queue(st: &AppState) {
    let vals = ["FName","LName","Email","Serial","scansk","tvfrdt","radxcnt","LstCheck","ptrk_scdt","LastCheckQU"];
    let dm = "Software\\DownloadManager";
    for n in &vals {
        if reg_value_exists(HKEY_CURRENT_USER, dm, n) { let _ = reg_delete_value(HKEY_CURRENT_USER, dm, n); }
    }
    if reg_key_exists(HKEY_LOCAL_MACHINE, &st.hklm_idm) { let _ = reg_delete_tree(HKEY_LOCAL_MACHINE, &st.hklm_idm); }
    if !st.hkcu_sync {
        let hku_dm = format!("{}\\Software\\DownloadManager", st.sid);
        for n in &vals {
            if reg_value_exists(HKEY_USERS, &hku_dm, n) { let _ = reg_delete_value(HKEY_USERS, &hku_dm, n); }
        }
    }
}

fn add_key(st: &AppState) {
    let _ = reg_set_dword(HKEY_LOCAL_MACHINE, &st.hklm_idm, "AdvIntDriverEnabled2", 1);
}

fn register_idm(st: &AppState) {
    let mut rng = rand::thread_rng();
    let fname = format!("{}", rng.gen_range(1000..=9999));
    let lname = format!("{}", rng.gen_range(1000..=9999));
    let email = format!("{fname}.{lname}@tonec.com");
    let chars: Vec<char> = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".chars().collect();
    let kr: String = (0..20).map(|_| chars[rng.gen_range(0..chars.len())]).collect();
    let serial = format!("{}-{}-{}-{}", &kr[0..5], &kr[5..10], &kr[10..15], &kr[15..20]);
    let dm = "SOFTWARE\\DownloadManager";
    for (n, v) in [("FName",&fname),("LName",&lname),("Email",&email),("Serial",&serial)] {
        let _ = reg_set_string(HKEY_CURRENT_USER, dm, n, v);
    }
    if !st.hkcu_sync {
        let hku_dm = format!("{}\\SOFTWARE\\DownloadManager", st.sid);
        for (n, v) in [("FName",&fname),("LName",&lname),("Email",&email),("Serial",&serial)] {
            let _ = reg_set_string(HKEY_USERS, &hku_dm, n, v);
        }
    }
}

fn download_files(idm_path: &Path) -> bool {
    // always user %TEMP%: IDMan.exe (asInvoker) can't write C:\Windows\Temp even when we can
    let writable = std::env::var("TEMP").unwrap_or_else(|_| r"C:\Windows\Temp".into());
    let fp = format!("{writable}\\temp.png");
    let links = [
        "https://www.internetdownloadmanager.com/images/idm_box_min.png",
        "https://www.internetdownloadmanager.com/register/IDMlib/images/idman_logos.png",
        "https://www.internetdownloadmanager.com/pictures/idm_about.png",
    ];
    let mut found = false;
    for link in &links {
        let _ = std::fs::remove_file(&fp);
        // /q: IDMan exits when done; no official flag hides the progress dialog, so hide its windows while polling
        let _ = Command::new(idm_path).args(["/n", "/q", "/d", link, "/p", &writable, "/f", "temp.png"]).spawn();
        for _ in 0..400 { // 400 x 50ms = 20s budget; keep hiding: IDM writes the file early but keeps the dialog open
            std::thread::sleep(Duration::from_millis(50));
            hide_idm_windows();
            if Path::new(&fp).exists() { found = true; }
            if found && find_process("IDMan.exe").is_empty() { break; } // /q: IDMan exits when finished
        }
    }
    std::thread::sleep(Duration::from_secs(1));
    if is_idm_running() { kill_idm(); }
    let _ = std::fs::remove_file(&fp);
    found
}

fn hide_idm_windows() {
    // match by window title: the spawned download dialog is titled "temp.png" (our forced filename).
    // PID matching is unreliable in the first ~100ms because IDMan re-spawns/IPC between processes.
    unsafe { let _ = EnumWindows(Some(hide_enum_proc), LPARAM(0)); }
}

unsafe extern "system" fn hide_enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let _ = lparam;
    let mut buf = [0u16; 64];
    unsafe {
        let n = GetWindowTextW(hwnd, &mut buf);
        if n > 0 {
            let wt = from_wide(&buf[..n as usize]);
            if wt.eq_ignore_ascii_case("temp.png") && IsWindowVisible(hwnd).as_bool() {
                let _ = ShowWindow(hwnd, SW_HIDE);
            }
        }
    }
    BOOL(1)
}
fn backup_clsid(st: &AppState) {
    let ts = Local::now().format("%Y%m%d-%H%M%S%3f").to_string();
    let sr = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    reg_export(&format!("HKCU\\{}", st.clsid), &format!("{sr}\\Temp\\_Backup_HKCU_CLSID_{ts}.reg"));
    if !st.hkcu_sync { reg_export(&format!("HKU\\{}", st.clsid2), &format!("{sr}\\Temp\\_Backup_HKU-{}_CLSID_{ts}.reg", st.sid)); }
}

fn op_activate(st: &AppState, freeze: bool) -> Result<String, String> {
    if !st.idm_path.exists() { return Err("IDM [Internet Download Manager] is not installed.\n\nDownload it from internetdownloadmanager.com".into()); }
    if !check_internet() { return Err("Unable to connect to internetdownloadmanager.com.\n\nCheck your internet connection.".into()); }
    let was_running = is_idm_running();
    if was_running { kill_idm(); }
    backup_clsid(st);
    delete_queue(st);
    add_key(st);
    regscan(st, true, false, true);
    if !freeze { register_idm(st); }
    if !download_files(&st.idm_path) { return Err("Unable to download files with IDM.\n\nCheck IDM installation.".into()); }
    regscan(st, true, false, false);
    if was_running { let _ = Command::new(&st.idm_path).spawn(); } // IDM was open before: restore it
    if freeze { Ok("IDM 30 days trial period has been freezed for lifetime!".into()) }
    else { Ok("IDM Activation completed!\n\nIf fake serial screen appears, use Freeze Trial instead.".into()) }
}

fn op_reset(st: &AppState) -> Result<String, String> {
    if is_idm_running() { kill_idm(); }
    backup_clsid(st);
    delete_queue(st);
    regscan(st, false, true, false);
    add_key(st);
    Ok("IDM Reset completed!".into())
}

// ══════════════════════════════════════════════════════════════════════════════
//  Result Message (thread -> UI)
// ══════════════════════════════════════════════════════════════════════════════

static OP_RESULT: OnceLock<Mutex<Option<Result<String, String>>>> = OnceLock::new();

fn set_result(r: Result<String, String>) {
    if let Some(m) = OP_RESULT.get() { *m.lock().unwrap() = Some(r); }
}

fn take_result() -> Option<Result<String, String>> {
    OP_RESULT.get().and_then(|m| m.lock().unwrap().take())
}

fn msgbox_info(window: &nwg::Window, msg: &str) {
    nwg::modal_info_message(window, "IDM Activation Script", msg);
}

fn msgbox_err(window: &nwg::Window, msg: &str) {
    nwg::modal_error_message(window, "Error", msg);
}

// ══════════════════════════════════════════════════════════════════════════════
//  NWG GUI
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Default, nwd::NwgUi)]
pub struct IasApp {
    #[nwg_control(size: (290, 96), position: (400, 280), title: "IDM Activation Script Rust Edition",
        flags: "WINDOW|VISIBLE|MINIMIZE_BOX|SYS_MENU")]
    #[nwg_events(OnWindowClose: [IasApp::on_exit], OnInit: [IasApp::on_init])]
    window: nwg::Window,

    #[nwg_resource(family: "Segoe UI", size: 14, weight: 700)]
    font_bold: nwg::Font,

    #[nwg_resource(family: "Segoe UI", size: 14)]
    font_normal: nwg::Font,

    // ── Row 1: main actions ──
    #[nwg_control(text: "Activate", size: (84, 28), position: (8, 8), font: Some(&data.font_bold), enabled: false)]
    #[nwg_events(OnButtonClick: [IasApp::on_activate])]
    btn_activate: nwg::Button,

    #[nwg_control(text: "Freeze Trial", size: (96, 28), position: (98, 8), font: Some(&data.font_bold), enabled: false)]
    #[nwg_events(OnButtonClick: [IasApp::on_freeze])]
    btn_freeze: nwg::Button,

    #[nwg_control(text: "Reset", size: (74, 28), position: (200, 8), font: Some(&data.font_bold), enabled: false)]
    #[nwg_events(OnButtonClick: [IasApp::on_reset])]
    btn_reset: nwg::Button,

    // ── Row 2: utilities ──
    #[nwg_control(text: "Download IDM", size: (84, 26), position: (8, 42), font: Some(&data.font_normal))]
    #[nwg_events(OnButtonClick: [IasApp::on_download])]
    btn_download: nwg::Button,

    #[nwg_control(text: "Help", size: (96, 26), position: (98, 42), font: Some(&data.font_normal))]
    #[nwg_events(OnButtonClick: [IasApp::on_help])]
    btn_help: nwg::Button,

    #[nwg_control(text: "Exit", size: (74, 26), position: (200, 42), font: Some(&data.font_normal))]
    #[nwg_events(OnButtonClick: [IasApp::on_exit])]
    btn_exit: nwg::Button,

    // ── IDM version label ──
    #[nwg_control(text: "", size: (260, 14), position: (8, 72), font: Some(&data.font_normal))]
    lbl_version: nwg::Label,

    // ── Notice for thread -> UI ──
    #[nwg_control]
    #[nwg_events(OnNotice: [IasApp::on_done])]
    done_notice: nwg::Notice,

    busy: RefCell<bool>,
}

impl IasApp {
    fn on_init(&self) {
        OP_RESULT.get_or_init(|| Mutex::new(None));

        let sender = self.done_notice.sender();
        std::thread::spawn(move || {
            let arch = get_arch();
            let sid = match get_user_sid() {
                Ok(s) => s,
                Err(e) => { set_result(Err(format!("SID not found: {e}"))); sender.notice(); return; }
            };
            if !reg_key_exists(HKEY_USERS, &format!("{sid}\\Software")) {
                set_result(Err(format!("SID {sid} not found in registry."))); sender.notice(); return;
            }
            let hkcu_sync = check_hkcu_sync(&sid);
            let (clsid, clsid2, hklm_idm) = match arch {
                Arch::X86 => ("Software\\Classes\\CLSID".into(), format!("{sid}\\Software\\Classes\\CLSID"), "Software\\Internet Download Manager".into()),
                Arch::X64 => ("Software\\Classes\\Wow6432Node\\CLSID".into(), format!("{sid}\\Software\\Classes\\Wow6432Node\\CLSID"), "SOFTWARE\\Wow6432Node\\Internet Download Manager".into()),
            };
            let idm_path = find_idm(arch, &sid);
            let _ = STATE.set(AppState { sid, hkcu_sync, arch, clsid, clsid2, hklm_idm, idm_path });
            sender.notice();
        });
    }

    fn on_done(&self) {
        // Show msgbox if there's a result
        if let Some(result) = take_result() {
            match result {
                Ok(msg) => msgbox_info(&self.window, &msg),
                Err(msg) => msgbox_err(&self.window, &msg),
            }
        }

        // Enable buttons and update version label when state ready
        if let Some(st) = STATE.get() {
            *self.busy.borrow_mut() = false;
            self.btn_activate.set_enabled(true);
            self.btn_freeze.set_enabled(true);
            self.btn_reset.set_enabled(true);

            let ver_text = if !st.idm_path.exists() {
                "IDM: Not installed".to_string()
            } else {
                match get_idm_version(&st.sid) {
                    Some(v) => format!("IDM: {v}"),
                    None => "IDM: Installed".to_string(),
                }
            };
            self.lbl_version.set_text(&ver_text);
        }
    }

    fn set_busy(&self, busy: bool) {
        *self.busy.borrow_mut() = busy;
        self.btn_activate.set_enabled(!busy);
        self.btn_freeze.set_enabled(!busy);
        self.btn_reset.set_enabled(!busy);
    }

    fn on_activate(&self) {
        if *self.busy.borrow() { return; }
        let st = match STATE.get() { Some(s) => s.clone(), None => return };
        self.set_busy(true);
        let sender = self.done_notice.sender();
        std::thread::spawn(move || { set_result(op_activate(&st, false)); sender.notice(); });
    }

    fn on_freeze(&self) {
        if *self.busy.borrow() { return; }
        let st = match STATE.get() { Some(s) => s.clone(), None => return };
        self.set_busy(true);
        let sender = self.done_notice.sender();
        std::thread::spawn(move || { set_result(op_activate(&st, true)); sender.notice(); });
    }

    fn on_reset(&self) {
        if *self.busy.borrow() { return; }
        let st = match STATE.get() { Some(s) => s.clone(), None => return };
        self.set_busy(true);
        let sender = self.done_notice.sender();
        std::thread::spawn(move || { set_result(op_reset(&st)); sender.notice(); });
    }

    fn on_download(&self) {
        let _ = Command::new("cmd").args(["/c", "start", "https://www.internetdownloadmanager.com/download.html"])
            .creation_flags(CREATE_NO_WINDOW).spawn();
    }

    fn on_help(&self) {
        let _ = Command::new("cmd").args(["/c", "start", "https://github.com/hypnguyen1209/IDM-Activation-Script"])
            .creation_flags(CREATE_NO_WINDOW).spawn();
    }

    fn on_exit(&self) {
        nwg::stop_thread_dispatch();
    }
}

// ══════════════════════════════════════════════════════════════════════════════
//  Entry Point
// ══════════════════════════════════════════════════════════════════════════════

fn main() {
    match run_headless() {
        2 => {} // no args -> GUI
        code => std::process::exit(code),
    }

    if !is_admin() {
        elevate();
        return;
    }

    nwg::init().expect("Failed to init Native Windows GUI");

    let _app = IasApp::build_ui(Default::default()).expect("Failed to build UI");

    nwg::dispatch_thread_events();
}

// ══════════════════════════════════════════════════════════════════════════════
//  Headless mode — "ias-rs.exe /act" for Task Scheduler (logs to C:\Windows\Temp\ias-rs.log)
// ══════════════════════════════════════════════════════════════════════════════

const TASK_NAME: &str = r"IAS-RS Daily Activation";

fn log(msg: &str) {
    let sr = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let line = format!("{} {msg}\n", Local::now().format("%Y-%m-%d %H:%M:%S"));
    let sys = format!("{sr}\\Temp\\ias-rs.log");
    if std::fs::write(&sys, &line).is_err() {
        // non-elevated /act can't write C:\Windows\Temp; fall back to the user's %TEMP%
        if let Ok(t) = std::env::var("TEMP") { let _ = std::fs::write(format!("{t}\\ias-rs.log"), line); }
    }
}

fn headless_activate() -> i32 {
    init_dyn_api();
    let arch = get_arch();
    let sid = match get_user_sid() { Ok(s) => s, Err(e) => { log(&format!("[ERR] {e}")); return 1; } };
    if !reg_key_exists(HKEY_USERS, &format!("{sid}\\Software")) { log(&format!("[ERR] SID {sid} not found")); return 1; }
    let clsid = match arch { Arch::X86 => "Software\\Classes\\CLSID", _ => "Software\\Classes\\Wow6432Node\\CLSID" };
    let st = AppState {
        sid: sid.clone(),
        hkcu_sync: check_hkcu_sync(&sid),
        arch,
        clsid: clsid.to_string(),
        clsid2: format!("{sid}\\{clsid}"), // same mapping the GUI uses; regscan skips it when hkcu_sync
        hklm_idm: match arch { Arch::X86 => "Software\\Internet Download Manager".into(), _ => "SOFTWARE\\Wow6432Node\\Internet Download Manager".into() },
        idm_path: find_idm(arch, &sid),
    };
    match op_activate(&st, false) {
        Ok(_) => { log("[OK] activate re-applied"); 0 }
        Err(e) => { log(&format!("[ERR] {e}")); 1 }
    }
}

fn run_headless() -> i32 {
    unsafe { let _ = windows::Win32::System::Console::AttachConsole(u32::MAX); } // show stdout/stderr when launched from a console
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("/act") => headless_activate(),
        Some("/task") => {
            let exe = match std::env::current_exe() { Ok(p) => p, Err(_) => { eprintln!("current_exe failed"); return 1; } };
            // user-level task: no UAC at registration or at run; StartWhenAvailable catches a missed 12:00
            let script = format!(
                "Register-ScheduledTask -TaskName '{TASK_NAME}' -Force \
                 -Trigger (New-ScheduledTaskTrigger -Daily -At '12:00') \
                 -Settings (New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries) \
                 -Action (New-ScheduledTaskAction -Execute '{}' -Argument '/act')",
                exe.display()
            );
            match Command::new("powershell").args(["-NoProfile", "-Command", &script]).output() {
                Ok(o) if o.status.success() => { println!("Task '{TASK_NAME}' created: runs daily at 12:00 (user level, no UAC)."); 0 }
                Ok(o) => { eprintln!("Register-ScheduledTask failed: {}", String::from_utf8_lossy(&o.stderr)); 1 }
                Err(e) => { eprintln!("powershell failed: {e}"); 1 }
            }
        }
        Some("/untask") => {
            let out = Command::new("schtasks").args(["/Delete", "/TN", TASK_NAME, "/F"]).output();
            match out {
                Ok(_) => { println!("Task '{TASK_NAME}' deleted."); 0 }
                Err(e) => { eprintln!("schtasks failed: {e}"); 1 }
            }
        }
        Some(a) => { eprintln!("Unknown argument: {a}\nUsage: /act | /task | /untask"); 1 }
        None => 2, // no args -> launch GUI
    }
}
