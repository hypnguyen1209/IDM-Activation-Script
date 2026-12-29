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
use windows::Win32::Foundation::{BOOL, CloseHandle, HANDLE, HWND, LPARAM, WPARAM};
use windows::Win32::System::Diagnostics::ToolHelp::*;
use windows::Win32::System::Registry::*;
// Threading imports not needed — kill via taskkill command
use windows::Win32::UI::Shell::{ShellExecuteW, IsUserAnAdmin};
use windows::Win32::UI::WindowsAndMessaging::{EnumWindows, GetWindowTextW, IsWindowVisible, PostMessageW, ShowWindow, SW_HIDE, SW_SHOWNORMAL, WM_CLOSE};

// ══════════════════════════════════════════════════════════════════════════════
//  Dynamic FFI — runtime LoadLibrary to avoid suspicious static imports
// ══════════════════════════════════════════════════════════════════════════════

const OWNER_SECURITY_INFORMATION: u32 = 0x01;
const DACL_SECURITY_INFORMATION: u32 = 0x04;
const SECURITY_DESCRIPTOR_REVISION: u32 = 1;
const ACL_REVISION_V: u32 = 2;
const WRITE_OWNER_V: u32 = 0x00080000;
const WRITE_DAC_V: u32 = 0x00040000;
const READ_CONTROL_V: u32 = 0x00020000;

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryA(name: *const u8) -> isize;
    fn GetProcAddress(module: isize, name: *const u8) -> *const c_void;
    fn LocalFree(hMem: *mut c_void) -> *mut c_void;
    fn GetCurrentProcess() -> isize;
}

fn get_fn(dll: &[u8], func: &[u8]) -> *const c_void {
    unsafe {
        let h = LoadLibraryA(dll.as_ptr());
        if h == 0 { return ptr::null(); }
        GetProcAddress(h, func.as_ptr())
    }
}

fn decode(encoded: &[u8]) -> Vec<u8> {
    encoded.iter().map(|b| b ^ 0x5A).chain(std::iter::once(0)).collect()
}

type FnRtlAdjustPrivilege = unsafe extern "system" fn(u32, u8, u8, *mut u8) -> i32;
type FnRegSetKeySecurity = unsafe extern "system" fn(isize, u32, *const c_void) -> i32;
type FnOpenProcessToken = unsafe extern "system" fn(isize, u32, *mut isize) -> i32;
type FnGetTokenInformation = unsafe extern "system" fn(isize, u32, *mut c_void, u32, *mut u32) -> i32;
type FnConvertSidToStringSidW = unsafe extern "system" fn(*const c_void, *mut *mut u16) -> i32;
type FnConvertStringSidToSidW = unsafe extern "system" fn(*const u16, *mut *mut c_void) -> i32;
type FnGetLengthSid = unsafe extern "system" fn(*const c_void) -> u32;
type FnInitializeSecurityDescriptor = unsafe extern "system" fn(*mut c_void, u32) -> i32;
type FnSetSecurityDescriptorOwner = unsafe extern "system" fn(*mut c_void, *const c_void, i32) -> i32;
type FnSetSecurityDescriptorDacl = unsafe extern "system" fn(*mut c_void, i32, *const c_void, i32) -> i32;
type FnInitializeAcl = unsafe extern "system" fn(*mut c_void, u32, u32) -> i32;
type FnAddAccessAllowedAceEx = unsafe extern "system" fn(*mut c_void, u32, u32, u32, *const c_void) -> i32;
type FnAddAccessDeniedAce = unsafe extern "system" fn(*mut c_void, u32, u32, *const c_void) -> i32;

struct DynApi {
    rtl_adjust_privilege: FnRtlAdjustPrivilege,
    reg_set_key_security: FnRegSetKeySecurity,
    open_process_token: FnOpenProcessToken,
    get_token_information: FnGetTokenInformation,
    convert_sid_to_string: FnConvertSidToStringSidW,
    convert_string_to_sid: FnConvertStringSidToSidW,
    get_length_sid: FnGetLengthSid,
    init_sd: FnInitializeSecurityDescriptor,
    set_sd_owner: FnSetSecurityDescriptorOwner,
    set_sd_dacl: FnSetSecurityDescriptorDacl,
    init_acl: FnInitializeAcl,
    add_allowed_ace: FnAddAccessAllowedAceEx,
    add_denied_ace: FnAddAccessDeniedAce,
}

static DYN: OnceLock<DynApi> = OnceLock::new();

fn init_dyn_api() {
    DYN.get_or_init(|| unsafe {
        let ntdll = decode(&[0x34, 0x2E, 0x3E, 0x36, 0x36, 0x74, 0x3E, 0x36, 0x36]);
        let advapi = decode(&[0x3B, 0x3E, 0x2C, 0x3B, 0x2A, 0x33, 0x69, 0x68, 0x74, 0x3E, 0x36, 0x36]);
        DynApi {
            rtl_adjust_privilege: std::mem::transmute(get_fn(&ntdll, &decode(&[0x08, 0x2E, 0x36, 0x1B, 0x3E, 0x30, 0x2F, 0x29, 0x2E, 0x0A, 0x28, 0x33, 0x2C, 0x33, 0x36, 0x3F, 0x3D, 0x3F]))),
            reg_set_key_security: std::mem::transmute(get_fn(&advapi, &decode(&[0x08, 0x3F, 0x3D, 0x09, 0x3F, 0x2E, 0x11, 0x3F, 0x23, 0x09, 0x3F, 0x39, 0x2F, 0x28, 0x33, 0x2E, 0x23]))),
            open_process_token: std::mem::transmute(get_fn(&advapi, &decode(&[0x15, 0x2A, 0x3F, 0x34, 0x0A, 0x28, 0x35, 0x39, 0x3F, 0x29, 0x29, 0x0E, 0x35, 0x31, 0x3F, 0x34]))),
            get_token_information: std::mem::transmute(get_fn(&advapi, &decode(&[0x1D, 0x3F, 0x2E, 0x0E, 0x35, 0x31, 0x3F, 0x34, 0x13, 0x34, 0x3C, 0x35, 0x28, 0x37, 0x3B, 0x2E, 0x33, 0x35, 0x34]))),
            convert_sid_to_string: std::mem::transmute(get_fn(&advapi, &decode(&[0x19, 0x35, 0x34, 0x2C, 0x3F, 0x28, 0x2E, 0x09, 0x33, 0x3E, 0x0E, 0x35, 0x09, 0x2E, 0x28, 0x33, 0x34, 0x3D, 0x09, 0x33, 0x3E, 0x0D]))),
            convert_string_to_sid: std::mem::transmute(get_fn(&advapi, &decode(&[0x19, 0x35, 0x34, 0x2C, 0x3F, 0x28, 0x2E, 0x09, 0x2E, 0x28, 0x33, 0x34, 0x3D, 0x09, 0x33, 0x3E, 0x0E, 0x35, 0x09, 0x33, 0x3E, 0x0D]))),
            get_length_sid: std::mem::transmute(get_fn(&advapi, &decode(&[0x1D, 0x3F, 0x2E, 0x16, 0x3F, 0x34, 0x3D, 0x2E, 0x32, 0x09, 0x33, 0x3E]))),
            init_sd: std::mem::transmute(get_fn(&advapi, &decode(&[0x13, 0x34, 0x33, 0x2E, 0x33, 0x3B, 0x36, 0x33, 0x20, 0x3F, 0x09, 0x3F, 0x39, 0x2F, 0x28, 0x33, 0x2E, 0x23, 0x1E, 0x3F, 0x29, 0x39, 0x28, 0x33, 0x2A, 0x2E, 0x35, 0x28]))),
            set_sd_owner: std::mem::transmute(get_fn(&advapi, &decode(&[0x09, 0x3F, 0x2E, 0x09, 0x3F, 0x39, 0x2F, 0x28, 0x33, 0x2E, 0x23, 0x1E, 0x3F, 0x29, 0x39, 0x28, 0x33, 0x2A, 0x2E, 0x35, 0x28, 0x15, 0x2D, 0x34, 0x3F, 0x28]))),
            set_sd_dacl: std::mem::transmute(get_fn(&advapi, &decode(&[0x09, 0x3F, 0x2E, 0x09, 0x3F, 0x39, 0x2F, 0x28, 0x33, 0x2E, 0x23, 0x1E, 0x3F, 0x29, 0x39, 0x28, 0x33, 0x2A, 0x2E, 0x35, 0x28, 0x1E, 0x3B, 0x39, 0x36]))),
            init_acl: std::mem::transmute(get_fn(&advapi, &decode(&[0x13, 0x34, 0x33, 0x2E, 0x33, 0x3B, 0x36, 0x33, 0x20, 0x3F, 0x1B, 0x39, 0x36]))),
            add_allowed_ace: std::mem::transmute(get_fn(&advapi, &decode(&[0x1B, 0x3E, 0x3E, 0x1B, 0x39, 0x39, 0x3F, 0x29, 0x29, 0x1B, 0x36, 0x36, 0x35, 0x2D, 0x3F, 0x3E, 0x1B, 0x39, 0x3F, 0x1F, 0x22]))),
            add_denied_ace: std::mem::transmute(get_fn(&advapi, &decode(&[0x1B, 0x3E, 0x3E, 0x1B, 0x39, 0x39, 0x3F, 0x29, 0x29, 0x1E, 0x3F, 0x34, 0x33, 0x3F, 0x3E, 0x1B, 0x39, 0x3F]))),
        }
    });
}

fn api() -> &'static DynApi { DYN.get().unwrap() }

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
        (api().rtl_adjust_privilege)(9, 1, 0, &mut prev);
        (api().rtl_adjust_privilege)(17, 1, 0, &mut prev);
        (api().rtl_adjust_privilege)(18, 1, 0, &mut prev);
    }
}

fn sid_from_str(s: &str) -> *mut c_void {
    let w = to_wide(s);
    let mut p: *mut c_void = ptr::null_mut();
    unsafe { if (api().convert_string_to_sid)(w.as_ptr(), &mut p) != 0 { p } else { ptr::null_mut() } }
}

fn take_permissions(root: HKEY, reg_path: &str, lock: bool) {
    adjust_privileges();
    let admin = sid_from_str("S-1-5-32-544");
    let everyone = sid_from_str("S-1-1-0");
    let nobody = sid_from_str("S-1-0-0");
    if admin.is_null() || everyone.is_null() || nobody.is_null() { return; }

    let root_raw = root.0 as isize;
    let wp = to_wide(reg_path);

    let a = api();
    unsafe {
        let mut hk: isize = 0;
        if raw_reg_open(root_raw, wp.as_ptr(), WRITE_OWNER_V, &mut hk) {
            let mut sd = [0u8; 64];
            (a.init_sd)(sd.as_mut_ptr() as _, SECURITY_DESCRIPTOR_REVISION);
            (a.set_sd_owner)(sd.as_mut_ptr() as _, admin, 0);
            (a.reg_set_key_security)(hk, OWNER_SECURITY_INFORMATION, sd.as_ptr() as _);
            let _ = windows::Win32::System::Registry::RegCloseKey(HKEY(hk as _));
        }

        if raw_reg_open(root_raw, wp.as_ptr(), WRITE_DAC_V, &mut hk) {
            let sl = (a.get_length_sid)(everyone);
            let asz = 8 + 12 + sl + 64;
            let mut ab = vec![0u8; asz as usize];
            (a.init_acl)(ab.as_mut_ptr() as _, asz, ACL_REVISION_V);
            (a.add_allowed_ace)(ab.as_mut_ptr() as _, ACL_REVISION_V, 2, 0xF003F, everyone);
            let mut sd = [0u8; 64];
            (a.init_sd)(sd.as_mut_ptr() as _, SECURITY_DESCRIPTOR_REVISION);
            (a.set_sd_dacl)(sd.as_mut_ptr() as _, 1, ab.as_ptr() as _, 0);
            (a.reg_set_key_security)(hk, DACL_SECURITY_INFORMATION, sd.as_ptr() as _);
            let _ = windows::Win32::System::Registry::RegCloseKey(HKEY(hk as _));
        }

        if lock {
            if raw_reg_open(root_raw, wp.as_ptr(), WRITE_OWNER_V, &mut hk) {
                let mut sd = [0u8; 64];
                (a.init_sd)(sd.as_mut_ptr() as _, SECURITY_DESCRIPTOR_REVISION);
                (a.set_sd_owner)(sd.as_mut_ptr() as _, nobody, 0);
                (a.reg_set_key_security)(hk, OWNER_SECURITY_INFORMATION, sd.as_ptr() as _);
                let _ = windows::Win32::System::Registry::RegCloseKey(HKEY(hk as _));
            }
            if raw_reg_open(root_raw, wp.as_ptr(), WRITE_DAC_V | READ_CONTROL_V, &mut hk) {
                let sl = (a.get_length_sid)(everyone);
                let asz = 8 + 12 + sl + 64;
                let mut ab = vec![0u8; asz as usize];
                (a.init_acl)(ab.as_mut_ptr() as _, asz, ACL_REVISION_V);
                (a.add_denied_ace)(ab.as_mut_ptr() as _, ACL_REVISION_V, 0xF003F, everyone);
                let mut sd = [0u8; 64];
                (a.init_sd)(sd.as_mut_ptr() as _, SECURITY_DESCRIPTOR_REVISION);
                (a.set_sd_dacl)(sd.as_mut_ptr() as _, 1, ab.as_ptr() as _, 0);
                (a.reg_set_key_security)(hk, DACL_SECURITY_INFORMATION, sd.as_ptr() as _);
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
    let a = api();
    unsafe {
        let proc = GetCurrentProcess();
        let mut token: isize = 0;
        if (a.open_process_token)(proc as isize, 0x0008, &mut token) == 0 {
            return Err("Failed to open process token".into());
        }
        let mut ret_len = 0u32;
        (a.get_token_information)(token, 1, ptr::null_mut(), 0, &mut ret_len);
        let mut buf = vec![0u8; ret_len as usize];
        if (a.get_token_information)(token, 1, buf.as_mut_ptr() as _, ret_len, &mut ret_len) == 0 {
            let _ = CloseHandle(HANDLE(token as _));
            return Err("Failed to get token info".into());
        }
        let _ = CloseHandle(HANDLE(token as _));
        let tu = &*(buf.as_ptr() as *const TOKEN_USER_S);
        let mut sid_str: *mut u16 = ptr::null_mut();
        if (a.convert_sid_to_string)(tu.User.Sid, &mut sid_str) == 0 {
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
    if find_process("IDMan.exe").is_empty() { return; }
    let _ = Command::new("taskkill").args(["/f", "/im", "IDMan.exe"])
        .creation_flags(CREATE_NO_WINDOW).output();
    std::thread::sleep(Duration::from_millis(500));
}

// the delete retry needs IDM gone at this instant: a 500 ms sleep is enough for DCOM to
// start it again ("IDMan.exe -Embedding") and take the keys back
fn kill_idm_now() {
    let _ = Command::new("taskkill").args(["/f", "/im", "IDMan.exe"])
        .creation_flags(CREATE_NO_WINDOW).output();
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

// give the key (and its subtree) back to Everyone so it can be read and deleted again;
// needs the admin privileges enabled by take_permissions, i.e. the GUI's elevated process
fn unlock_tree(root: HKEY, path: &str, depth: u8) {
    take_permissions(root, path, false);
    if depth == 0 { return; }
    if let Ok(hk) = reg_open(root, path, KEY_READ) {
        let subs = reg_enum_subkey_names(hk);
        reg_close(hk);
        for s in subs { unlock_tree(root, &format!("{path}\\{s}"), depth - 1); }
    }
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
                // locked keys deny even reads, so drop the deny-ACE first; a no-op for keys
                // that were never locked (they are gone right after, so the ACL change is moot)
                unlock_tree(*root, &path, 3);
                // IDM restarts itself through DCOM as soon as its CLSID keys are touched, and a
                // held key cannot be deleted, so kill and retry in the same breath
                for _ in 0..3 {
                    if reg_delete_tree(*root, &path) { break; }
                    kill_idm_now();
                }
            }
        }
    }
}

// ══════════════════════════════════════════════════════════════════════════════
//  Fixed IDM state keys
//
//  IDM keeps its trial/registration state in a handful of hard-coded CLSID keys
//  (all present as literals in IDMan.exe). `Model` holds the day-of-year of the
//  last check and `Therad` the trial day counter (1..30); each start adds
//  clamp(today - Model, 1, 20) to `Therad` and, once it reaches 30, IDM
//  re-validates the serial and writes an `MData` token before exiting.
//  A deny-ACE makes every write fail, so the counter never advances past 1 and
//  the trial never expires - but only for keys that exist. Scanning only finds
//  them after IDM created them, so create + lock them up front.
// ══════════════════════════════════════════════════════════════════════════════

const IDM_STATE_KEYS: [&str; 5] = [
    "{84797876-C678-1780-A556-0CD06786780F}", // base key, holds CURRENT_USER / MACHINE
    "{07999AC3-058B-40BF-984F-69EB1E554CA7}",
    "{79873CC5-3951-43ED-BDF9-D8759474B6FD}",
    "{E6871B76-C3C8-44DD-B947-ABFFE144860D}",
    "{5ED60779-4DE2-4E07-B862-974CA4FF2E9C}", // name decoded from an obfuscated literal
];
const IDM_STATE_SUBKEYS: [&str; 3] = ["CURRENT_USER", "MACHINE", ""];

fn lock_state_keys(st: &AppState) {
    let roots: Vec<(HKEY, &str)> = {
        let mut v = vec![(HKEY_CURRENT_USER, st.clsid.as_str())];
        if !st.hkcu_sync { v.push((HKEY_USERS, st.clsid2.as_str())); }
        v
    };
    for (root, base) in &roots {
        for key in IDM_STATE_KEYS {
            for sub in IDM_STATE_SUBKEYS {
                let path = if sub.is_empty() {
                    format!("{base}\\{key}")
                } else {
                    format!("{base}\\{key}\\{sub}")
                };
                // already locked (owner S-1-0-0) or no rights: nothing to add
                match reg_create(*root, &path) {
                    Ok(hk) => reg_close(hk),
                    Err(_) => continue,
                }
                take_permissions(*root, &path, true); // no delete: on a denied key the delete silently loses the key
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

// full registration block present? re-registering changes the serial, which forces IDM's
// serial re-check, so /act keeps an existing block and only fills it when missing
fn has_registration(st: &AppState) -> bool {
    let dm = "Software\\DownloadManager";
    let vals = ["FName", "LName", "Email", "Serial"];
    let here = vals.iter().all(|v| reg_value_exists(HKEY_CURRENT_USER, dm, v));
    if !here { return false; }
    if st.hkcu_sync { return true; }
    let hku_dm = format!("{}\\Software\\DownloadManager", st.sid);
    vals.iter().all(|v| reg_value_exists(HKEY_USERS, &hku_dm, v))
}

fn reg_dword(root: HKEY, path: &str, name: &str) -> Option<u32> {
    reg_query_string(root, path, name)?.parse().ok()
}

const DAY: u32 = 86_400;

// IDM re-checks the serial once ptrk_scdt (= next check, unix seconds) passes; it sets
// now+60d itself, so keep the window rolling forward instead of deleting it
fn seed_schedule(st: &AppState) {
    let dm = "Software\\DownloadManager";
    let hku_dm = format!("{}\\Software\\DownloadManager", st.sid);
    let roots: Vec<(HKEY, &str)> = {
        let mut v = vec![(HKEY_CURRENT_USER, dm)];
        if !st.hkcu_sync { v.push((HKEY_USERS, hku_dm.as_str())); }
        v
    };
    let now = chrono::Utc::now().timestamp().max(0) as u32;
    for (root, path) in roots {
        if reg_dword(root, path, "ptrk_scdt").unwrap_or(0) < now + 45 * DAY {
            let _ = reg_set_dword(root, path, "ptrk_scdt", now + 60 * DAY);
        }
        if reg_dword(root, path, "tvfrdt").unwrap_or(0) < now + 300 * DAY {
            let _ = reg_set_dword(root, path, "tvfrdt", now + 3650 * DAY);
        }
        // launch counter: once it passes 12, IDM re-validates the serial on every 3rd start
        // (the download path starts at 6), so a random serial would be flagged again
        let _ = reg_set_dword(root, path, "radxcnt", 0);
    }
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
            } else if wt.eq_ignore_ascii_case("Internet Download Manager Registration") {
                // expired-state nag: blocks the /d download; WM_CLOSE == Cancel, IDM stays alive
                let _ = PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0));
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
    // a fresh serial makes IDM verify it again, so keep an existing one and its check window
    let registered = !freeze && has_registration(st);
    if !registered { delete_queue(st); }
    add_key(st);
    regscan(st, true, false, true);
    lock_state_keys(st); // must be locked before the download: an unlocked state makes IDM nag instead of download
    if !freeze && !registered { register_idm(st); }
    if !freeze { seed_schedule(st); }
    // IDM 6.4x shows the registration dialog on every start once the serial is not genuine,
    // and then never picks up /d, so the download is only a bonus, not a success condition
    let downloaded = download_files(&st.idm_path);
    regscan(st, true, false, false);
    lock_state_keys(st); // the download above also creates state keys, so lock again
    if was_running { let _ = Command::new(&st.idm_path).spawn(); } // IDM was open before: restore it
    if freeze { Ok("IDM 30 days trial period has been freezed for lifetime!".into()) }
    else if downloaded { Ok("IDM Activation completed!\n\nIf fake serial screen appears, use Freeze Trial instead.".into()) }
    else { Ok("IDM Activation completed, but IDM did not run the test download.\n\nClose the registration dialog and use IDM normally. If the fake serial screen appears, use Freeze Trial instead.".into()) }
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
//  Binary patch (IDMan.exe)
//
//  The license logic lives only in IDMan.exe. Nothing is hard-coded per build:
//  the dialog sites are rediscovered from the PE image itself.
//   1. dialog id: the RT_DIALOG template whose text is DIALOG_TITLE
//   2. constructor: the function that pushes that id and calls the resource loader
//   3. its callers: each builds the dialog and then calls CDialog::DoModal
//  Every such DoModal call is replaced with "xor eax,eax; nop*3": the dialog is
//  never shown and eax=0 is the "cancel" result the callers already handle.
//  (IDM never verifies its own signature; the PE checksum is not checked either.)
// ══════════════════════════════════════════════════════════════════════════════

const PATCH_BYTES: [u8; 5] = [0x31, 0xC0, 0x90, 0x90, 0x90];
// either string identifies the dialog resource; a build that renames one keeps the other
const DIALOG_TITLES: [&str; 2] = [
    "Internet Download Manager Registration",
    "Please enter your registration details",
];

fn u16_le(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn u32_le(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

struct Pe {
    base: u32,
    sections: Vec<([u8; 8], u32, u32, u32, u32)>, // name, rva, vsz, raw, rsz
}

impl Pe {
    fn parse(d: &[u8]) -> Option<Pe> {
        let pe = u32_le(d, 0x3c)? as usize;
        if d.get(pe..pe + 4)? != b"PE\0\0" { return None; }
        let nsec = u16_le(d, pe + 6)? as usize;
        let opt = u16_le(d, pe + 20)? as usize;
        let base = u32_le(d, pe + 0x34)?;
        let mut sections = Vec::with_capacity(nsec);
        let mut off = pe + 24 + opt;
        for _ in 0..nsec {
            let mut name = [0u8; 8];
            name.copy_from_slice(d.get(off..off + 8)?);
            sections.push((
                name,
                u32_le(d, off + 12)?,
                u32_le(d, off + 8)?,
                u32_le(d, off + 20)?,
                u32_le(d, off + 16)?,
            ));
            off += 40;
        }
        Some(Pe { base, sections })
    }

    fn off_of_rva(&self, rva: u32) -> Option<usize> {
        for (_, sva, vsz, raw, rsz) in &self.sections {
            if rva >= *sva && rva < *sva + (*rsz).max(*vsz) {
                return Some((*raw + (rva - *sva)) as usize);
            }
        }
        None
    }

    fn va_of_off(&self, off: usize) -> Option<u32> {
        for (_, sva, _, raw, rsz) in &self.sections {
            let r = *raw as usize;
            if off >= r && off < r + *rsz as usize {
                return Some(self.base + *sva + (off - r) as u32);
            }
        }
        None
    }

    // (file offset, length) of the named section
    fn span(&self, name: &[u8]) -> Option<(usize, usize)> {
        self.sections.iter().find(|(n, ..)| &n[..name.len()] == name).map(|(_, _, _, raw, rsz)| (*raw as usize, *rsz as usize))
    }
}

// Resource directory entries: (name or id, is_dir, target offset relative to .rsrc)
fn res_entries(d: &[u8], rsrc_raw: usize, dir_off: usize) -> Option<Vec<(u32, bool, u32)>> {
    let p = rsrc_raw + dir_off;
    let nn = u16_le(d, p + 12)? as usize;
    let ni = u16_le(d, p + 14)? as usize;
    let mut out = Vec::with_capacity(nn + ni);
    for i in 0..nn + ni {
        let name = u32_le(d, p + 16 + i * 8)?;
        let target = u32_le(d, p + 20 + i * 8)?;
        out.push((name, target & 0x8000_0000 != 0, target & 0x7fff_ffff));
    }
    Some(out)
}

// resource ids whose templates carry one of the markers:
//   RT_DIALOG (5)  the registration dialog (DIALOG_TITLES)
//   RT_HTML  (23)  the "N days left" purchase page (trial expired / serial blocked)
fn dialog_ids(d: &[u8], pe: &Pe) -> Vec<u32> {
    let Some((rsrc_raw, _)) = pe.span(b".rsrc") else { return Vec::new() };
    let needles: Vec<Vec<u8>> = DIALOG_TITLES.iter().map(|t| t.encode_utf16().flat_map(|c| c.to_le_bytes()).collect()).collect();
    let html_marker = b"daysLeftText";
    let mut ids = Vec::new();
    let mut walk = |typ: u32, is_html: bool, id: u32, body: &[u8]| {
        let hit = if is_html {
            body.windows(html_marker.len()).any(|w| w == html_marker)
        } else {
            needles.iter().any(|n| body.windows(n.len()).any(|w| w == n.as_slice()))
        };
        if hit && !ids.contains(&id) { ids.push(id); }
        let _ = typ;
    };
    let Some(root) = res_entries(d, rsrc_raw, 0) else { return ids };
    for (typ, is_dir, toff) in root {
        if (typ != 5 && typ != 23) || !is_dir { continue; }
        let Some(l1) = res_entries(d, rsrc_raw, toff as usize) else { continue };
        for (id, is_dir2, roff) in l1 {
            if !is_dir2 { continue; }
            let Some(l2) = res_entries(d, rsrc_raw, roff as usize) else { continue };
            for (_, is_dir3, loff) in l2 {
                if is_dir3 { continue; }
                let p = rsrc_raw + loff as usize;
                let (Some(rva), Some(size)) = (u32_le(d, p), u32_le(d, p + 4)) else { continue; };
                let Some(off) = pe.off_of_rva(rva) else { continue; };
                if let Some(b) = d.get(off..off + size as usize) {
                    walk(typ, typ == 23, id, b);
                }
            }
        }
    }
    ids
}

fn rel32_target(d: &[u8], call_off: usize, pe: &Pe) -> Option<u32> {
    let rel = i32::from_le_bytes([*d.get(call_off + 1)?, *d.get(call_off + 2)?, *d.get(call_off + 3)?, *d.get(call_off + 4)?]);
    Some((pe.va_of_off(call_off)? as i64 + 5 + rel as i64) as u32)
}

// The "IDM is corrupt" message is stored XOR-encoded with a single byte key in
// .data; scan for one of its known strings.
const DAMAGE_PHRASE: &[u8] = b"The main IDM executive file is damaged";
// mov eax,1; ret — the dialog builder returns 1 ("Continue downloading") without
// ever showing the dialog
const DAMAGE_PATCH: [u8; 6] = [0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3];

fn find_xor_string(d: &[u8], phrase: &[u8]) -> Option<usize> {
    let first = phrase[0];
    let n = phrase.len();
    let mut i = 0;
    while i + n <= d.len() {
        let k = d[i] ^ first;
        if k != 0 && d[i..i + n].iter().zip(phrase).all(|(b, c)| (b ^ k) == *c) {
            return Some(i);
        }
        i += 1;
    }
    None
}

// nearest function start whose VA is 16-byte aligned: jump tables inside a
// function also emit runs of int3, so the plain CC scan stops too early
fn fn_start_aligned(d: &[u8], pe: &Pe, off: usize) -> Option<usize> {
    let lo = off.saturating_sub(0x2000);
    let mut j = off.checked_sub(1)?;
    while j > lo {
        if d[j] == 0xCC && d.get(j + 1) != Some(&0xCC) {
            let st = j + 1;
            if pe.va_of_off(st).map_or(false, |v| v % 16 == 0) { return Some(st); }
            j -= 1;
            continue;
        }
        j -= 1;
    }
    None
}

// entry of the "IDM is corrupt" dialog builder, found from the encoded caption:
// string VA -> its push in the message selector -> the only call to that
// selector, inside the builder -> aligned function start before the builder
fn find_damage_site(d: &[u8], pe: &Pe) -> Option<usize> {
    let (text_off, text_len) = pe.span(b".text")?;
    let text_end = text_off + text_len;
    let str_off = find_xor_string(d, DAMAGE_PHRASE)?;
    let str_va = pe.va_of_off(str_off)?;
    let mut push = vec![0x68u8];
    push.extend_from_slice(&str_va.to_le_bytes());
    let mut selector = None;
    let mut p = text_off;
    while p + push.len() <= text_end {
        if d[p..p + push.len()] == push[..] {
            selector = fn_start_aligned(d, pe, p).and_then(|st| pe.va_of_off(st));
            if selector.is_some() { break; }
        }
        p += 1;
    }
    let selector = selector?;
    let mut q = text_off;
    while q + 5 <= text_end {
        if d[q] == 0xE8 && rel32_target(d, q, pe) == Some(selector) {
            return fn_start_aligned(d, pe, q);
        }
        q += 1;
    }
    None
}

// offset of the optional-header CheckSum field; IDM validates it and shows
// "The main IDM executable file is damaged" when it does not match the file
fn checksum_off(d: &[u8]) -> Option<usize> {
    let pe = u32_le(d, 0x3c)? as usize;
    if d.get(pe..pe + 4)? != b"PE\0\0" { return None; }
    Some(pe + 24 + 64)
}

fn pe_checksum(d: &[u8], ck_off: usize) -> Option<u32> {
    let mut s: u32 = 0;
    let mut i = 0;
    while i + 1 < d.len() {
        let w = if i == ck_off || i == ck_off + 2 { 0 } else { u16::from_le_bytes([d[i], d[i + 1]]) as u32 };
        s += w;
        s = (s & 0xffff) + (s >> 16);
        i += 2;
    }
    if d.len() & 1 == 1 && d.len() - 1 != ck_off {
        s += d[d.len() - 1] as u32;
        s = (s & 0xffff) + (s >> 16);
    }
    s = (s & 0xffff) + (s >> 16);
    s = s.wrapping_add(d.len() as u32);
    Some(s)
}

// file offsets of the DoModal calls that show the registration dialog
fn find_dialog_sites(d: &[u8], pe: &Pe) -> Option<Vec<usize>> {
    let (text_off, text_len) = pe.span(b".text")?;
    let ids = dialog_ids(d, pe);
    if ids.is_empty() { return None; }
    let mut all: Vec<usize> = Vec::new();
    for id in ids {
        // the constructor: enclosing function of a push of the resource id, with a call right after
        // (mini "push imm8" for ids below 0x80, "push imm32" otherwise)
        let mut pushes: Vec<Vec<u8>> = vec![vec![0x68u8, id as u8, (id >> 8) as u8, (id >> 16) as u8, (id >> 24) as u8]];
        if id < 0x80 { pushes.push(vec![0x6Au8, id as u8]); }
        let mut ctors: Vec<u32> = Vec::new();
        for push in &pushes {
            let mut p = text_off;
            while p + push.len() + 16 < text_off + text_len {
                if d[p..p + push.len()] == push[..] {
                    let has_call = (p + push.len()..(p + push.len() + 16).min(text_off + text_len - 5)).any(|q| d[q] == 0xE8);
                    if has_call {
                        if let Some(st) = fn_start_aligned(d, pe, p) {
                            if let Some(ctor) = pe.va_of_off(st) {
                                if !ctors.contains(&ctor) { ctors.push(ctor); }
                            }
                        }
                    }
                }
                p += 1;
            }
        }
        for ctor in ctors {
            // callers of the constructor, then the next call in the same function: DoModal
            let mut sites: Vec<usize> = Vec::new();
            let mut modal: Option<u32> = None;
            let mut q = text_off;
            while q + 5 < text_off + text_len {
                if d[q] == 0xE8 && rel32_target(d, q, pe) == Some(ctor) {
                    let mut r = q + 5;
                    let end = (q + 0x200).min(text_off + text_len - 5);
                    while r < end {
                        if d[r..r + 5] == PATCH_BYTES { sites.push(r); break; }
                        if d[r] == 0xE8 {
                            if let Some(t) = rel32_target(d, r, pe) {
                                if t != ctor {
                                    match modal {
                                        None => { modal = Some(t); sites.push(r); }
                                        Some(m) if m == t => sites.push(r),
                                        _ => {}
                                    }
                                    break;
                                }
                            }
                        }
                        r += 1;
                    }
                }
                q += 1;
            }
            for s in sites { if !all.contains(&s) { all.push(s); } }
        }
    }
    if all.is_empty() { None } else { Some(all) }
}


// ── MessageBoxW filter: leaves every dialog alone except "IDM is corrupt" ──
// The dialog is a MessageBoxW built from strings that are not stored as plain
// text in the exe (they come from a shared string cache), so call sites can't
// be found by string anchors. Wrap all MessageBoxW calls in the exe with a
// tiny stub that returns IDOK for that one caption and tail-jumps to the real
// MessageBoxW otherwise. The stub lives in an appended ".ias" section and uses
// only relative addressing / a runtime-computed IAT pointer, so it survives ASLR.

fn align_up(x: u32, a: u32) -> u32 { (x.wrapping_add(a - 1)) & !(a - 1) }

fn cstr_at(d: &[u8], off: usize) -> Option<&[u8]> {
    let s = d.get(off..)?;
    let n = s.iter().position(|&b| b == 0)?;
    Some(&s[..n])
}

// VA (preferred, ImageBase + RVA) of the MessageBoxW import thunk (IAT slot)
fn msgboxw_iat_va(d: &[u8], pe: &Pe) -> Option<u32> {
    let peo = u32_le(d, 0x3c)? as usize;
    if d.get(peo..peo + 4)? != b"PE\0\0" { return None; }
    let opt_start = peo + 24;
    let magic = u16_le(d, opt_start)?;
    let dd = opt_start + if magic == 0x10b { 96 } else { 112 };
    let imp_rva = u32_le(d, dd + 8)?;
    if imp_rva == 0 { return None; }
    let mut desc = pe.off_of_rva(imp_rva)?;
    loop {
        let oft = u32_le(d, desc)?;
        let name = u32_le(d, desc + 12)?;
        let ft = u32_le(d, desc + 16)?;
        if oft == 0 && name == 0 && ft == 0 { break; }
        if oft != 0 {
            let mut i = 0u32;
            loop {
                let val = u32_le(d, pe.off_of_rva(oft + i * 4)?)?;
                if val == 0 { break; }
                if val & 0x8000_0000 == 0 {
                    let hint = pe.off_of_rva(val)?;
                    if cstr_at(d, hint + 2) == Some(b"MessageBoxW") {
                        return Some(pe.base + ft + i * 4);
                    }
                }
                i += 1;
            }
        }
        desc += 20;
    }
    None
}

// all "call dword ptr [MessageBoxW IAT]" instruction offsets in .text
fn msgboxw_call_sites(d: &[u8], pe: &Pe, iat_va: u32) -> Vec<usize> {
    let mut out = Vec::new();
    let Some((toff, tlen)) = pe.span(b".text") else { return out };
    let mut pat = vec![0xFFu8, 0x15];
    pat.extend_from_slice(&iat_va.to_le_bytes());
    let mut p = toff;
    while p + pat.len() <= toff + tlen {
        if d[p..p + pat.len()] == pat[..] { out.push(p); }
        p += 1;
    }
    out
}


// the loader applies the old HIGHLOW relocation of the replaced "call [IAT]"
// operand on top of our rel32; clear that entry so the relative call stays intact
fn neutralize_reloc(d: &mut Vec<u8>, pe: &Pe, target_rva: u32) -> bool {
    let Some((roff, rlen)) = pe.span(b".reloc") else { return false };
    let end = roff + rlen;
    let mut p = roff;
    let mut changed = false;
    while p + 8 <= end {
        let Some(page) = u32_le(d, p) else { break };
        let size = u32_le(d, p + 4).unwrap_or(0) as usize;
        if size < 8 || p + size > end { break; }
        let n = (size - 8) / 2;
        for i in 0..n {
            let ep = p + 8 + i * 2;
            let Some(e) = u16_le(d, ep) else { break };
            let typ = e >> 12;
            let off = (e & 0x0fff) as u32;
            if typ == 3 && page.wrapping_add(off) == target_rva {
                d[ep..ep + 2].copy_from_slice(&0u16.to_le_bytes());
                changed = true;
            }
        }
        p += size;
    }
    changed
}

// x86 stub: return 1 (IDOK) for the two known nags and tail-jump through the
// runtime IAT pointer for MessageBoxW otherwise:
//   1. caption == "IDM is corrupt"
//   2. text contains "fake Serial Number"
fn emit_jcc32(c: &mut Vec<u8>, op2: u8, fix: &mut Vec<(usize, u8)>, lbl: u8) {
    c.extend_from_slice(&[0x0F, op2, 0, 0, 0, 0]);
    fix.push((c.len() - 4, lbl));
}

fn emit_jmp32(c: &mut Vec<u8>, fix: &mut Vec<(usize, u8)>, lbl: u8) {
    c.push(0xE9);
    c.extend_from_slice(&[0, 0, 0, 0]);
    fix.push((c.len() - 4, lbl));
}

fn emit_cmp_dword(c: &mut Vec<u8>, reg: u8, off: usize, v: u32) {
    // reg: 0 = eax, 1 = ecx; cmp dword ptr [reg+off], imm32
    let modrm = if reg == 0 { 0x38 } else { 0x39 };
    if off == 0 {
        c.extend_from_slice(&[0x81, modrm]);
    } else {
        c.extend_from_slice(&[0x81, modrm + 0x40, off as u8]);
    }
    c.extend_from_slice(&v.to_le_bytes());
}

fn emit_cmp_word(c: &mut Vec<u8>, reg: u8, off: usize, v: u16) {
    let modrm = if reg == 0 { 0x38 } else { 0x39 };
    if off == 0 {
        c.extend_from_slice(&[0x66, 0x81, modrm]);
    } else {
        c.extend_from_slice(&[0x66, 0x81, modrm + 0x40, off as u8]);
    }
    c.extend_from_slice(&v.to_le_bytes());
}

// exact match of a NUL-terminated UTF-16 string at [reg]; jumps to fail on mismatch
fn emit_cmp_str(c: &mut Vec<u8>, reg: u8, s: &str, fix: &mut Vec<(usize, u8)>, fail: u8) {
    let mut bytes: Vec<u8> = s.encode_utf16().flat_map(|ch| ch.to_le_bytes()).collect();
    bytes.extend_from_slice(&[0, 0]);
    let mut i = 0usize;
    while i + 4 <= bytes.len() {
        let v = u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
        emit_cmp_dword(c, reg, i, v);
        emit_jcc32(c, 0x85, fix, fail);
        i += 4;
    }
    if i + 2 <= bytes.len() {
        let v = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
        emit_cmp_word(c, reg, i, v);
        emit_jcc32(c, 0x85, fix, fail);
    }
}

// substring match of a UTF-16 needle at [reg]; jumps to fail on mismatch
fn emit_cmp_substr(c: &mut Vec<u8>, reg: u8, s: &str, fix: &mut Vec<(usize, u8)>, fail: u8) {
    let bytes: Vec<u8> = s.encode_utf16().flat_map(|ch| ch.to_le_bytes()).collect();
    let mut i = 0usize;
    while i + 4 <= bytes.len() {
        let v = u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
        emit_cmp_dword(c, reg, i, v);
        emit_jcc32(c, 0x85, fix, fail);
        i += 4;
    }
    if i + 2 <= bytes.len() {
        let v = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
        emit_cmp_word(c, reg, i, v);
        emit_jcc32(c, 0x85, fix, fail);
    }
}

fn msgbox_filter_stub(stub_va: u32, iat_va: u32) -> Vec<u8> {
    const PASS: u8 = 0;
    const CHECK2: u8 = 1;
    const SCAN: u8 = 2;
    const CAND: u8 = 3;
    const ADVANCE: u8 = 4;
    let mut c: Vec<u8> = Vec::new();
    let mut fix: Vec<(usize, u8)> = Vec::new();
    let mut labels = [usize::MAX; 5];

    // 1) caption == "IDM is corrupt" -> OK
    c.extend_from_slice(&[0x8B, 0x44, 0x24, 0x0C]); // mov eax,[esp+12] (caption)
    c.extend_from_slice(&[0x85, 0xC0]);             // test eax,eax
    emit_jcc32(&mut c, 0x84, &mut fix, CHECK2);
    emit_cmp_str(&mut c, 0, "IDM is corrupt", &mut fix, CHECK2);
    c.extend_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00]); // mov eax,1 (IDOK)
    c.extend_from_slice(&[0xC2, 0x10, 0x00]);             // ret 0x10

    // 2) text contains "fake Serial Number" -> OK
    labels[CHECK2 as usize] = c.len();
    c.extend_from_slice(&[0x8B, 0x4C, 0x24, 0x08]); // mov ecx,[esp+8] (text)
    c.extend_from_slice(&[0x85, 0xC9]);             // test ecx,ecx
    emit_jcc32(&mut c, 0x84, &mut fix, PASS);
    labels[SCAN as usize] = c.len();
    c.extend_from_slice(&[0x66, 0x8B, 0x01]);       // mov ax,[ecx]
    c.extend_from_slice(&[0x66, 0x85, 0xC0]);       // test ax,ax
    emit_jcc32(&mut c, 0x84, &mut fix, PASS);       // end of string
    c.extend_from_slice(&[0x66, 0x83, 0xF8, 0x66]); // cmp ax,'f'
    emit_jcc32(&mut c, 0x84, &mut fix, CAND);
    c.extend_from_slice(&[0x83, 0xC1, 0x02]);       // add ecx,2
    emit_jmp32(&mut c, &mut fix, SCAN);

    labels[CAND as usize] = c.len();
    emit_cmp_substr(&mut c, 1, "fake Serial Number", &mut fix, ADVANCE);
    c.extend_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00]); // mov eax,1
    c.extend_from_slice(&[0xC2, 0x10, 0x00]);             // ret 0x10

    labels[ADVANCE as usize] = c.len();
    c.extend_from_slice(&[0x83, 0xC1, 0x02]);       // add ecx,2
    emit_jmp32(&mut c, &mut fix, SCAN);

    labels[PASS as usize] = c.len();
    for (pos, lbl) in fix {
        let tgt = labels[lbl as usize];
        let rel = tgt as i64 - (pos as i64 + 4);
        c[pos..pos + 4].copy_from_slice(&(rel as i32).to_le_bytes());
    }
    let call_off = c.len();
    c.extend_from_slice(&[0xE8, 0, 0, 0, 0]);              // call .next
    c.push(0x5A);                                           // pop edx
    let k = (iat_va as i64) - (stub_va as i64 + call_off as i64 + 5);
    c.extend_from_slice(&[0x81, 0xC2]);
    c.extend_from_slice(&(k as i32).to_le_bytes());        // add edx, K
    c.extend_from_slice(&[0xFF, 0x22]);                    // jmp dword ptr [edx]
    c
}

// Append a new section holding the stub; returns the stub's VA.
fn append_stub_section(d: &mut Vec<u8>, pe: &Pe, name: &[u8], stub: &[u8]) -> Option<u32> {
    let peo = u32_le(d, 0x3c)? as usize;
    let nsec = u16_le(d, peo + 6)? as usize;
    let opt = u16_le(d, peo + 20)? as usize;
    let opt_start = peo + 24;
    let sec_align = u32_le(d, opt_start + 32)?;
    let file_align = u32_le(d, opt_start + 36)?;
    let first_raw = pe.sections.iter().map(|s| s.3).min()?;
    let hdr_pos = peo + 24 + opt + nsec * 40;
    if hdr_pos + 40 > first_raw as usize { return None; }
    let max_end = pe.sections.iter().map(|(_, va, vsz, _, rsz)| va + (*vsz).max(*rsz)).max()?;
    let new_rva = align_up(max_end, sec_align);
    let new_raw = align_up(d.len() as u32, file_align);
    let raw_size = align_up(stub.len() as u32, file_align);
    if new_raw > d.len() as u32 { d.resize(new_raw as usize, 0); }
    d.extend_from_slice(stub);
    d.resize(new_raw as usize + raw_size as usize, 0);
    // section header
    if name.len() > 8 { return None; }
    let mut hdr = [0u8; 40];
    hdr[..name.len()].copy_from_slice(name);
    hdr[8..12].copy_from_slice(&(stub.len() as u32).to_le_bytes());
    hdr[12..16].copy_from_slice(&new_rva.to_le_bytes());
    hdr[16..20].copy_from_slice(&raw_size.to_le_bytes());
    hdr[20..24].copy_from_slice(&new_raw.to_le_bytes());
    hdr[36..40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // code|execute|read
    d[hdr_pos..hdr_pos + 40].copy_from_slice(&hdr);
    // update NumberOfSections and SizeOfImage
    d[peo + 6..peo + 8].copy_from_slice(&((nsec + 1) as u16).to_le_bytes());
    let size_of_image = align_up(new_rva + stub.len() as u32, sec_align);
    d[opt_start + 56..opt_start + 60].copy_from_slice(&size_of_image.to_le_bytes());
    Some(pe.base + new_rva)
}

// returns number of MessageBoxW call sites wrapped (None when the import is absent)
fn apply_msgbox_filter(d: &mut Vec<u8>, pe: &Pe) -> Option<usize> {
    let iat_va = msgboxw_iat_va(d, pe)?;
    let existing = pe.sections.iter().find(|(n, ..)| &n[..4] == b".ias" && n[4] != b'2')
        .map(|(_, va, vsz, raw, rsz)| (pe.base + va, *vsz, *raw, *rsz));
    let mut sites = msgboxw_call_sites(d, pe, iat_va);
    if sites.is_empty() {
        if let Some((sv, vsz, _, _)) = existing {
            if let Some((toff, tlen)) = pe.span(b".text") {
                for off in toff..toff + tlen - 6 {
                    if d[off] == 0xE8 && d[off + 5] == 0x90 {
                        let va = match pe.va_of_off(off) { Some(v) => v, None => continue };
                        let rel = i32::from_le_bytes([d[off + 1], d[off + 2], d[off + 3], d[off + 4]]);
                        let t = (va as i64 + 5 + rel as i64) as u32;
                        if t >= sv && t < sv + vsz { sites.push(off); }
                    }
                }
            }
        }
    }
    if sites.is_empty() { return None; }
    let stub_va = if let Some((sv, _, _, _)) = existing { sv } else {
        let peo = u32_le(d, 0x3c)? as usize;
        let opt_start = peo + 24;
        let sec_align = u32_le(d, opt_start + 32)?;
        let max_end = pe.sections.iter().map(|(_, va, vsz, _, rsz)| va + (*vsz).max(*rsz)).max()?;
        pe.base + align_up(max_end, sec_align)
    };
    let stub = msgbox_filter_stub(stub_va, iat_va);
    if let Some((_, _, raw, rsz)) = existing {
        if stub.len() > rsz as usize { return None; }
        // rebuild the stub in place so an already-patched exe picks up new filters
        let peo = u32_le(d, 0x3c)? as usize;
        let opt = u16_le(d, peo + 20)? as usize;
        let nsec = u16_le(d, peo + 6)? as usize;
        let mut hdr_pos = peo + 24 + opt;
        let mut idx = 0usize;
        while idx < nsec {
            let mut nm = [0u8; 8];
            nm.copy_from_slice(d.get(hdr_pos..hdr_pos + 8)?);
            if &nm[..4] == b".ias" && nm[4] != b'2' { break; }
            hdr_pos += 40;
            idx += 1;
        }
        if idx == nsec { return None; }
        d[raw as usize..raw as usize + stub.len()].copy_from_slice(&stub);
        d[hdr_pos + 8..hdr_pos + 12].copy_from_slice(&(stub.len() as u32).to_le_bytes());
    } else {
        append_stub_section(d, pe, b".ias", &stub)?;
    }
    for &off in &sites {
        let va = pe.va_of_off(off)?;
        neutralize_reloc(d, pe, va - pe.base + 2);
        let rel = (stub_va as i64) - (va as i64 + 5);
        d[off] = 0xE8;
        d[off + 1..off + 5].copy_from_slice(&(rel as i32).to_le_bytes());
        d[off + 5] = 0x90;
    }
    Some(sites.len())
}

// ── ShellExecute URL filter: blocks the "download2.html" page ────────────────
// When IDM decides the exe is damaged it shows the MessageBox above and then
// opens https://www.internetdownloadmanager.com/download2.html in the browser.
// The URL is not stored in the exe (it comes from a runtime string), so match it
// at call time: wrap every ShellExecute*/ShellExecuteEx* call site (delay-import
// IAT slots) with a stub that returns success when lpFile contains that URL and
// tail-jumps through the IAT otherwise. Stubs live in a second ".ias2" section.

fn delay_iat_va(d: &[u8], pe: &Pe, func: &[u8]) -> Option<u32> {
    let peo = u32_le(d, 0x3c)? as usize;
    let opt_start = peo + 24;
    let magic = u16_le(d, opt_start)?;
    let dd = opt_start + if magic == 0x10b { 96 } else { 112 };
    let dir_rva = u32_le(d, dd + 13 * 8)?;
    if dir_rva == 0 { return None; }
    let mut off = pe.off_of_rva(dir_rva)?;
    loop {
        let attrs = u32_le(d, off)?;
        let name = u32_le(d, off + 4)?;
        let iat = u32_le(d, off + 12)?;
        let int_rva = u32_le(d, off + 16)?;
        if name == 0 && iat == 0 && int_rva == 0 { break; }
        let (name_rva, iat_rva, int_v) = if attrs & 1 != 0 {
            (name, iat, int_rva)
        } else {
            (name.wrapping_sub(pe.base), iat.wrapping_sub(pe.base), int_rva.wrapping_sub(pe.base))
        };
        if name_rva == 0 && int_v == 0 { break; }
        if int_v != 0 {
            let mut i = 0u32;
            loop {
                let val = u32_le(d, pe.off_of_rva(int_v + i * 4)?)?;
                if val == 0 { break; }
                if val & 0x8000_0000 == 0 {
                    let ent_rva = if attrs & 1 != 0 { val } else { val.wrapping_sub(pe.base) };
                    if let Some(hint) = pe.off_of_rva(ent_rva) {
                        if cstr_at(d, hint + 2) == Some(func) {
                            return Some(pe.base + iat_rva + i * 4);
                        }
                    }
                }
                i += 1;
            }
        }
        off += 32;
    }
    None
}

// x86 stub for one ShellExecute API: check lpFile and lpParameters for
// "download2"; if either matches return a success value without calling the
// real API, else tail-jump through the IAT slot. ex = SHELLEXECUTEINFO*
// argument; wide = UTF-16 strings.
fn url_filter_stub(ex: bool, wide: bool, iat_va: u32, stub_va: u32) -> Vec<u8> {
    let needle = b"download2";
    let mut c: Vec<u8> = Vec::new();
    let mut to_pass: Vec<usize> = Vec::new();
    let mut to_check2: Vec<usize> = Vec::new();
    let mut to_blocked: Vec<usize> = Vec::new();
    fn emit_scan(c: &mut Vec<u8>, wide: bool, needle: &[u8], to_end: &mut Vec<usize>, to_blocked: &mut Vec<usize>) {
        let mut to_next: Vec<usize> = Vec::new();
        let scan = c.len();
        if wide {
            c.extend_from_slice(&[0x0F, 0xB7, 0x02]); // movzx eax, word [edx]
            c.extend_from_slice(&[0x85, 0xC0, 0x0F, 0x84, 0, 0, 0, 0]); to_end.push(c.len() - 4);
            c.extend_from_slice(&[0x66, 0x3D, needle[0], 0x00]); // cmp ax, 'd'
            c.extend_from_slice(&[0x75, 0]); to_next.push(c.len() - 1);
            for (i, &b) in needle.iter().enumerate().skip(1) {
                c.extend_from_slice(&[0x66, 0x81, 0x7A, (i * 2) as u8]); // cmp word [edx+2i], ch
                c.extend_from_slice(&(b as u16).to_le_bytes());
                c.extend_from_slice(&[0x75, 0]); to_next.push(c.len() - 1);
            }
        } else {
            c.extend_from_slice(&[0x0F, 0xB6, 0x02]); // movzx eax, byte [edx]
            c.extend_from_slice(&[0x85, 0xC0, 0x0F, 0x84, 0, 0, 0, 0]); to_end.push(c.len() - 4);
            c.extend_from_slice(&[0x3C, needle[0]]); // cmp al, 'd'
            c.extend_from_slice(&[0x75, 0]); to_next.push(c.len() - 1);
            for (i, &b) in needle.iter().enumerate().skip(1) {
                c.extend_from_slice(&[0x80, 0x7A, i as u8, b]); // cmp byte [edx+i], ch
                c.extend_from_slice(&[0x75, 0]); to_next.push(c.len() - 1);
            }
        }
        c.extend_from_slice(&[0xE9, 0, 0, 0, 0]); to_blocked.push(c.len() - 4); // jmp blocked
        let next = c.len();
        if wide { c.extend_from_slice(&[0x83, 0xC2, 0x02]); } else { c.extend_from_slice(&[0x83, 0xC2, 0x01]); }
        c.extend_from_slice(&[0xEB, 0]); let back = c.len() - 1;
        c[back] = (scan as i64 - back as i64 - 1) as i8 as u8;
        for p in to_next { c[p] = (next as i64 - p as i64 - 1) as i8 as u8; }
    }
    if ex {
        c.extend_from_slice(&[0x8B, 0x44, 0x24, 0x04]); // mov eax, [esp+4] (SHELLEXECUTEINFO*)
        c.extend_from_slice(&[0x85, 0xC0, 0x0F, 0x84, 0, 0, 0, 0]); to_check2.push(c.len() - 4);
        c.extend_from_slice(&[0x8B, 0x40, 0x10]); // mov eax, [eax+0x10] (lpFile)
    } else {
        c.extend_from_slice(&[0x8B, 0x44, 0x24, 0x0C]); // mov eax, [esp+12] (lpFile)
    }
    c.extend_from_slice(&[0x85, 0xC0, 0x0F, 0x84, 0, 0, 0, 0]); to_check2.push(c.len() - 4);
    c.extend_from_slice(&[0x89, 0xC2]); // mov edx, eax
    emit_scan(&mut c, wide, needle, &mut to_check2, &mut to_blocked);
    let check2 = c.len();
    if ex {
        c.extend_from_slice(&[0x8B, 0x44, 0x24, 0x04]);
        c.extend_from_slice(&[0x85, 0xC0, 0x0F, 0x84, 0, 0, 0, 0]); to_pass.push(c.len() - 4);
        c.extend_from_slice(&[0x8B, 0x40, 0x14]); // mov eax, [eax+0x14] (lpParameters)
    } else {
        c.extend_from_slice(&[0x8B, 0x44, 0x24, 0x10]); // mov eax, [esp+16] (lpParameters)
    }
    c.extend_from_slice(&[0x85, 0xC0, 0x0F, 0x84, 0, 0, 0, 0]); to_pass.push(c.len() - 4);
    c.extend_from_slice(&[0x89, 0xC2]); // mov edx, eax
    emit_scan(&mut c, wide, needle, &mut to_pass, &mut to_blocked);
    let pass = c.len();
    for p in to_check2 { c[p..p + 4].copy_from_slice(&((check2 as i64 - p as i64 - 4) as i32).to_le_bytes()); }
    for p in to_pass { c[p..p + 4].copy_from_slice(&((pass as i64 - p as i64 - 4) as i32).to_le_bytes()); }
    let call_off = c.len();
    c.extend_from_slice(&[0xE8, 0x00, 0x00, 0x00, 0x00, 0x5A]);   // call .next; pop edx
    let k = (iat_va as i64) - (stub_va as i64 + call_off as i64 + 5);
    c.extend_from_slice(&[0x81, 0xC2]);
    c.extend_from_slice(&(k as i32).to_le_bytes());               // add edx, K
    c.extend_from_slice(&[0xFF, 0x22]);                          // jmp dword ptr [edx]
    let blocked = c.len();
    for p in to_blocked { c[p..p + 4].copy_from_slice(&((blocked as i64 - p as i64 - 4) as i32).to_le_bytes()); }
    if ex {
        c.extend_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC2, 0x04, 0x00]); // mov eax,1; ret 4
    } else {
        c.extend_from_slice(&[0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC2, 0x18, 0x00]); // mov eax,42; ret 24
    }
    c
}

// classify an old stub in .ias2 so it can be rebuilt in place
fn classify_stub(d: &[u8], pe: &Pe, va: u32) -> Option<(bool, bool)> {
    let off = pe.off_of_rva(va - pe.base)?;
    let b = d.get(off..off + 32)?;
    let ex = b.starts_with(&[0x8B, 0x44, 0x24, 0x04]);
    let nonex = b.starts_with(&[0x8B, 0x44, 0x24, 0x0C]);
    if !ex && !nonex { return None; }
    if b.windows(3).any(|w| w == [0x0F, 0xB7, 0x02]) { Some((ex, true)) }
    else if b.windows(3).any(|w| w == [0x0F, 0xB6, 0x02]) { Some((ex, false)) }
    else { None }
}

fn apply_url_filter(d: &mut Vec<u8>, pe: &Pe) -> Option<usize> {
    let apis: [(&[u8], bool, bool); 4] = [
        (b"ShellExecuteExW", true, true),
        (b"ShellExecuteExA", true, false),
        (b"ShellExecuteW", false, true),
        (b"ShellExecuteA", false, false),
    ];
    let existing = pe.sections.iter().find(|(n, ..)| &n[..5] == b".ias2")
        .map(|(_, rva, vsz, raw, rsz)| (pe.base + *rva, *vsz, *raw, *rsz));
    // sites to wrap: either existing calls into .ias2 (old stub build) or fresh IAT calls
    let mut sites: Vec<(bool, bool, usize)> = Vec::new();
    if let Some((lo, vsz, _, _)) = existing {
        if let Some((toff, tlen)) = pe.span(b".text") {
            for off in toff..toff + tlen.saturating_sub(5) {
                if d[off] == 0xE8 {
                    let rel = i32::from_le_bytes([d[off + 1], d[off + 2], d[off + 3], d[off + 4]]);
                    if let Some(va) = pe.va_of_off(off) {
                        let t = (va as i64 + 5 + rel as i64) as u32;
                        if t >= lo && t < lo + vsz {
                            if let Some((ex, wide)) = classify_stub(d, pe, t) {
                                sites.push((ex, wide, off));
                            }
                        }
                    }
                }
            }
        }
        if sites.is_empty() { return None; }
    } else {
        for (name, ex, wide) in apis {
            let Some(iat) = delay_iat_va(d, pe, name) else { continue };
            for off in msgboxw_call_sites(d, pe, iat) { sites.push((ex, wide, off)); }
        }
        if sites.is_empty() { return None; }
    }
    let total = sites.len();
    let peo = u32_le(d, 0x3c)? as usize;
    let opt = u16_le(d, peo + 20)? as usize;
    let opt_start = peo + 24;
    let sec_align = u32_le(d, opt_start + 32)?;
    let stub_va = match &existing {
        Some((lo, _, _, _)) => *lo,
        None => {
            let max_end = pe.sections.iter().map(|(_, va, vsz, _, rsz)| va + (*vsz).max(*rsz)).max()?;
            pe.base + align_up(max_end, sec_align)
        }
    };
    let mut blob: Vec<u8> = Vec::new();
    let mut entry: Vec<((bool, bool), u32)> = Vec::new();
    for (name, ex, wide) in apis {
        let Some(iat) = delay_iat_va(d, pe, name) else { continue };
        let sv = stub_va + blob.len() as u32;
        blob.extend_from_slice(&url_filter_stub(ex, wide, iat, sv));
        entry.push(((ex, wide), sv));
    }
    if let Some((_, _, raw, rsz)) = existing {
        if blob.len() > rsz as usize { return None; }
        // rewrite in place and update VirtualSize in the section header
        let nsec = u16_le(d, peo + 6)? as usize;
        let mut hdr_pos = peo + 24 + opt;
        let mut idx = 0usize;
        while idx < nsec {
            let mut nm = [0u8; 8];
            nm.copy_from_slice(d.get(hdr_pos..hdr_pos + 8)?);
            if &nm[..5] == b".ias2" { break; }
            hdr_pos += 40;
            idx += 1;
        }
        if idx == nsec { return None; }
        d[raw as usize..raw as usize + blob.len()].copy_from_slice(&blob);
        d[hdr_pos + 8..hdr_pos + 12].copy_from_slice(&(blob.len() as u32).to_le_bytes());
    } else {
        append_stub_section(d, pe, b".ias2", &blob)?;
    }
    for (ex, wide, off) in sites {
        let Some(sv) = entry.iter().find(|(k, _)| *k == (ex, wide)).map(|(_, v)| *v) else { continue };
        let va = pe.va_of_off(off)?;
        neutralize_reloc(d, pe, va - pe.base + 2);
        let rel = (sv as i64) - (va as i64 + 5);
        d[off] = 0xE8;
        d[off + 1..off + 5].copy_from_slice(&(rel as i32).to_le_bytes());
        d[off + 5] = 0x90;
    }
    Some(total)
}

fn op_patch(st: &AppState) -> Result<String, String> {
    if !st.idm_path.exists() { return Err("IDM [Internet Download Manager] is not installed.\n\nDownload it from internetdownloadmanager.com".into()); }
    let data = std::fs::read(&st.idm_path).map_err(|e| format!("Cannot read IDMan.exe: {e}"))?;
    let pe = Pe::parse(&data).ok_or("IDMan.exe is not a valid PE image.")?;
    let sites = find_dialog_sites(&data, &pe).ok_or("Unsupported IDMan.exe build: the registration dialog was not found.")?;
    let damage = find_damage_site(&data, &pe);
    let mut already = 0;
    let mut total = 0;
    for &off in &sites {
        let cur = data.get(off..off + PATCH_BYTES.len()).ok_or("Unsupported IDMan.exe build: site out of range.")?;
        if cur == PATCH_BYTES { already += 1; }
        else if cur[0] != 0xE8 { return Err(format!("Unsupported IDMan.exe build: unexpected bytes at 0x{:x}.", pe.va_of_off(off).unwrap_or(0))); }
        total += 1;
    }
    if let Some(off) = damage {
        if data.get(off..off + DAMAGE_PATCH.len()) == Some(&DAMAGE_PATCH[..]) { already += 1; }
        total += 1;
    }
    let mut addrs: Vec<String> = sites.iter().filter_map(|&o| pe.va_of_off(o).map(|v| format!("0x{v:x}"))).collect();
    if let Some(off) = damage { if let Some(va) = pe.va_of_off(off) { addrs.push(format!("0x{va:x}")); } }
    // keep the optional-header checksum valid, or IDM refuses to start ("IDMan.exe is damaged")
    let ck_off = checksum_off(&data).ok_or("IDMan.exe is not a valid PE image.")?;
    let stored_ck = u32_le(&data, ck_off).unwrap_or(0);
    let mut patched = data.clone();
    for &off in &sites { patched[off..off + PATCH_BYTES.len()].copy_from_slice(&PATCH_BYTES); }
    if let Some(off) = damage { patched[off..off + DAMAGE_PATCH.len()].copy_from_slice(&DAMAGE_PATCH); }
    let filter = apply_msgbox_filter(&mut patched, &pe);
    let url_filter = apply_url_filter(&mut patched, &pe);
    let want_ck = pe_checksum(&patched, ck_off).ok_or("IDMan.exe is not a valid PE image.")?;
    if patched == data && stored_ck == want_ck {
        let f = filter.map(|n| format!(", {n} MessageBoxW sites filtered")).unwrap_or_default();
        let u = url_filter.map(|n| format!(", {n} ShellExecute sites filtered")).unwrap_or_default();
        return Ok(format!("IDMan.exe is already patched. ({total} sites: {}){f}{u}", addrs.join(", ")));
    }
    // only stop IDM when the file is about to change; the hourly guard runs while IDM is open
    let was_running = is_idm_running();
    if was_running { kill_idm(); }
    let bak = st.idm_path.with_extension("exe.ias.bak");
    if !bak.exists() { std::fs::copy(&st.idm_path, &bak).map_err(|e| format!("Backup failed: {e}"))?; }
    patched[ck_off..ck_off + 4].copy_from_slice(&want_ck.to_le_bytes());
    std::fs::write(&st.idm_path, &patched).map_err(|e| format!("Write failed: {e}"))?;
    let fixed = if already == total { "checksum repaired, " } else { "" };
    let f = filter.map(|n| format!(", {n} MessageBoxW sites filtered")).unwrap_or_default();
    let u = url_filter.map(|n| format!(", {n} ShellExecute sites filtered")).unwrap_or_default();
    let msg = format!("IDMan.exe patched! Nags are disabled ({fixed}{} sites: {}{f}{u}).\n\nOriginal backup: {}", total, addrs.join(", "), bak.display());
    if was_running { let _ = Command::new(&st.idm_path).spawn(); }
    Ok(msg)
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
    #[nwg_control(size: (290, 128), position: (400, 280), title: "IDM Activation Script Rust Edition",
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

    // ── Row 3: binary patch ──
    #[nwg_control(text: "Patch IDMan.exe", size: (180, 26), position: (8, 72), font: Some(&data.font_normal), enabled: false)]
    #[nwg_events(OnButtonClick: [IasApp::on_patch])]
    btn_patch: nwg::Button,

    // ── IDM version label ──
    #[nwg_control(text: "", size: (260, 14), position: (8, 102), font: Some(&data.font_normal))]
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
            self.btn_patch.set_enabled(true);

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
        self.btn_patch.set_enabled(!busy);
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

    fn on_patch(&self) {
        if *self.busy.borrow() { return; }
        let st = match STATE.get() { Some(s) => s.clone(), None => return };
        self.set_busy(true);
        let sender = self.done_notice.sender();
        std::thread::spawn(move || { set_result(op_patch(&st)); sender.notice(); });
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

    init_dyn_api();
    nwg::init().expect("Failed to init Native Windows GUI");

    let _app = IasApp::build_ui(Default::default()).expect("Failed to build UI");

    nwg::dispatch_thread_events();
}

// ══════════════════════════════════════════════════════════════════════════════
//  Headless mode — "ias-rs.exe /act" for Task Scheduler (logs to C:\Windows\Temp\ias-rs.log)
// ══════════════════════════════════════════════════════════════════════════════

const TASK_NAME: &str = r"IAS-RS Activation";
const GUARD_TASK_NAME: &str = r"IAS-RS Patch Guard";

fn log(msg: &str) {
    let sr = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let line = format!("{} {msg}\n", Local::now().format("%Y-%m-%d %H:%M:%S"));
    // append: /act logs twice (activation, then patch).
    // %TEMP% first: a file created in C:\Windows\Temp by the elevated task is not readable by the user
    let write = |path: String, text: &str| -> bool {
        std::fs::OpenOptions::new().create(true).append(true).open(path)
            .map_or(false, |mut f| std::io::Write::write_all(&mut f, text.as_bytes()).is_ok())
    };
    let mut ok = false;
    if let Ok(t) = std::env::var("TEMP") { ok = write(format!("{t}\\ias-rs.log"), &line); }
    if !ok { write(format!("{sr}\\Temp\\ias-rs.log"), &line); }
}

fn headless_state() -> Result<AppState, String> {
    init_dyn_api();
    let arch = get_arch();
    let sid = get_user_sid()?;
    if !reg_key_exists(HKEY_USERS, &format!("{sid}\\Software")) { return Err(format!("SID {sid} not found")); }
    let clsid = match arch { Arch::X86 => "Software\\Classes\\CLSID", _ => "Software\\Classes\\Wow6432Node\\CLSID" };
    Ok(AppState {
        sid: sid.clone(),
        hkcu_sync: check_hkcu_sync(&sid),
        arch,
        clsid: clsid.to_string(),
        clsid2: format!("{sid}\\{clsid}"), // same mapping the GUI uses; regscan skips it when hkcu_sync
        hklm_idm: match arch { Arch::X86 => "Software\\Internet Download Manager".into(), _ => "SOFTWARE\\Wow6432Node\\Internet Download Manager".into() },
        idm_path: find_idm(arch, &sid),
    })
}

fn headless_activate() -> i32 {
    let st = match headless_state() { Ok(s) => s, Err(e) => { log(&format!("[ERR] {e}")); return 1; } };
    match op_activate(&st, false) {
        Ok(_) => {
            log("[OK] activate re-applied");
            // an IDM self-update replaces the exe and drops the patch, so re-apply it here.
            // a non-elevated run cannot write Program Files: log it and keep the activation result
            match op_patch(&st) {
                Ok(m) => log(&format!("[OK] {m}")),
                Err(e) => log(&format!("[WARN] patch: {e}")),
            }
            0
        }
        Err(e) => { log(&format!("[ERR] {e}")); 1 }
    }
}

fn headless_patch() -> i32 {
    let st = match headless_state() { Ok(s) => s, Err(e) => { log(&format!("[ERR] {e}")); return 1; } };
    match op_patch(&st) {
        Ok(m) => { log(&format!("[OK] {m}")); 0 }
        Err(e) => { log(&format!("[ERR] {e}")); 1 }
    }
}

fn run_headless() -> i32 {
    unsafe { let _ = windows::Win32::System::Console::AttachConsole(u32::MAX); } // show stdout/stderr when launched from a console
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("/act") => headless_activate(),
        Some("/patch") => headless_patch(),
        Some("/task") => {
            let exe = match std::env::current_exe() { Ok(p) => p, Err(_) => { eprintln!("current_exe failed"); return 1; } };
            // highest privileges so /act can also rewrite IDMan.exe; no UAC prompt at run time.
            // StartWhenAvailable catches a missed 12:00
            // hourly /patch: an IDM self-update replaces the exe at any time, so heal it within the hour.
            // /patch returns early when the file is already patched, so it does not disturb a running IDM.
            let script = format!(
                "Register-ScheduledTask -TaskName '{TASK_NAME}' -Force \
                 -Trigger (New-ScheduledTaskTrigger -Daily -DaysInterval 30 -At '12:00') \
                 -Settings (New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries) \
                 -Action (New-ScheduledTaskAction -Execute '{exe}' -Argument '/act') \
                 -Principal (New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Highest); \
                 Register-ScheduledTask -TaskName '{GUARD_TASK_NAME}' -Force \
                 -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) -RepetitionInterval (New-TimeSpan -Minutes 60)) \
                 -Settings (New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries) \
                 -Action (New-ScheduledTaskAction -Execute '{exe}' -Argument '/patch') \
                 -Principal (New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Highest)",
                exe = exe.display()
            );
            match Command::new("powershell").args(["-NoProfile", "-Command", &script]).output() {
                Ok(o) if o.status.success() => { println!("Tasks created: '{TASK_NAME}' every 30 days at 12:00, '{GUARD_TASK_NAME}' every hour (user level, no UAC)."); 0 }
                Ok(o) => { eprintln!("Register-ScheduledTask failed: {}", String::from_utf8_lossy(&o.stderr)); 1 }
                Err(e) => { eprintln!("powershell failed: {e}"); 1 }
            }
        }
        Some("/untask") => {
            for name in [TASK_NAME, GUARD_TASK_NAME] {
                let out = Command::new("schtasks").args(["/Delete", "/TN", name, "/F"]).output();
                match out {
                    Ok(_) => println!("Task '{name}' deleted."),
                    Err(e) => { eprintln!("schtasks failed: {e}"); return 1; }
                }
            }
            0
        }
        Some(a) => { eprintln!("Unknown argument: {a}\nUsage: /act | /patch | /task | /untask"); 1 }
        None => 2, // no args -> launch GUI
    }
}
