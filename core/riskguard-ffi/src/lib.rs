use std::ffi::{CStr, CString};
use std::os::raw::c_char;

use chrono::Utc;
use riskguard_core::models::KeywordScope;
use riskguard_core::RiskGuardEngine;

/// Opaque FFI handle wrapping a `RiskGuardEngine` for Flutter / Android JNI / iOS Swift callers.
pub struct RiskGuardHandle {
    engine: RiskGuardEngine,
}

#[no_mangle]
pub unsafe extern "C" fn riskguard_open(
    db_path: *const c_char,
    seal_key_hex: *const c_char,
) -> *mut RiskGuardHandle {
    if db_path.is_null() || seal_key_hex.is_null() {
        return std::ptr::null_mut();
    }
    let Ok(path_str) = CStr::from_ptr(db_path).to_str() else {
        return std::ptr::null_mut();
    };
    let Ok(key_str) = CStr::from_ptr(seal_key_hex).to_str() else {
        return std::ptr::null_mut();
    };
    let key_bytes = key_str.as_bytes().to_vec();
    match RiskGuardEngine::open(path_str, key_bytes) {
        Ok(engine) => Box::into_raw(Box::new(RiskGuardHandle { engine })),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn riskguard_close(handle: *mut RiskGuardHandle) {
    if !handle.is_null() {
        drop(Box::from_raw(handle));
    }
}

#[no_mangle]
pub unsafe extern "C" fn riskguard_check_site_json(
    handle: *mut RiskGuardHandle,
    target: *const c_char,
) -> *mut c_char {
    if handle.is_null() || target.is_null() {
        return std::ptr::null_mut();
    }
    let handle = &*handle;
    let Ok(target_str) = CStr::from_ptr(target).to_str() else {
        return std::ptr::null_mut();
    };
    let out = match handle.engine.check_site(target_str, Utc::now()) {
        Ok(dec) => serde_json::to_string(&dec).unwrap_or_else(|_| "{}".to_string()),
        Err(e) => serde_json::json!({ "error": e.to_string() }).to_string(),
    };
    CString::new(out)
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub unsafe extern "C" fn riskguard_check_keywords_json(
    handle: *mut RiskGuardHandle,
    text: *const c_char,
) -> *mut c_char {
    if handle.is_null() || text.is_null() {
        return std::ptr::null_mut();
    }
    let handle = &*handle;
    let Ok(text_str) = CStr::from_ptr(text).to_str() else {
        return std::ptr::null_mut();
    };
    let out = match handle.engine.check_keywords(text_str, KeywordScope::All) {
        Ok(dec) => serde_json::to_string(&dec).unwrap_or_else(|_| "{}".to_string()),
        Err(e) => serde_json::json!({ "error": e.to_string() }).to_string(),
    };
    CString::new(out)
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub unsafe extern "C" fn riskguard_string_free(s: *mut c_char) {
    if !s.is_null() {
        drop(CString::from_raw(s));
    }
}
