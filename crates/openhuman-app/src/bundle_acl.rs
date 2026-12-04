//! Repair the DACL of the bundled-modules tree so tinybus's placement gate
//! admits it on Windows.
//!
//! tinybus refuses a module directory when any principal other than the
//! current user, Administrators, SYSTEM, TrustedInstaller or CREATOR OWNER
//! holds a write ACE, or when the directory's owner is none of those. A
//! portable extraction onto a data drive inherits that drive's permissive
//! root ACL (typically an `Authenticated Users` modify ACE), so a perfectly
//! good bundle is refused for where it sits and the loader falls back to a
//! release-cache download that offline or firewalled machines cannot do
//! (the loader treats a placement refusal as "nothing wrong with the bytes").
//!
//! This mirrors the repair tinybus itself applies to its user-owned release
//! cache, applied once, before the core registers the bundle: leave the tree
//! untouched when the gate already passes, otherwise set an owner-protected,
//! inheritable DACL (current user, SYSTEM, Administrators). Ownership is
//! never rewritten — that needs elevation the shell does not have, and an
//! untrusted owner is the rare case the release-cache fallback still covers.
//! Best effort: every failure logs and leaves the gate's verdict as is.

use std::mem::size_of_val;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

/// Harden the DACL of `dir` when tinybus's directory gate would refuse it.
pub fn repair_bundled_modules_acl(dir: &Path) {
    // FFI layouts: every field is part of the wire shape even where this
    // module never reads it, so silence the dead-field lint wholesale.
    #[allow(dead_code)]
    #[repr(C)]
    struct Acl {
        revision: u8,
        sbz1: u8,
        size: u16,
        ace_count: u16,
        sbz2: u16,
    }
    #[allow(dead_code)]
    #[repr(C)]
    struct AceHeader {
        ace_type: u8,
        ace_flags: u8,
        ace_size: u16,
    }
    #[allow(dead_code)]
    #[repr(C)]
    struct AccessAllowedAce {
        header: AceHeader,
        mask: u32,
        sid_start: u32,
    }
    #[allow(dead_code)]
    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut std::ffi::c_void,
        attributes: u32,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn GetNamedSecurityInfoW(
            name: *mut u16,
            object_type: u32,
            security_info: u32,
            owner: *mut *mut std::ffi::c_void,
            group: *mut *mut std::ffi::c_void,
            dacl: *mut *mut Acl,
            sacl: *mut *mut Acl,
            descriptor: *mut *mut std::ffi::c_void,
        ) -> u32;
        fn SetNamedSecurityInfoW(
            name: *mut u16,
            object_type: u32,
            security_info: u32,
            owner: *mut std::ffi::c_void,
            group: *mut std::ffi::c_void,
            dacl: *mut Acl,
            sacl: *mut Acl,
        ) -> u32;
        fn GetAce(acl: *const Acl, index: u32, ace: *mut *mut std::ffi::c_void) -> i32;
        fn EqualSid(first: *const std::ffi::c_void, second: *const std::ffi::c_void) -> i32;
        fn CreateWellKnownSid(
            kind: u32,
            domain: *const std::ffi::c_void,
            sid: *mut std::ffi::c_void,
            size: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(
            sid: *const std::ffi::c_void,
            string: *mut *mut u16,
        ) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl: *const u16,
            revision: u32,
            descriptor: *mut *mut std::ffi::c_void,
            length: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            descriptor: *const std::ffi::c_void,
            present: *mut i32,
            dacl: *mut *mut Acl,
            defaulted: *mut i32,
        ) -> i32;
        fn OpenProcessToken(
            process: *mut std::ffi::c_void,
            access: u32,
            token: *mut *mut std::ffi::c_void,
        ) -> i32;
        fn GetTokenInformation(
            token: *mut std::ffi::c_void,
            class: u32,
            information: *mut std::ffi::c_void,
            length: u32,
            returned_length: *mut u32,
        ) -> i32;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(memory: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
        fn GetCurrentProcess() -> *mut std::ffi::c_void;
        fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
    }

    const SE_FILE_OBJECT: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x1;
    const DACL_SECURITY_INFORMATION: u32 = 0x4;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    const SDDL_REVISION_1: u32 = 1;
    const WIN_CREATOR_OWNER_SID: u32 = 3;
    const WIN_LOCAL_SYSTEM_SID: u32 = 22;
    const WIN_BUILTIN_ADMINISTRATORS_SID: u32 = 26;
    const TOKEN_QUERY: u32 = 0x8;
    const TOKEN_USER: u32 = 1;
    // Write data, append, write EA, write attributes, delete child, delete,
    // WRITE_DAC, WRITE_OWNER, GENERIC_WRITE, GENERIC_ALL — the same mask the
    // tinybus gate counts as "can rewrite this object".
    const WRITE_MASK: u32 = 0x2
        | 0x4
        | 0x10
        | 0x40
        | 0x100
        | 0x1_0000
        | 0x4_0000
        | 0x8_0000
        | 0x1000_0000
        | 0x4000_0000;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const INHERIT_ONLY_ACE: u8 = 0x08;

    // `S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464`
    // (NT SERVICE\TrustedInstaller). A service SID has no CreateWellKnownSid
    // kind, so it is built from its fixed value: revision 1, six
    // sub-authorities, NT authority 5, each sub-authority little-endian, then
    // the whole byte string viewed as aligned `u32`s — the same encoding the
    // tinybus gate uses, which `EqualSid` compares byte for byte.
    fn trusted_installer_sid() -> Vec<u32> {
        let mut bytes = vec![1u8, 6, 0, 0, 0, 0, 0, 5];
        for value in [
            956_008_885u32,
            3_418_522_649,
            1_831_038_044,
            1_853_292_631,
            2_271_478_464,
        ] {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        bytes
            .chunks_exact(4)
            .map(|chunk| u32::from_ne_bytes(chunk.try_into().expect("aligned 4-byte chunk")))
            .collect()
    }

    let log_uninspectable = || {
        log::warn!(
            "[bundle-acl] bundled-modules ACL could not be inspected; the module gate will decide for itself"
        );
    };

    let mut wide_dir = dir.as_os_str().encode_wide().chain([0]).collect::<Vec<_>>();
    let mut owner = std::ptr::null_mut();
    let mut dacl = std::ptr::null_mut();
    let mut descriptor = std::ptr::null_mut();
    let status = unsafe {
        GetNamedSecurityInfoW(
            wide_dir.as_mut_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 || descriptor.is_null() || owner.is_null() {
        if !descriptor.is_null() {
            unsafe { LocalFree(descriptor) };
        }
        log_uninspectable();
        return;
    }

    let outcome = (|| {
        let mut admin_sid = [0u32; 17];
        let mut system_sid = [0u32; 17];
        let mut creator_owner_sid = [0u32; 17];
        let mut admin_len = size_of_val(&admin_sid) as u32;
        let mut system_len = size_of_val(&system_sid) as u32;
        let mut creator_owner_len = size_of_val(&creator_owner_sid) as u32;
        if unsafe {
            CreateWellKnownSid(
                WIN_BUILTIN_ADMINISTRATORS_SID,
                std::ptr::null(),
                admin_sid.as_mut_ptr().cast(),
                &mut admin_len,
            )
        } == 0
            || unsafe {
                CreateWellKnownSid(
                    WIN_LOCAL_SYSTEM_SID,
                    std::ptr::null(),
                    system_sid.as_mut_ptr().cast(),
                    &mut system_len,
                )
            } == 0
            || unsafe {
                CreateWellKnownSid(
                    WIN_CREATOR_OWNER_SID,
                    std::ptr::null(),
                    creator_owner_sid.as_mut_ptr().cast(),
                    &mut creator_owner_len,
                )
            } == 0
        {
            return None;
        }
        let trusted_installer = trusted_installer_sid();
        let trusted_installer = trusted_installer.as_ptr().cast::<std::ffi::c_void>();

        let mut token = std::ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return None;
        }
        let mut user_len = 0;
        unsafe { GetTokenInformation(token, TOKEN_USER, std::ptr::null_mut(), 0, &mut user_len) };
        if (user_len as usize) < std::mem::size_of::<SidAndAttributes>() {
            unsafe { CloseHandle(token) };
            return None;
        }
        let mut user = vec![0usize; (user_len as usize).div_ceil(std::mem::size_of::<usize>())];
        let user_read = unsafe {
            GetTokenInformation(
                token,
                TOKEN_USER,
                user.as_mut_ptr().cast(),
                user_len,
                &mut user_len,
            )
        };
        unsafe { CloseHandle(token) };
        if user_read == 0 {
            return None;
        }
        let user_sid = unsafe { (*user.as_ptr().cast::<SidAndAttributes>()).sid };
        if user_sid.is_null() {
            return None;
        }

        // An owner can rewrite the DACL even without an explicit write ACE, so
        // an owner we cannot trust must stay for the release-cache fallback.
        let owner_trusted = unsafe { EqualSid(owner, user_sid) } != 0
            || unsafe { EqualSid(owner, admin_sid.as_ptr().cast()) } != 0
            || unsafe { EqualSid(owner, system_sid.as_ptr().cast()) } != 0
            || unsafe { EqualSid(owner, trusted_installer) } != 0;
        if !owner_trusted {
            log::warn!(
                "[bundle-acl] bundled-modules is owned by another user; leaving it for the release-cache fallback"
            );
            return Some(false);
        }

        // A NULL DACL grants everyone everything, exactly as the gate says:
        // "writable by another user" — the case this repair exists for.
        let mut refused = true;
        if let Some(dacl) = unsafe { dacl.as_ref() } {
            refused = false;
            for index in 0..u32::from(dacl.ace_count) {
                let mut ace = std::ptr::null_mut();
                if unsafe { GetAce(dacl, index, &mut ace) } == 0 || ace.is_null() {
                    return None;
                }
                let ace = ace.cast::<AccessAllowedAce>();
                let ace_type = unsafe { (*ace).header.ace_type };
                let ace_flags = unsafe { (*ace).header.ace_flags };
                let mask = unsafe { (*ace).mask };
                let sid = unsafe { std::ptr::addr_of!((*ace).sid_start) }.cast();
                let principal_trusted = unsafe { EqualSid(sid, user_sid) } != 0
                    || unsafe { EqualSid(sid, admin_sid.as_ptr().cast()) } != 0
                    || unsafe { EqualSid(sid, system_sid.as_ptr().cast()) } != 0
                    || unsafe { EqualSid(sid, trusted_installer) } != 0
                    // CREATOR OWNER is an inheritable placeholder for each
                    // child's real owner; the child files are checked against
                    // their own ACL too, so the gate accepts it on the parent.
                    || unsafe { EqualSid(sid, creator_owner_sid.as_ptr().cast()) } != 0;
                if ace_type == ACCESS_ALLOWED_ACE_TYPE
                    && ace_flags & INHERIT_ONLY_ACE == 0
                    && mask & WRITE_MASK != 0
                    && !principal_trusted
                {
                    refused = true;
                    break;
                }
            }
        }
        if !refused {
            log::info!(
                "[bundle-acl] bundled-modules already passes the module gate; ACL untouched"
            );
            return Some(false);
        }

        let mut user_sid_string = std::ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(user_sid, &mut user_sid_string) } == 0
            || user_sid_string.is_null()
        {
            return None;
        }
        let user_string = unsafe {
            let mut end = user_sid_string;
            while *end != 0 {
                end = end.add(1);
            }
            let len = end.offset_from(user_sid_string) as usize;
            String::from_utf16_lossy(std::slice::from_raw_parts(user_sid_string, len))
        };
        unsafe { LocalFree(user_sid_string.cast()) };
        // Owner-only, inheritance-protected: full control for the current
        // user, SYSTEM and Administrators; nothing inherited from the drive
        // root. (OI)(CI) lets the new DACL flow to the staged module files.
        let sddl = format!("D:P(A;OICI;FA;;;{user_string})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        let wide_sddl: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
        let mut sddl_descriptor = std::ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sddl_descriptor,
                std::ptr::null_mut(),
            )
        } == 0
            || sddl_descriptor.is_null()
        {
            return None;
        }
        let mut present = 0;
        let mut new_dacl = std::ptr::null_mut();
        let mut defaulted = 0;
        let dacl_read = unsafe {
            GetSecurityDescriptorDacl(
                sddl_descriptor,
                &mut present,
                &mut new_dacl,
                &mut defaulted,
            )
        };
        let set_status = if dacl_read != 0 && present != 0 && !new_dacl.is_null() {
            unsafe {
                SetNamedSecurityInfoW(
                    wide_dir.as_mut_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    new_dacl,
                    std::ptr::null_mut(),
                )
            }
        } else {
            1
        };
        unsafe { LocalFree(sddl_descriptor) };
        if set_status != 0 {
            log::warn!(
                "[bundle-acl] failed to rewrite the bundled-modules DACL (status {set_status}); the module gate will decide for itself"
            );
            return Some(false);
        }
        log::info!(
            "[bundle-acl] repaired the bundled-modules DACL (owner-only, protected, inheritable) so the module gate admits the bundle"
        );
        Some(true)
    })();

    unsafe { LocalFree(descriptor) };
    if outcome.is_none() {
        log_uninspectable();
    }
}
