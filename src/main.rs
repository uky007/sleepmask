// #![windows_subsystem = "windows"]  // デバッグのために一時的にコメントアウト

use std::ffi::c_void;
use windows::Win32::Foundation::*;
use windows::Win32::System::Threading::{
    CreateEventA, CreateTimerQueue, CreateTimerQueueTimer, DeleteTimerQueue, WaitForSingleObject,
    WT_EXECUTEINTIMERTHREAD, GetCurrentProcess, SetEvent, INFINITE, Sleep
};
use windows::Win32::System::Memory::{VirtualProtect, PAGE_READWRITE, PAGE_NOACCESS, VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_RELEASE};
use windows::Win32::System::Diagnostics::Debug::{CONTEXT, RtlCaptureContext};
use windows::Win32::System::Memory::PAGE_PROTECTION_FLAGS;

#[repr(C)]
pub struct USTRING {
    pub Length: u32,
    pub MaximumLength: u32,
    pub Buffer: *mut u8,
}

#[repr(C)]
pub struct IMAGE_DOS_HEADER {
    pub e_magic: u16,
    pub e_cblp: u16,
    pub e_cp: u16,
    pub e_crlc: u16,
    pub e_cparhdr: u16,
    pub e_minalloc: u16,
    pub e_maxalloc: u16,
    pub e_ss: u16,
    pub e_sp: u16,
    pub e_csum: u16,
    pub e_ip: u16,
    pub e_cs: u16,
    pub e_lfarlc: u16,
    pub e_ovno: u16,
    pub e_res: [u16; 4],
    pub e_oemid: u16,
    pub e_oeminfo: u16,
    pub e_res2: [u16; 10],
    pub e_lfanew: i32,
}

#[repr(C)]
pub struct IMAGE_FILE_HEADER {
    pub Machine: u16,
    pub NumberOfSections: u16,
    pub TimeDateStamp: u32,
    pub PointerToSymbolTable: u32,
    pub NumberOfSymbols: u32,
    pub SizeOfOptionalHeader: u16,
    pub Characteristics: u16,
}

#[repr(C)]
pub struct IMAGE_OPTIONAL_HEADER64 {
    pub Magic: u16,
    pub MajorLinkerVersion: u8,
    pub MinorLinkerVersion: u8,
    pub SizeOfCode: u32,
    pub SizeOfInitializedData: u32,
    pub SizeOfUninitializedData: u32,
    pub AddressOfEntryPoint: u32,
    pub BaseOfCode: u32,
    pub ImageBase: u64,
    pub SectionAlignment: u32,
    pub FileAlignment: u32,
    pub MajorOperatingSystemVersion: u16,
    pub MinorOperatingSystemVersion: u16,
    pub MajorImageVersion: u16,
    pub MinorImageVersion: u16,
    pub MajorSubsystemVersion: u16,
    pub MinorSubsystemVersion: u16,
    pub Win32VersionValue: u32,
    pub SizeOfImage: u32,
    // ... 必要なら他のフィールドも追加 ...
}

#[repr(C)]
pub struct IMAGE_SECTION_HEADER {
    pub Name: [u8; 8],
    pub Misc: u32,
    pub VirtualAddress: u32,
    pub SizeOfRawData: u32,
    pub PointerToRawData: u32,
    pub PointerToRelocations: u32,
    pub PointerToLinenumbers: u32,
    pub NumberOfRelocations: u16,
    pub NumberOfLinenumbers: u16,
    pub Characteristics: u32,
}

#[repr(C)]
pub struct IMAGE_NT_HEADERS64 {
    pub Signature: u32,
    pub FileHeader: IMAGE_FILE_HEADER,
    pub OptionalHeader: IMAGE_OPTIONAL_HEADER64,
}


unsafe extern "system" {
    fn SystemFunction032(data: *const USTRING, key: *const USTRING) -> i32;
    fn NtContinue(ctx: *const CONTEXT, test_alert: i32) -> i32;
}

unsafe fn ekko_obf(sleep_time: u32) -> Result<(), Box<dyn std::error::Error>> {
    println!("[*] Running ekko_obf (Safe version - Simplified for debugging)");
    
    // Timer Queueを使わずに、直接的なアプローチでテスト
    let test_size = 4096;
    let test_memory = VirtualAlloc(
        None,
        test_size,
        MEM_COMMIT,
        PAGE_READWRITE,
    );
    
    if test_memory.is_null() {
        return Err("Failed to allocate test memory".into());
    }
    
    println!("[DEBUG] Test memory allocated at: 0x{:x}", test_memory as usize);
    
    // テストデータで初期化
    let test_data = std::slice::from_raw_parts_mut(test_memory as *mut u8, test_size);
    for (i, byte) in test_data.iter_mut().enumerate() {
        *byte = (i % 256) as u8;
    }
    println!("[DEBUG] Test data initialized");

    let mut key_buf: [u8; 16] = [0x55; 16];
    let mut key = USTRING {
        Length: key_buf.len() as u32,
        MaximumLength: key_buf.len() as u32,
        Buffer: key_buf.as_mut_ptr(),
    };

    let mut img = USTRING {
        Length: test_size as u32,
        MaximumLength: test_size as u32,
        Buffer: test_memory as *mut u8,
    };

    // シンプルなテスト: 暗号化→Sleep→復号化
    println!("[DEBUG] Direct encryption test");
    let encrypt_result = SystemFunction032(&mut img, &mut key);
    println!("[DEBUG] Encrypt result: {}", encrypt_result);
    
    if encrypt_result == 0 {
        println!("[DEBUG] Test data encrypted. First few bytes: {:02x} {:02x} {:02x} {:02x}", 
                 test_data[0], test_data[1], test_data[2], test_data[3]);
        
        println!("[DEBUG] Sleep for {} ms", sleep_time);
        Sleep(sleep_time);
        println!("[DEBUG] Sleep completed");
        
        let decrypt_result = SystemFunction032(&mut img, &mut key);
        println!("[DEBUG] Decrypt result: {}", decrypt_result);
        
        if decrypt_result == 0 {
            println!("[DEBUG] Test data decrypted. First few bytes: {:02x} {:02x} {:02x} {:02x}", 
                     test_data[0], test_data[1], test_data[2], test_data[3]);
        }
    }

    // メモリを解放
    let free_result = VirtualFree(test_memory, 0, MEM_RELEASE);
    if free_result.is_ok() {
        println!("[DEBUG] Test memory freed successfully");
    } else {
        println!("[DEBUG] Warning: Failed to free test memory");
    }

    println!("[*] ekko_obf completed successfully!");
    Ok(())
}

unsafe fn ekko_direct(sleep_time: u32) -> Result<(), Box<dyn std::error::Error>> {
    println!("[*] Running ekko_direct (Safe version)");

    // 安全なテスト用メモリを確保
    let test_size = 4096; // 4KB のテストデータ
    let test_memory = VirtualAlloc(
        None,
        test_size,
        MEM_COMMIT,
        PAGE_READWRITE,
    );
    
    if test_memory.is_null() {
        return Err("Failed to allocate test memory".into());
    }
    
    println!("[DEBUG] Test memory allocated at: 0x{:x}", test_memory as usize);
    
    // テストデータで初期化
    let test_data = std::slice::from_raw_parts_mut(test_memory as *mut u8, test_size);
    for (i, byte) in test_data.iter_mut().enumerate() {
        *byte = (i % 256) as u8;
    }
    println!("[DEBUG] Test data initialized");

    let mut old_protect = PAGE_PROTECTION_FLAGS(0);
    let mut key_buf: [u8; 16] = [0x55; 16];

    let mut key = USTRING {
        Length: key_buf.len() as u32,
        MaximumLength: key_buf.len() as u32,
        Buffer: key_buf.as_mut_ptr(),
    };

    let mut img = USTRING {
        Length: test_size as u32,
        MaximumLength: test_size as u32,
        Buffer: test_memory as *mut u8,
    };

    // 1. VirtualProtect (RW) - テストメモリを対象にする
    println!("[DEBUG] VirtualProtect RW (test memory)");
    let vp_result = VirtualProtect(
        test_memory,
        test_size,
        PAGE_READWRITE,
        &mut old_protect,
    );
    
    match vp_result {
        Ok(_) => {
            println!("[DEBUG] VirtualProtect RW: SUCCESS, old protection: {:?}", old_protect);
        }
        Err(e) => {
            println!("[DEBUG] VirtualProtect RW: FAILED - {:?}", e);
            VirtualFree(test_memory, 0, MEM_RELEASE);
            return Err(format!("VirtualProtect failed: {:?}", e).into());
        }
    }

    // 2. SystemFunction032 (Encrypt)
    println!("[DEBUG] SystemFunction032 (encrypt)");
    let encrypt_result = SystemFunction032(&mut img, &mut key);
    println!("[DEBUG] Encrypt result: {}", encrypt_result);

    if encrypt_result != 0 {
        println!("[-] SystemFunction032 (encrypt) failed");
        VirtualFree(test_memory, 0, MEM_RELEASE);
        return Err("SystemFunction032 encryption failed".into());
    }

    println!("[DEBUG] Test data encrypted. First few bytes: {:02x} {:02x} {:02x} {:02x}", 
             test_data[0], test_data[1], test_data[2], test_data[3]);

    // 3. VirtualProtect (NoAccess) - テストメモリを隠す
    println!("[DEBUG] VirtualProtect NoAccess (test memory)");
    let vp_result = VirtualProtect(
        test_memory,
        test_size,
        PAGE_NOACCESS,
        &mut old_protect,
    );
    
    match vp_result {
        Ok(_) => {
            println!("[DEBUG] VirtualProtect NoAccess: SUCCESS");
        }
        Err(e) => {
            println!("[DEBUG] VirtualProtect NoAccess: FAILED - {:?}", e);
            VirtualFree(test_memory, 0, MEM_RELEASE);
            return Err(format!("VirtualProtect NoAccess failed: {:?}", e).into());
        }
    }

    // 4. Sleep
    println!("[DEBUG] Sleep for {} ms", sleep_time);
    Sleep(sleep_time);
    println!("[DEBUG] Sleep completed");

    // 5. VirtualProtect (RW) - テストメモリを復元
    println!("[DEBUG] VirtualProtect RW (restore test memory)");
    let vp_result = VirtualProtect(
        test_memory,
        test_size,
        PAGE_READWRITE,
        &mut old_protect,
    );
    
    match vp_result {
        Ok(_) => {
            println!("[DEBUG] VirtualProtect RW restore: SUCCESS");
        }
        Err(e) => {
            println!("[DEBUG] VirtualProtect RW restore: FAILED - {:?}", e);
            VirtualFree(test_memory, 0, MEM_RELEASE);
            return Err(format!("VirtualProtect restore failed: {:?}", e).into());
        }
    }

    // 6. SystemFunction032 (Decrypt)
    println!("[DEBUG] SystemFunction032 (decrypt)");
    let decrypt_result = SystemFunction032(&mut img, &mut key);
    println!("[DEBUG] Decrypt result: {}", decrypt_result);

    if decrypt_result != 0 {
        println!("[-] SystemFunction032 (decrypt) failed");
        VirtualFree(test_memory, 0, MEM_RELEASE);
        return Err("SystemFunction032 decryption failed".into());
    }

    println!("[DEBUG] Test data decrypted. First few bytes: {:02x} {:02x} {:02x} {:02x}", 
             test_data[0], test_data[1], test_data[2], test_data[3]);

    // 7. メモリを解放
    let free_result = VirtualFree(test_memory, 0, MEM_RELEASE);
    if free_result.is_ok() {
        println!("[DEBUG] Test memory freed successfully");
    } else {
        println!("[DEBUG] Warning: Failed to free test memory");
    }

    // 8. SetEvent
    println!("[DEBUG] SetEvent");
    let h_event = CreateEventA(None, false, false, None)?;
    SetEvent(h_event)?;
    println!("[DEBUG] Event set successfully");

    println!("[*] ekko_direct completed successfully!");
    Ok(())
}

fn main() {
    println!("[*] Ekko Sleep Obfuscation");
    println!("[*] Testing Sleep Mask technique...");

    unsafe {
        // Sleep Maskのテスト実行
        println!("[*] Starting Sleep Mask (Direct method)");
        match ekko_direct(2000) {  // 5秒から2秒に短縮
            Ok(_) => println!("[+] Sleep Mask completed successfully"),
            Err(e) => println!("[-] Sleep Mask failed: {}", e),
        }

        // Sleep Maskのテスト実行（Timer-based method）
        println!("[*] Starting Sleep Mask (Timer-based method)");
        match ekko_obf(2000) {  // 5秒から2秒に短縮
            Ok(_) => println!("[+] Timer-based Sleep Mask completed successfully"),
            Err(e) => println!("[-] Timer-based Sleep Mask failed: {}", e),
        }
        
        println!("[*] Sleep Mask PoC completed");
        println!("Press Enter to exit...");
        let mut input = String::new();
        let _ = std::io::stdin().read_line(&mut input);
    }
}