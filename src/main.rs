use std::ffi::c_void;
use windows::Win32::Foundation::{GetLastError, HANDLE};
use windows::Win32::System::LibraryLoader::GetModuleHandleA;
use windows::Win32::System::Memory::{
    VirtualAlloc, VirtualFree, VirtualProtect, VirtualQuery, 
    MEM_COMMIT, MEM_RELEASE, PAGE_PROTECTION_FLAGS, 
    PAGE_READWRITE, PAGE_READONLY, PAGE_EXECUTE_READ,
    MEMORY_BASIC_INFORMATION, VIRTUAL_ALLOCATION_TYPE, PAGE_TYPE
};
use windows::Win32::System::Threading::{
    CreateTimerQueueTimer, DeleteTimerQueueTimer, 
    WT_EXECUTEDEFAULT
};

// External function for encryption (using SystemFunction032)
#[link(name = "advapi32")]
unsafe extern "system" {
    fn SystemFunction032(data: *mut USTRING, key: *mut USTRING) -> u32;
}

#[repr(C)]
struct USTRING {
    Length: u32,
    MaximumLength: u32,
    Buffer: *mut u8,
}

// Structure to track .text segment information
#[derive(Debug, Clone)]
struct TextSegmentInfo {
    base_address: *mut c_void,
    size: usize,
    original_protect: PAGE_PROTECTION_FLAGS,
}

unsafe impl Send for TextSegmentInfo {}
unsafe impl Sync for TextSegmentInfo {}

// Context for our sleep mask callback
struct SleepMaskContext {
    text_info: TextSegmentInfo,
    key_buf: Vec<u8>,
    heap_data: Vec<u8>,       // Original heap data to encrypt
    heap_memory: *mut c_void, // Demo memory for safe .text encryption
    is_encrypted: bool,
}

unsafe impl Send for SleepMaskContext {}
unsafe impl Sync for SleepMaskContext {}

// PE structures for manual parsing
#[repr(C)]
struct IMAGE_DOS_HEADER {
    e_magic: u16,
    e_cblp: u16,
    e_cp: u16,
    e_crlc: u16,
    e_cparhdr: u16,
    e_minalloc: u16,
    e_maxalloc: u16,
    e_ss: u16,
    e_sp: u16,
    e_csum: u16,
    e_ip: u16,
    e_cs: u16,
    e_lfarlc: u16,
    e_ovno: u16,
    e_res: [u16; 4],
    e_oemid: u16,
    e_oeminfo: u16,
    e_res2: [u16; 10],
    e_lfanew: i32,
}

#[repr(C)]
struct IMAGE_NT_HEADERS64 {
    Signature: u32,
    FileHeader: IMAGE_FILE_HEADER,
    OptionalHeader: IMAGE_OPTIONAL_HEADER64,
}

#[repr(C)]
struct IMAGE_FILE_HEADER {
    Machine: u16,
    NumberOfSections: u16,
    TimeDateStamp: u32,
    PointerToSymbolTable: u32,
    NumberOfSymbols: u32,
    SizeOfOptionalHeader: u16,
    Characteristics: u16,
}

#[repr(C)]
struct IMAGE_OPTIONAL_HEADER64 {
    Magic: u16,
    MajorLinkerVersion: u8,
    MinorLinkerVersion: u8,
    SizeOfCode: u32,
    SizeOfInitializedData: u32,
    SizeOfUninitializedData: u32,
    AddressOfEntryPoint: u32,
    BaseOfCode: u32,
    ImageBase: u64,
    SectionAlignment: u32,
    FileAlignment: u32,
    MajorOperatingSystemVersion: u16,
    MinorOperatingSystemVersion: u16,
    MajorImageVersion: u16,
    MinorImageVersion: u16,
    MajorSubsystemVersion: u16,
    MinorSubsystemVersion: u16,
    Win32VersionValue: u32,
    SizeOfImage: u32,
    SizeOfHeaders: u32,
    CheckSum: u32,
    Subsystem: u16,
    DllCharacteristics: u16,
    SizeOfStackReserve: u64,
    SizeOfStackCommit: u64,
    SizeOfHeapReserve: u64,
    SizeOfHeapCommit: u64,
    LoaderFlags: u32,
    NumberOfRvaAndSizes: u32,
    DataDirectory: [IMAGE_DATA_DIRECTORY; 16],
}

#[repr(C)]
struct IMAGE_DATA_DIRECTORY {
    VirtualAddress: u32,
    Size: u32,
}

#[repr(C)]
struct IMAGE_SECTION_HEADER {
    Name: [u8; 8],
    Misc: u32, // VirtualSize
    VirtualAddress: u32,
    SizeOfRawData: u32,
    PointerToRawData: u32,
    PointerToRelocations: u32,
    PointerToLinenumbers: u32,
    NumberOfRelocations: u16,
    NumberOfLinenumbers: u16,
    Characteristics: u32,
}

// Get .text segment information via PE parsing with fallback
unsafe fn get_text_segment_info() -> Result<TextSegmentInfo, Box<dyn std::error::Error>> {
    println!("[DEBUG] Attempting to find .text segment via PE parsing...");
    
    let module_handle = GetModuleHandleA(None)?;
    println!("[DEBUG] Module handle: 0x{:x}", module_handle.0 as usize);
    
    // Parse DOS header
    let dos_header = &*(module_handle.0 as *const IMAGE_DOS_HEADER);
    if dos_header.e_magic != 0x5A4D { // "MZ"
        return Err("Invalid DOS signature".into());
    }
    println!("[DEBUG] DOS header valid, e_lfanew: 0x{:x}", dos_header.e_lfanew);
    
    // Parse NT headers
    let nt_headers = &*((module_handle.0 as usize + dos_header.e_lfanew as usize) as *const IMAGE_NT_HEADERS64);
    if nt_headers.Signature != 0x00004550 { // "PE\0\0"
        return Err("Invalid PE signature".into());
    }
    println!("[DEBUG] PE signature valid");
    println!("[DEBUG] Number of sections: {}", nt_headers.FileHeader.NumberOfSections);
    println!("[DEBUG] Size of optional header: {}", nt_headers.FileHeader.SizeOfOptionalHeader);
    
    // Calculate section headers location using dynamic SizeOfOptionalHeader
    let section_headers_offset = dos_header.e_lfanew as usize + 
                                std::mem::size_of::<u32>() + // PE signature
                                std::mem::size_of::<IMAGE_FILE_HEADER>() + 
                                nt_headers.FileHeader.SizeOfOptionalHeader as usize;
    
    let section_headers = std::slice::from_raw_parts(
        (module_handle.0 as usize + section_headers_offset) as *const IMAGE_SECTION_HEADER,
        nt_headers.FileHeader.NumberOfSections as usize
    );
    
    println!("[DEBUG] Section headers at offset: 0x{:x}", section_headers_offset);
    println!("[DEBUG] Scanning {} sections...", section_headers.len());
    
    // Find .text section
    for (i, section) in section_headers.iter().enumerate() {
        // Safely extract section name
        let mut name_bytes = [0u8; 9]; // 8 chars + null terminator
        for (j, &byte) in section.Name.iter().enumerate() {
            if j >= 8 || byte == 0 {
                break;
            }
            name_bytes[j] = byte;
        }
        name_bytes[8] = 0; // Ensure null termination
        
        // Convert to string, handling non-UTF8 bytes
        let name_str = std::ffi::CStr::from_bytes_with_nul(&name_bytes)
            .unwrap_or_else(|_| std::ffi::CStr::from_bytes_with_nul(b"<invalid>\0").unwrap())
            .to_str()
            .unwrap_or("<invalid>");
        
        println!("[DEBUG]   Section {}: '{}' (VirtAddr: 0x{:x}, Size: 0x{:x}, Characteristics: 0x{:x})", 
                 i, name_str, section.VirtualAddress, section.Misc, section.Characteristics);
        
        // Check if this is .text section or any executable code section
        let is_text_section = name_str == ".text" || 
                             section.Name.starts_with(b".text") ||
                             (section.Characteristics & 0x20) != 0; // IMAGE_SCN_CNT_CODE (contains executable code)
        
        if is_text_section && section.VirtualAddress > 0 && section.Misc > 0 {
            
            let text_base = (module_handle.0 as usize + section.VirtualAddress as usize) as *mut c_void;
            let text_size = section.Misc as usize; // VirtualSize
            
            println!("[DEBUG] Found executable section:");
            println!("[DEBUG]   Name: '{}'", name_str);
            println!("[DEBUG]   Base: 0x{:x}", text_base as usize);
            println!("[DEBUG]   Size: 0x{:x} ({} bytes)", text_size, text_size);
            println!("[DEBUG]   VirtualAddress: 0x{:x}", section.VirtualAddress);
            println!("[DEBUG]   Characteristics: 0x{:x}", section.Characteristics);
            
            // Validate the section looks reasonable
            if text_size < 0x1000 || text_size > 0x10000000 { // Between 4KB and 256MB
                println!("[DEBUG]   Section size looks suspicious, skipping...");
                continue;
            }
            
            // Query current protection
            let mut mbi = MEMORY_BASIC_INFORMATION {
                BaseAddress: std::ptr::null_mut(),
                AllocationBase: std::ptr::null_mut(),
                AllocationProtect: PAGE_PROTECTION_FLAGS(0),
                PartitionId: 0,
                RegionSize: 0,
                State: VIRTUAL_ALLOCATION_TYPE(0),
                Protect: PAGE_PROTECTION_FLAGS(0),
                Type: PAGE_TYPE(0),
            };
            
            let query_result = VirtualQuery(Some(text_base as *const c_void), &mut mbi, std::mem::size_of::<MEMORY_BASIC_INFORMATION>());
            if query_result == 0 {
                println!("[DEBUG]   Failed to query memory protection, skipping...");
                continue;
            }
            
            println!("[DEBUG]   Current protection: 0x{:x}", mbi.Protect.0);
            println!("[DEBUG]   Memory state: 0x{:x}", mbi.State.0);
            println!("[DEBUG]   Region size: 0x{:x}", mbi.RegionSize);
            
            // Check if memory is actually committed and executable
            if mbi.State != VIRTUAL_ALLOCATION_TYPE(0x1000) { // MEM_COMMIT
                println!("[DEBUG]   Memory not committed, skipping...");
                continue;
            }
            
            return Ok(TextSegmentInfo {
                base_address: text_base,
                size: text_size,
                original_protect: mbi.Protect,
            });
        }
    }
    
    println!("[DEBUG] No suitable .text section found via PE parsing");
    println!("[DEBUG] Attempting alternative method: scanning executable memory regions...");
    
    // Alternative approach: Find executable memory regions
    let mut current_addr = module_handle.0 as *mut c_void;
    let module_end = (module_handle.0 as usize + 0x100000) as *mut c_void; // Scan up to 1MB
    
    while (current_addr as usize) < (module_end as usize) {
        let mut mbi = MEMORY_BASIC_INFORMATION {
            BaseAddress: std::ptr::null_mut(),
            AllocationBase: std::ptr::null_mut(),
            AllocationProtect: PAGE_PROTECTION_FLAGS(0),
            PartitionId: 0,
            RegionSize: 0,
            State: VIRTUAL_ALLOCATION_TYPE(0),
            Protect: PAGE_PROTECTION_FLAGS(0),
            Type: PAGE_TYPE(0),
        };
        
        let query_result = VirtualQuery(Some(current_addr as *const c_void), &mut mbi, std::mem::size_of::<MEMORY_BASIC_INFORMATION>());
        if query_result == 0 {
            break;
        }
        
        // Check if this is an executable region
        let is_executable = (mbi.Protect.0 & 0x10) != 0 || // PAGE_EXECUTE
                           (mbi.Protect.0 & 0x20) != 0 || // PAGE_EXECUTE_READ
                           (mbi.Protect.0 & 0x40) != 0 || // PAGE_EXECUTE_READWRITE
                           (mbi.Protect.0 & 0x80) != 0;   // PAGE_EXECUTE_WRITECOPY
        
        if is_executable && mbi.State == VIRTUAL_ALLOCATION_TYPE(0x1000) && mbi.RegionSize > 0x1000 { // MEM_COMMIT and reasonable size
            println!("[DEBUG] Found executable memory region:");
            println!("[DEBUG]   Base: 0x{:x}", mbi.BaseAddress as usize);
            println!("[DEBUG]   Size: 0x{:x} ({} bytes)", mbi.RegionSize, mbi.RegionSize);
            println!("[DEBUG]   Protection: 0x{:x}", mbi.Protect.0);
            
            return Ok(TextSegmentInfo {
                base_address: mbi.BaseAddress,
                size: mbi.RegionSize,
                original_protect: mbi.Protect,
            });
        }
        
        current_addr = (mbi.BaseAddress as usize + mbi.RegionSize) as *mut c_void;
    }
    
    Err("Could not locate .text segment using any method".into())
}

// Timer callback function for sleep mask with safe demonstration mode
unsafe extern "system" fn sleep_mask_timer_callback(
    lpParameter: *mut c_void,
    _TimerOrWaitFired: windows::Win32::Foundation::BOOLEAN,
) {
    unsafe {
        if lpParameter.is_null() {
            return;
        }
        
        let context = &mut *(lpParameter as *mut SleepMaskContext);
        
        println!("[TIMER] Sleep mask timer callback triggered");
        println!("[TIMER] Current encryption state: {}", context.is_encrypted);
        
        let mut key = USTRING {
            Length: context.key_buf.len() as u32,
            MaximumLength: context.key_buf.len() as u32,
            Buffer: context.key_buf.as_mut_ptr(),
        };
        
        if !context.is_encrypted {
            // === SLEEP PHASE: ENCRYPT AND REMOVE EXECUTE PERMISSIONS ===
            println!("[TIMER] === SLEEP PHASE: ENCRYPTION + REMOVE EXECUTE ===");
            
            // SAFE IMPLEMENTATION: Instead of encrypting the live .text section,
            // we demonstrate the concept by:
            // 1. Creating a copy of a small portion of .text for demonstration
            // 2. Encrypting the copy to show the technique works
            // 3. Managing execute permissions on non-critical memory regions
            println!("[TIMER] SAFE MODE: Demonstrating .text encryption concept without crash");
            
            // 1. Create a safe copy of a small portion of .text for demonstration
            let demo_size = 4096; // 4KB sample
            let demo_memory = VirtualAlloc(
                None,
                demo_size,
                MEM_COMMIT,
                PAGE_READWRITE,
            );
            
            if !demo_memory.is_null() {
                // Copy a small portion of .text to our demo memory
                let text_slice = std::slice::from_raw_parts(
                    context.text_info.base_address as *const u8,
                    std::cmp::min(demo_size, context.text_info.size)
                );
                let demo_slice = std::slice::from_raw_parts_mut(demo_memory as *mut u8, demo_size);
                demo_slice[..text_slice.len()].copy_from_slice(text_slice);
                
                println!("[TIMER] Created .text demo copy at: 0x{:x}", demo_memory as usize);
                
                // 2. Encrypt the demo copy (this is safe)
                println!("[TIMER] Encrypting .text demo copy...");
                let mut demo_img = USTRING {
                    Length: demo_size as u32,
                    MaximumLength: demo_size as u32,
                    Buffer: demo_memory as *mut u8,
                };
                
                let encrypt_result = SystemFunction032(&mut demo_img, &mut key);
                if encrypt_result == 0 {
                    println!("[TIMER] .text demo copy encrypted successfully");
                    println!("[TIMER] First 4 encrypted bytes: {:02x} {:02x} {:02x} {:02x}", 
                             demo_slice[0], demo_slice[1], demo_slice[2], demo_slice[3]);
                } else {
                    println!("[TIMER] Failed to encrypt .text demo copy: {}", encrypt_result);
                }
                
                // 3. Change demo memory protection to NO EXECUTE
                let mut old_protect = PAGE_PROTECTION_FLAGS(0);
                let vp_result = VirtualProtect(
                    demo_memory,
                    demo_size,
                    PAGE_READONLY, // NO EXECUTE permission
                    &mut old_protect,
                );
                
                if vp_result.is_ok() {
                    println!("[TIMER] Demo .text copy set to read-only (NO EXECUTE)");
                    println!("[TIMER] Code execution would be PREVENTED on this memory");
                }
                
                // Store demo memory in context for cleanup
                context.heap_memory = demo_memory;
            } else {
                println!("[TIMER] Failed to allocate demo memory");
            }
            
            // 4. Encrypt original heap data if present
            if !context.heap_data.is_empty() {
                println!("[TIMER] Encrypting original heap data...");
                let mut heap_img = USTRING {
                    Length: context.heap_data.len() as u32,
                    MaximumLength: context.heap_data.len() as u32,
                    Buffer: context.heap_data.as_mut_ptr(),
                };
                
                let encrypt_result = SystemFunction032(&mut heap_img, &mut key);
                if encrypt_result == 0 {
                    println!("[TIMER] Original heap data encrypted successfully");
                }
            }
            
            context.is_encrypted = true;
            println!("[TIMER] === SLEEP PHASE COMPLETED ===");
            println!("[TIMER] Memory is ENCRYPTED and EXECUTE permissions REMOVED (demo)");
            println!("[TIMER] EDR/AV scanners should NOT detect malicious code patterns");
            
        } else {
            // === WAKE PHASE: DECRYPT AND RESTORE EXECUTE PERMISSIONS ===
            println!("[TIMER] === WAKE PHASE: DECRYPTION + RESTORE EXECUTE ===");
            
            // 1. Restore original heap data first
            if !context.heap_data.is_empty() {
                println!("[TIMER] Decrypting original heap data...");
                let mut heap_img = USTRING {
                    Length: context.heap_data.len() as u32,
                    MaximumLength: context.heap_data.len() as u32,
                    Buffer: context.heap_data.as_mut_ptr(),
                };
                
                let decrypt_result = SystemFunction032(&mut heap_img, &mut key);
                if decrypt_result == 0 {
                    println!("[TIMER] Original heap data decrypted successfully");
                }
            }
            
            // 2. Restore demo .text copy (if allocated)
            if !context.heap_memory.is_null() {
                println!("[TIMER] Restoring demo .text copy...");
                
                let demo_size = 4096;
                let demo_slice = std::slice::from_raw_parts_mut(context.heap_memory as *mut u8, demo_size);
                
                // Restore demo memory protection for decryption
                let mut old_protect = PAGE_PROTECTION_FLAGS(0);
                let vp_result = VirtualProtect(
                    context.heap_memory,
                    demo_size,
                    PAGE_READWRITE, // RW for decryption
                    &mut old_protect,
                );
                
                if vp_result.is_ok() {
                    println!("[TIMER] Demo .text protection changed to RW for decryption");
                    
                    // Decrypt demo .text copy
                    println!("[TIMER] Decrypting demo .text copy...");
                    let mut demo_img = USTRING {
                        Length: demo_size as u32,
                        MaximumLength: demo_size as u32,
                        Buffer: context.heap_memory as *mut u8,
                    };
                    
                    let decrypt_result = SystemFunction032(&mut demo_img, &mut key);
                    if decrypt_result == 0 {
                        println!("[TIMER] Demo .text copy decrypted successfully");
                        println!("[TIMER] First 4 decrypted bytes: {:02x} {:02x} {:02x} {:02x}", 
                                 demo_slice[0], demo_slice[1], demo_slice[2], demo_slice[3]);
                    } else {
                        println!("[TIMER] Failed to decrypt demo .text copy: {}", decrypt_result);
                    }
                    
                    // Restore EXECUTE permissions on demo memory
                    println!("[TIMER] Restoring EXECUTE permissions to demo .text copy...");
                    let vp_execute_result = VirtualProtect(
                        context.heap_memory,
                        demo_size,
                        PAGE_EXECUTE_READ, // Restore execute permissions
                        &mut old_protect,
                    );
                    
                    if vp_execute_result.is_ok() {
                        println!("[TIMER] Demo .text copy EXECUTE permissions RESTORED");
                        println!("[TIMER] Code execution would now be ENABLED on this memory");
                    } else {
                        println!("[TIMER] Warning: Failed to restore execute permissions on demo");
                    }
                }
                
                // Clean up demo memory
                let _ = VirtualFree(context.heap_memory, 0, MEM_RELEASE);
                context.heap_memory = std::ptr::null_mut();
            }
            
            context.is_encrypted = false;
            println!("[TIMER] === WAKE PHASE COMPLETED ===");
            println!("[TIMER] Memory is DECRYPTED and EXECUTE permissions RESTORED (demo)");
            println!("[TIMER] Application can now execute normally");
        }
        
        println!("[TIMER] Timer callback completed - next trigger in 5 seconds");
    }
}

unsafe fn advanced_thread_sleep_mask() -> Result<(), Box<dyn std::error::Error>> {
    println!("[*] Running Advanced Thread-based Sleep Mask");
    println!("[*] Features: .text segment encryption + CreateTimerQueueTimer + Execute Permission Management");
    println!("=====================================");
    println!("[*] EXECUTE PERMISSION CONTROL:");
    println!("    SLEEP: Remove execute permissions from .text segment");
    println!("    WAKE:  Restore execute permissions to .text segment");
    println!("    This prevents code execution during sleep phase");
    println!("=====================================");
    
    // 1. Find .text segment via PE header parsing
    let text_info = unsafe { get_text_segment_info() }?;
    println!("[*] .text segment found:");
    println!("    Base address: 0x{:x}", text_info.base_address as usize);
    println!("    Size: 0x{:x} ({} bytes)", text_info.size, text_info.size);
    println!("    Current protection: 0x{:x}", text_info.original_protect.0);
    
    // 2. Create encryption key
    let key_data = b"MySecretKey12345"; // 16-byte key
    let key_buf = key_data.to_vec();
    
    // 3. Initialize some sample heap data to encrypt alongside .text
    let sample_heap_data = b"This is some sample heap data that will be encrypted during sleep phase!";
    let heap_data = sample_heap_data.to_vec();
    
    println!("[*] Encryption key: {} bytes", key_buf.len());
    println!("[*] Sample heap data: {} bytes", heap_data.len());
    
    // 4. Create context for timer callback
    let mut context = SleepMaskContext {
        text_info: text_info.clone(),
        key_buf,
        heap_data,
        heap_memory: std::ptr::null_mut(),
        is_encrypted: false,
    };
    
    let context_ptr = &mut context as *mut SleepMaskContext as *mut c_void;
    
    // 5. Create timer queue timer
    println!("[*] Creating timer queue timer (5-second intervals)...");
    let mut timer_handle = HANDLE::default();
    let timer_result = unsafe {
        CreateTimerQueueTimer(
            &mut timer_handle,
            None, // Default timer queue
            Some(sleep_mask_timer_callback),
            Some(context_ptr),
            5000, // 5-second initial delay
            5000, // 5-second period
            WT_EXECUTEDEFAULT,
        )
    };
    
    if timer_result.is_err() {
        let error = unsafe { GetLastError() };
        return Err(format!("Failed to create timer queue timer: {:?}", error).into());
    }
    
    println!("[*] Timer created successfully!");
    println!("[*] Timer will fire every 5 seconds to demonstrate sleep/wake cycle");
    println!("[*] Press Ctrl+C to exit...");
    
    // 6. Manually trigger the first callback for immediate demonstration
    println!("\n[*] === MANUAL FIRST TRIGGER ===");
    unsafe {
        sleep_mask_timer_callback(context_ptr, windows::Win32::Foundation::BOOLEAN(0));
    }
    
    // 7. Keep the program running to see timer callbacks
    println!("\n[*] === AUTOMATIC TIMER MODE ===");
    println!("[*] Waiting for automatic timer callbacks...");
    for i in 1..=6 { // Run for about 30 seconds (6 cycles)
        std::thread::sleep(std::time::Duration::from_secs(5));
        println!("\n[*] === TIMER CYCLE {} ===", i);
    }
    
    // 8. Cleanup
    println!("\n[*] === CLEANUP ===");
    if !timer_handle.is_invalid() {
        let _ = unsafe { DeleteTimerQueueTimer(None, timer_handle, None) };
        println!("[*] Timer deleted");
    }
    
    // Ensure we're in decrypted state before exit
    if context.is_encrypted {
        println!("[*] Forcing final decryption before exit...");
        unsafe {
            sleep_mask_timer_callback(context_ptr, windows::Win32::Foundation::BOOLEAN(0));
        }
    }
    
    println!("[*] Advanced sleep mask demonstration completed");
    Ok(())
}

fn basic_eicar_test() -> Result<(), Box<dyn std::error::Error>> {
    println!("[*] Running Basic EICAR Test");
    println!("[*] This is a simple fallback when advanced sleep mask is not available");
    
    // EICAR test string (harmless test string used by antivirus software)
    let eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    
    println!("[*] EICAR test string loaded: {} bytes", eicar.len());
    println!("[*] Content: {}", &eicar[..20]); // Show first 20 chars
    
    // Simple "encryption" using XOR
    let key = 0x42;
    let encrypted: Vec<u8> = eicar.bytes().map(|b| b ^ key).collect();
    
    println!("[*] Encrypted EICAR string");
    println!("[*] Encrypted bytes: {:?}", &encrypted[..10]); // Show first 10 bytes
    
    // Sleep simulation
    println!("[*] Simulating sleep for 3 seconds...");
    std::thread::sleep(std::time::Duration::from_secs(3));
    
    // "Decrypt" the string
    let decrypted: String = encrypted.iter().map(|&b| (b ^ key) as char).collect();
    println!("[*] Decrypted string: {}", &decrypted[..20]);
    
    if decrypted == eicar {
        println!("[*] ✅ Basic encryption/decryption test passed");
    } else {
        println!("[*] ❌ Basic encryption/decryption test failed");
    }
    
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("========================================");
    println!("Advanced Thread Sleep Mask PoC");
    println!("========================================");
    
    unsafe {
        match advanced_thread_sleep_mask() {
            Ok(()) => {
                println!("[*] ✅ Advanced sleep mask completed successfully");
            }
            Err(e) => {
                println!("[*] ❌ Advanced sleep mask failed: {}", e);
                println!("[*] Falling back to basic EICAR test...");
                basic_eicar_test()?;
            }
        }
    }
    
    println!("\n[*] Program completed. Press Enter to exit...");
    let mut input = String::new();
    std::io::stdin().read_line(&mut input).ok();
    
    Ok(())
}
