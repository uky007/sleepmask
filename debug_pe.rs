// PE Header Debug Analysis Tool
// This is a debug module to analyze PE structure issues

use std::ffi::c_void;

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

unsafe extern "system" {
    fn GetModuleHandleA(lpModuleName: *const i8) -> *mut c_void;
}

pub unsafe fn debug_pe_structure() {
    println!("=== PE STRUCTURE DEBUG ANALYSIS ===");
    
    let module_handle = GetModuleHandleA(std::ptr::null());
    if module_handle.is_null() {
        println!("[-] Failed to get module handle");
        return;
    }
    
    println!("[DEBUG] Module handle: 0x{:x}", module_handle as usize);
    
    // 1. DOS Header Analysis
    let dos_header = &*(module_handle as *const IMAGE_DOS_HEADER);
    println!("[DEBUG] DOS Header:");
    println!("  e_magic: 0x{:04x} ({})", dos_header.e_magic, 
             if dos_header.e_magic == 0x5A4D { "MZ - Valid" } else { "Invalid" });
    println!("  e_lfanew: 0x{:08x} ({})", dos_header.e_lfanew, dos_header.e_lfanew);
    
    if dos_header.e_magic != 0x5A4D {
        println!("[-] Invalid DOS header magic");
        return;
    }
    
    // 2. NT Headers location
    let nt_headers_addr = module_handle as usize + dos_header.e_lfanew as usize;
    println!("[DEBUG] NT Headers address: 0x{:x}", nt_headers_addr);
    
    // 3. NT Signature
    let nt_signature = &*(nt_headers_addr as *const u32);
    println!("[DEBUG] NT Signature: 0x{:08x} ({})", *nt_signature,
             if *nt_signature == 0x4550 { "PE - Valid" } else { "Invalid" });
    
    if *nt_signature != 0x4550 {
        println!("[-] Invalid NT signature");
        return;
    }
    
    // 4. File Header
    let file_header_addr = nt_headers_addr + std::mem::size_of::<u32>();
    let file_header = &*(file_header_addr as *const IMAGE_FILE_HEADER);
    println!("[DEBUG] File Header:");
    println!("  Machine: 0x{:04x}", file_header.Machine);
    println!("  NumberOfSections: {}", file_header.NumberOfSections);
    println!("  SizeOfOptionalHeader: {}", file_header.SizeOfOptionalHeader);
    
    // 5. Calculate sections location
    let sections_addr = file_header_addr + 
                       std::mem::size_of::<IMAGE_FILE_HEADER>() +
                       file_header.SizeOfOptionalHeader as usize;
    
    println!("[DEBUG] Sections start address: 0x{:x}", sections_addr);
    println!("[DEBUG] Section header size: {}", std::mem::size_of::<IMAGE_SECTION_HEADER>());
    
    // 6. Enumerate all sections
    println!("[DEBUG] === SECTION ENUMERATION ===");
    for i in 0..file_header.NumberOfSections {
        let section_addr = sections_addr + (i as usize * std::mem::size_of::<IMAGE_SECTION_HEADER>());
        let section = &*(section_addr as *const IMAGE_SECTION_HEADER);
        
        // Convert section name to string
        let name_bytes = &section.Name;
        let name_len = name_bytes.iter().position(|&b| b == 0).unwrap_or(8);
        let name_str = String::from_utf8_lossy(&name_bytes[..name_len]);
        
        println!("[DEBUG] Section {}: '{}'", i, name_str);
        println!("  VirtualAddress: 0x{:08x}", section.VirtualAddress);
        println!("  VirtualSize: 0x{:08x} ({} bytes)", section.Misc, section.Misc);
        println!("  SizeOfRawData: 0x{:08x} ({} bytes)", section.SizeOfRawData, section.SizeOfRawData);
        println!("  Characteristics: 0x{:08x}", section.Characteristics);
        
        // Check if this could be .text
        if name_str.starts_with(".text") || name_str == ".text" {
            println!("  >>> FOUND .TEXT SECTION <<<");
            let text_base = (module_handle as usize + section.VirtualAddress as usize) as *mut c_void;
            println!("  Calculated base address: 0x{:x}", text_base as usize);
            
            // Show first few bytes
            if section.Misc > 0 {
                let text_ptr = text_base as *const u8;
                let bytes = std::slice::from_raw_parts(text_ptr, std::cmp::min(16, section.Misc as usize));
                print!("  First 16 bytes: ");
                for &b in bytes {
                    print!("{:02x} ", b);
                }
                println!();
            }
        }
        println!();
    }
    
    println!("=== PE STRUCTURE DEBUG COMPLETED ===");
}
