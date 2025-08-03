# Sleep Mask - Memory Evasion Technique

A Rust implementation of the Sleep Mask technique for evading memory scanners and EDR (Endpoint Detection and Response) systems during process sleep periods.

## Overview

Sleep Mask is an advanced evasion technique that encrypts and masks process memory during sleep periods, making it significantly harder for security tools to detect malicious content through memory scanning. This implementation demonstrates the effectiveness of the technique using EICAR test strings.

## Features

- **Memory Encryption**: Uses Windows `SystemFunction032` (RC4) for runtime memory encryption
- **Memory Protection**: Applies `PAGE_NOACCESS` protection during sleep periods
- **XOR Obfuscation**: Compile-time string obfuscation with runtime deobfuscation
- **EICAR Testing**: Uses industry-standard EICAR test strings to validate evasion effectiveness
- **Multiple Sleep Methods**: Implements both direct sleep and timer-based approaches
- **Continuous Testing**: Infinite loop mode for extended memory scanner evasion analysis

## Technical Details

### Sleep Mask Process

1. **Encryption Phase**
   - Encrypt sensitive memory regions using RC4 (SystemFunction032)
   - Apply `PAGE_NOACCESS` memory protection
   - Enter sleep state

2. **Sleep Phase**
   - Memory is encrypted and inaccessible
   - Memory scanners cannot read the protected regions
   - Process appears benign to EDR systems

3. **Restoration Phase**
   - Restore memory protection to `PAGE_READWRITE`
   - Decrypt memory regions
   - Resume normal execution

### EICAR Test Integration

The implementation includes EICAR (European Institute for Computer Antivirus Research) test strings to validate evasion effectiveness:

- **Compile-time Obfuscation**: EICAR strings are XOR-encoded with key `0x42`
- **Runtime Deobfuscation**: Strings are decoded during execution
- **Memory Masking**: EICAR content is masked during sleep periods
- **Detection Validation**: Alternates between visible and masked states for testing

## Demonstration

The following screenshots demonstrate the effectiveness of the Sleep Mask technique:

### EICAR String Visible in Memory
![EICAR Visible](sleepmask_eicar_visible.png)
*Figure 1: EICAR test string visible in heap memory during normal execution. Memory scanners can detect the malicious signature.*

### EICAR String Masked in Memory
![EICAR Masked](sleepmask_eicar_masking.png)
*Figure 2: EICAR test string encrypted and masked in heap memory during sleep phase. Memory scanners cannot detect the obfuscated content.*

These screenshots show the stark difference between the visible and masked states, demonstrating how Sleep Mask effectively evades memory-based detection mechanisms.

## Build Requirements

- **Rust**: Latest stable version
- **Target Platform**: Windows (x64)
- **Dependencies**: 
  - `windows` crate (v0.56)
  - `winapi` crate (v0.3.9)

## Building

```bash
# Clone the repository
git clone https://github.com/uky007/sleepmask.git
cd sleepmask

# Build the project
cargo build --release --target x86_64-pc-windows-gnu

# Run the executable
cargo run --release --target x86_64-pc-windows-gnu
```

## Usage

### Basic Sleep Mask Test

The program automatically runs through multiple test phases:

1. **Direct Sleep Mask**: Tests basic memory encryption/decryption
2. **Timer-based Sleep Mask**: Tests timer queue-based sleep masking
3. **EICAR Infinite Loop**: Continuous memory scanner evasion test

### Test Phases

```
Phase 1: PLAIN EICAR (4 minutes)
├── EICAR strings visible in memory
├── Memory scanners WILL detect
└── Simulates normal malware behavior

Phase 2: MASKED EICAR (4 minutes)  
├── EICAR strings encrypted and protected
├── Memory scanners CANNOT detect
└── Demonstrates evasion effectiveness
```

## Security Research Disclaimer

⚠️ **IMPORTANT**: This tool is designed for legitimate security research, penetration testing, and educational purposes only.

- **Educational Use**: Understanding memory evasion techniques
- **Red Team Operations**: Authorized penetration testing
- **Blue Team Training**: Developing detection capabilities
- **Security Research**: Academic and professional research

**DO NOT** use this tool for malicious purposes or unauthorized access to computer systems.

## Detection and Mitigation

### For Blue Teams

Security professionals can use this tool to:

- **Test EDR Capabilities**: Validate memory scanning effectiveness
- **Develop Signatures**: Create detection rules for sleep masking
- **Improve Monitoring**: Enhance behavioral analysis techniques

### Detection Strategies

- Monitor for unusual memory protection changes
- Detect RC4/SystemFunction032 usage patterns
- Analyze timer queue manipulations
- Behavioral analysis of sleep patterns

## Technical Implementation

### Core Functions

- `ekko_direct()`: Direct memory masking implementation
- `ekko_obf()`: Timer-based masking approach  
- `test_eicar_with_sleep_mask_infinite()`: Continuous evasion testing

### Windows APIs Used

- `SystemFunction032`: RC4 encryption/decryption
- `VirtualProtect`: Memory protection manipulation
- `VirtualAlloc/VirtualFree`: Memory management
- `CreateTimerQueue`: Timer-based sleep implementation

## Contributing

1. Fork the repository
2. Create a feature branch
3. Implement your changes
4. Add appropriate tests
5. Submit a pull request

Please ensure all contributions maintain the educational and research focus of this project.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Acknowledgments

- Windows API documentation and research community
- EICAR organization for providing test signatures
- Security researchers advancing evasion and detection techniques

## References

- [EICAR Test File](https://www.eicar.org/download-anti-malware-testfile/)
- [Windows Memory Protection](https://docs.microsoft.com/en-us/windows/win32/memory/memory-protection)
- [SystemFunction032 Documentation](https://docs.microsoft.com/en-us/windows/win32/api/ntsecapi/)

---

**Disclaimer**: This software is provided for educational and research purposes only. Users are responsible for complying with applicable laws and regulations.
